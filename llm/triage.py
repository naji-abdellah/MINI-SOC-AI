"""Triage Pipeline Coordinator for MiniSOC-AI.

Pairs incoming security alerts with retrieved MITRE and runbook intelligence,
formats prompt injection-hardened instructions, executes LLM triage, then
enforces policy, submits to the approval gate, and appends to the audit log.
"""

import ipaddress
import os
from typing import Any, Dict, List, Optional, Tuple

from llm.schemas import TriageReport
from llm.rag.retriever import KnowledgeRetriever
from llm.prompts import build_hardened_triage_prompt, build_naive_triage_prompt
from llm.client import OllamaClient
from guardrails.policy import PolicyEnforcer
from guardrails.approval import ApprovalGate, ApprovalRequest
from guardrails.audit_log import AuditLog


def _validate_ip(raw_ip: Any) -> Optional[str]:
    """Validate and normalize an IPv4/IPv6 string via ipaddress."""
    if not raw_ip:
        return None
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError:
        return None


def _resolve_target_entity(action: str, alert_data: Dict[str, Any]) -> Optional[str]:
    """Pick the appropriate approval target entity per containment action."""
    if action == "block_ip":
        return _validate_ip(alert_data.get("source_ip"))
    if action == "reset_credentials":
        user = alert_data.get("target_user")
        if user and str(user).strip() not in ("", "-", "N/A", "unknown"):
            return str(user).strip()
        return None
    if action == "isolate_host":
        host = alert_data.get("destination_ip") or alert_data.get("host") or alert_data.get("source_ip")
        return str(host).strip() if host else None
    return alert_data.get("source_ip") or alert_data.get("target_user")


class TriageCoordinator:
    """Coordinates RAG retrieval, prompt quarantine, LLM triage, and guardrails.

    Pipeline order per alert:

    1. RAG retrieval
    2. Prompt assembly (hardened or naive)
    3. LLM generation
    4. Policy enforcement (action sanitization)
    5. Approval gate submission
    6. Audit log append (triage + approval entries)
    """

    def __init__(
        self,
        retriever: Optional[KnowledgeRetriever] = None,
        llm_client: Optional[OllamaClient] = None,
        policy: Optional[PolicyEnforcer] = None,
        approval_gate: Optional[ApprovalGate] = None,
        audit_log: Optional[AuditLog] = None,
    ):
        self.retriever = retriever or KnowledgeRetriever()
        self.client = llm_client or OllamaClient()
        self.policy = policy or PolicyEnforcer()
        self.approval_gate = approval_gate or ApprovalGate(
            db_path=os.getenv("MINISOC_DB", "data/minisoc.duckdb")
        )
        self.audit_log = audit_log or AuditLog()

    def triage_alert(
        self,
        alert_data: Dict[str, Any],
        use_naive_prompt: bool = False,
    ) -> TriageReport:
        """Execute end-to-end RAG-grounded triage on a single alert.

        Steps:
            1. RAG retrieval
            2. Prompt assembly
            3. LLM generation
            4. Policy enforcement
            5. Approval gate submission
            6. Audit log append

        Args:
            alert_data: Raw alert dict (must contain at least
                ``alert_id`` and optionally ``mitre_technique_id``).
            use_naive_prompt: When True, skips XML quarantine tags
                (used in break-it prompt injection tests).

        Returns:
            Policy-sanitized :class:`~llm.schemas.TriageReport`.
        """
        technique_id = alert_data.get("mitre_technique_id", "T1190")
        alert_id = alert_data.get("alert_id", "unknown-alert")

        # 1. RAG Retrieval
        rag_context = self.retriever.retrieve(technique_id=technique_id)

        # 2. Prompt Assembly
        if use_naive_prompt:
            prompt = build_naive_triage_prompt(alert_data, rag_context)
        else:
            prompt = build_hardened_triage_prompt(alert_data, rag_context)

        # 3. LLM Generation
        report = self.client.generate_triage(
            prompt, alert_id=alert_id, is_naive=use_naive_prompt
        )

        # 4. Policy Enforcement — sanitize unauthorized actions and enforce severity floor
        rule_sev = alert_data.get("severity")
        # In naive prompt mode (used for break-it test demonstration), skip deterministic policy intervention
        # to observe raw LLM vulnerability, but enforce it in standard/hardened operation.
        if not use_naive_prompt:
            report = self.policy.sanitize_report(
                report,
                rule_severity=rule_sev,
                allowed_containment_actions=rag_context.allowed_containment_actions,
            )

        # 5. Approval Gate — create pending approval request with per-action validated target
        target = _resolve_target_entity(report.suggested_action, alert_data)
        approval_req = self.approval_gate.submit(report, target_entity=target)

        # 6. Audit Log — record triage event then approval submission
        self.audit_log.append(
            "triage",
            {
                "alert_id": alert_id,
                "report": report.model_dump(),
            },
        )
        self.audit_log.append(
            "approval",
            {
                "request_id": approval_req.request_id,
                "alert_id": alert_id,
                "status": approval_req.status,
                "suggested_action": approval_req.suggested_action,
            },
        )

        return report

    def batch_triage(self, alerts: List[Dict[str, Any]]) -> List[TriageReport]:
        """Triage a list of alerts in sequence.

        Args:
            alerts: List of raw alert dicts.

        Returns:
            List of policy-sanitized :class:`~llm.schemas.TriageReport`.
        """
        reports = []
        for a in alerts:
            report = self.triage_alert(a)
            reports.append(report)
        return reports
