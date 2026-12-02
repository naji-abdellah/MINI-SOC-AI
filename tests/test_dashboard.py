"""Unit tests for dashboard data layer (dashboard/data.py)."""

import os
from datetime import datetime, timezone
from pathlib import Path
import duckdb
import pytest

from dashboard.data import (
    alert_volume_by_hour,
    alert_severity_counts,
    recent_alerts,
    mitre_coverage,
    pending_approvals,
    approval_history,
    audit_chain_status,
    store_feedback,
    feedback_summary,
)
from guardrails.audit_log import AuditLog


@pytest.fixture
def test_db(tmp_path: Path):
    """Sets up a test DuckDB database using the real DetectionEngine alerts schema and ApprovalGate schema."""
    from detections.engine import DetectionEngine
    from detections.rule_schema import Alert, RuleSeverity

    db_file = str(tmp_path / "test_minisoc.duckdb")
    con = duckdb.connect(db_file)
    engine = DetectionEngine(db_conn=con)

    now = datetime.now(timezone.utc)
    alerts = [
        Alert(
            alert_id="a1",
            timestamp=now,
            rule_id="soc-rule-sqli-001",
            rule_title="SQL Injection Payload Probing",
            severity=RuleSeverity.HIGH,
            mitre_tactic="Initial Access",
            mitre_technique_id="T1190",
            mitre_technique_name="Exploit Public-Facing Application",
            source_ip="198.51.100.25",
            matched_event_ids=["e1"],
            event_count=1,
            evidence="SQL injection detected",
        ),
        Alert(
            alert_id="a2",
            timestamp=now,
            rule_id="soc-rule-auth-003",
            rule_title="SSH Authentication Brute Force",
            severity=RuleSeverity.HIGH,
            mitre_tactic="Credential Access",
            mitre_technique_id="T1110.001",
            mitre_technique_name="Brute Force: Password Guessing",
            source_ip="203.0.113.10",
            matched_event_ids=["e2", "e3"],
            event_count=2,
            evidence="SSH brute force",
        ),
        Alert(
            alert_id="a3",
            timestamp=now,
            rule_id="soc-rule-exec-005",
            rule_title="OS Command Injection Attempt",
            severity=RuleSeverity.CRITICAL,
            mitre_tactic="Execution",
            mitre_technique_id="T1059",
            mitre_technique_name="Command and Scripting Interpreter",
            source_ip="192.0.2.15",
            matched_event_ids=["e4"],
            event_count=1,
            evidence="OS command injection",
        ),
        Alert(
            alert_id="a4",
            timestamp=now,
            rule_id="soc-rule-recon-006",
            rule_title="Automated Scanner User-Agent",
            severity=RuleSeverity.LOW,
            mitre_tactic="Reconnaissance",
            mitre_technique_id="T1595.002",
            mitre_technique_name="Active Scanning: Vulnerability Scanning",
            source_ip="198.51.100.4",
            matched_event_ids=["e5"],
            event_count=1,
            evidence="Scanner detected",
        ),
    ]
    import pandas as pd
    df = pd.DataFrame([a.to_duckdb_row() for a in alerts])
    con.register("seed_alerts_df", df)
    con.execute("INSERT INTO alerts SELECT * FROM seed_alerts_df")
    con.unregister("seed_alerts_df")
    assert engine is not None

    # Approvals table
    con.execute(
        """
        CREATE TABLE approvals (
            request_id VARCHAR PRIMARY KEY,
            alert_id VARCHAR NOT NULL,
            suggested_action VARCHAR NOT NULL,
            analyst_notes VARCHAR,
            status VARCHAR NOT NULL,
            analyst VARCHAR,
            timestamp TIMESTAMPTZ NOT NULL,
            target_entity VARCHAR
        )
        """
    )
    con.execute(
        """
        INSERT INTO approvals VALUES
        ('r1', 'a1', 'block_ip', '', 'pending', '', ?, '198.51.100.25'),
        ('r2', 'a2', 'block_ip', 'Confirmed attacker IP', 'approved', 'analyst_bob', ?, '203.0.113.10')
        """,
        [now, now],
    )
    con.close()
    return db_file


def test_alert_severity_counts(test_db):
    df = alert_severity_counts(test_db)
    assert not df.empty
    assert "severity" in df.columns
    assert "count" in df.columns
    sevs = dict(zip(df["severity"], df["count"]))
    assert sevs.get("HIGH") == 2
    assert sevs.get("CRITICAL") == 1
    assert sevs.get("LOW") == 1


def test_alert_volume_by_hour(test_db):
    df = alert_volume_by_hour(test_db)
    assert not df.empty
    assert "hour" in df.columns
    assert "count" in df.columns
    assert df["count"].sum() == 4


def test_recent_alerts(test_db):
    df = recent_alerts(test_db, limit=2)
    assert len(df) == 2
    assert "alert_id" in df.columns
    assert "severity" in df.columns


def test_mitre_coverage(test_db):
    df = mitre_coverage(test_db)
    assert not df.empty
    assert "mitre_technique_id" in df.columns
    # sqli -> T1190, ssh -> T1110.001, cmdi -> T1059, scanner -> T1595.002
    tech_ids = set(df["mitre_technique_id"])
    assert "T1190" in tech_ids
    assert "T1110.001" in tech_ids
    assert "T1059" in tech_ids
    assert "T1595.002" in tech_ids


def test_pending_approvals(test_db):
    df = pending_approvals(test_db)
    assert len(df) == 1
    assert df.iloc[0]["request_id"] == "r1"
    assert df.iloc[0]["suggested_action"] == "block_ip"


def test_approval_history(test_db):
    df = approval_history(test_db)
    assert len(df) == 1
    assert df.iloc[0]["request_id"] == "r2"
    assert df.iloc[0]["status"] == "approved"
    assert df.iloc[0]["analyst"] == "analyst_bob"


def test_audit_chain_status(tmp_path):
    log_file = str(tmp_path / "test_audit.jsonl")
    log = AuditLog(log_path=log_file)
    log.append("alert", {"id": "a1"})
    log.append("triage", {"id": "t1"})

    status = audit_chain_status(log_file)
    assert status["valid"] is True
    assert status["entry_count"] == 2
    assert status["broken_at"] is None


def test_feedback_flow(test_db):
    # Store feedback
    store_feedback("a1", was_fp=False, comment="True positive SQLi", db_path=test_db)
    store_feedback("a4", was_fp=True, comment="Internal vulnerability scanner", db_path=test_db)

    df = feedback_summary(test_db)
    assert len(df) == 2
    records = dict(zip(df["was_fp"], df["count"]))
    assert records[False] == 1
    assert records[True] == 1


def test_empty_or_missing_db(tmp_path):
    missing_db = str(tmp_path / "missing.duckdb")
    df_vol = alert_volume_by_hour(missing_db)
    assert df_vol.empty
    df_sev = alert_severity_counts(missing_db)
    assert df_sev.empty
    df_mitre = mitre_coverage(missing_db)
    assert df_mitre.empty
    df_pend = pending_approvals(missing_db)
    assert df_pend.empty


def test_execute_approval(test_db, tmp_path):
    from dashboard.data import execute_approval
    log_file = str(tmp_path / "approval_audit.jsonl")

    res = execute_approval(
        request_id="r1",
        action_type="approve",
        analyst="analyst_alice",
        notes="Confirmed attack via threat intel",
        db_path=test_db,
        audit_log_path=log_file,
    )

    assert res["status"] == "approved"
    assert "iptables" in res["containment_cmd"]
    assert "198.51.100.25" in res["containment_cmd"]
    assert len(res["audit_hash"]) == 64

    # Verify DuckDB updated
    pend = pending_approvals(test_db)
    assert len(pend) == 0  # r1 no longer pending

    hist = approval_history(test_db)
    req_ids = [h for h in hist["request_id"]]
    assert "r1" in req_ids


def test_execute_approval_skips_invalid_ip(tmp_path):
    """Invalid target_entity for block_ip must not be interpolated into iptables command."""
    from dashboard.data import execute_approval
    from guardrails.approval import ApprovalGate
    from llm.schemas import TriageReport

    db_file = str(tmp_path / "bad_ip.duckdb")
    log_file = str(tmp_path / "bad_ip_audit.jsonl")
    report = TriageReport(
        alert_id="alert-bad-ip",
        incident_summary="Test",
        mitre_technique_id="T1190",
        mitre_technique_name="Exploit Public-Facing Application",
        confidence_score=0.9,
        assessed_severity="HIGH",
        suggested_action="block_ip",
        investigation_steps=["Check logs"],
        reasoning="Test",
        retrieved_runbook="SQL Injection Incident Response Runbook",
    )
    with ApprovalGate(db_path=db_file) as gate:
        req = gate.submit(report, target_entity="not-a-valid-ip; rm -rf /")

    res_bad = execute_approval(
        request_id=req.request_id,
        action_type="approve",
        analyst="analyst_alice",
        notes="Testing invalid IP safety",
        db_path=db_file,
        audit_log_path=log_file,
    )
    assert "skipped" in res_bad["containment_cmd"].lower()
    assert "iptables" not in res_bad["containment_cmd"]


def test_audit_log_table(tmp_path):
    from dashboard.data import audit_log_table
    log_file = str(tmp_path / "test_table_audit.jsonl")
    log = AuditLog(log_path=log_file)
    log.append("triage", {"alert_id": "alert-1234", "report": {"mitre_technique_id": "T1190", "suggested_action": "block_ip", "assessed_severity": "HIGH"}})
    log.append("approval_decision", {"request_id": "req-1", "status": "approved", "suggested_action": "block_ip", "analyst": "analyst_bob"})

    df = audit_log_table(log_path=log_file)
    assert len(df) == 2
    assert "Block" in df.columns
    assert "Timestamp" in df.columns
    assert "Event Summary" in df.columns
    assert "Parent Hash" in df.columns
    assert "Entry Hash" in df.columns
