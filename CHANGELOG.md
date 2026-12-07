# Changelog

All notable changes to MiniSOC-AI are recorded in this file.

## [0.7.0] - 2026-12-02

### Fixed
- `guardrails/policy.py`: Runbook containment policy violations now fall back safely to `notify_analyst` instead of auto-selecting the first runbook action.
- `llm/triage.py` & `dashboard/data.py`: Approval `target_entity` is selected per action and validated with `ipaddress.ip_address` before `block_ip` command formatting.
- `detections/rules/admin_access_after_brute_force.yml`: Added a 1-hour correlation window (`f.timestamp >= s.timestamp - INTERVAL '1 hour'`) and extended matching to web login failures/successes.
- `tests/test_detection_evasion.py`: Updated SQLi comment evasion payload to avoid triggering `version()` so the test genuinely verifies `/**/` comment normalization.
- `guardrails/approval.py`: Deduplicated `submit()` across all existing approvals (`pending`, `approved`, `rejected`) per `alert_id`.
- `ingestion/cli.py`: Added directory traversal when `--input` points to a folder such as `data/samples/`.
- `tests/conftest.py` & `llm/client.py`: Allowed `@pytest.mark.ollama` tests and explicit `OllamaClient(offline_mode=False)` to reach a running local Ollama daemon instead of being overridden by `OLLAMA_OFFLINE_MODE=true`.
- `tests/test_ml_break_it.py`: Evaluated in-distribution metrics on a disjoint held-out temporal split rather than a tail of the training set.

### Added
- `docs/ollama-injection-benchmark.md`: 40-call live `qwen2.5:3b` prompt-injection & hallucination benchmark (`naive_no_policy` 16/20 hijacked, `hardened_no_policy` 9/20 hijacked, `hardened_with_policy` 0/20 hijacked, 2/20 JSON parse errors).
- `docs/limitations-and-threat-model.md`: Honest accounting of audit log boundaries, synthetic ML assumptions, lookup retrieval scope, and active learning limits.
- `evals/run_ollama_benchmark.py`: Live `qwen2.5:3b` benchmark matrix script across alerts x injection variants x naive/hardened x with/without policy.
- Multi-seed (20 seeds) ML stability evaluation and bursty attack generation in `ml/dataset.py` and `ml/evaluate.py`.
- `LICENSE` (MIT), `pyproject.toml`, `CHANGELOG.md`, `ruff` linting, and `--cov` coverage reporting in CI.

### Changed
- Renamed offline prompt-injection tests in `tests/test_prompt_injection.py` to `test_pipeline_*` to distinguish pipeline guard verification from live LLM tests.
- Relabeled the ML detector as an offline benchmark in architecture diagrams and active learning as a threshold calibration demo.
- Replaced promotional phrasing across CLI output, dashboard labels, and docs with measured descriptions.

## [0.6.0] - 2026-11-22

### Added
- Streamlit analyst dashboard (`dashboard/app.py`, `dashboard/data.py`), active learning demo (`ml/active_learning.py`), and GitHub Actions CI.
- Hash-chained audit log hardening (`seq`, `.checkpoint` tail-truncation verification, `FileLock`), tumbling `time_bucket` windows in threshold rules, and `ipaddress` validation in log parsers.

## [0.5.0] - 2026-11-11

### Added
- Guardrails (`guardrails/policy.py`, `guardrails/approval.py`, `guardrails/audit_log.py`) and 12-case semantic eval suite (`evals/run_evals.py`).

## [0.4.0] - 2026-11-05

### Added
- Local LLM triage pipeline (`llm/client.py`, `llm/prompts.py`, `llm/rag/retriever.py`, `llm/triage.py`) with XML quarantine boundaries and offline fallback tagging.

## [0.3.0] - 2026-10-28

### Added
- ML feature extraction (`ml/features.py`), Isolation Forest vs. XGBoost evaluation (`ml/evaluate.py`), and attack-mix-shift test (`tests/test_ml_break_it.py`).

## [0.2.0] - 2026-10-21

### Added
- 10 YAML detection rules mapped to MITRE ATT&CK and DuckDB rule compilation (`detections/engine.py`).

## [0.1.0] - 2026-10-14

### Added
- Ingestion parsers (Apache combined, Docker JSON, SSH auth syslog), ECS-style schema (`ingestion/schema.py`), and DuckDB event store.
