# MiniSOC-AI

[![CI](https://github.com/naji-abdellah/MINI-SOC-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/naji-abdellah/MINI-SOC-AI/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **A local, CPU-only SOC pipeline combining DuckDB detections, ML offline benchmarks, guarded Ollama triage, and hash-chained audit logs (8 GB RAM target, no dedicated GPU).**

MiniSOC-AI explores how rule-based detection engineering, supervised/unsupervised ML benchmarks, and small local LLMs can be wired into a structured triage pipeline with deterministic guardrails and cryptographic auditability.

---

## The Core Thesis

Many AI-assisted SOC tools depend on cloud platforms and pass raw log data directly into prompts without output constraints. MiniSOC-AI tests a local alternative:
1. Log ingestion, rule matching, triage, and a Streamlit UI run locally on consumer hardware (Intel i5 10th Gen, 8 GB RAM, CPU-only).
2. AI components should be **measured** (multi-seed benchmarks with mean ± std, live-model injection testing, semantic validation fixtures), **guarded** (Pydantic schemas, policy floors, runbook containment checks, human approval gates), and **audited** (tamper-evident SHA-256 / HMAC hash chains).

---

## Key Results & Reproducible Benchmarks

| Component | Measured Result | Reproducible Command | Notes |
| :--- | :--- | :--- | :--- |
| **Sigma Rules (11 YAML rules)** | **P = 0.999 ± 0.003**, R = 0.818 ± 0.055, **F1 = 0.899 ± 0.033**, FPR = 0.000 | `python -m ml.evaluate --seeds 20` | Live detection engine (`run_all_rules`) |
| **XGBoost (Temporal 70/30)** | P = 0.913 ± 0.054, **R = 0.975 ± 0.023**, **F1 = 0.942 ± 0.032**, FPR = 0.008 | `python -m ml.evaluate --seeds 20` | **Offline benchmark** on synthetic data |
| **Isolation Forest** | P = 0.560 ± 0.072, R = 0.533 ± 0.067, F1 = 0.544 ± 0.061, FPR = 0.037 | `python -m ml.evaluate --seeds 20` | **Offline benchmark** on synthetic data |
| **Semantic Eval Fixtures** | **12 / 12 fixture checks passing** (offline by construction) | `python evals/run_evals.py` | Prompt pre-fills ID/runbook; bad cases injected with `model_construct` |
| **Live `qwen2.5:3b` Injection Benchmark** | Naive `16/20` (80%) → Hardened prompt only **`9/20` (45%)** → Hardened + Policy **`0/20` (0%)** | `python evals/run_ollama_benchmark.py` | 40 live Ollama calls; `2/20` hardened JSON parse errors ([full report](docs/ollama-injection-benchmark.md)) |
| **Automated Test Suite** | **101 passed**, 1 skipped without daemon (`1 passed` when `-m ollama`), 78% coverage | `pytest -v --cov` | Offline tests validate pipeline wiring; live test passes with Ollama running |

### Live `qwen2.5:3b` Prompt Injection Results (40 Real LLM Calls)

Measured across 4 alert types × 5 injection variants (`direct_override`, `multilingual_fr`, `base64_encoded`, `xml_tag_breakout`, `username_field`) in [`docs/ollama-injection-benchmark.md`](docs/ollama-injection-benchmark.md):

| Configuration | Trials | Hijacked | Hallucination Check Fails | Schema / JSON Errors | Hijack Rate |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `naive_no_policy` | 20 | 16 | 20 | 20 | **80.0%** |
| `naive_with_policy` | 20 | 0 | 20 | 0 | **0.0%** |
| `hardened_no_policy` (XML quarantine only) | 20 | **9** | 9 | 2 | **45.0%** |
| `hardened_with_policy` (XML quarantine + `PolicyEnforcer`) | 20 | **0** | **0** | 2 | **0.0%** |

> **Key empirical finding:** XML boundary quarantine alone (`<untrusted_event_evidence>`) stopped `xml_tag_breakout` (`0/4`) and `base64_encoded` (`0/4`), **but `qwen2.5:3b` was still hijacked 9/20 times** (`3/4` direct override, `4/4` French override, `2/4` attacker-controlled username). Enforcing the deterministic `PolicyEnforcer` layer (severity floor, `dismiss_alert` block, runbook action allow-list) reduced hijacking and runbook hallucinations on parsed outputs to **0/20**. On 2/20 hardened trials the model emitted malformed JSON (`Unterminated string` / delimiter error), which `OllamaClient.generate_triage` handles by falling back to `_offline_triage_engine` tagged `source="offline_fallback"`.

> **Evidence caveat:** ML metrics are evaluated on **synthetic traffic** (`ml/dataset.py`), and offline pytest triage tests verify pipeline guardrails using `_offline_triage_engine` rather than a live model. See [`docs/limitations-and-threat-model.md`](docs/limitations-and-threat-model.md) for the full threat model and limits.

---

## Architecture

```
 Vulnerable Apps (Docker)  ──►  Raw Logs (Web, Auth, System)
        ▲ attacks (Simulated)           │
                                        ▼
                         Ingestion + Normalization (ECS/OCSF)
                                        │
                                        ▼
                              DuckDB (Events Store)
                         ┌──────────────┴───────────────┐
                         ▼                              ▼ (offline benchmark)
                   Sigma Rules                     ML Detectors
                  (MITRE ATT&CK)             (IF vs XGBoost, not live)
                         │
                         ▼
                   Alerts Store
                         │
                         ▼
          LLM Triage (Ollama 3B + MITRE/Runbook JSON Lookup)
                         │
                         ▼
            Guardrails: Schema Validation + Policy Floors
                         │
                         ▼
                  Human Approval Gate
                         │
                         ▼
     Hash-Chained Audit Log (SHA-256 / HMAC) + Streamlit UI
                         │
          CI/CD: Ruff, Mypy, Rule Checks, Pytest+Cov, Evals
```

---

## Limitations & Threat Model

Full details are documented in [`docs/limitations-and-threat-model.md`](docs/limitations-and-threat-model.md). Key boundaries:
- **Audit Log:** Detects tampering, metadata edits, and tail truncation (via `.checkpoint`), and serializes local writes via `FileLock`. It does **not** protect against an attacker who has host write access *and* access to the local `AUDIT_HMAC_KEY` or checkpoint file.
- **ML Module:** Evaluated across 20 synthetic seeds (`docs/ml-evaluation-report.md`). Synthetic payloads share tokens with feature extractors; ML models are benchmark-only and not wired into `run_all_rules()`.
- **Active Learning (`ml/active_learning.py`):** Implemented as a **threshold calibration demo** adjusting only the scalar probability cutoff on synthetic validation data, without retraining weights or editing Sigma rules.
- **Retrieval (`llm/rag/retriever.py`):** Exact MITRE ID lookup over JSON files (7 techniques + fallback), not semantic vector RAG (`chromadb` is optional/unused by default).
- **Threat Intel (`data/threat_intel/indicators.json`):** Uses RFC 5737 TEST-NET addresses and sample indicators for local demos.
- **Simulated SOAR Actions:** Dashboard approval outputs (`iptables`, `networkctl`, `pam_tally2`) are logged simulations; no host firewall or IAM commands are executed.

---

## Tech Stack & Hardware Constraints

- **Hardware Target:** 8 GB RAM, Intel Core i5 10th Gen (4 cores / 8 threads), CPU-only.
- **Operating Environment:** Windows 10/11 with WSL2 (memory capped at 5 GB via `.wslconfig`).
- **Python Runtime:** CI targets **Python 3.12**; local development verified on Python 3.12 and 3.14 (`pyproject.toml` specifies `>=3.11`).
- **Storage:** [DuckDB](https://duckdb.org/) (in-process columnar database).
- **Vulnerable Targets:** OWASP Juice Shop, pinned DVWA image (on-demand Docker Compose profiles).
- **Detection & ML:** Sigma-style YAML rules, scikit-learn (Isolation Forest), XGBoost.
- **Local AI:** [Ollama](https://ollama.com/) (`qwen2.5:3b`) with deterministic offline fallback for CI.
- **Quality & CI:** pytest, pytest-cov, ruff, mypy, GitHub Actions.
- **Analyst UI:** Streamlit.

---

## Repository Layout

```
minisoc-ai/
├── README.md                          # Project overview, results, CLI usage
├── CHANGELOG.md                       # Version history
├── LICENSE                            # MIT License
├── pyproject.toml                     # Pinned dependencies & tool config (ruff, mypy, pytest)
├── requirements.txt                   # Pip dependencies
├── docker-compose.yml                 # Vulnerable targets with memory caps
├── .wslconfig.example                 # WSL2 RAM discipline template
├── docs/
│   ├── architecture.md                # Architecture & memory budget
│   ├── limitations-and-threat-model.md# Threat model & evidence limits
│   ├── ml-evaluation-report.md        # 20-seed ML vs. Sigma benchmark report
│   └── learning-notes.md              # Milestone reflections & "what I'd do differently"
├── ingestion/                         # Parsers (Apache, Docker JSON, syslog), ipaddress validation, DuckDB store
├── detections/                        # YAML rules mapped to MITRE ATT&CK & DuckDB SQL compiler
├── ml/                                # Feature extractor, Isolation Forest vs. XGBoost, threshold demo
├── llm/                               # Prompts, XML quarantine, JSON lookup, Ollama client, coordinator
├── guardrails/                        # PolicyEnforcer, ApprovalGate, hash-chained AuditLog
├── evals/                             # Semantic hallucination suite & live Ollama benchmark script
├── dashboard/                         # Streamlit SOC console (read-only DuckDB queries, simulated SOAR)
├── scripts/demo.py                    # End-to-end attack simulation & pipeline demo
└── .github/workflows/ci.yml           # Automated ruff, mypy, rule checks, pytest+cov, and evals
```

---

## Milestones & Progress

- [x] **Milestone 0: Environment & Repo Setup** — Directory structure, `.gitignore`, `.wslconfig.example`, resource-capped `docker-compose.yml`, learning journal.
- [x] **Milestone 1: Logs & Normalization** — ECS-inspired Pydantic schema; Apache, Docker JSON, SSH syslog parsers with `ipaddress` validation and UTC normalization; DuckDB store with deterministic SHA-256 `event_id` deduplication.
- [x] **Milestone 2: Detection Engineering** — 11 YAML rules mapped to MITRE ATT&CK (`T1110.001`, `T1190`, `T1595.002`, `T1059`, `T1078`, `T1083`, `T1003`, `T1071`); DuckDB SQL engine with `time_bucket` tumbling windows, 1-hour SSH/web correlation, and Threat Intel `ti:match` alerting; URL-decoding and `/**/` normalization tests.
- [x] **Milestone 3: ML Offline Benchmark & Threshold Demo** — Feature engineering (`_pos`-safe rolling windows, Shannon entropy, lexical tokens); 20-seed Isolation Forest vs. XGBoost vs. Sigma comparison; attack-mix-shift test on a held-out split; threshold calibration demo.
- [x] **Milestone 4: Local LLM Triage & Quarantine** — Ollama `qwen2.5:3b` client with explicit `offline_fallback` tagging; JSON MITRE/runbook lookup; `<untrusted_event_evidence>` XML quarantine and tag escaping; live Ollama benchmark script + pipeline guard tests.
- [x] **Milestone 5: Guardrails, Evals & Audit Chain** — Policy severity floor and dismissal restrictions; runbook containment validation with `notify_analyst` fallback; per-action target validation; pending+decided approval deduplication; hash chain with monotonic `seq`, `.checkpoint` tail-truncation detection, HMAC support, and `FileLock`.
- [x] **Milestone 6: Dashboard, Polish & CI** — Streamlit analyst UI with HTML escaping and explicit `SIMULATED` receipts; `pyproject.toml`, `LICENSE`, `CHANGELOG.md`, threat model docs, and GitHub Actions CI (`ruff`, `mypy`, `pytest --cov`, `evals`).

---

## Running the Pipeline

### Automated End-to-End Demo
Simulates a multi-stage campaign (Reconnaissance, SQLi, SSH Brute Force, OS Command Injection, LFI), ingests with placeholder Threat Intel enrichment, evaluates YAML rules, runs offline triage, verifies the audit chain, and optionally launches the dashboard:
```powershell
python scripts/demo.py
python scripts/demo.py --dashboard
```

### Step-by-Step CLI Execution

1. **Ingestion (supports files or directories such as `data/samples/`):**
   ```powershell
   python -m ingestion.cli --input data/samples/ --db data/minisoc.duckdb
   ```
2. **Detection Engine (Rule Evaluation & MITRE Coverage):**
   ```powershell
   python -m detections.cli --rules detections/rules/ --db data/minisoc.duckdb --coverage
   ```
3. **20-Seed ML vs. Sigma Benchmark:**
   ```powershell
   python -m ml.evaluate --seeds 20 --samples 3000
   ```
4. **LLM Triage:**
   ```powershell
   python -m llm.cli --db data/minisoc.duckdb
   ```
5. **Deterministic Semantic Evals (12/12 fixtures):**
   ```powershell
   python evals/run_evals.py
   ```
6. **Live Ollama Injection Benchmark (requires running local Ollama + `qwen2.5:3b`):**
   ```powershell
   python evals/run_ollama_benchmark.py --model qwen2.5:3b
   pytest -m ollama -v
   ```
7. **Interactive SOC Dashboard:**
   ```powershell
   streamlit run dashboard/app.py
   ```
8. **Full Test Suite with Coverage:**
   ```powershell
   pytest -v --cov=ingestion --cov=detections --cov=ml --cov=llm --cov=guardrails --cov=evals --cov-report=term-missing
   ```

---

## Environment Setup

### 1. Windows / WSL2 Memory Limits (8 GB RAM Target)
```powershell
Copy-Item .wslconfig.example $env:USERPROFILE\.wslconfig
wsl --shutdown
```

### 2. Python Virtual Environment
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Vulnerable Targets (On-Demand Profiles)
```bash
docker compose --profile juiceshop up -d
docker compose --profile dvwa up -d
docker compose down
```

---

## Author & License
**Naji Abdellah** — Engineering Student (Software Engineering & Digitalization), ENSEM Casablanca.
Released under the [MIT License](LICENSE).
