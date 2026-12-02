# MiniSOC-AI — Machine Learning Detection Evaluation Report (Offline Benchmark)

> **Scope Note:** The ML detectors evaluated here are an **offline benchmark** executed against synthetic logs (`ml/dataset.py`). They are **not** wired into `DetectionEngine.run_all_rules()`. Live pipeline alerts come from deterministic YAML rules only.

---

## 1. Multi-Seed Comparison (20 Seeds × 3000 Synthetic Events, Mean ± Std)

| Metric | Deterministic Rules (Sigma) | Isolation Forest (Unsupervised) | XGBoost (Supervised Temporal) |
| :--- | :---: | :---: | :---: |
| **Precision** | **0.999 ± 0.003** | 0.560 ± 0.072 | **0.913 ± 0.054** |
| **Recall** | 0.818 ± 0.055 | 0.533 ± 0.067 | **0.975 ± 0.023** |
| **F1 Score** | **0.899 ± 0.033** | 0.544 ± 0.061 | **0.942 ± 0.032** |
| **False Positive Rate (FPR)** | **0.000 ± 0.000** | 0.037 ± 0.007 | 0.008 ± 0.005 |
| **ROC-AUC** | N/A | 0.909 ± 0.017 | 0.998 ± 0.002 |
| **PR-AUC** | N/A | 0.604 ± 0.066 | 0.988 ± 0.007 |
| **Scoring Latency (µs/event)** | 312.9 ± 60.1 | 16.1 ± 2.6 | 2.3 ± 0.5 |

---

## 2. Temporal Split vs. Random Split Stability Analysis (20 Seeds)

| Split Strategy | Precision | Recall | F1 Score | FPR |
| :--- | :---: | :---: | :---: | :---: |
| **Temporal Split (70% past -> 30% future)** | 0.913 ± 0.054 | 0.975 ± 0.023 | **0.942 ± 0.032** | 0.008 ± 0.005 |
| **Random Split (70% / 30% shuffled)** | 0.898 ± 0.062 | 0.977 ± 0.019 | **0.935 ± 0.035** | 0.010 ± 0.006 |

Across 20 seeds, Random Split F1 (0.935 ± 0.035) and Temporal Split F1 (0.942 ± 0.032) differ by -0.007, within 1 standard deviation. Because `LogFeatureExtractor` recomputes rolling windows independently inside each split and attacks rotate source IPs, random splitting does not show systematic inflation on this generator.

---

## 3. Mean XGBoost Feature Importances (20 Seeds)

Burst-attack clusters in `ml/dataset.py` activate the sliding-window aggregations alongside HTTP status and lexical features:

- `is_error                ` ████████ (29.2%)
- `suspicious_token_count  ` ███ (12.9%)
- `ip_error_rate_window    ` ███ (12.2%)
- `ip_error_count_window   ` ███ (11.0%)
- `is_scanner_ua           ` ██ (8.4%)
- `url_len                 ` ██ (7.4%)
- `is_post                 ` █ (6.0%)
- `status_code             ` █ (5.3%)
- `url_entropy             ` █ (5.3%)
- `ip_req_count_window     `  (2.3%)

---

## 4. Methodology Notes & Limitations

- **Fully synthetic training and test data:** Events come from `ml/dataset.py`, where attack payloads and feature tokens overlap. Results demonstrate pipeline separability inside the simulator, not real-world HTTP performance (such as CSIC 2010 or production web logs).
- **Offline benchmark only:** Neither Isolation Forest nor XGBoost runs during `DetectionEngine.run_all_rules()` or `scripts/demo.py`.
- **Single-feature blindspots on novel attacks:** `tests/test_ml_break_it.py` verifies on a held-out split that excluding Command Injection from training causes supervised recall to collapse (>20% drop) when `cmdi` appears at test time.
- **Active learning is a threshold demo:** `ml/active_learning.py` adjusts only the scalar probability cutoff from analyst feedback ratios and does not retrain XGBoost weights or update Sigma rules.
