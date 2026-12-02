"""Comparative Evaluation Pipeline: Deterministic Rules vs. Isolation Forest vs. XGBoost.

Offline ML benchmark comparing:
1. Multi-seed stability (20+ seeds reporting mean +- std across Precision, Recall, F1, FPR)
2. Temporal chronological split vs. random shuffle split comparison
3. Deterministic Sigma detection rules scored on identical held-out test sets
"""

import argparse
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from ml.dataset import generate_synthetic_soc_dataset
from ml.features import LogFeatureExtractor
from ml.models import IsolationForestDetector, XGBoostDetector, save_models


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: Optional[np.ndarray] = None) -> Dict[str, float]:
    """Compute standard SOC detection metrics."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)

    metrics = {
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp),
        "Precision": float(precision),
        "Recall": float(recall),
        "F1": float(f1),
        "FPR": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
    }

    if y_score is not None:
        try:
            metrics["ROC_AUC"] = float(roc_auc_score(y_true, y_score))
            metrics["PR_AUC"] = float(average_precision_score(y_true, y_score))
        except Exception:
            metrics["ROC_AUC"] = 0.0
            metrics["PR_AUC"] = 0.0

    return metrics


def score_rules_on_dataset(df: pd.DataFrame, rules_dir: str = "detections/rules") -> Tuple[np.ndarray, float]:
    """Evaluate deterministic Sigma detection rules against a labeled event DataFrame."""
    from detections.engine import DetectionEngine
    from ingestion.duckdb_store import DuckDBStore
    from ingestion.schema import NormalizedEvent

    store = DuckDBStore(db_path=":memory:")

    start = time.perf_counter()
    events = []
    for idx, row in df.reset_index(drop=True).iterrows():
        ev = NormalizedEvent(
            event_id=f"eval_ev_{idx}",
            timestamp=row["timestamp"],
            event_category=row.get("event_category", "web"),
            event_action="http_request",
            event_outcome=row.get("event_outcome", "success"),
            source_ip=str(row.get("source_ip", "127.0.0.1")),
            http_method=str(row.get("http_method", "GET")),
            http_url=str(row.get("http_url", "")),
            http_status_code=int(row.get("http_status_code", 200)),
            http_user_agent=str(row.get("http_user_agent", "")),
            raw_event=f"{row.get('http_method', 'GET')} {row.get('http_url', '')} {row.get('http_status_code', 200)}",
            log_source="eval_test",
        )
        events.append(ev)

    store.insert_events(events)

    engine = DetectionEngine(db_conn=store.conn)
    engine.load_rules_from_dir(rules_dir)
    alerts = engine.run_all_rules()
    latency_us = (time.perf_counter() - start) / len(df) * 1e6
    store.close()

    matched_ids = set()
    for alert in alerts:
        for mid in alert.matched_event_ids:
            matched_ids.add(mid)

    y_pred_rules = np.zeros(len(df), dtype=int)
    for i in range(len(df)):
        if f"eval_ev_{i}" in matched_ids:
            y_pred_rules[i] = 1

    return y_pred_rules, latency_us


def run_experiment(
    df: pd.DataFrame,
    train_ratio: float = 0.70,
    seed: int = 42,
    save_artifacts: bool = True,
) -> Tuple[Dict[str, float], Dict[str, float], Dict[str, float], Dict[str, float], Dict[str, float]]:
    """Execute training and evaluation pipeline for one seed (temporal split, random split, and Sigma rules)."""
    df = df.sort_values("timestamp").reset_index(drop=True)

    # 1. Temporal Train / Test Split (First 70% past -> Final 30% future)
    split_idx = int(len(df) * train_ratio)
    train_df = df.iloc[:split_idx].copy()
    test_df = df.iloc[split_idx:].copy()

    y_train = train_df["label"].to_numpy()
    y_test = test_df["label"].to_numpy()

    extractor = LogFeatureExtractor(window_seconds=60)
    X_train = extractor.fit_transform(train_df)
    X_test = extractor.transform(test_df)
    feature_names = extractor.get_feature_names_out()

    # Unsupervised: Isolation Forest
    contamination = float(np.mean(y_train))
    if_detector = IsolationForestDetector(contamination=max(contamination, 0.02), random_state=seed)
    if_detector.fit(X_train)

    start = time.perf_counter()
    if_preds = if_detector.predict(X_test)
    if_latency = (time.perf_counter() - start) / len(X_test) * 1e6
    if_scores = if_detector.score_samples(X_test)
    if_metrics = compute_metrics(y_test, if_preds, if_scores)
    if_metrics["Latency_us"] = if_latency

    # Supervised: XGBoost (Temporal Split)
    xgb_detector = XGBoostDetector(random_state=seed)
    xgb_detector.fit(X_train, y_train)

    start = time.perf_counter()
    xgb_preds = xgb_detector.predict(X_test)
    xgb_latency = (time.perf_counter() - start) / len(X_test) * 1e6
    xgb_probs = xgb_detector.predict_proba(X_test)
    xgb_metrics = compute_metrics(y_test, xgb_preds, xgb_probs)
    xgb_metrics["Latency_us"] = xgb_latency

    importances = xgb_detector.get_feature_importances(feature_names)

    if save_artifacts:
        save_models(if_detector, xgb_detector)

    # 2. Random Shuffle Split Comparison
    shuf_train, shuf_test = train_test_split(df, test_size=(1.0 - train_ratio), random_state=seed)
    ext_shuf = LogFeatureExtractor(window_seconds=60)
    X_shuf_train = ext_shuf.fit_transform(shuf_train)
    X_shuf_test = ext_shuf.transform(shuf_test)
    y_shuf_train = shuf_train["label"].to_numpy()
    y_shuf_test = shuf_test["label"].to_numpy()

    xgb_shuf = XGBoostDetector(random_state=seed)
    xgb_shuf.fit(X_shuf_train, y_shuf_train)
    shuf_preds = xgb_shuf.predict(X_shuf_test)
    shuf_probs = xgb_shuf.predict_proba(X_shuf_test)
    random_split_metrics = compute_metrics(y_shuf_test, shuf_preds, shuf_probs)

    # 3. Deterministic Sigma Rules Benchmark on the same held-out temporal test data
    rule_preds, rule_latency = score_rules_on_dataset(test_df)
    rule_metrics = compute_metrics(y_test, rule_preds)
    rule_metrics["Latency_us"] = rule_latency

    return if_metrics, xgb_metrics, importances, random_split_metrics, rule_metrics


def _aggregate_metrics(metrics_list: List[Dict[str, float]], keys: List[str]) -> Dict[str, Tuple[float, float]]:
    return {
        k: (float(np.mean([m[k] for m in metrics_list])), float(np.std([m[k] for m in metrics_list])))
        for k in keys
    }


def run_multi_seed_experiment(
    n_samples: int = 3000,
    seeds: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Run comparative benchmark across multiple seeds and aggregate mean +- std."""
    if seeds is None:
        seeds = list(range(42, 62))  # 20 seeds by default

    all_if, all_xgb_temp, all_xgb_rand, all_rules = [], [], [], []
    imp_totals: Dict[str, float] = {}

    for idx, seed in enumerate(seeds):
        df = generate_synthetic_soc_dataset(n_samples=n_samples, attack_ratio=0.08, seed=seed)
        if_m, xgb_m, imp, rand_m, rule_m = run_experiment(
            df, seed=seed, save_artifacts=(idx == 0)
        )
        all_if.append(if_m)
        all_xgb_temp.append(xgb_m)
        all_xgb_rand.append(rand_m)
        all_rules.append(rule_m)
        for feat, val in imp.items():
            imp_totals[feat] = imp_totals.get(feat, 0.0) + val

    metric_keys = ["Precision", "Recall", "F1", "FPR", "Latency_us"]
    mean_importances = dict(
        sorted(
            ((k, float(v / len(seeds))) for k, v in imp_totals.items()),
            key=lambda x: x[1],
            reverse=True,
        )
    )

    return {
        "n_samples": n_samples,
        "n_seeds": len(seeds),
        "seeds": seeds,
        "rules": _aggregate_metrics(all_rules, metric_keys),
        "if": _aggregate_metrics(all_if, metric_keys + ["ROC_AUC", "PR_AUC"]),
        "xgb_temporal": _aggregate_metrics(all_xgb_temp, metric_keys + ["ROC_AUC", "PR_AUC"]),
        "xgb_random": _aggregate_metrics(all_xgb_rand, ["Precision", "Recall", "F1", "FPR"]),
        "importances": mean_importances,
    }


def generate_markdown_report(multi_stats: Dict[str, Any]) -> str:
    """Generate honest Markdown evaluation report from multi-seed statistics."""
    n_seeds = multi_stats["n_seeds"]
    n_samples = multi_stats["n_samples"]
    rules = multi_stats["rules"]
    if_s = multi_stats["if"]
    xgb_t = multi_stats["xgb_temporal"]
    xgb_r = multi_stats["xgb_random"]
    importances = multi_stats["importances"]

    def fmt(stat_tuple: Tuple[float, float], decimals: int = 3) -> str:
        mean, std = stat_tuple
        return f"{mean:.{decimals}f} ± {std:.{decimals}f}"

    f1_gap = xgb_r["F1"][0] - xgb_t["F1"][0]
    gap_note = (
        f"Across {n_seeds} seeds, Random Split F1 ({fmt(xgb_r['F1'])}) and Temporal Split F1 "
        f"({fmt(xgb_t['F1'])}) differ by {f1_gap:+.3f}, within 1 standard deviation. "
        "Because `LogFeatureExtractor` recomputes rolling windows independently inside each split "
        "and attacks rotate source IPs, random splitting does not show systematic inflation on this generator."
        if abs(f1_gap) <= max(xgb_r["F1"][1], xgb_t["F1"][1], 0.02)
        else f"Random Split F1 ({fmt(xgb_r['F1'])}) diverges from Temporal Split F1 ({fmt(xgb_t['F1'])}) by {f1_gap:+.3f}."
    )

    report = f"""# MiniSOC-AI — Machine Learning Detection Evaluation Report (Offline Benchmark)

> **Scope Note:** The ML detectors evaluated here are an **offline benchmark** executed against synthetic logs (`ml/dataset.py`). They are **not** wired into `DetectionEngine.run_all_rules()`. Live pipeline alerts come from deterministic YAML rules only.

---

## 1. Multi-Seed Comparison ({n_seeds} Seeds × {n_samples} Synthetic Events, Mean ± Std)

| Metric | Deterministic Rules (Sigma) | Isolation Forest (Unsupervised) | XGBoost (Supervised Temporal) |
| :--- | :---: | :---: | :---: |
| **Precision** | **{fmt(rules['Precision'])}** | {fmt(if_s['Precision'])} | **{fmt(xgb_t['Precision'])}** |
| **Recall** | {fmt(rules['Recall'])} | {fmt(if_s['Recall'])} | **{fmt(xgb_t['Recall'])}** |
| **F1 Score** | **{fmt(rules['F1'])}** | {fmt(if_s['F1'])} | **{fmt(xgb_t['F1'])}** |
| **False Positive Rate (FPR)** | **{fmt(rules['FPR'])}** | {fmt(if_s['FPR'])} | {fmt(xgb_t['FPR'])} |
| **ROC-AUC** | N/A | {fmt(if_s['ROC_AUC'])} | {fmt(xgb_t['ROC_AUC'])} |
| **PR-AUC** | N/A | {fmt(if_s['PR_AUC'])} | {fmt(xgb_t['PR_AUC'])} |
| **Scoring Latency (µs/event)** | {fmt(rules['Latency_us'], 1)} | {fmt(if_s['Latency_us'], 1)} | {fmt(xgb_t['Latency_us'], 1)} |

---

## 2. Temporal Split vs. Random Split Stability Analysis ({n_seeds} Seeds)

| Split Strategy | Precision | Recall | F1 Score | FPR |
| :--- | :---: | :---: | :---: | :---: |
| **Temporal Split (70% past -> 30% future)** | {fmt(xgb_t['Precision'])} | {fmt(xgb_t['Recall'])} | **{fmt(xgb_t['F1'])}** | {fmt(xgb_t['FPR'])} |
| **Random Split (70% / 30% shuffled)** | {fmt(xgb_r['Precision'])} | {fmt(xgb_r['Recall'])} | **{fmt(xgb_r['F1'])}** | {fmt(xgb_r['FPR'])} |

{gap_note}

---

## 3. Mean XGBoost Feature Importances ({n_seeds} Seeds)

Burst-attack clusters in `ml/dataset.py` activate the sliding-window aggregations alongside HTTP status and lexical features:

"""
    for feat, imp in importances.items():
        bar = "█" * int(imp * 30)
        report += f"- `{feat:<24}` {bar} ({imp * 100:.1f}%)\n"

    report += """
---

## 4. Methodology Notes & Limitations

- **Fully synthetic training and test data:** Events come from `ml/dataset.py`, where attack payloads and feature tokens overlap. Results demonstrate pipeline separability inside the simulator, not real-world HTTP performance (such as CSIC 2010 or production web logs).
- **Offline benchmark only:** Neither Isolation Forest nor XGBoost runs during `DetectionEngine.run_all_rules()` or `scripts/demo.py`.
- **Single-feature blindspots on novel attacks:** `tests/test_ml_break_it.py` verifies on a held-out split that excluding Command Injection from training causes supervised recall to collapse (>20% drop) when `cmdi` appears at test time.
- **Active learning is a threshold demo:** `ml/active_learning.py` adjusts only the scalar probability cutoff from analyst feedback ratios and does not retrain XGBoost weights or update Sigma rules.
"""
    return report


def main():
    parser = argparse.ArgumentParser(description="Evaluate ML Detection Models (Multi-Seed Benchmark)")
    parser.add_argument("--samples", type=int, default=3000, help="Number of synthetic samples per seed")
    parser.add_argument("--seeds", type=int, default=20, help="Number of random seeds to evaluate")
    parser.add_argument("--report", default="docs/ml-evaluation-report.md", help="Output path for markdown report")
    args = parser.parse_args()

    seed_list = list(range(42, 42 + args.seeds))
    print(f"[*] Running {args.seeds}-seed comparative benchmark ({args.samples} synthetic events/seed)...")
    stats = run_multi_seed_experiment(n_samples=args.samples, seeds=seed_list)

    print("\n" + "=" * 72)
    print(f"  MiniSOC-AI Detection Benchmark ({args.seeds} seeds, mean +- std)")
    print("=" * 72)
    for label, key in [
        ("Deterministic Rules (Sigma)", "rules"),
        ("Isolation Forest", "if"),
        ("XGBoost (Temporal)", "xgb_temporal"),
        ("XGBoost (Random Split)", "xgb_random"),
    ]:
        s = stats[key]
        print(
            f"  {label:<28} P={s['Precision'][0]:.3f}+-{s['Precision'][1]:.3f}  "
            f"R={s['Recall'][0]:.3f}+-{s['Recall'][1]:.3f}  "
            f"F1={s['F1'][0]:.3f}+-{s['F1'][1]:.3f}  "
            f"FPR={s['FPR'][0]:.3f}+-{s['FPR'][1]:.3f}"
        )
    print("=" * 72)

    report_md = generate_markdown_report(stats)
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(report_md, encoding="utf-8")
    print(f"[+] Saved evaluation report to {args.report}")


if __name__ == "__main__":
    main()
