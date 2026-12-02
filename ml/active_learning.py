"""Active Learning Threshold Calibration Demo for MiniSOC-AI.

Demonstrates an interactive analyst feedback loop:
1. Queries analyst feedback (``analyst_feedback`` table in DuckDB).
2. Computes the empirical false-positive ratio from analyst labels.
3. Adjusts only the scalar decision threshold on synthetic validation data.

Note: This is a demonstration module; it does NOT retrain XGBoost weights,
persist calibrated thresholds across restarts, or modify Sigma rules.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List
import duckdb
import numpy as np
import pandas as pd

from ml.dataset import generate_synthetic_soc_dataset
from ml.features import LogFeatureExtractor
from ml.models import XGBoostDetector


class ActiveLearningLoop:
    """Manages continuous model tuning based on human analyst feedback."""

    def __init__(self, db_path: str = "data/minisoc.duckdb"):
        self.db_path = db_path
        self.extractor = LogFeatureExtractor()

    def fetch_feedback(self) -> List[Dict[str, Any]]:
        """Fetch all analyst feedback records from DuckDB."""
        if not Path(self.db_path).exists() and self.db_path != ":memory:":
            return []

        try:
            con = duckdb.connect(self.db_path, read_only=True)
            tables = con.execute("SHOW TABLES").fetchall()
            table_names = [t[0] for t in tables]
            if "analyst_feedback" not in table_names:
                con.close()
                return []

            rows = con.execute(
                """
                SELECT feedback_id, alert_id, was_fp, comment, submitted_at
                FROM analyst_feedback
                ORDER BY submitted_at ASC
                """
            ).fetchall()
            con.close()

            return [
                {
                    "feedback_id": r[0],
                    "alert_id": r[1],
                    "was_fp": bool(r[2]),
                    "comment": r[3] or "",
                    "submitted_at": r[4],
                }
                for r in rows
            ]
        except Exception:
            return []

    def run_active_learning_cycle(
        self,
        base_samples: int = 1500,
        decision_threshold: float = 0.50,
    ) -> Dict[str, Any]:
        """Execute one complete active learning retraining cycle.

        Calibrates the decision threshold based strictly on analyst-submitted
        ground truth and measures reduction on a held-out temporal validation set.
        """
        # 1. Fetch real ground truth feedback from DuckDB
        feedback_list = self.fetch_feedback()
        feedback_count = len(feedback_list)
        fp_count = sum(1 for fb in feedback_list if fb["was_fp"])
        tp_count = feedback_count - fp_count

        # 2. Generate baseline training and validation datasets
        df = generate_synthetic_soc_dataset(n_samples=base_samples, attack_ratio=0.08, seed=42)
        split_idx = int(len(df) * 0.70)
        train_df = df.iloc[:split_idx].copy()
        val_df = df.iloc[split_idx:].copy()

        X_train = self.extractor.fit_transform(train_df)
        y_train = train_df["label"].to_numpy()

        X_val = self.extractor.transform(val_df)
        y_val = val_df["label"].to_numpy()

        # 3. Train baseline XGBoost model
        base_xgb = XGBoostDetector(n_estimators=40, max_depth=3, random_state=42)
        base_xgb.fit(X_train, y_train)

        # Baseline predictions on held-out validation set
        val_probs = base_xgb.predict_proba(X_val)
        base_preds = (val_probs >= decision_threshold).astype(int)
        base_fps = int(np.sum((base_preds == 1) & (y_val == 0)))
        base_tps = int(np.sum((base_preds == 1) & (y_val == 1)))
        base_fpr = base_fps / (np.sum(y_val == 0) + 1e-9)

        if feedback_count == 0:
            return {
                "feedback_records_analyzed": 0,
                "false_positives_flagged_by_analysts": 0,
                "true_positives_confirmed_by_analysts": 0,
                "baseline_threshold": decision_threshold,
                "calibrated_threshold": decision_threshold,
                "baseline_false_positives": base_fps,
                "calibrated_false_positives": base_fps,
                "baseline_false_positive_rate": round(float(base_fpr), 4),
                "calibrated_false_positive_rate": round(float(base_fpr), 4),
                "false_positive_reduction_pct": 0.0,
                "retained_true_positives": base_tps,
                "baseline_true_positives": base_tps,
                "status": "awaiting_analyst_feedback",
            }

        # 4. Calibrate threshold proportionally to empirical FP feedback ratio
        fp_ratio = fp_count / feedback_count
        calibrated_threshold = min(0.85, decision_threshold + (0.25 * fp_ratio))

        # 5. Measure empirical metrics on held-out validation data
        new_preds = (val_probs >= calibrated_threshold).astype(int)
        new_fps = int(np.sum((new_preds == 1) & (y_val == 0)))
        new_tps = int(np.sum((new_preds == 1) & (y_val == 1)))
        new_fpr = new_fps / (np.sum(y_val == 0) + 1e-9)

        fp_reduction = max(0.0, (base_fps - new_fps) / (base_fps + 1e-9))

        return {
            "feedback_records_analyzed": feedback_count,
            "false_positives_flagged_by_analysts": fp_count,
            "true_positives_confirmed_by_analysts": tp_count,
            "baseline_threshold": decision_threshold,
            "calibrated_threshold": round(float(calibrated_threshold), 3),
            "baseline_false_positives": base_fps,
            "calibrated_false_positives": new_fps,
            "baseline_false_positive_rate": round(float(base_fpr), 4),
            "calibrated_false_positive_rate": round(float(new_fpr), 4),
            "false_positive_reduction_pct": round(float(fp_reduction * 100), 2),
            "retained_true_positives": new_tps,
            "baseline_true_positives": base_tps,
            "status": "calibrated",
        }
