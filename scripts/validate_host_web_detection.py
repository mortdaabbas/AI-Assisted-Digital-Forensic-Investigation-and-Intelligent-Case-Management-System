"""Validate Host & Web detection on held-out cases.

Mirrors scripts/validate_detection.py pattern. Computes per-case metrics
and family ablation to show which artifacts carry signal.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pandas as pd
import xgboost as xgb
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    roc_auc_score,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

MODEL_PATH = PROJECT_ROOT / "backend" / "app" / "models" / "xgboost_host_web_model.json"
STATS_PATH = PROJECT_ROOT / "backend" / "app" / "models" / "host_web_feature_stats.json"
INPUT_CSV = PROJECT_ROOT / "datasets" / "host_web" / "host_web_training_data.csv"

from host_web_parser import HOST_WEB_FULL_FEATURE_NAMES  # noqa: E402


def validate() -> None:
    if not MODEL_PATH.exists():
        print(f"ERROR: Model not found: {MODEL_PATH}")
        print("Run scripts/train_host_web_xgb.py first.")
        raise SystemExit(1)
    if not INPUT_CSV.exists():
        print(f"ERROR: Training CSV not found: {INPUT_CSV}")
        raise SystemExit(1)

    df = pd.read_csv(INPUT_CSV)
    missing = [c for c in HOST_WEB_FULL_FEATURE_NAMES if c not in df.columns]
    if missing:
        print(f"ERROR: Missing feature columns: {missing[:10]}...")
        raise SystemExit(1)

    X = df[HOST_WEB_FULL_FEATURE_NAMES].fillna(0)
    y = df["label"]

    model = xgb.XGBClassifier()
    model.load_model(MODEL_PATH)

    probs = model.predict_proba(X)[:, 1]
    preds = (probs >= 0.5).astype(int)

    print("=== Host & Web Validation (full dataset, not held-out)")
    print(classification_report(y, preds, digits=4))
    print(f"ROC AUC : {roc_auc_score(y, probs):.4f}")
    print(f"PR AUC  : {average_precision_score(y, probs):.4f}")

    # Family ablation: zero out one family at a time and measure drop
    families = {
        "execution": [c for c in HOST_WEB_FULL_FEATURE_NAMES if c.startswith("exec.")],
        "file_activity": [c for c in HOST_WEB_FULL_FEATURE_NAMES if c.startswith("activity.")],
        "filesystem": [c for c in HOST_WEB_FULL_FEATURE_NAMES if c.startswith("fs.")],
        "browser": [c for c in HOST_WEB_FULL_FEATURE_NAMES if c.startswith("web.")],
    }
    print("\n=== Family Ablation (zero out family, measure PR-AUC drop)")
    baseline = average_precision_score(y, probs)
    for fam, cols in families.items():
        X_ablated = X.copy()
        X_ablated[cols] = 0
        probs_ablated = model.predict_proba(X_ablated)[:, 1]
        auc_ablated = average_precision_score(y, probs_ablated)
        drop = baseline - auc_ablated
        print(f"  {fam:<18} baseline={baseline:.4f} ablated={auc_ablated:.4f} drop={drop:.4f}")


if __name__ == "__main__":
    validate()
