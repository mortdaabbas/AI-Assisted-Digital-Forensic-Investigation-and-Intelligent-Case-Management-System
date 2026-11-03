"""Train XGBoost classifier on Windows-APT 2025 event log features.

Supervised only — no Isolation Forest, no unsupervised. Trains on per-window
aggregated features (7 forensic categories) and saves:

  backend/app/models/xgboost_eventlog_model.json
  backend/app/models/eventlog_feature_stats.json

Completely separate from memory models.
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
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

INPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

# 7 features matching run_eventlog_pipeline.py family_totals keys
FEATURE_COLUMNS = [
    "auth", "process", "account", "persistence",
    "scripting", "lateral", "antiforensics",
]


def train():
    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")

    X = df[FEATURE_COLUMNS].fillna(0)
    y = df["label"]

    neg = (y == 0).sum()
    pos = (y == 1).sum()
    scale_pos_weight = neg / pos if pos else 1.0
    print(f"\n  scale_pos_weight = {scale_pos_weight:.1f}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.85,
        colsample_bytree=0.85,
        scale_pos_weight=scale_pos_weight,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    print(f"\n=== Event Log XGBoost ({len(FEATURE_COLUMNS)} features: {', '.join(FEATURE_COLUMNS)})")
    print(classification_report(y_test, preds, digits=4))
    print(f"Held-out ROC AUC : {roc_auc_score(y_test, probs):.4f}")
    print(f"Held-out PR AUC  : {average_precision_score(y_test, probs):.4f}")

    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("Top feature gain:\n" + gains.sort_values(ascending=False).to_string())

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_file = "xgboost_eventlog_model.json"
    stats_file = "eventlog_feature_stats.json"
    model.save_model(MODELS_DIR / model_file)

    stats = {
        feature: {
            "p01": float(X[feature].quantile(0.01)),
            "median": float(X[feature].median()),
            "p99": float(X[feature].quantile(0.99)),
            "min": float(X[feature].min()),
            "max": float(X[feature].max()),
        }
        for feature in FEATURE_COLUMNS
    }
    import json as _json
    (MODELS_DIR / stats_file).write_text(
        _json.dumps({"feature_names": FEATURE_COLUMNS, "stats": stats}, indent=2),
        encoding="utf-8",
    )
    print(f"\nSaved {model_file} and {stats_file} to {MODELS_DIR}")


if __name__ == "__main__":
    train()
