"""Train XGBoost classifier on host forensics features.

Supervised only — XGBoost, no Isolation Forest, no unsupervised.
Trains on per-host aggregated features extracted from disk images.

Saves:
  backend/app/models/xgboost_host_model.json
  backend/app/models/host_feature_stats.json

Completely separate from memory and eventlog models.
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

INPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "host_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

# Feature columns matching build_host_features.py output
FEATURE_COLUMNS = [
    "evtx_count", "prefetch_count", "registry_count", "browser_count",
    "ntfs_metadata_count", "total_files", "total_size_mb",
]


def train():
    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    print(f"  Hosts: {df['host'].tolist()}")
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")

    X = df[FEATURE_COLUMNS].fillna(0)
    y = df["label"]

    neg = (y == 0).sum()
    pos = (y == 1).sum()
    scale_pos_weight = neg / pos if pos else 1.0
    print(f"\n  scale_pos_weight = {scale_pos_weight:.1f}")

    holdout = True
    if len(df) < 5 or pos < 2 or neg < 2:
        print("\n  WARNING: Too few samples per class. Training on all data without hold-out.")
        print("  Consider adding more host images before training.")
        X_train = X
        y_train = y
        X_test = X
        y_test = y
        holdout = False
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y if pos > 1 and neg > 1 else None
        )

    small = len(df) < 50
    model = xgb.XGBClassifier(
        n_estimators=200 if small else 100,
        max_depth=4,
        learning_rate=0.1,
        subsample=1.0 if small else 0.8,
        colsample_bytree=1.0 if small else 0.8,
        # Hessians are tiny with a handful of hosts; the default of 1 blocks
        # every split. Relax it while the training set is still small.
        min_child_weight=0.05 if small else 1.0,
        scale_pos_weight=scale_pos_weight,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    print(f"\n=== Host XGBoost ({len(FEATURE_COLUMNS)} features: {', '.join(FEATURE_COLUMNS)})")
    print(classification_report(y_test, preds, digits=4, zero_division=0))
    scope = "Held-out" if holdout else "In-sample (no hold-out)"
    try:
        print(f"{scope} ROC AUC : {roc_auc_score(y_test, probs):.4f}")
        print(f"{scope} PR AUC  : {average_precision_score(y_test, probs):.4f}")
    except ValueError:
        print("  (ROC/PR AUC not computable with single-class test set)")

    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("Top feature gain:\n" + gains.sort_values(ascending=False).to_string())

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_file = "xgboost_host_model.json"
    stats_file = "host_feature_stats.json"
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