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
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)

INPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

# 7 features matching run_eventlog_pipeline.py family_totals keys
FEATURE_COLUMNS = [
    "auth", "process", "account", "persistence",
    "scripting", "lateral", "antiforensics",
]

# Raw family counts are not comparable across hosts or capture lengths. The
# model is trained on each family's share of all events and the engine applies
# the same conversion at inference time.
FEATURE_MODE = "proportion"


def _as_model_features(df: pd.DataFrame) -> pd.DataFrame:
    if FEATURE_MODE != "proportion":
        return df[FEATURE_COLUMNS].fillna(0)
    totals = df["total_events"].replace(0, 1)
    return df[FEATURE_COLUMNS].div(totals, axis=0).fillna(0)


def model_params() -> dict:
    return dict(
        n_estimators=300,
        max_depth=3,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.9,
        min_child_weight=1.0,
        scale_pos_weight=1.0,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )


def train():
    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")

    X = _as_model_features(df)
    y = df["label"]

    neg = (y == 0).sum()
    pos = (y == 1).sum()
    # The two benign Atomic captures already supply hard negatives, so no class
    # reweighting is needed; weighting 0.43 pushed the quiet benign capture back
    # over the malicious threshold.
    scale_pos_weight = 1.0
    print(f"\n  scale_pos_weight = {scale_pos_weight:.1f}")
    print(f"  feature_mode = {FEATURE_MODE}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    params = model_params()
    eval_model = xgb.XGBClassifier(**params)
    eval_model.fit(X_train, y_train)

    probs = eval_model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    metrics = classification_metrics(y_test, preds, probs)

    print(f"\n=== Event Log XGBoost ({len(FEATURE_COLUMNS)} features: {', '.join(FEATURE_COLUMNS)})")
    print(classification_report(y_test, preds, digits=4))
    print(f"Held-out ROC AUC : {roc_auc_score(y_test, probs):.4f}")
    print(f"Held-out PR AUC  : {average_precision_score(y_test, probs):.4f}")

    # The saved artifact is refit on every row; the hold-out above is only for
    # reporting, so no labelled data is left out of the deployed model.
    model = xgb.XGBClassifier(**params)
    model.fit(X, y)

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
        _json.dumps(
            {
                "feature_names": FEATURE_COLUMNS,
                "feature_mode": FEATURE_MODE,
                "stats": stats,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nSaved {model_file} and {stats_file} to {MODELS_DIR}")

    manifest = write_manifest(
        MODELS_DIR / model_file,
        engine="eventlog",
        dataset_name="eventlog_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(df),
        dataset_label_counts=label_counts(y),
        feature_names=FEATURE_COLUMNS,
        feature_schema_version="eventlog-proportion-v1",
        features_mode=FEATURE_MODE,
        split=split_record(
            "random_stratified",
            train_rows=len(X_train),
            test_rows=len(X_test),
            test_size=0.2,
            random_state=42,
            stratified=True,
            fit_scope="all_rows_refit",
            case_aware=False,
            notes=(
                "Dataset carries host/source columns but the held-out split is "
                "row-level; recorded so same-host leakage can be checked."
            ),
        ),
        params=params,
        metrics=metrics,
        seed=42,
        notes=(
            "Metrics are from the 20% hold-out; the saved model is refit on all rows."
        ),
    )
    print(f"Saved provenance manifest: {manifest.name}")


if __name__ == "__main__":
    train()
