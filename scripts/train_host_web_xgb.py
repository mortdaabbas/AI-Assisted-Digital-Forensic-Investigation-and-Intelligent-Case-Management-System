"""Train XGBoost classifier on Host & Web artifact features.

Supervised only — no Isolation Forest, no unsupervised. Trains on per-case
aggregated features (4 families from the diagram) and saves:

  backend/app/models/xgboost_host_web_model.json
  backend/app/models/host_web_feature_stats.json

Completely separate from memory and eventlog models.

Expected CSV columns: all HOST_WEB_FULL_FEATURE_NAMES + a "label" column
(0 = benign, 1 = malicious/suspicious) + optional "case_id" for grouping.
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

INPUT_CSV = PROJECT_ROOT / "datasets" / "host_web" / "host_web_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)

# Import feature schema from parser
sys.path.insert(0, str(PROJECT_ROOT / "backend" / "app" / "parsers"))
from host_web_parser import HOST_WEB_FULL_FEATURE_NAMES  # noqa: E402

FEATURE_COLUMNS = HOST_WEB_FULL_FEATURE_NAMES


def train() -> None:
    if not INPUT_CSV.exists():
        print(f"ERROR: Training CSV not found: {INPUT_CSV}")
        print("Create datasets/host_web/host_web_training_data.csv first.")
        print("See datasets/host_web/README.md for dataset preparation.")
        raise SystemExit(1)

    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    if "label" not in df.columns:
        print("ERROR: CSV must contain a 'label' column (0/1).")
        raise SystemExit(1)
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")

    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        print(f"ERROR: Missing feature columns: {missing[:10]}...")
        raise SystemExit(1)

    X = df[FEATURE_COLUMNS].fillna(0)
    y = df["label"]

    neg = (y == 0).sum()
    pos = (y == 1).sum()
    scale_pos_weight = neg / pos if pos else 1.0
    print(f"\n  scale_pos_weight = {scale_pos_weight:.1f}")

    # Split by case_id if available, otherwise random stratified
    if "case_id" in df.columns:
        case_ids = df["case_id"].unique()
        train_cases, test_cases = train_test_split(
            case_ids, test_size=0.2, random_state=42,
            stratify=df.groupby("case_id")["label"].first()
        )
        train_mask = df["case_id"].isin(train_cases)
        test_mask = df["case_id"].isin(test_cases)
        X_train, X_test = X[train_mask], X[test_mask]
        y_train, y_test = y[train_mask], y[test_mask]
        split = split_record(
            "case_id",
            train_rows=len(X_train),
            test_rows=len(X_test),
            test_size=0.2,
            random_state=42,
            stratified=True,
            train_cases=train_cases,
            test_cases=test_cases,
            fit_scope="train_split_only",
            case_aware=True,
        )
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        split = split_record(
            "random_stratified",
            train_rows=len(X_train),
            test_rows=len(X_test),
            test_size=0.2,
            random_state=42,
            stratified=True,
            fit_scope="train_split_only",
            case_aware=False,
            notes="No case_id column was present, so rows were split directly.",
        )

    params = dict(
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
    model = xgb.XGBClassifier(**params)
    model.fit(X_train, y_train)

    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)
    metrics = classification_metrics(y_test, preds, probs)

    print(f"\n=== Host & Web XGBoost ({len(FEATURE_COLUMNS)} features)")
    print(classification_report(y_test, preds, digits=4))
    print(f"Held-out ROC AUC : {roc_auc_score(y_test, probs):.4f}")
    print(f"Held-out PR AUC  : {average_precision_score(y_test, probs):.4f}")

    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("Top feature gain:\n" + gains.sort_values(ascending=False).head(15).to_string())

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_file = "xgboost_host_web_model.json"
    stats_file = "host_web_feature_stats.json"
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
    (MODELS_DIR / stats_file).write_text(
        json.dumps({"feature_names": FEATURE_COLUMNS, "stats": stats}, indent=2),
        encoding="utf-8",
    )
    print(f"\nSaved {model_file} and {stats_file} to {MODELS_DIR}")

    manifest = write_manifest(
        MODELS_DIR / model_file,
        engine="host_web",
        dataset_name="host_web_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(df),
        dataset_label_counts=label_counts(y),
        feature_names=FEATURE_COLUMNS,
        feature_schema_version=f"host_web-{len(FEATURE_COLUMNS)}features-v1",
        features_mode="count",
        split=split,
        params=params,
        metrics=metrics,
        seed=42,
        notes="Metrics are from the 20% split used to fit the saved model.",
    )
    print(f"Saved provenance manifest: {manifest.name}")


if __name__ == "__main__":
    train()
