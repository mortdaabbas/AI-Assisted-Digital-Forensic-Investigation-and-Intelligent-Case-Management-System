"""Train the dump-level MalMem classifiers and the winsorising statistics.

Two schemas are produced:

* full    - 49 of the 55 VolMemLyzer features, i.e. every feature that the nine
            Volatility 3 plugins we run can actually produce. The three psxview
            families that only Volatility 2 exposes (PspCidTable, session,
            desktop-thread) are excluded instead of being fabricated.
* partial - the ten features obtainable from pslist + malfind alone.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, classification_report, roc_auc_score
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.parsers.memory_parser import MemoryParser  # noqa: E402
from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)

DATASET_PATH = PROJECT_ROOT / "archive" / "Obfuscated-MalMem2022.parquet"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

FULL_FEATURES = MemoryParser.MODEL_FULL_FEATURE_NAMES
PARTIAL_FEATURES = MemoryParser.PARTIAL_FEATURE_NAMES

SCHEMAS = {
    "full": (FULL_FEATURES, "xgboost_memory_full_model.json", "memory_feature_stats_full.json"),
    "partial": (PARTIAL_FEATURES, "xgboost_memory_model.json", "memory_feature_stats.json"),
}


def find_label_column(frame: pd.DataFrame) -> str:
    candidates = ("label", "class", "malicious", "is_malicious", "target")
    by_lower = {column.lower(): column for column in frame.columns}
    for candidate in candidates:
        if candidate in by_lower:
            return by_lower[candidate]
    raise ValueError(f"No label column found. Expected one of {candidates}; got {list(frame.columns)}")


def normalise_labels(values: pd.Series) -> pd.Series:
    if pd.api.types.is_numeric_dtype(values):
        unique = set(values.dropna().astype(int).unique())
        if unique <= {0, 1}:
            return values.astype(int)
    lower = values.astype(str).str.strip().str.lower()
    benign = {"0", "benign", "normal", "clean"}
    return (~lower.isin(benign)).astype(int)


def train(frame: pd.DataFrame, labels: pd.Series, features: list[str], name: str):
    X = frame[features].apply(pd.to_numeric, errors="coerce")
    missing = [feature for feature in features if feature not in frame.columns]
    if missing:
        raise ValueError(f"Dataset lacks required {name} features: {missing}")
    if X.isna().any().any():
        raise ValueError(f"{name} training features contain gaps; refusing to impute silently.")
    X_train, X_test, y_train, y_test = train_test_split(
        X, labels, test_size=0.2, random_state=42, stratify=labels
    )
    params = dict(
        n_estimators=300, max_depth=6, learning_rate=0.05, subsample=0.85,
        colsample_bytree=0.85, random_state=42, eval_metric="logloss",
        tree_method="hist",
    )
    model = xgb.XGBClassifier(**params)
    model.fit(X_train, y_train)
    probabilities = model.predict_proba(X_test)[:, 1]
    metrics = classification_metrics(y_test, model.predict(X_test), probabilities)
    split = split_record(
        "random_stratified",
        train_rows=len(X_train),
        test_rows=len(X_test),
        test_size=0.2,
        random_state=42,
        stratified=True,
        fit_scope="train_split_only",
        case_aware=False,
        notes=(
            "Dataset carries case_id, but this script uses a row-level split; "
            "recorded so case leakage can be flagged."
        ),
    )
    print(f"\n=== {name} schema ({len(features)} features)")
    print(classification_report(y_test, model.predict(X_test), digits=4))
    print(f"Held-out ROC AUC: {roc_auc_score(y_test, probabilities):.4f}")
    print(f"Held-out PR AUC : {average_precision_score(y_test, probabilities):.4f}")
    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("Top feature gain:\n" + gains.sort_values(ascending=False).head(10).round(1).to_string())

    model_file, stats_file = SCHEMAS[name][1], SCHEMAS[name][2]
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model.save_model(MODELS_DIR / model_file)
    stats = {
        feature: {
            "p01": float(X[feature].quantile(0.01)),
            "median": float(X[feature].median()),
            "p99": float(X[feature].quantile(0.99)),
            "min": float(X[feature].min()),
            "max": float(X[feature].max()),
        }
        for feature in features
    }
    (MODELS_DIR / stats_file).write_text(
        json.dumps({"feature_names": features, "stats": stats}, indent=2), encoding="utf-8"
    )
    print(f"Saved {model_file} and {stats_file}")

    manifest = write_manifest(
        MODELS_DIR / model_file,
        engine="memory",
        dataset_name="memory_training_data",
        dataset_path=DATASET_PATH,
        dataset_rows=len(frame),
        dataset_label_counts=label_counts(labels),
        feature_names=features,
        feature_schema_version=f"memory-{name}-v1",
        features_mode=name,
        split=split,
        params=params,
        metrics=metrics,
        seed=42,
        notes="Metrics are from the 20% hold-out; the saved model uses that split.",
    )
    print(f"Saved provenance manifest: {manifest.name}")


def main() -> None:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Memory training dataset not found: {DATASET_PATH}")
    frame = pd.read_parquet(DATASET_PATH)
    label_column = find_label_column(frame)
    labels = normalise_labels(frame[label_column])
    if labels.nunique() != 2:
        raise ValueError(f"Memory label {label_column!r} must have two classes.")
    for name, (features, _, _) in SCHEMAS.items():
        train(frame, labels, features, name)


if __name__ == "__main__":
    main()
