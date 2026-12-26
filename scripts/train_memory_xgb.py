"""Train the dump-level MalMem2022 classifiers with capture-grouped splits.

Dataset: ``data/results/memory_training_data.csv.gz`` built from the real
MalMem2022.csv table (55 source features + identifiers).  The deployed feature
contracts come from ``MemoryParser``:

* full    - 49 features (every feature the nine Volatility 3 plugins can build;
            six Volatility-2-only psxview columns are excluded)
* partial - 10 features from pslist + malfind alone

Validation is grouped by ``case_id`` (malware dump chunks share one case;
benign duplicate-feature rows share one deterministic benign group) using
StratifiedGroupKFold.  The first fold is also reported as an explicit held-out
group test, and the saved model is refit on all rows after validation.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, classification_report, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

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

INPUT_CSV = PROJECT_ROOT / "data" / "results" / "memory_training_data.csv.gz"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
FULL_FEATURES = MemoryParser.MODEL_FULL_FEATURE_NAMES
PARTIAL_FEATURES = MemoryParser.PARTIAL_FEATURE_NAMES
N_SPLITS = 5

SCHEMAS = {
    "full": (FULL_FEATURES, "xgboost_memory_full_model.json", "memory_feature_stats_full.json"),
    "partial": (PARTIAL_FEATURES, "xgboost_memory_model.json", "memory_feature_stats.json"),
}


def model_params() -> dict:
    return dict(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.85,
        colsample_bytree=0.85,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )


def operating_points(labels: pd.Series, probabilities: np.ndarray) -> dict:
    y = labels.to_numpy(dtype=int)
    points = {}
    for name, threshold in (("probability_50", 0.50), ("probability_80", 0.80)):
        pred = (probabilities >= threshold).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        tn = int(((pred == 0) & (y == 0)).sum())
        points[name] = {
            "threshold": threshold,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall_malicious": round(tp / (tp + fn), 4) if (tp + fn) else None,
            "fpr_benign": round(fp / (fp + tn), 4) if (fp + tn) else None,
        }
    return points


def grouped_oof(
    X: pd.DataFrame, y: pd.Series, groups: pd.Series, params: dict
) -> tuple[np.ndarray, list[dict], list[tuple[np.ndarray, np.ndarray]]]:
    splitter = StratifiedGroupKFold(n_splits=N_SPLITS, shuffle=True, random_state=42)
    folds = list(splitter.split(X, y, groups))
    probabilities = np.zeros(len(X), dtype=float)
    fold_records = []
    for index, (train_idx, test_idx) in enumerate(folds, start=1):
        model = xgb.XGBClassifier(**params)
        model.fit(X.iloc[train_idx], y.iloc[train_idx])
        probabilities[test_idx] = model.predict_proba(X.iloc[test_idx])[:, 1]
        fold_records.append({
            "fold": index,
            "train_rows": int(len(train_idx)),
            "test_rows": int(len(test_idx)),
            "train_groups": int(groups.iloc[train_idx].nunique()),
            "test_groups": int(groups.iloc[test_idx].nunique()),
            "test_labels": sorted(set(int(v) for v in y.iloc[test_idx])),
        })
    return probabilities, fold_records, folds


def train_schema(
    frame: pd.DataFrame, labels: pd.Series, groups: pd.Series, features: list[str], name: str
) -> None:
    missing = [feature for feature in features if feature not in frame.columns]
    if missing:
        raise ValueError(f"Dataset lacks required {name} features: {missing}")
    X = frame[features].apply(pd.to_numeric, errors="coerce")
    if X.isna().any().any():
        raise ValueError(f"{name} training features contain gaps; refusing to impute silently.")

    params = model_params()
    oof_probabilities, fold_records, folds = grouped_oof(X, labels, groups, params)
    oof_pred = (oof_probabilities >= 0.5).astype(int)
    metrics = classification_metrics(labels, oof_pred, oof_probabilities)

    # Explicit held-out group test = fold 1 (never used to fit its own model).
    holdout_train_idx, holdout_test_idx = folds[0]
    holdout_model = xgb.XGBClassifier(**params)
    holdout_model.fit(X.iloc[holdout_train_idx], labels.iloc[holdout_train_idx])
    holdout_prob = holdout_model.predict_proba(X.iloc[holdout_test_idx])[:, 1]
    holdout_labels = labels.iloc[holdout_test_idx]
    holdout_metrics = classification_metrics(
        holdout_labels, (holdout_prob >= 0.5).astype(int), holdout_prob
    )

    print(f"\n=== Memory {name} schema ({len(features)} features) ===")
    print(classification_report(labels, oof_pred, digits=4, zero_division=0))
    print(f"Grouped OOF ROC AUC : {roc_auc_score(labels, oof_probabilities):.4f}")
    print(f"Grouped OOF PR AUC  : {average_precision_score(labels, oof_probabilities):.4f}")
    print(f"Held-out fold 1 rows={len(holdout_test_idx):,} "
          f"groups={groups.iloc[holdout_test_idx].nunique():,} "
          f"ROC AUC={roc_auc_score(holdout_labels, holdout_prob):.4f}")

    # Deployed model refit on all rows after validation.
    model = xgb.XGBClassifier(**params)
    model.fit(X, labels)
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
        json.dumps({"feature_names": features, "stats": stats}, indent=2),
        encoding="utf-8",
    )
    print(f"Saved {model_file} and {stats_file}")

    manifest = write_manifest(
        MODELS_DIR / model_file,
        engine="memory",
        dataset_name="memory_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(frame),
        dataset_label_counts=label_counts(labels),
        feature_names=features,
        feature_schema_version=f"memory-{name}-v1",
        features_mode=name,
        split=split_record(
            "stratified_group_kfold_plus_holdout",
            train_rows=len(frame) - len(holdout_test_idx),
            test_rows=len(holdout_test_idx),
            folds=N_SPLITS,
            fit_scope="all_rows_refit",
            case_aware=True,
            notes=(
                "Folds are grouped by case_id/capture_id so chunks or duplicate "
                "rows from one dump never appear in both train and test. Fold 1 "
                "is also reported as an explicit held-out group test; the saved "
                "model is refit on all rows after validation."
            ),
        ),
        params=params,
        metrics=metrics,
        seed=42,
        notes=(
            "Metrics are grouped out-of-fold by case_id/capture_id; the saved "
            "model is refit on all rows. The held-out fold-1 test metrics are "
            "stored in extra.heldout_test. Real MalMem2022.csv rows plus real "
            "Volatility 3 feature rows extracted from Vedaang and Zenodo raw "
            "dumps; no imputation or synthetic rows."
        ),
        extra={
            "dataset_source": (
                "MalMem2022.csv (CIC-MalMem-2022) + real Volatility 3 feature "
                "rows from Vedaang and Zenodo raw memory dumps"
            ),
            "additional_real_dump_rows": int(
                (frame["source_file"].astype(str) != "MalMem2022.csv").sum()
            ),
            "group_column": "case_id",
            "fold_records": fold_records,
            "heldout_test": {
                "fold": 1,
                "rows": int(len(holdout_test_idx)),
                "groups": int(groups.iloc[holdout_test_idx].nunique()),
                "metrics": holdout_metrics,
                "operating_points": operating_points(holdout_labels, holdout_prob),
            },
            "oof_operating_points": operating_points(labels, oof_probabilities),
            "feature_gain": {
                str(k): float(v) for k, v in gains.sort_values(ascending=False).items()
            },
            "source_feature_count": 55,
            "model_feature_count": len(features),
        },
    )
    print(f"Saved provenance manifest: {manifest.name}")


def main() -> None:
    if not INPUT_CSV.exists():
        raise FileNotFoundError(
            f"{INPUT_CSV} not found. Run scripts/build_malmem_dataset.py first."
        )
    frame = pd.read_csv(INPUT_CSV, low_memory=False)
    required = {"label", "case_id", "capture_id", "Class"}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"Memory training table lacks identifier columns: {missing}")
    labels = frame["label"].astype(int)
    if sorted(labels.unique().tolist()) != [0, 1]:
        raise ValueError(f"Expected binary 0/1 labels, got {sorted(labels.unique().tolist())}")
    groups = frame["case_id"].astype(str)
    if groups.nunique() < 10:
        raise ValueError("Too few case_id groups for grouped validation")
    print(f"Loading {INPUT_CSV} ({len(frame):,} rows, {groups.nunique():,} case groups)")
    for name, (features, _, _) in SCHEMAS.items():
        train_schema(frame, labels, groups, features, name)


if __name__ == "__main__":
    main()
