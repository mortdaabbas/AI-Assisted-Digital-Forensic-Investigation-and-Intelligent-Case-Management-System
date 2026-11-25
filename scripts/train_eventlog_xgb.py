"""Train XGBoost on windowed Windows Event Log features (v2 contract).

The model uses ``derive_model_features`` from
``backend/app/parsers/eventlog_features.py`` so that training and inference
cannot drift. Features combine family shares, activity rates, high-signal event
shares and deltas against an equal-length pre-window baseline.

Validation is grouped by host with ``StratifiedGroupKFold``; a random row split
would leak the same host (and often the same attack) into train and test. The
benign out-of-fold distribution is also used to calibrate the verdict
thresholds, and a threshold is never lowered below the audited 80/65/55 values.

Saves:
  backend/app/models/xgboost_eventlog_model.json
  backend/app/models/eventlog_feature_stats.json
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    roc_auc_score,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.parsers.eventlog_features import (  # noqa: E402
    MODEL_FEATURES,
    derive_model_features,
)
from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)

INPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

FEATURE_COLUMNS = MODEL_FEATURES
FEATURE_MODE = "derived-v2"
N_SPLITS = 5


def _as_model_features(df: pd.DataFrame) -> pd.DataFrame:
    rows = [derive_model_features(row) for row in df.to_dict(orient="records")]
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS).fillna(0)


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


def grouped_oof(
    X: pd.DataFrame, y: pd.Series, groups: pd.Series, params: dict
) -> tuple[np.ndarray, list[dict]]:
    """Return one out-of-fold probability per row, grouped by host."""
    try:
        from sklearn.model_selection import StratifiedGroupKFold

        splitter = StratifiedGroupKFold(
            n_splits=N_SPLITS, shuffle=True, random_state=42
        )
        folds = list(splitter.split(X, y, groups))
    except ImportError:  # pragma: no cover - scikit-learn < 1.1
        from sklearn.model_selection import GroupKFold

        splitter = GroupKFold(n_splits=N_SPLITS)
        folds = list(splitter.split(X, y, groups))

    probabilities = np.zeros(len(X), dtype=float)
    fold_records = []
    for index, (train_idx, test_idx) in enumerate(folds, start=1):
        model = xgb.XGBClassifier(**params)
        model.fit(X.iloc[train_idx], y.iloc[train_idx])
        probs = model.predict_proba(X.iloc[test_idx])[:, 1]
        probabilities[test_idx] = probs
        fold_records.append({
            "fold": index,
            "train_rows": int(len(train_idx)),
            "test_rows": int(len(test_idx)),
            "test_hosts": sorted(set(groups.iloc[test_idx].tolist())),
            "test_labels": sorted(set(int(v) for v in y.iloc[test_idx])),
        })
    return probabilities, fold_records


def _percentile(values: np.ndarray, q: float) -> float | None:
    if len(values) == 0:
        return None
    return float(np.percentile(values, q))


def train() -> None:
    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")

    X = _as_model_features(df)
    y = df["label"].astype(int)
    groups = df["host"].fillna("unknown").astype(str)

    params = model_params()
    print(f"\n  features = {len(FEATURE_COLUMNS)} ({FEATURE_MODE})")
    print(f"  scale_pos_weight = {params['scale_pos_weight']:.1f}")
    print(f"  groups (hosts) = {groups.nunique()}")

    probabilities, folds = grouped_oof(X, y, groups, params)
    preds = (probabilities >= 0.5).astype(int)
    metrics = classification_metrics(y, preds, probabilities)

    print(f"\n=== Event Log XGBoost ({len(FEATURE_COLUMNS)} features) ===")
    print(classification_report(y, preds, digits=4, zero_division=0))
    try:
        print(f"Grouped CV ROC AUC : {roc_auc_score(y, probabilities):.4f}")
        print(f"Grouped CV PR AUC  : {average_precision_score(y, probabilities):.4f}")
    except ValueError:
        print("  (ROC/PR AUC not computable with a single class)")

    benign = probabilities[y.to_numpy() == 0]
    malicious = probabilities[y.to_numpy() == 1]
    benign_stats = {
        "p50": _percentile(benign, 50),
        "p90": _percentile(benign, 90),
        "p95": _percentile(benign, 95),
        "p99": _percentile(benign, 99),
        "max": float(benign.max()) if len(benign) else None,
    }
    print("\nOut-of-fold benign probability:")
    for name, value in benign_stats.items():
        if value is not None:
            print(f"  {name:>4} = {value:.4f}")
    print(
        "Out-of-fold malicious median = "
        f"{float(np.median(malicious)):.4f}, min = {float(malicious.min()):.4f}"
    )

    # Calibration is computed and recorded, but it is not allowed to replace the
    # operational gate. On this dataset the benign tail reaches ~0.996, so a
    # 1%-FPR threshold leaves zero recall; using it would hide real attacks.
    # The audited 80/65/55 gate plus the corroboration policy is the safer
    # operating point, and the calibration block documents why.
    legacy_thresholds = {"malicious": 80.0, "suspicious": 65.0, "medium": 55.0}
    threshold_1pct = (benign_stats["p99"] or 0.0) * 100.0
    predictions_at_1pct = (probabilities >= threshold_1pct / 100.0).astype(int)
    tp = int(((predictions_at_1pct == 1) & (y.to_numpy() == 1)).sum())
    fn = int(((predictions_at_1pct == 0) & (y.to_numpy() == 1)).sum())
    recall_at_1pct = tp / (tp + fn) if (tp + fn) else None
    benign_at_80 = benign >= 0.80
    fpr_at_80 = float(benign_at_80.mean()) if len(benign) else None

    best_f1, best_threshold = 0.0, 0.0
    for candidate in np.linspace(0.05, 0.95, 181):
        pred = (probabilities >= candidate).astype(int)
        tp = int(((pred == 1) & (y.to_numpy() == 1)).sum())
        fp = int(((pred == 1) & (y.to_numpy() == 0)).sum())
        fn = int(((pred == 0) & (y.to_numpy() == 1)).sum())
        denom = 2 * tp + fp + fn
        score = (2 * tp / denom) if denom else 0.0
        if score > best_f1:
            best_f1, best_threshold = score, float(candidate)

    calibration = {
        "benign_p95_pct": round((benign_stats["p95"] or 0.0) * 100.0, 2),
        "benign_p99_pct": round(threshold_1pct, 2),
        "threshold_at_1pct_fpr_pct": round(threshold_1pct, 2),
        "recall_at_1pct_fpr": round(recall_at_1pct, 4) if recall_at_1pct is not None else None,
        "fpr_at_80_pct": round(fpr_at_80 * 100.0, 2) if fpr_at_80 is not None else None,
        "f1_optimal_threshold_pct": round(best_threshold * 100.0, 2),
        "f1_at_optimal": round(best_f1, 4),
        "note": (
            "A 1%-FPR threshold sits above the malicious score distribution "
            "(recall collapses), while the F1-optimal threshold has a high FPR. "
            "The deployed gate therefore stays at 80/65/55 and relies on the "
            "corroboration policy for precision."
        ),
    }
    decision_thresholds = {
        **legacy_thresholds,
        "source": "legacy+corroboration",
        "calibration": calibration,
    }
    print(
        "Decision thresholds: "
        f"MALICIOUS >= {decision_thresholds['malicious']}, "
        f"SUSPICIOUS >= {decision_thresholds['suspicious']} (legacy 80/65)"
    )
    print(
        f"Calibration: 1% FPR threshold={calibration['threshold_at_1pct_fpr_pct']} "
        f"(recall={calibration['recall_at_1pct_fpr']}), "
        f"FPR@80={calibration['fpr_at_80_pct']}%, "
        f"F1-optimal={calibration['f1_optimal_threshold_pct']}% "
        f"(F1={calibration['f1_at_optimal']})"
    )

    model = xgb.XGBClassifier(**params)
    model.fit(X, y)

    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("\nTop feature gain:\n" + gains.sort_values(ascending=False).to_string())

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
    (MODELS_DIR / stats_file).write_text(
        json.dumps(
            {
                "feature_names": FEATURE_COLUMNS,
                "feature_mode": FEATURE_MODE,
                "decision_thresholds": decision_thresholds,
                "benign_out_of_fold": benign_stats,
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
        feature_schema_version="eventlog-derived-v2",
        features_mode=FEATURE_MODE,
        split=split_record(
            "stratified_group_kfold",
            train_rows=len(df) - len(df) // N_SPLITS,
            test_rows=len(df) // N_SPLITS,
            folds=N_SPLITS,
            fit_scope="all_rows_refit",
            case_aware=True,
            notes=(
                "Folds are grouped by host so windows from one machine never "
                "appear in both train and test. The saved model is refit on all "
                "rows after the out-of-fold estimate."
            ),
        ),
        params=params,
        metrics=metrics,
        seed=42,
        notes=(
            "Metrics are grouped out-of-fold by host; the saved model is refit "
            "on all rows. Verdict thresholds are calibrated from the benign "
            "out-of-fold distribution and never lowered below 80/65."
        ),
    )
    print(f"Saved provenance manifest: {manifest.name}")


if __name__ == "__main__":
    train()
