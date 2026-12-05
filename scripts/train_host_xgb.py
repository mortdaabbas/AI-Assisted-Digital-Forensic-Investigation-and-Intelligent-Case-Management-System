"""Train XGBoost classifier on host forensics features.

Supervised only — XGBoost, no Isolation Forest, no unsupervised.
Trains on per-host aggregated features extracted from disk images, KAPE triage
trees and forensic inventory CSVs.

The model uses the 7 original features plus the 8 extras recommended in
``mitre_att_ck_host_event_log_reference.txt`` Section 3 Part B.

Saves:
  backend/app/models/xgboost_host_model.json
  backend/app/models/host_feature_stats.json

Completely separate from memory and eventlog models.
"""

from __future__ import annotations

import argparse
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
from sklearn.model_selection import LeaveOneOut

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)
from smote_utils import smote  # noqa: E402

INPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "host_training_data.csv"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

# Feature columns matching build_host_features.py output
FEATURE_COLUMNS = [
    "evtx_count", "prefetch_count", "registry_count", "browser_count",
    "ntfs_metadata_count", "total_files", "total_size_mb",
    "lolbin_prefetch_count", "evtx_total_size_mb", "security_evtx_size_mb",
    "powershell_evtx_size_mb", "scheduled_tasks_count", "lnk_jumplist_count",
    "srum_size_mb", "amcache_size_mb",
]


def model_params() -> dict:
    return dict(
        n_estimators=200,
        max_depth=1,
        learning_rate=0.07,
        subsample=0.9,
        colsample_bytree=0.8,
        # Hessians are tiny with a handful of hosts; the default of 1 blocks
        # every split. Relax it while the training set is still small.
        min_child_weight=0.05,
        # 12 malicious / 3 benign: down-weight positives so the rare benign
        # class is not washed out.
        scale_pos_weight=0.5,
        reg_lambda=1.0,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )


def train(use_smote: bool = False):
    print(f"Loading {INPUT_CSV} ...")
    df = pd.read_csv(INPUT_CSV)
    print(f"  Shape: {df.shape}")
    print(f"  Hosts: {df['host'].tolist()}")
    print(f"  Label distribution:\n{df['label'].value_counts().to_string()}")
    if use_smote:
        print(
            "  SMOTE: enabled (training folds only; the exported CSV is unchanged)"
        )

    X = df[FEATURE_COLUMNS].fillna(0)
    y = df["label"]
    print(f"\n  features = {len(FEATURE_COLUMNS)}")
    params = model_params()
    metrics = None

    # With only a handful of hosts a random hold-out is meaningless. Report a
    # leave-one-host-out estimate instead, then refit on every row.
    if len(df) < 60:
        loo = LeaveOneOut()
        probs = []
        for fold_index, (train_idx, test_idx) in enumerate(loo.split(X), start=1):
            X_train, y_train = X.iloc[train_idx], y.iloc[train_idx]
            if use_smote:
                X_fit, y_fit, _ = smote(
                    X_train.to_numpy(dtype=float),
                    y_train.to_numpy(dtype=int),
                    seed=1000 + fold_index,
                )
                X_fit = pd.DataFrame(X_fit, columns=FEATURE_COLUMNS)
            else:
                X_fit, y_fit = X_train, y_train
            fold = xgb.XGBClassifier(**params)
            fold.fit(X_fit, y_fit)
            probs.append(float(fold.predict_proba(X.iloc[test_idx])[0, 1]))
        preds = (pd.Series(probs) >= 0.5).astype(int).to_numpy()
        metrics = classification_metrics(y, preds, probs)
        split = split_record(
            "leave_one_host_out",
            train_rows=len(df) - 1,
            test_rows=1,
            folds=len(df),
            fit_scope="all_rows_refit",
            case_aware=True,
            notes=(
                "Each fold holds out one host; SMOTE (when enabled) is applied "
                "only to the training side of the fold. The saved model is refit "
                "on all hosts after the LOO estimate."
            ),
        )
        print("\n=== Leave-one-host-out ===")
        print(classification_report(y, preds, digits=4, zero_division=0))
        try:
            print(f"LOO ROC AUC : {roc_auc_score(y, probs):.4f}")
            print(f"LOO PR AUC  : {average_precision_score(y, probs):.4f}")
        except ValueError:
            print("  (ROC/PR AUC not computable with single-class test set)")
        print("Per-host LOO probability:")
        for host, label, prob in zip(df["host"], y, probs):
            print(f"  {host:40} label={label} p={prob:.4f}")
    else:
        split = split_record(
            "none",
            train_rows=len(df),
            test_rows=0,
            fit_scope="all_rows_refit",
            notes="No hold-out was computed for this dataset size.",
        )

    synthetic = 0
    if use_smote:
        X_fit, y_fit, synthetic = smote(
            X.to_numpy(dtype=float), y.to_numpy(dtype=int), seed=42
        )
        X_fit = pd.DataFrame(X_fit, columns=FEATURE_COLUMNS)
        model = xgb.XGBClassifier(**params)
        model.fit(X_fit, y_fit)
    else:
        model = xgb.XGBClassifier(**params)
        model.fit(X, y)

    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("\nTop feature gain:\n" + gains.sort_values(ascending=False).to_string())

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
    (MODELS_DIR / stats_file).write_text(
        json.dumps(
            {
                "feature_names": FEATURE_COLUMNS,
                "feature_mode": "count",
                "rows": len(df),
                "stats": stats,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nSaved {model_file} and {stats_file} to {MODELS_DIR}")

    manifest = write_manifest(
        MODELS_DIR / model_file,
        engine="host",
        dataset_name="host_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(df),
        dataset_label_counts=label_counts(y),
        feature_names=FEATURE_COLUMNS,
        feature_schema_version="host-counts-v1",
        features_mode="count",
        split=split,
        params=params,
        metrics=metrics,
        seed=42,
        notes=(
            "Metrics come from leave-one-host-out when the dataset is small; "
            "the saved model is refit on all hosts. "
            + (
                f"SMOTE added {synthetic} synthetic minority rows to the final "
                "fit; synthetic rows are not written to the dataset CSV and the "
                "LOO estimate applies SMOTE only inside each training fold."
                if use_smote
                else "SMOTE was not used."
            )
        ),
    )
    print(f"Saved provenance manifest: {manifest.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Host XGBoost model.")
    parser.add_argument(
        "--smote",
        action="store_true",
        help=(
            "oversample the minority class with SMOTE (experimental; with 3 "
            "benign hosts this does not improve leave-one-host-out)"
        ),
    )
    args = parser.parse_args()
    train(use_smote=args.smote)


if __name__ == "__main__":
    main()
