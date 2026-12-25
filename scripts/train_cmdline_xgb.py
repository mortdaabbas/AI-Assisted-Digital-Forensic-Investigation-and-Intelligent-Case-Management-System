"""Train the command-line model on real Windows command lines.

The ten-feature contract lives in ``CommandLineEngine.extract_features`` so
training and inference cannot drift. Validation is capture/host aware:

* 5-fold grouped out-of-fold CV grouped by case_id (capture/host).
* an explicit held-out Cerberus host with both labels (WKSTN-5.COFFEE.LOCAL)
  is removed from training and scored once; the deployed model is then refit on
  all rows.

No synthetic rows are generated. Labels come from Cerberus Trace NLME (Sysmon
Event ID 1 joined to NLME.csv) plus attack-only Sysmon EID 1 / Security EID
4688 command lines from Security-Datasets and Splunk attack_data (label=1).
"""
from __future__ import annotations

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

from app.engines.cmdline_engine import CommandLineEngine  # noqa: E402
from model_manifest import (  # noqa: E402
    classification_metrics,
    label_counts,
    split_record,
    write_manifest,
)

INPUT_CSV = PROJECT_ROOT / "data" / "results" / "cmdline_training_data.csv.gz"
MODEL_PATH = PROJECT_ROOT / "backend" / "app" / "models" / "xgboost_cmdline_model.json"
FEATURE_NAMES = CommandLineEngine.FEATURE_NAMES
N_SPLITS = 5
PREFERRED_HOLDOUT_HOST = "WKSTN-5.COFFEE.LOCAL"


def model_params() -> dict:
    return dict(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.9,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )


def build_features(commands: pd.Series) -> pd.DataFrame:
    rows = [
        CommandLineEngine.extract_features(str(command)).iloc[0].tolist()
        for command in commands
    ]
    return pd.DataFrame(rows, columns=FEATURE_NAMES, dtype=float)


def operating_points(labels: pd.Series, probabilities: np.ndarray) -> dict:
    y = labels.to_numpy(dtype=int)
    points = {}
    for name, threshold in (("malicious_80", 0.80), ("suspicious_55", 0.55)):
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
) -> tuple[np.ndarray, list[dict]]:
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
            "test_hosts": sorted(set(groups.iloc[test_idx].astype(str))),
            "test_labels": sorted(set(int(v) for v in y.iloc[test_idx])),
        })
    return probabilities, fold_records


def main() -> None:
    if not INPUT_CSV.exists():
        raise FileNotFoundError(
            f"{INPUT_CSV} not found. Run scripts/build_cerberus_cmdline_dataset.py first."
        )
    df = pd.read_csv(INPUT_CSV)
    required = {"command", "label", "host", "case_id", "capture_id", "source"}
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"Command-line training table lacks columns: {missing}")
    y = df["label"].astype(int)
    if sorted(y.unique().tolist()) != [0, 1]:
        raise ValueError(f"Expected binary 0/1 labels, got {sorted(y.unique().tolist())}")

    print(f"Loading {INPUT_CSV} ({len(df):,} rows, {df['host'].nunique()} hosts)")
    X = build_features(df["command"])
    if X.isna().any().any():
        raise ValueError("Command-line features contain NaN")
    groups = df["case_id"].astype(str)
    params = model_params()

    oof_probabilities, folds = grouped_oof(X, y, groups, params)
    oof_metrics = classification_metrics(y, (oof_probabilities >= 0.5).astype(int), oof_probabilities)
    print("\n=== Grouped 5-fold out-of-fold (by host/case) ===")
    print(classification_report(y, (oof_probabilities >= 0.5).astype(int), digits=4, zero_division=0))
    print(f"Grouped CV ROC AUC : {roc_auc_score(y, oof_probabilities):.4f}")
    print(f"Grouped CV PR AUC  : {average_precision_score(y, oof_probabilities):.4f}")

    hosts = sorted(df["host"].astype(str).unique().tolist())
    both_label_hosts = sorted(
        str(host)
        for host, group in df.groupby(df["host"].astype(str))
        if set(group["label"].astype(int).unique().tolist()) == {0, 1}
    )
    if PREFERRED_HOLDOUT_HOST in both_label_hosts:
        holdout_host = PREFERRED_HOLDOUT_HOST
    elif both_label_hosts:
        holdout_host = both_label_hosts[-1]
    else:
        raise ValueError("No host with both benign and malicious rows for holdout test")
    holdout_mask = df["host"].astype(str) == holdout_host
    train_mask = ~holdout_mask
    holdout_model = xgb.XGBClassifier(**params)
    holdout_model.fit(X[train_mask], y[train_mask])
    holdout_probabilities = holdout_model.predict_proba(X[holdout_mask])[:, 1]
    holdout_labels = y[holdout_mask]
    holdout_metrics = classification_metrics(
        holdout_labels, (holdout_probabilities >= 0.5).astype(int), holdout_probabilities
    )
    print(f"\n=== Held-out host: {holdout_host} "
          f"({int(holdout_mask.sum()):,} rows, trained on {len(hosts) - 1} hosts) ===")
    print(classification_report(
        holdout_labels, (holdout_probabilities >= 0.5).astype(int), digits=4, zero_division=0
    ))
    print(f"Held-out ROC AUC : {roc_auc_score(holdout_labels, holdout_probabilities):.4f}")
    print(f"Held-out PR AUC  : {average_precision_score(holdout_labels, holdout_probabilities):.4f}")

    cerberus_mask = df["source"].astype(str) == "cerberus-trace"
    cerberus_metrics = classification_metrics(
        y[cerberus_mask],
        (oof_probabilities[cerberus_mask.to_numpy()] >= 0.5).astype(int),
        oof_probabilities[cerberus_mask.to_numpy()],
    )
    source_counts = {
        str(k): int(v) for k, v in df["source"].value_counts().sort_index().items()
    }

    # Deployed model: refit on all real rows after the validation estimates.
    model = xgb.XGBClassifier(**params)
    model.fit(X, y)
    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("\nTop feature gain:\n" + gains.sort_values(ascending=False).to_string())

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(MODEL_PATH)
    print(f"\nSaved {MODEL_PATH.name} ({len(df):,} rows, {len(FEATURE_NAMES)} features)")

    manifest = write_manifest(
        MODEL_PATH,
        engine="cmdline",
        dataset_name="cmdline_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(df),
        dataset_label_counts=label_counts(y),
        feature_names=FEATURE_NAMES,
        feature_schema_version="cmdline-nlme-v1",
        features_mode="command-line-10",
        split=split_record(
            "host_group_kfold_plus_holdout",
            train_rows=int(train_mask.sum()),
            test_rows=int(holdout_mask.sum()),
            train_cases=[h for h in hosts if h != holdout_host],
            test_cases=[holdout_host],
            folds=N_SPLITS,
            fit_scope="all_rows_refit",
            case_aware=True,
            notes=(
                "Grouped 5-fold CV by case_id (capture/host) for out-of-fold "
                "metrics across all sources; one explicit Cerberus host with both "
                "labels is held out for a separate test estimate. The saved model "
                "is refit on all rows after validation."
            ),
        ),
        params=params,
        metrics=oof_metrics,
        seed=42,
        notes=(
            "Metrics are grouped out-of-fold by case_id (capture/host); the saved "
            "model is refit on all rows. An explicit held-out-host estimate is "
            "stored in extra.holdout_test. Labels are original Cerberus Trace NLME "
            "EventID 1 labels plus attack-only label=1 command lines from "
            "Security-Datasets and Splunk attack_data; no synthetic command lines."
        ),
        extra={
            "dataset_source": (
                "Cerberus Trace NLME (NLME EVTX.zip + NLME.csv) + "
                "Security-Datasets-master.zip + attack_data-master.zip"
            ),
            "source_row_counts": source_counts,
            "attack_only_extra_rows": int(source_counts.get("security-datasets", 0)
                                        + source_counts.get("splunk-attack-data", 0)),
            "group_column": "case_id (capture/host)",
            "fold_records": folds,
            "cerberus_only_oof": {
                "rows": int(cerberus_mask.sum()),
                "metrics": cerberus_metrics,
                "operating_points": operating_points(
                    y[cerberus_mask], oof_probabilities[cerberus_mask.to_numpy()]
                ),
            },
            "heldout_test": {
                "host": holdout_host,
                "rows": int(holdout_mask.sum()),
                "metrics": holdout_metrics,
                "operating_points": operating_points(holdout_labels, holdout_probabilities),
            },
            "oof_operating_points": operating_points(y, oof_probabilities),
            "feature_gain": {
                str(k): float(v) for k, v in gains.sort_values(ascending=False).items()
            },
        },
    )
    print(f"Saved provenance manifest: {manifest.name}")


if __name__ == "__main__":
    main()
