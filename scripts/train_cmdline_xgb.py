"""Train the command-line model on real command lines and data_cmd scripts.

The ten-feature contract lives in ``CommandLineEngine.extract_features`` so
training and inference cannot drift.  Training rows come from two real tables:

* ``cmdline_training_data.csv.gz``: Cerberus Trace NLME Sysmon EID 1 command
  lines plus neweventdataset AAU MalData / EchoLake ART / EVTX-to-MITRE
  commands, grouped by host/case_id.
* ``cmdline_data_cmd_features.csv.gz``: derived ten-feature rows computed from
  full PowerShell scripts in ``data_cmd`` (raw script bodies are not stored),
  grouped by ``content_sha256`` because filenames collide across labels.

Validation is capture/host aware:

* 5-fold grouped out-of-fold CV grouped by host/case_id for command lines and
  by ``data_cmd/<content_sha256>`` for scripts.
* an explicit held-out-host test on the largest mixed-label command-line host;
  ``data_cmd`` content groups are excluded from holdout selection.  The
  deployed model is then refit on all rows.

No synthetic rows are generated.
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
    relative_path,
    sha256_file,
    split_record,
    write_manifest,
)

INPUT_CSV = PROJECT_ROOT / "data" / "results" / "cmdline_training_data.csv.gz"
DATA_CMD_FEATURES = PROJECT_ROOT / "data" / "results" / "cmdline_data_cmd_features.csv.gz"
DATA_CMD_SOURCE = "data_cmd"
MODEL_PATH = PROJECT_ROOT / "backend" / "app" / "models" / "xgboost_cmdline_model.json"
FEATURE_NAMES = CommandLineEngine.FEATURE_NAMES
N_SPLITS = 5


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
    if not DATA_CMD_FEATURES.exists():
        raise FileNotFoundError(
            f"{DATA_CMD_FEATURES} not found. Run scripts/build_neweventdataset_sources.py first."
        )
    df = pd.read_csv(INPUT_CSV)
    required = {"command", "label", "host", "case_id", "capture_id", "source"}
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"Command-line training table lacks columns: {missing}")
    data_cmd = pd.read_csv(DATA_CMD_FEATURES)
    required_data_cmd = {
        *FEATURE_NAMES, "label", "host", "case_id", "capture_id", "source",
        "content_sha256",
    }
    missing_data_cmd = sorted(required_data_cmd - set(data_cmd.columns))
    if missing_data_cmd:
        raise ValueError(
            f"data_cmd derived feature table lacks columns: {missing_data_cmd}"
        )
    if not len(data_cmd):
        raise ValueError("data_cmd derived feature table is empty")

    print(f"Loading {INPUT_CSV} ({len(df):,} rows, {df['host'].nunique()} hosts)")
    print(f"Loading {DATA_CMD_FEATURES} ({len(data_cmd):,} derived script rows, "
          f"{data_cmd['content_sha256'].nunique():,} content groups)")
    command_X = build_features(df["command"])
    data_cmd_X = data_cmd[FEATURE_NAMES].astype(float).reset_index(drop=True)
    X = pd.concat([command_X, data_cmd_X], ignore_index=True)
    if X.isna().any().any():
        raise ValueError("Command-line features contain NaN")
    meta = pd.concat(
        [
            df[["label", "host", "case_id", "capture_id", "source"]],
            data_cmd[["label", "host", "case_id", "capture_id", "source"]],
        ],
        ignore_index=True,
    )
    y = meta["label"].astype(int)
    if sorted(y.unique().tolist()) != [0, 1]:
        raise ValueError(f"Expected binary 0/1 labels, got {sorted(y.unique().tolist())}")
    groups = meta["case_id"].astype(str)
    source_series = meta["source"].astype(str)
    command_hosts_mask = source_series != DATA_CMD_SOURCE
    source_counts = {
        str(k): int(v) for k, v in source_series.value_counts().sort_index().items()
    }
    source_label_counts = {
        str(source): label_counts(y[source_series == source])
        for source in sorted(source_series.unique().tolist())
    }
    print(f"Combined training rows: {len(X):,} "
          f"({len(df):,} command lines + {len(data_cmd):,} data_cmd scripts); "
          f"sources={source_counts}")
    params = model_params()

    oof_probabilities, folds = grouped_oof(X, y, groups, params)
    oof_metrics = classification_metrics(y, (oof_probabilities >= 0.5).astype(int), oof_probabilities)
    print("\n=== Grouped 5-fold out-of-fold (by host/case) ===")
    print(classification_report(y, (oof_probabilities >= 0.5).astype(int), digits=4, zero_division=0))
    print(f"Grouped CV ROC AUC : {roc_auc_score(y, oof_probabilities):.4f}")
    print(f"Grouped CV PR AUC  : {average_precision_score(y, oof_probabilities):.4f}")

    command_hosts = sorted(
        meta.loc[command_hosts_mask, "host"].astype(str).unique().tolist()
    )
    # Pick the largest command-line host that carries both labels; single-class
    # capture hosts and data_cmd content groups cannot support a held-out
    # external-host classification estimate.
    command_meta = meta.loc[command_hosts_mask]
    mixed = command_meta.groupby(command_meta["host"].astype(str))["label"].agg(
        lambda values: values.nunique() > 1
    )
    candidates = [host for host in command_hosts if bool(mixed.get(host, False))]
    if not candidates:
        raise ValueError("No host/case group contains both benign and malicious rows")
    host_rows = command_meta["host"].astype(str).value_counts()
    holdout_host = sorted(candidates, key=lambda host: (-int(host_rows[host]), host))[0]
    holdout_mask = meta["host"].astype(str) == holdout_host
    train_mask = ~holdout_mask
    holdout_model = xgb.XGBClassifier(**params)
    holdout_model.fit(X[train_mask], y[train_mask])
    holdout_probabilities = holdout_model.predict_proba(X[holdout_mask])[:, 1]
    holdout_labels = y[holdout_mask]
    holdout_metrics = classification_metrics(
        holdout_labels, (holdout_probabilities >= 0.5).astype(int), holdout_probabilities
    )
    print(f"\n=== Held-out host: {holdout_host} "
          f"({int(holdout_mask.sum()):,} rows, trained on {len(command_hosts) - 1} "
          f"command-line hosts plus data_cmd) ===")
    print(classification_report(
        holdout_labels, (holdout_probabilities >= 0.5).astype(int), digits=4, zero_division=0
    ))
    print(f"Held-out ROC AUC : {roc_auc_score(holdout_labels, holdout_probabilities):.4f}")
    print(f"Held-out PR AUC  : {average_precision_score(holdout_labels, holdout_probabilities):.4f}")

    oof_by_source = {}
    for source in sorted(source_series.unique().tolist()):
        source_mask = (source_series == source).to_numpy()
        source_y = y[source_mask]
        source_prob = oof_probabilities[source_mask]
        source_metrics = classification_metrics(
            source_y, (source_prob >= 0.5).astype(int), source_prob
        )
        oof_by_source[source] = {
            "rows": int(source_mask.sum()),
            "label_counts": label_counts(source_y),
            "metrics": source_metrics,
            "operating_points": operating_points(source_y, source_prob),
        }
        roc = source_metrics["roc_auc"]
        pr = source_metrics["pr_auc"]
        roc_text = f"{roc:.4f}" if roc is not None else "n/a"
        pr_text = f"{pr:.4f}" if pr is not None else "n/a"
        print(f"OOF[{source}]: rows={int(source_mask.sum()):,} "
              f"ROC AUC={roc_text} PR AUC={pr_text}")

    # Deployed model: refit on all real rows after the validation estimates.
    model = xgb.XGBClassifier(**params)
    model.fit(X, y)
    gains = pd.Series(model.get_booster().get_score(importance_type="gain"), name="gain")
    print("\nTop feature gain:\n" + gains.sort_values(ascending=False).to_string())

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(MODEL_PATH)
    print(f"\nSaved {MODEL_PATH.name} ({len(X):,} rows, {len(FEATURE_NAMES)} features)")

    manifest = write_manifest(
        MODEL_PATH,
        engine="cmdline",
        dataset_name="cmdline_training_data",
        dataset_path=INPUT_CSV,
        dataset_rows=len(X),
        dataset_label_counts=label_counts(y),
        dataset_sha256=sha256_file(INPUT_CSV),
        feature_names=FEATURE_NAMES,
        feature_schema_version="cmdline-nlme-v1",
        features_mode="command-line-10",
        split=split_record(
            "host_group_kfold_plus_holdout",
            train_rows=int(train_mask.sum()),
            test_rows=int(holdout_mask.sum()),
            train_cases=[h for h in command_hosts if h != holdout_host],
            test_cases=[holdout_host],
            folds=N_SPLITS,
            fit_scope="all_rows_refit",
            case_aware=True,
            notes=(
                "Grouped 5-fold CV by host/case_id for command lines and by "
                "data_cmd/<content_sha256> for data_cmd script feature rows; one "
                "explicit mixed-label command-line held-out host for a separate "
                "test estimate. data_cmd groups are excluded from holdout "
                "selection. The saved model is refit on all rows after validation."
            ),
        ),
        params=params,
        metrics=oof_metrics,
        seed=42,
        notes=(
            "Metrics are grouped out-of-fold by host/case_id plus data_cmd "
            "content_sha256; the saved model is refit on all rows. An explicit "
            "held-out command-line host estimate is stored in extra.holdout_test; "
            "per-source OOF metrics are stored in extra.oof_by_source. Labels are "
            "the sources' original labels: Cerberus Trace NLME event-level labels; "
            "AAU MalData, EchoLake ART, EVTX-to-MITRE and data_cmd capture-level "
            "weak labels. data_cmd contributes derived ten-feature rows from full "
            "PowerShell scripts, not command strings; raw script bodies are not "
            "stored. No synthetic rows."
        ),
        extra={
            "dataset_source": (
                "Cerberus Trace NLME (NLME EVTX.zip + NLME.csv) plus "
                "neweventdataset AAU MalData / EchoLake ART / EVTX-to-MITRE "
                "captures plus data_cmd derived script features"
            ),
            "group_column": (
                "case_id (host capture) for command lines; "
                "data_cmd/<content_sha256> for data_cmd"
            ),
            "source_counts": source_counts,
            "source_label_counts": source_label_counts,
            "derived_feature_tables": [
                {
                    "source": DATA_CMD_SOURCE,
                    "path": relative_path(DATA_CMD_FEATURES),
                    "sha256": sha256_file(DATA_CMD_FEATURES),
                    "rows": int(len(data_cmd)),
                    "label_counts": label_counts(data_cmd["label"]),
                    "group_column": "content_sha256",
                    "group_prefix": "data_cmd/",
                    "columns": list(data_cmd.columns),
                    "raw_scripts_stored": False,
                    "missing_expected_shards": [
                        "train-00000-of-00010.parquet",
                        "train-00001-of-00010.parquet",
                        "test-00001-of-00007.parquet",
                    ],
                }
            ],
            "fold_records": folds,
            "heldout_test": {
                "host": holdout_host,
                "rows": int(holdout_mask.sum()),
                "metrics": holdout_metrics,
                "operating_points": operating_points(holdout_labels, holdout_probabilities),
            },
            "oof_operating_points": operating_points(y, oof_probabilities),
            "oof_by_source": oof_by_source,
            "feature_gain": {
                str(k): float(v) for k, v in gains.sort_values(ascending=False).items()
            },
        },
    )
    print(f"Saved provenance manifest: {manifest.name}")


if __name__ == "__main__":
    main()
