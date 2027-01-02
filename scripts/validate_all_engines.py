"""Validate every triage engine against its real dataset and saved artifact.

This is an evaluation/validation runner, not a trainer. It never writes model
artifacts, never changes labels, never imputes missing features and never
fabricates rows. For each engine it records:

* artifact integrity (dataset and model SHA-256, row/label counts, feature schema);
* feature-contract checks using the same feature functions as training/inference;
* an in-sample rescore of the saved artifact (sanity only, not generalisation);
* grouped out-of-fold metrics recomputed from the dataset with the manifest's
  fold strategy and parameters, compared with the metrics recorded in the manifest.

The Behavior Trace candidate is family-only; its report contains no
benign/malicious verdict or risk fields. Run with ``--skip-oof`` to check only
integrity, feature contracts and artifact rescoring.

Usage:
    python scripts/validate_all_engines.py
    python scripts/validate_all_engines.py --engines eventlog cmdline
    python scripts/validate_all_engines.py --engines trace --skip-oof
    python scripts/validate_all_engines.py --merge --output data/results/all_engine_validation.json
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))
sys.path.insert(0, str(PROJECT_ROOT / "GUIWorkStation" / "engine"))

from app.engines.cmdline_engine import CommandLineEngine  # noqa: E402
from app.parsers.eventlog_features import MODEL_FEATURES, derive_model_features  # noqa: E402
from app.parsers.memory_parser import MemoryParser  # noqa: E402
from model_manifest import classification_metrics, label_counts, sha256_file  # noqa: E402
from trace_features import TRACE_FEATURE_NAMES, TRACE_FEATURE_SCHEMA  # noqa: E402

import train_cmdline_xgb  # noqa: E402
import train_eventlog_xgb  # noqa: E402
import train_memory_xgb  # noqa: E402
import trace_train  # noqa: E402

MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
EVENTLOG_DATASET = MODELS_DIR / "eventlog_training_data.csv"
CMDLINE_DATASET = PROJECT_ROOT / "data" / "results" / "cmdline_training_data.csv.gz"
CMDLINE_DATA_CMD = PROJECT_ROOT / "data" / "results" / "cmdline_data_cmd_features.csv.gz"
MEMORY_DATASET = PROJECT_ROOT / "data" / "results" / "memory_training_data.csv.gz"
TRACE_CANDIDATE_DIR = (
    PROJECT_ROOT / "candidates" / "cand-trace-20270101T202317Z-16557f12"
)
TRACE_MODEL = TRACE_CANDIDATE_DIR / "xgboost_trace_candidate.json"
TRACE_MANIFEST = TRACE_CANDIDATE_DIR / "manifest.json"
TRACE_TRAIN_RESULT = TRACE_CANDIDATE_DIR / "trace_train_result.json"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "results" / "all_engine_validation.json"
BINARY_THRESHOLDS = (0.50, 0.55, 0.65, 0.80)
OOF_TOLERANCE = 1e-4


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def check(checks: list[dict[str, Any]], name: str, passed: bool, detail: Any) -> None:
    checks.append({"check": name, "passed": bool(passed), "detail": detail})


def percentile(values: np.ndarray, q: float) -> float | None:
    if len(values) == 0:
        return None
    return round(float(np.percentile(values, q)), 6)


def binary_operating_points(y: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    points: dict[str, Any] = {}
    for threshold in BINARY_THRESHOLDS:
        pred = (probabilities >= threshold).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        tn = int(((pred == 0) & (y == 0)).sum())
        points[f"at_{threshold:.2f}"] = {
            "threshold": threshold,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "recall_malicious": round(tp / (tp + fn), 6) if (tp + fn) else None,
            "fpr_benign": round(fp / (fp + tn), 6) if (fp + tn) else None,
            "precision_malicious": round(tp / (tp + fp), 6) if (tp + fp) else None,
        }
    return points


def binary_report(y: pd.Series, probabilities: np.ndarray) -> dict[str, Any]:
    y_int = y.astype(int)
    y_array = y_int.to_numpy()
    pred = (probabilities >= 0.5).astype(int)
    metrics = classification_metrics(y_int, pred, probabilities)
    benign = probabilities[y_array == 0]
    malicious = probabilities[y_array == 1]
    return {
        "metrics_at_0.50": metrics,
        "operating_points": binary_operating_points(y_array, probabilities),
        "score_distribution": {
            "benign_p50": percentile(benign, 50),
            "benign_p95": percentile(benign, 95),
            "benign_p99": percentile(benign, 99),
            "benign_max": round(float(benign.max()), 6) if len(benign) else None,
            "malicious_p50": percentile(malicious, 50),
            "malicious_min": round(float(malicious.min()), 6) if len(malicious) else None,
        },
    }


def compare_metrics(
    recomputed: dict[str, Any], recorded: dict[str, Any], keys: tuple[str, ...]
) -> dict[str, Any]:
    rows: dict[str, Any] = {}
    all_match = True
    for key in keys:
        expected = recorded.get(key)
        got = recomputed.get(key)
        if expected is None or got is None:
            continue
        delta = abs(float(got) - float(expected))
        matched = delta <= OOF_TOLERANCE
        all_match = all_match and matched
        rows[key] = {
            "recorded": expected,
            "recomputed": got,
            "abs_delta": round(delta, 8),
            "matched": matched,
        }
    return {"matched_within_tolerance": all_match, "tolerance": OOF_TOLERANCE, "metrics": rows}


def load_xgb_model(path: Path) -> xgb.XGBClassifier:
    model = xgb.XGBClassifier()
    model.load_model(path)
    return model


def check_model_contract(
    checks: list[dict[str, Any]],
    model_path: Path,
    feature_names: list[str] | tuple[str, ...],
    *,
    expected_classes: int,
) -> xgb.XGBClassifier | None:
    if not model_path.is_file():
        check(checks, "model_exists", False, str(model_path))
        return None
    check(checks, "model_exists", True, str(model_path))
    model = load_xgb_model(model_path)
    booster = model.get_booster()
    stored = list(booster.feature_names or [])
    expected = list(feature_names)
    check(
        checks,
        "model_feature_names_match_contract",
        stored == expected,
        {
            "expected_count": len(expected),
            "stored_count": len(stored),
            "missing": [name for name in expected if name not in stored][:10],
            "extra": [name for name in stored if name not in expected][:10],
        },
    )
    classes = [int(value) for value in getattr(model, "classes_", [])]
    check(
        checks,
        "model_class_count_matches",
        len(classes) == expected_classes,
        {"expected": expected_classes, "stored": len(classes), "classes_preview": classes[:8]},
    )
    return model


def check_manifest(
    checks: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    engine: str,
    model_path: Path,
    dataset_path: Path,
    expected_rows: int,
    expected_label_counts: dict[str, int],
    expected_feature_names: list[str],
    expected_schema: str,
) -> None:
    check(checks, "manifest_engine_matches", manifest.get("engine") == engine, manifest.get("engine"))
    check(
        checks,
        "model_sha256_matches_manifest",
        manifest.get("model", {}).get("sha256") == sha256_file(model_path),
        {
            "recorded": manifest.get("model", {}).get("sha256"),
            "actual": sha256_file(model_path),
        },
    )
    dataset = manifest.get("dataset", {})
    actual_dataset_sha = sha256_file(dataset_path)
    check(
        checks,
        "dataset_sha256_matches_manifest",
        dataset.get("sha256") == actual_dataset_sha,
        {"recorded": dataset.get("sha256"), "actual": actual_dataset_sha},
    )
    check(
        checks,
        "dataset_rows_match_manifest",
        dataset.get("rows") == expected_rows,
        {"recorded": dataset.get("rows"), "actual": expected_rows},
    )
    recorded_counts = {str(k): int(v) for k, v in (dataset.get("label_counts") or {}).items()}
    actual_counts = {str(k): int(v) for k, v in expected_label_counts.items()}
    check(
        checks,
        "dataset_label_counts_match_manifest",
        recorded_counts == actual_counts,
        {"recorded": recorded_counts, "actual": actual_counts},
    )
    features = manifest.get("features", {})
    check(
        checks,
        "feature_schema_matches_manifest",
        features.get("schema_version") == expected_schema,
        {"recorded": features.get("schema_version"), "expected": expected_schema},
    )
    check(
        checks,
        "manifest_feature_names_match_contract",
        list(features.get("names") or []) == list(expected_feature_names),
        {
            "recorded_count": len(features.get("names") or []),
            "expected_count": len(expected_feature_names),
        },
    )


def build_eventlog() -> dict[str, Any]:
    manifest_path = MODELS_DIR / "xgboost_eventlog_model.manifest.json"
    model_path = MODELS_DIR / "xgboost_eventlog_model.json"
    manifest = read_json(manifest_path)
    checks: list[dict[str, Any]] = []
    frame = pd.read_csv(EVENTLOG_DATASET)
    y = frame["label"].astype(int)
    features = list(MODEL_FEATURES)
    check_manifest(
        checks,
        manifest,
        engine="eventlog",
        model_path=model_path,
        dataset_path=EVENTLOG_DATASET,
        expected_rows=len(frame),
        expected_label_counts=label_counts(y),
        expected_feature_names=features,
        expected_schema="eventlog-derived-v2",
    )
    X = pd.DataFrame(
        [derive_model_features(row) for row in frame.to_dict(orient="records")],
        columns=features,
    )
    check(checks, "feature_contract_columns_present", list(X.columns) == features, list(X.columns))
    check(checks, "features_all_finite", bool(np.isfinite(X.to_numpy(dtype=float)).all()), None)
    groups = frame["host"].fillna("unknown").astype(str)
    check(checks, "group_column_present", "host" in frame.columns, int(groups.nunique()))

    model = check_model_contract(
        checks, model_path, features, expected_classes=2
    )
    in_sample = None
    if model is not None:
        prob = model.predict_proba(X)[:, 1]
        in_sample = binary_report(y, prob)

    result: dict[str, Any] = {
        "engine": "eventlog",
        "artifact_kind": "deployed",
        "dataset": {
            "path": str(EVENTLOG_DATASET.relative_to(PROJECT_ROOT)).replace("\\", "/"),
            "rows": len(frame),
            "label_counts": label_counts(y),
            "groups": {"host": int(groups.nunique())},
            "feature_count": len(features),
            "feature_schema": "eventlog-derived-v2",
        },
        "model": {"path": str(model_path.relative_to(PROJECT_ROOT)).replace("\\", "/")},
        "manifest_recorded_oof": manifest.get("metrics"),
        "manifest_split": manifest.get("split"),
        "in_sample_rescore": in_sample,
        "checks": checks,
    }
    if not args.skip_oof:
        params = manifest["params"]
        oof_prob, fold_records = train_eventlog_xgb.grouped_oof(X, y, groups, params)
        oof_report = binary_report(y, oof_prob)
        result["recomputed_oof"] = {
            "scope": "grouped_out_of_fold_by_host",
            "folds": len(fold_records),
            "fold_records": fold_records,
            **oof_report,
        }
        result["manifest_vs_recomputed"] = compare_metrics(
            oof_report["metrics_at_0.50"],
            manifest.get("metrics") or {},
            (
                "accuracy",
                "macro_f1",
                "weighted_f1",
                "precision_malicious",
                "recall_malicious",
                "f1_malicious",
                "precision_benign",
                "recall_benign",
                "f1_benign",
                "roc_auc",
                "pr_auc",
            ),
        )
    result["scope"] = (
        "Training dataset with host-grouped 5-fold OOF recomputed by this runner; "
        "saved model rescore is in-sample only."
    )
    return result


def build_cmdline() -> dict[str, Any]:
    manifest_path = MODELS_DIR / "xgboost_cmdline_model.manifest.json"
    model_path = MODELS_DIR / "xgboost_cmdline_model.json"
    manifest = read_json(manifest_path)
    checks: list[dict[str, Any]] = []
    frame = pd.read_csv(CMDLINE_DATASET)
    data_cmd = pd.read_csv(CMDLINE_DATA_CMD)
    features = list(CommandLineEngine.FEATURE_NAMES)
    note_counts = manifest.get("dataset", {}).get("label_counts") or {}
    combined_label_counts = {
        "0": int((frame["label"] == 0).sum() + (data_cmd["label"] == 0).sum()),
        "1": int((frame["label"] == 1).sum() + (data_cmd["label"] == 1).sum()),
    }
    check_manifest(
        checks,
        manifest,
        engine="cmdline",
        model_path=model_path,
        dataset_path=CMDLINE_DATASET,
        expected_rows=len(frame) + len(data_cmd),
        expected_label_counts=combined_label_counts,
        expected_feature_names=features,
        expected_schema="cmdline-nlme-v1",
    )
    check(
        checks,
        "manifest_dataset_label_counts_match_combined",
        {str(k): int(v) for k, v in note_counts.items()} == combined_label_counts,
        {"recorded": note_counts, "actual": combined_label_counts},
    )
    derived_entries = [
        entry
        for entry in (manifest.get("extra", {}).get("derived_feature_tables") or [])
        if entry.get("source") == "data_cmd"
    ]
    if derived_entries:
        derived = derived_entries[0]
        check(
            checks,
            "data_cmd_sha256_matches_manifest",
            derived.get("sha256") == sha256_file(CMDLINE_DATA_CMD),
            {"recorded": derived.get("sha256"), "actual": sha256_file(CMDLINE_DATA_CMD)},
        )
        check(
            checks,
            "data_cmd_rows_match_manifest",
            derived.get("rows") == len(data_cmd),
            {"recorded": derived.get("rows"), "actual": len(data_cmd)},
        )

    command_X = train_cmdline_xgb.build_features(frame["command"])
    data_cmd_X = data_cmd[features].astype(float).reset_index(drop=True)
    X = pd.concat([command_X, data_cmd_X], ignore_index=True)
    check(checks, "combined_feature_columns_present", list(X.columns) == features, list(X.columns))
    check(checks, "features_all_finite", bool(np.isfinite(X.to_numpy(dtype=float)).all()), None)
    meta = pd.concat(
        [
            frame[["label", "host", "case_id", "capture_id", "source"]],
            data_cmd[["label", "host", "case_id", "capture_id", "source"]],
        ],
        ignore_index=True,
    )
    y = meta["label"].astype(int)
    groups = meta["case_id"].astype(str)
    source_series = meta["source"].astype(str)
    check(checks, "group_column_present", "case_id" in meta.columns, int(groups.nunique()))
    check(
        checks,
        "binary_labels_are_0_1",
        sorted(y.unique().tolist()) == [0, 1],
        sorted(y.unique().tolist()),
    )

    model = check_model_contract(checks, model_path, features, expected_classes=2)
    in_sample = None
    if model is not None:
        prob = model.predict_proba(X)[:, 1]
        in_sample = binary_report(y, prob)

    result: dict[str, Any] = {
        "engine": "cmdline",
        "artifact_kind": "deployed",
        "dataset": {
            "paths": [
                str(CMDLINE_DATASET.relative_to(PROJECT_ROOT)).replace("\\", "/"),
                str(CMDLINE_DATA_CMD.relative_to(PROJECT_ROOT)).replace("\\", "/"),
            ],
            "command_rows": len(frame),
            "data_cmd_rows": len(data_cmd),
            "rows": len(X),
            "label_counts": label_counts(y),
            "groups": {"case_id": int(groups.nunique())},
            "sources": {str(k): int(v) for k, v in source_series.value_counts().sort_index().items()},
            "feature_count": len(features),
            "feature_schema": "cmdline-nlme-v1",
        },
        "model": {"path": str(model_path.relative_to(PROJECT_ROOT)).replace("\\", "/")},
        "manifest_recorded_oof": manifest.get("metrics"),
        "manifest_recorded_holdout": manifest.get("extra", {}).get("heldout_test"),
        "manifest_split": manifest.get("split"),
        "in_sample_rescore": in_sample,
        "checks": checks,
    }
    if not args.skip_oof:
        params = manifest["params"]
        oof_prob, fold_records = train_cmdline_xgb.grouped_oof(X, y, groups, params)
        oof_report = binary_report(y, oof_prob)
        result["recomputed_oof"] = {
            "scope": "grouped_out_of_fold_by_host_case_id_and_data_cmd_content_sha256",
            "folds": len(fold_records),
            "fold_records": fold_records,
            **oof_report,
        }
        result["manifest_vs_recomputed"] = compare_metrics(
            oof_report["metrics_at_0.50"],
            manifest.get("metrics") or {},
            (
                "accuracy",
                "macro_f1",
                "weighted_f1",
                "precision_malicious",
                "recall_malicious",
                "f1_malicious",
                "precision_benign",
                "recall_benign",
                "f1_benign",
                "roc_auc",
                "pr_auc",
            ),
        )

        # Recompute per-source OOF from the same fold probabilities.
        by_source: dict[str, Any] = {}
        for source in sorted(source_series.unique().tolist()):
            mask = (source_series == source).to_numpy()
            source_report = binary_report(y[mask], oof_prob[mask])
            by_source[source] = {"rows": int(mask.sum()), **source_report}
        result["recomputed_oof_by_source"] = by_source

        # Reproduce the explicit held-out mixed-label command-line host.
        command_mask = (source_series != train_cmdline_xgb.DATA_CMD_SOURCE).to_numpy()
        command_meta = meta.loc[command_mask]
        mixed = command_meta.groupby(command_meta["host"].astype(str))["label"].agg(
            lambda values: values.nunique() > 1
        )
        command_hosts = sorted(
            meta.loc[command_mask, "host"].astype(str).unique().tolist()
        )
        candidates = [host for host in command_hosts if bool(mixed.get(host, False))]
        host_rows = command_meta["host"].astype(str).value_counts()
        holdout_host = sorted(candidates, key=lambda host: (-int(host_rows[host]), host))[0]
        holdout_mask = (meta["host"].astype(str) == holdout_host).to_numpy()
        holdout_model = xgb.XGBClassifier(**params)
        holdout_model.fit(X[~holdout_mask], y[~holdout_mask])
        holdout_prob = holdout_model.predict_proba(X[holdout_mask])[:, 1]
        holdout_report = binary_report(y[holdout_mask], holdout_prob)
        result["recomputed_holdout_host"] = {
            "host": holdout_host,
            "rows": int(holdout_mask.sum()),
            **holdout_report,
        }
        result["manifest_vs_recomputed_holdout"] = compare_metrics(
            holdout_report["metrics_at_0.50"],
            manifest.get("extra", {}).get("heldout_test", {}).get("metrics") or {},
            (
                "accuracy",
                "macro_f1",
                "weighted_f1",
                "precision_malicious",
                "recall_malicious",
                "f1_malicious",
                "precision_benign",
                "recall_benign",
                "f1_benign",
                "roc_auc",
                "pr_auc",
            ),
        )
    result["scope"] = (
        "Training dataset with host/case-grouped 5-fold OOF plus one held-out host "
        "recomputed by this runner; saved model rescore is in-sample only."
    )
    return result


def build_memory() -> dict[str, Any]:
    frame = pd.read_csv(MEMORY_DATASET, low_memory=False)
    y = frame["label"].astype(int)
    groups = frame["case_id"].astype(str)
    checks: list[dict[str, Any]] = []
    schemas = {
        "full": (
            list(MemoryParser.MODEL_FULL_FEATURE_NAMES),
            MODELS_DIR / "xgboost_memory_full_model.json",
            MODELS_DIR / "xgboost_memory_full_model.manifest.json",
            "memory-full-v1",
        ),
        "partial": (
            list(MemoryParser.PARTIAL_FEATURE_NAMES),
            MODELS_DIR / "xgboost_memory_model.json",
            MODELS_DIR / "xgboost_memory_model.manifest.json",
            "memory-partial-v1",
        ),
    }
    schema_results: dict[str, Any] = {}
    for name, (features, model_path, manifest_path, schema_version) in schemas.items():
        manifest = read_json(manifest_path)
        schema_checks: list[dict[str, Any]] = []
        check_manifest(
            schema_checks,
            manifest,
            engine="memory",
            model_path=model_path,
            dataset_path=MEMORY_DATASET,
            expected_rows=len(frame),
            expected_label_counts=label_counts(y),
            expected_feature_names=features,
            expected_schema=schema_version,
        )
        missing = [feature for feature in features if feature not in frame.columns]
        check(schema_checks, "dataset_has_all_features", not missing, missing)
        X = frame[features].apply(pd.to_numeric, errors="coerce")
        check(schema_checks, "features_all_finite", bool(np.isfinite(X.to_numpy(dtype=float)).all()), None)
        if X.isna().any().any():
            check(schema_checks, "features_no_missing", False, int(X.isna().sum().sum()))
        else:
            check(schema_checks, "features_no_missing", True, 0)
        model = check_model_contract(
            schema_checks, model_path, features, expected_classes=2
        )
        in_sample = None
        if model is not None:
            prob = model.predict_proba(X)[:, 1]
            in_sample = binary_report(y, prob)
        entry: dict[str, Any] = {
            "model": {"path": str(model_path.relative_to(PROJECT_ROOT)).replace("\\", "/")},
            "feature_count": len(features),
            "feature_schema": schema_version,
            "manifest_recorded_oof": manifest.get("metrics"),
            "manifest_recorded_holdout": manifest.get("extra", {}).get("heldout_test"),
            "manifest_split": manifest.get("split"),
            "in_sample_rescore": in_sample,
            "checks": schema_checks,
        }
        if not args.skip_oof:
            params = manifest["params"]
            oof_prob, fold_records, folds = train_memory_xgb.grouped_oof(
                X, y, groups, params
            )
            oof_report = binary_report(y, oof_prob)
            entry["recomputed_oof"] = {
                "scope": "grouped_out_of_fold_by_case_id",
                "folds": len(fold_records),
                "fold_records": fold_records,
                **oof_report,
            }
            entry["manifest_vs_recomputed"] = compare_metrics(
                oof_report["metrics_at_0.50"],
                manifest.get("metrics") or {},
                (
                    "accuracy",
                    "macro_f1",
                    "weighted_f1",
                    "precision_malicious",
                    "recall_malicious",
                    "f1_malicious",
                    "precision_benign",
                    "recall_benign",
                    "f1_benign",
                    "roc_auc",
                    "pr_auc",
                ),
            )
            train_idx, test_idx = folds[0]
            holdout_model = xgb.XGBClassifier(**params)
            holdout_model.fit(X.iloc[train_idx], y.iloc[train_idx])
            holdout_prob = holdout_model.predict_proba(X.iloc[test_idx])[:, 1]
            holdout_report = binary_report(y.iloc[test_idx], holdout_prob)
            entry["recomputed_holdout_fold1"] = {
                "fold": 1,
                "rows": int(len(test_idx)),
                "groups": int(groups.iloc[test_idx].nunique()),
                **holdout_report,
            }
            entry["manifest_vs_recomputed_holdout"] = compare_metrics(
                holdout_report["metrics_at_0.50"],
                manifest.get("extra", {}).get("heldout_test", {}).get("metrics") or {},
                (
                    "accuracy",
                    "macro_f1",
                    "weighted_f1",
                    "precision_malicious",
                    "recall_malicious",
                    "f1_malicious",
                    "precision_benign",
                    "recall_benign",
                    "f1_benign",
                    "roc_auc",
                    "pr_auc",
                ),
            )
        schema_results[name] = entry

    check(checks, "binary_labels_are_0_1", sorted(y.unique().tolist()) == [0, 1], sorted(y.unique().tolist()))
    for schema_name, entry in schema_results.items():
        for item in entry.get("checks", []):
            checks.append({
                "check": f"{schema_name}.{item['check']}",
                "passed": item["passed"],
                "detail": item["detail"],
            })
    return {
        "engine": "memory",
        "artifact_kind": "deployed",
        "dataset": {
            "path": str(MEMORY_DATASET.relative_to(PROJECT_ROOT)).replace("\\", "/"),
            "rows": len(frame),
            "label_counts": label_counts(y),
            "groups": {"case_id": int(groups.nunique())},
        },
        "schemas": schema_results,
        "checks": checks,
        "scope": (
            "Training dataset with case_id-grouped 5-fold OOF and fold-1 holdout "
            "recomputed for full and partial models; saved model rescores are in-sample only. "
            "External capture validation remains separate and is not claimed here."
        ),
        "limitations": [
            "Historical external-capture validation status for Memory is failed_test; "
            "the external capture root is absent and not rescored by this dataset runner.",
            "Near-perfect MalMem2022 OOF scores do not prove cross-dataset transfer.",
        ],
    }


def build_trace() -> dict[str, Any]:
    manifest = read_json(TRACE_MANIFEST)
    train_result = read_json(TRACE_TRAIN_RESULT)
    checks: list[dict[str, Any]] = []
    dataset_path = Path(manifest["dataset"]["path"])
    features = list(TRACE_FEATURE_NAMES)
    check(checks, "trace_manifest_family_only", manifest.get("family_only") is True, manifest.get("family_only"))
    check(
        checks,
        "trace_result_candidate_only",
        train_result.get("candidate_only") is True,
        train_result.get("candidate_only"),
    )
    check(
        checks,
        "trace_result_family_only",
        train_result.get("family_only") is True,
        train_result.get("family_only"),
    )

    raw_records, columns = trace_train._load_feature_store(dataset_path)
    rows, skipped, load_warnings = trace_train._collect_feature_store(raw_records, columns)
    rows, duplicate_rows, conflict_samples, dedupe_warnings = trace_train._dedupe_rows(rows)
    check(checks, "dataset_exists", dataset_path.is_file(), str(dataset_path))
    check(
        checks,
        "dataset_sha256_matches_manifest",
        manifest.get("dataset", {}).get("sha256") == sha256_file(dataset_path),
        {
            "recorded": manifest.get("dataset", {}).get("sha256"),
            "actual": sha256_file(dataset_path),
        },
    )
    check(
        checks,
        "dataset_rows_match_manifest",
        manifest.get("dataset", {}).get("rows") == len(rows),
        {"recorded": manifest.get("dataset", {}).get("rows"), "actual": len(rows)},
    )
    check(checks, "dataset_no_duplicate_samples", duplicate_rows == 0, duplicate_rows)
    check(checks, "dataset_no_conflicting_labels", conflict_samples == 0, conflict_samples)
    check(
        checks,
        "raw_rows_match_manifest",
        manifest.get("dataset", {}).get("raw_rows") == len(raw_records),
        {"recorded": manifest.get("dataset", {}).get("raw_rows"), "actual": len(raw_records)},
    )

    classes = sorted(manifest.get("features", {}).get("classes") or [])
    class_to_index = {family: index for index, family in enumerate(classes)}
    actual_counts = label_counts(row["label"] for row in rows)
    recorded_counts = {
        str(k): int(v) for k, v in (manifest.get("dataset", {}).get("label_counts") or {}).items()
    }
    check(
        checks,
        "dataset_label_counts_match_manifest",
        recorded_counts == actual_counts,
        {
            "recorded_count": len(recorded_counts),
            "actual_count": len(actual_counts),
            "actual_rows": sum(actual_counts.values()),
        },
    )
    check(
        checks,
        "manifest_classes_match_dataset",
        set(classes) == set(actual_counts),
        {"manifest_classes": len(classes), "dataset_classes": len(actual_counts)},
    )
    check(
        checks,
        "min_class_count_at_least_5",
        min(actual_counts.values()) >= 5,
        min(actual_counts.values()),
    )
    check(
        checks,
        "feature_schema_matches_manifest",
        manifest.get("features", {}).get("schema_version") == TRACE_FEATURE_SCHEMA,
        manifest.get("features", {}).get("schema_version"),
    )
    check(
        checks,
        "manifest_feature_names_match_contract",
        list(manifest.get("features", {}).get("names") or []) == features,
        {
            "recorded_count": len(manifest.get("features", {}).get("names") or []),
            "expected_count": len(features),
        },
    )
    missing_columns = [name for name in features if name not in set(columns)]
    check(checks, "dataset_has_all_features", not missing_columns, missing_columns)

    X = pd.DataFrame(
        [[row["features"][name] for name in features] for row in rows],
        columns=features,
        dtype="float64",
    )
    check(checks, "features_all_finite", bool(np.isfinite(X.to_numpy()).all()), None)
    y = np.array([class_to_index[row["label"]] for row in rows], dtype=np.int64)
    model = check_model_contract(checks, TRACE_MODEL, features, expected_classes=len(classes))
    stored_families: list[str] = []
    in_sample = None
    if model is not None:
        probabilities = model.predict_proba(X)
        if probabilities.shape[1] == len(classes):
            stored_families = list(classes)
            in_sample = trace_train._oof_metrics(y, probabilities, classes)
        else:
            check(
                checks,
                "model_probability_columns_match_classes",
                False,
                {"expected": len(classes), "actual": int(probabilities.shape[1])},
            )
    check(
        checks,
        "trace_result_validation_status",
        train_result.get("validation_status") == "validated_oof",
        train_result.get("validation_status"),
    )
    check(
        checks,
        "trace_result_dataset_sha_matches_manifest",
        train_result.get("dataset_sha256") == manifest.get("dataset", {}).get("sha256"),
        train_result.get("dataset_sha256"),
    )

    schema_classes = list(manifest.get("features", {}).get("classes") or [])
    result: dict[str, Any] = {
        "engine": "trace",
        "artifact_kind": "candidate",
        "candidate_only": True,
        "family_only": True,
        "dataset": {
            "path": str(dataset_path),
            "rows": len(rows),
            "raw_rows": len(raw_records),
            "label_counts": actual_counts,
            "class_count": len(actual_counts),
            "min_class_count": int(min(actual_counts.values())),
            "skipped": skipped,
            "duplicate_rows_dropped": duplicate_rows,
            "conflicting_label_samples": conflict_samples,
            "feature_count": len(features),
            "feature_schema": TRACE_FEATURE_SCHEMA,
            "load_warnings": load_warnings + dedupe_warnings,
        },
        "model": {"path": str(TRACE_MODEL.relative_to(PROJECT_ROOT)).replace("\\", "/")},
        "manifest_recorded_oof": manifest.get("metrics"),
        "manifest_split": manifest.get("split"),
        "in_sample_rescore": in_sample,
        "checks": checks,
        "limitations": list(manifest.get("warnings") or []),
    }
    if not args.skip_oof:
        params = dict(manifest.get("params") or {})
        seed = int(manifest.get("seed") or 42)
        folds, strategy, fold_warnings = trace_train._build_folds(X, pd.Series(y), seed)
        check(checks, "oof_folds_available", bool(folds), {"folds": len(folds), "strategy": strategy})
        if folds:
            oof_probabilities = np.zeros((len(y), len(classes)), dtype=float)
            fold_records: list[dict[str, Any]] = []
            for index, (train_idx, test_idx) in enumerate(folds, start=1):
                fold_model = xgb.XGBClassifier(**params)
                fold_model.fit(X.iloc[train_idx], pd.Series(y).iloc[train_idx])
                probabilities = fold_model.predict_proba(X.iloc[test_idx])
                oof_probabilities[test_idx] = probabilities
                fold_records.append({
                    "fold": index,
                    "train_rows": int(len(train_idx)),
                    "test_rows": int(len(test_idx)),
                })
            oof_metrics = trace_train._oof_metrics(y, oof_probabilities, classes)
            result["recomputed_oof"] = {
                "scope": "stratified_kfold_by_sample_sha256",
                "strategy": strategy,
                "folds": len(folds),
                "fold_records": fold_records,
                "fold_warnings": fold_warnings,
                **oof_metrics,
            }
            result["manifest_vs_recomputed"] = compare_metrics(
                oof_metrics,
                manifest.get("metrics") or {},
                ("accuracy", "macro_f1", "weighted_f1", "top3_accuracy"),
            )
    result["scope"] = (
        "Training feature store with stratified 5-fold OOF by sample_sha256 recomputed "
        "by this runner; saved candidate rescore is in-sample only. Family-only; no "
        "benign/malicious verdict."
    )
    if len(schema_classes) != len(classes):
        check(checks, "manifest_classes_count_matches", False, len(schema_classes))
    return result


BUILDERS = {
    "eventlog": build_eventlog,
    "cmdline": build_cmdline,
    "memory": build_memory,
    "trace": build_trace,
}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    def binary_summary(report: dict[str, Any] | None) -> dict[str, Any] | None:
        if not report:
            return None
        metrics = report.get("metrics_at_0.50") or {}
        return {
            "rows": metrics.get("test_rows"),
            "accuracy": metrics.get("accuracy"),
            "macro_f1": metrics.get("macro_f1"),
            "roc_auc": metrics.get("roc_auc"),
            "pr_auc": metrics.get("pr_auc"),
            "recall_malicious": metrics.get("recall_malicious"),
            "precision_malicious": metrics.get("precision_malicious"),
            "fpr_benign": (report.get("operating_points") or {}).get("at_0.50", {}).get("fpr_benign"),
            "operating_points": report.get("operating_points"),
        }

    if result["engine"] == "trace":
        oof = result.get("recomputed_oof") or result.get("manifest_recorded_oof") or {}
        return {
            "engine": "trace",
            "artifact_kind": result.get("artifact_kind"),
            "family_only": True,
            "oof_accuracy": oof.get("accuracy"),
            "oof_macro_f1": oof.get("macro_f1"),
            "oof_weighted_f1": oof.get("weighted_f1"),
            "oof_top3_accuracy": oof.get("top3_accuracy"),
            "class_count": oof.get("class_count"),
            "in_sample_accuracy": (result.get("in_sample_rescore") or {}).get("accuracy"),
            "in_sample_macro_f1": (result.get("in_sample_rescore") or {}).get("macro_f1"),
        }
    if result["engine"] == "memory":
        schemas = result.get("schemas") or {}
        return {
            "engine": "memory",
            "artifact_kind": result.get("artifact_kind"),
            "schemas": {
                name: {
                    "oof": binary_summary(
                        entry.get("recomputed_oof")
                        or (
                            {
                                "metrics_at_0.50": entry.get("manifest_recorded_oof"),
                                "operating_points": {},
                            }
                            if entry.get("manifest_recorded_oof")
                            else None
                        )
                    ),
                    "in_sample": binary_summary(entry.get("in_sample_rescore")),
                    "manifest_matches_oof": (
                        entry.get("manifest_vs_recomputed") or {}
                    ).get("matched_within_tolerance"),
                    "manifest_matches_holdout": (
                        entry.get("manifest_vs_recomputed_holdout") or {}
                    ).get("matched_within_tolerance"),
                }
                for name, entry in schemas.items()
            },
        }
    oof = result.get("recomputed_oof")
    if oof:
        oof_summary = binary_summary(oof)
    else:
        oof_summary = {
            "rows": (result.get("manifest_recorded_oof") or {}).get("test_rows"),
            "accuracy": (result.get("manifest_recorded_oof") or {}).get("accuracy"),
            "macro_f1": (result.get("manifest_recorded_oof") or {}).get("macro_f1"),
            "roc_auc": (result.get("manifest_recorded_oof") or {}).get("roc_auc"),
            "pr_auc": (result.get("manifest_recorded_oof") or {}).get("pr_auc"),
            "recall_malicious": (result.get("manifest_recorded_oof") or {}).get("recall_malicious"),
            "precision_malicious": (result.get("manifest_recorded_oof") or {}).get("precision_malicious"),
            "fpr_benign": None,
            "operating_points": {},
        }
    summary = {
        "engine": result["engine"],
        "artifact_kind": result.get("artifact_kind"),
        "oof": oof_summary,
        "in_sample": binary_summary(result.get("in_sample_rescore")),
        "manifest_matches_oof": (
            result.get("manifest_vs_recomputed") or {}
        ).get("matched_within_tolerance"),
    }
    if result.get("recomputed_holdout_host"):
        summary["holdout_host"] = binary_summary(result["recomputed_holdout_host"])
        summary["holdout_host_name"] = result["recomputed_holdout_host"].get("host")
        summary["manifest_matches_holdout"] = (
            result.get("manifest_vs_recomputed_holdout") or {}
        ).get("matched_within_tolerance")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--engines",
        nargs="+",
        choices=sorted(BUILDERS),
        default=["eventlog", "cmdline", "memory", "trace"],
    )
    parser.add_argument(
        "--skip-oof",
        action="store_true",
        help="skip fold recomputation; integrity, feature contract and in-sample rescore only",
    )
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument(
        "--merge",
        action="store_true",
        help="merge engine entries into an existing output file instead of replacing it",
    )
    global args
    args = parser.parse_args()

    output = Path(args.output)
    if not output.is_absolute():
        output = PROJECT_ROOT / output
    existing: dict[str, Any] = {}
    if args.merge and output.is_file():
        existing = read_json(output)
    engines: dict[str, Any] = dict(existing.get("engines") or {})

    for name in args.engines:
        print(f"\n=== Validating {name} ===", flush=True)
        result = BUILDERS[name]()
        engines[name] = result
        summary = summarize(result)
        checks = result.get("checks", [])
        failed = [item["check"] for item in checks if not item["passed"]]
        print(f"  checks: {len(checks) - len(failed)}/{len(checks)} passed", flush=True)
        if failed:
            print(f"  failed: {', '.join(failed)}", flush=True)
        print(f"  summary: {json.dumps(summary, ensure_ascii=False)}", flush=True)

    external_capture_root = Path(r"E:\test_sampiles")
    report = {
        "schema_version": 1,
        "generated_at_utc": utc_now(),
        "runner": "scripts/validate_all_engines.py",
        "environment": {
            "python": sys.version.split()[0],
            "xgboost": xgb.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "skip_oof": bool(args.skip_oof),
        },
        "scope": (
            "Real training datasets in place. OOF metrics are recomputed with the manifest "
            "fold strategy/parameters; saved-model rescoring is in-sample only. No rows "
            "fabricated, imputed, relabelled or copied; no model overwritten."
        ),
        "external_capture_root_present": external_capture_root.exists(),
        "external_capture_note": (
            "External Test1-Test4/TestBenign captures were not scored by this runner; "
            "it validates the engines against their real training datasets."
        ),
        "engines": engines,
        "summaries": {name: summarize(entry) for name, entry in engines.items()},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nWrote {output}", flush=True)

    failed_engines = {
        name: [item["check"] for item in entry.get("checks", []) if not item["passed"]]
        for name, entry in engines.items()
        if any(not item["passed"] for item in entry.get("checks", []))
    }
    if failed_engines:
        print(f"FAILED CHECKS: {json.dumps(failed_engines)}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    args: argparse.Namespace
    raise SystemExit(main())
