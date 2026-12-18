"""Candidate-only training pipeline for the workstation sidecar.

Trains an XGBoost candidate from a CSV/CSV.GZ dataset, validates the schema,
records grouped out-of-fold metrics, and writes a new versioned candidate
folder plus provenance manifest. Active models and the registry are never
touched by this module; Rust registers a candidate only when the analyst/UI
explicitly asks for it.
"""
from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import xgboost as xgb

from context import (
    CMD_FEATURE_NAMES,
    EVENTLOG_DERIVED_SCHEMA,
    MEMORY_FULL_FEATURES,
    MEMORY_FULL_SCHEMA,
    MEMORY_PARTIAL_FEATURES,
    MEMORY_PARTIAL_SCHEMA,
    MODEL_FEATURES,
    JobContext,
    JobError,
    compact_utc,
    sha256_file,
    utc_now,
)
from features import (
    FAMILIES,
    SIGNALS,
    cmdline_features,
    derive_model_features,
    normalize_label_series,
)

DEFAULT_PARAMS: dict[str, dict[str, Any]] = {
    "eventlog": {
        "n_estimators": 300, "max_depth": 3, "learning_rate": 0.05,
        "subsample": 0.9, "colsample_bytree": 0.9, "min_child_weight": 1.0,
        "scale_pos_weight": 1.0, "eval_metric": "logloss", "tree_method": "hist",
        "n_jobs": -1,
    },
    "memory": {
        "n_estimators": 300, "max_depth": 6, "learning_rate": 0.05,
        "subsample": 0.85, "colsample_bytree": 0.85, "min_child_weight": 1.0,
        "scale_pos_weight": 1.0, "eval_metric": "logloss", "tree_method": "hist",
        "n_jobs": -1,
    },
    "cmdline": {
        "n_estimators": 300, "max_depth": 4, "learning_rate": 0.05,
        "subsample": 0.9, "colsample_bytree": 0.9, "min_child_weight": 1.0,
        "scale_pos_weight": 1.0, "eval_metric": "logloss", "tree_method": "hist",
        "n_jobs": -1,
    },
}
GROUP_CANDIDATES = {
    "eventlog": ("host", "case_id", "case", "capture", "source_file", "file", "filename"),
    "memory": ("case_id", "case", "file", "filename", "source_file", "host"),
    "cmdline": ("source", "source_file", "case_id", "host"),
}
LABEL_CANDIDATES = ("label", "class", "malicious", "is_malicious", "target")


def _find_column(frame: pd.DataFrame, candidates: tuple[str, ...] | list[str]) -> str | None:
    lower = {str(column).lower(): str(column) for column in frame.columns}
    for candidate in candidates:
        if candidate.lower() in lower:
            return lower[candidate.lower()]
    return None


def _label_counts(labels: pd.Series) -> dict[str, int]:
    counts = labels.astype(int).value_counts().sort_index()
    return {str(int(index)): int(value) for index, value in counts.items()}


def _oof_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict[str, Any]:
    from sklearn.metrics import (
        average_precision_score,
        classification_report,
        confusion_matrix,
        roc_auc_score,
    )

    report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    tn, fp, fn, tp = (int(value) for value in matrix)
    metrics: dict[str, Any] = {
        "test_rows": int(len(y_true)),
        "accuracy": float(report.get("accuracy", 0.0)),
        "macro_f1": float(report.get("macro avg", {}).get("f1-score", 0.0)),
        "weighted_f1": float(report.get("weighted avg", {}).get("f1-score", 0.0)),
        "precision_malicious": float(report.get("1", {}).get("precision", 0.0)),
        "recall_malicious": float(report.get("1", {}).get("recall", 0.0)),
        "f1_malicious": float(report.get("1", {}).get("f1-score", 0.0)),
        "precision_benign": float(report.get("0", {}).get("precision", 0.0)),
        "recall_benign": float(report.get("0", {}).get("recall", 0.0)),
        "f1_benign": float(report.get("0", {}).get("f1-score", 0.0)),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "roc_auc": None,
        "pr_auc": None,
    }
    try:
        metrics["roc_auc"] = float(roc_auc_score(y_true, y_prob))
    except ValueError:
        pass
    try:
        metrics["pr_auc"] = float(average_precision_score(y_true, y_prob))
    except ValueError:
        pass
    return metrics


def _merge_params(engine: str, raw: Any, seed: int) -> dict[str, Any]:
    params = dict(DEFAULT_PARAMS[engine])
    if isinstance(raw, dict):
        for key in ("n_estimators", "max_depth", "learning_rate", "seed"):
            if key in raw and raw[key] is not None:
                try:
                    number = float(raw[key])
                except (TypeError, ValueError):
                    continue
                if key == "n_estimators":
                    params[key] = int(min(5000, max(10, number)))
                elif key == "max_depth":
                    params[key] = int(min(16, max(1, number)))
                elif key == "learning_rate":
                    params[key] = float(min(0.5, max(0.001, number)))
    params["random_state"] = int(seed)
    if engine == "memory":
        params.pop("scale_pos_weight", None)
    return params


def _build_folds(
    X: pd.DataFrame,
    y: pd.Series,
    groups: pd.Series | None,
    seed: int,
) -> tuple[list[tuple[np.ndarray, np.ndarray]], str, bool, list[str]]:
    """Return (folds, strategy, case_aware, warnings)."""
    from sklearn.model_selection import GroupKFold, StratifiedGroupKFold, StratifiedKFold

    warnings: list[str] = []
    min_class = int(y.value_counts().min())
    if groups is not None:
        group_count = int(groups.nunique())
        n_splits = int(min(5, group_count, min_class))
        if n_splits >= 2:
            for splitter_name, splitter in (
                ("stratified_group_kfold", StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)),
                ("group_kfold", GroupKFold(n_splits=n_splits)),
            ):
                try:
                    folds = [
                        (np.asarray(train_idx), np.asarray(test_idx))
                        for train_idx, test_idx in splitter.split(X, y, groups)
                    ]
                except (ValueError, TypeError):
                    continue
                if len(folds) < 2:
                    continue
                valid = True
                for train_idx, test_idx in folds:
                    if len(test_idx) == 0 or len(np.unique(y.iloc[train_idx])) < 2:
                        valid = False
                        break
                if valid:
                    return folds, splitter_name, True, warnings
            warnings.append(
                "Grouped folds could not be constructed with both classes in every training fold; "
                "falling back to row-level validation. Treat the validation metrics as optimistic."
            )
    if min_class >= 2 and len(y) >= 4:
        n_splits = int(min(5, min_class, len(y)))
        folds = [
            (np.asarray(train_idx), np.asarray(test_idx))
            for train_idx, test_idx in StratifiedKFold(
                n_splits=n_splits, shuffle=True, random_state=seed
            ).split(X, y)
        ]
        if not groups is not None:
            warnings.append(
                "No usable group column (host/case/source) with at least two groups was found; "
                "validation uses a row-level stratified split, so rows from the same capture/host may leak "
                "between train and test. Metrics are not a grouped out-of-fold guarantee."
            )
        return folds, "random_stratified", False, warnings
    warnings.append(
        "Dataset has too few examples per class for out-of-fold validation; metrics are unavailable and "
        "the candidate is unvalidated."
    )
    return [], "none", False, warnings


def _class_balance_warning(counts: dict[str, int]) -> str | None:
    benign = counts.get("0", 0)
    malicious = counts.get("1", 0)
    if benign == 0 or malicious == 0:
        return None
    ratio = max(benign, malicious) / max(1, min(benign, malicious))
    if ratio >= 5:
        return (
            f"Class imbalance is {ratio:.1f}:1 ({benign} benign vs {malicious} malicious). "
            "Reported accuracy is dominated by the majority class; inspect malicious recall."
        )
    return None


def _prepare_frame(
    ctx: JobContext, engine: str, frame: pd.DataFrame
) -> tuple[pd.DataFrame, pd.Series, pd.Series | None, list[str], list[str], str, str]:
    """Return X, y, groups, feature_names, warnings, feature_schema, feature_mode."""
    warnings: list[str] = []
    label_column = _find_column(frame, LABEL_CANDIDATES)
    if label_column is None:
        raise JobError(
            "Dataset schema validation failed: no label column found. Expected one of "
            + ", ".join(LABEL_CANDIDATES)
            + f"; found columns: {', '.join(map(str, frame.columns[:20]))}"
        )
    try:
        labels = pd.Series(normalize_label_series(frame[label_column].tolist()), index=frame.index, dtype=int)
    except ValueError as error:
        raise JobError(f"Dataset schema validation failed: {error}") from error
    counts = _label_counts(labels)
    if len(counts) < 2:
        raise JobError(
            f"Dataset schema validation failed: labels must contain both classes (found {counts})."
        )
    if frame[label_column].isna().any():
        raise JobError("Dataset schema validation failed: label column contains empty values.")

    if engine == "eventlog":
        derived_present = all(name in frame.columns for name in MODEL_FEATURES)
        families_present = all(family in frame.columns for family in FAMILIES)
        if derived_present:
            feature_frame = frame[MODEL_FEATURES].apply(pd.to_numeric, errors="coerce")
            feature_names = list(MODEL_FEATURES)
            feature_schema = EVENTLOG_DERIVED_SCHEMA
            feature_mode = "derived-v2"
        elif families_present:
            missing_signals = [signal for signal in SIGNALS if signal not in frame.columns]
            if len(missing_signals) == len(SIGNALS):
                warnings.append(
                    "No high-signal event columns (signals such as injection/log_clear) were found; "
                    "they are treated as zero for training. Corroboration policy will require artefacts at scoring time."
                )
            if "window_minutes" not in frame.columns:
                warnings.append(
                    "window_minutes column is absent; per-minute event-rate features normalize the window to 1 minute."
                )
            rows = []
            for record in frame.to_dict(orient="records"):
                derived = derive_model_features(record)
                rows.append([derived[name] for name in MODEL_FEATURES])
            feature_frame = pd.DataFrame(rows, columns=MODEL_FEATURES, dtype="float64")
            feature_names = list(MODEL_FEATURES)
            feature_schema = EVENTLOG_DERIVED_SCHEMA
            feature_mode = "derived-v2"
        else:
            missing = [family for family in FAMILIES if family not in frame.columns]
            raise JobError(
                "Dataset schema validation failed for Event Log: expected either all 26 derived-v2 feature "
                f"columns or the 7 raw family columns ({', '.join(FAMILIES)}). Missing family columns: "
                f"{', '.join(missing)}."
            )
    elif engine == "memory":
        if all(name in frame.columns for name in MEMORY_FULL_FEATURES):
            feature_names = list(MEMORY_FULL_FEATURES)
            feature_schema = MEMORY_FULL_SCHEMA
            feature_mode = "full"
        elif all(name in frame.columns for name in MEMORY_PARTIAL_FEATURES):
            feature_names = list(MEMORY_PARTIAL_FEATURES)
            feature_schema = MEMORY_PARTIAL_SCHEMA
            feature_mode = "partial"
            warnings.append(
                "Dataset provides only the 10 partial memory features (pslist/malfind); "
                "candidate uses the reduced schema."
            )
        else:
            missing_full = [name for name in MEMORY_FULL_FEATURES if name not in frame.columns]
            missing_partial = [name for name in MEMORY_PARTIAL_FEATURES if name not in frame.columns]
            raise JobError(
                "Dataset schema validation failed for Memory: expected either all "
                f"{len(MEMORY_FULL_FEATURES)} full features or the {len(MEMORY_PARTIAL_FEATURES)} partial features. "
                f"Missing (partial view): {', '.join(missing_partial) or 'none'}; first missing full features: "
                f"{', '.join(missing_full[:8])}."
            )
        feature_frame = frame[feature_names].apply(pd.to_numeric, errors="coerce")
    elif engine == "cmdline":
        command_column = _find_column(frame, ("command", "cmdline", "command_line", "text"))
        if command_column is None:
            raise JobError(
                "Dataset schema validation failed for Command Line: no 'command' column found "
                f"(found: {', '.join(map(str, frame.columns[:20]))})."
            )
        feature_names = list(CMD_FEATURE_NAMES)
        rows = []
        for command in frame[command_column].fillna("").astype(str).tolist():
            values = cmdline_features(command)
            rows.append([values[name] for name in feature_names])
        feature_frame = pd.DataFrame(rows, columns=feature_names, dtype="float64")
        feature_schema = "cmdline-behaviour-v1"
        feature_mode = "cmdline-behaviour"
    else:
        raise JobError(f"Unsupported training engine: {engine}")

    if feature_frame.isna().any().any():
        bad = [str(name) for name in feature_frame.columns[feature_frame.isna().any()]]
        raise JobError(
            "Dataset schema validation failed: feature columns contain empty/non-numeric values: "
            + ", ".join(bad[:12])
            + (" ..." if len(bad) > 12 else "")
            + ". The candidate trainer refuses to impute silently."
        )
    feature_frame = feature_frame.astype("float64")
    if not np.isfinite(feature_frame.to_numpy()).all():
        raise JobError("Dataset schema validation failed: feature values contain NaN/Infinity.")

    groups: pd.Series | None = None
    group_column = _find_column(frame, GROUP_CANDIDATES[engine])
    if group_column is not None:
        raw_groups = frame[group_column]
        null_count = int(raw_groups.isna().sum())
        if null_count:
            warnings.append(
                f"Group column '{group_column}' has {null_count} empty value(s); filled with 'unknown'."
            )
        candidate_groups = raw_groups.fillna("unknown").astype(str).str.strip().replace("", "unknown")
        if candidate_groups.nunique() >= 2:
            groups = candidate_groups
        else:
            warnings.append(
                f"Group column '{group_column}' has only {candidate_groups.nunique()} unique group(s); "
                "it cannot support grouped validation."
            )
    else:
        warnings.append(
            f"No group column found (looked for {', '.join(GROUP_CANDIDATES[engine])}); "
            "group leakage between train and test cannot be ruled out."
        )

    balance_warning = _class_balance_warning(counts)
    if balance_warning:
        warnings.append(balance_warning)
    return feature_frame, labels, groups, feature_names, warnings, feature_schema, feature_mode


def run_train(ctx: JobContext) -> dict[str, Any]:
    payload = ctx.job.get("payload") or {}
    engine = str(payload.get("engine") or "eventlog").lower()
    if engine not in DEFAULT_PARAMS:
        raise JobError(f"Unsupported training engine: {engine}")
    raw_dataset = payload.get("dataset_path")
    if not raw_dataset:
        raise JobError("No dataset_path was provided to the training job.")
    dataset_path = ctx.resolve_path(str(raw_dataset))
    if dataset_path is None or not dataset_path.is_file():
        raise JobError(f"Training dataset not found: {raw_dataset}")

    ctx.emit.phase("validate", "Validating dataset file", 0.02)
    ctx.emit.log(f"Dataset: {dataset_path}")
    if dataset_path.suffix.lower() not in {".csv", ".gz"} and not dataset_path.name.lower().endswith(".csv.gz"):
        ctx.emit.log(
            f"Dataset extension '{dataset_path.suffix}' is unusual; attempting CSV parsing.", "warn"
        )

    ctx.emit.phase("hash", "Computing dataset SHA-256", 0.08)
    dataset_sha256 = sha256_file(dataset_path)
    size_bytes = dataset_path.stat().st_size
    ctx.emit.log(f"Dataset SHA-256: {dataset_sha256} ({size_bytes:,} bytes)")

    ctx.emit.phase("load", "Loading rows into memory", 0.14)
    try:
        frame = pd.read_csv(dataset_path, compression="infer", low_memory=False)
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Could not read dataset as CSV: {error}") from error
    rows = int(len(frame))
    if rows == 0:
        raise JobError("Dataset schema validation failed: the file contains no rows.")
    ctx.emit.log(f"Loaded {rows:,} rows × {len(frame.columns)} columns")

    ctx.emit.phase("validate", "Validating schema, labels and feature columns", 0.2)
    X, y, groups, feature_names, warnings, feature_schema, feature_mode = _prepare_frame(ctx, engine, frame)
    raw_label_column = _find_column(frame, LABEL_CANDIDATES)
    label_counts = _label_counts(y)
    ctx.emit.log(f"Labels: {label_counts} (column '{raw_label_column}')")
    ctx.emit.log(f"Feature schema: {feature_schema} · {len(feature_names)} features · mode={feature_mode}")
    if groups is not None:
        ctx.emit.log(f"Group column: {groups.name} · {groups.nunique()} unique group(s)")
        if groups.nunique() < 5:
            warnings.append(
                f"Only {groups.nunique()} group(s) available for grouped validation; folds were capped to avoid empty splits."
            )
    for warning in warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    raw_params = payload.get("params") or {}
    seed = 42
    if isinstance(raw_params, dict):
        try:
            seed = int(raw_params.get("seed", 42))
        except (TypeError, ValueError):
            seed = 42
    params = _merge_params(engine, raw_params, seed)
    ctx.emit.log(
        f"Parameters: n_estimators={params['n_estimators']}, max_depth={params['max_depth']}, "
        f"learning_rate={params['learning_rate']}, seed={seed}"
    )

    folds, strategy, case_aware, fold_warnings = _build_folds(X, y, groups, seed)
    warnings.extend(fold_warnings)
    for warning in fold_warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    oof_probabilities = np.zeros(len(y), dtype=float)
    metrics: dict[str, Any] | None = None
    if folds:
        ctx.emit.phase("validate_split", f"Out-of-fold validation · {strategy} ({len(folds)} folds)", 0.28)
        for index, (train_idx, test_idx) in enumerate(folds, start=1):
            group_count = int(groups.iloc[test_idx].nunique()) if groups is not None else 0
            ctx.emit.log(
                f"Fold {index}/{len(folds)}: training on {len(train_idx):,} rows, scoring {len(test_idx):,} held-out rows"
                + (f" from {group_count} held-out group(s)" if groups is not None else "")
            )
            fold_model = xgb.XGBClassifier(**params)
            try:
                fold_model.fit(X.iloc[train_idx], y.iloc[train_idx])
                fold_probabilities = fold_model.predict_proba(X.iloc[test_idx])[:, 1]
            except Exception as error:  # noqa: BLE001
                raise JobError(f"Fold {index} training failed: {error}") from error
            oof_probabilities[test_idx] = fold_probabilities
            ctx.emit.progress(0.28 + 0.52 * index / len(folds), f"Out-of-fold fold {index}/{len(folds)} complete")
        oof_pred = (oof_probabilities >= 0.5).astype(int)
        metrics = _oof_metrics(y.to_numpy(), oof_pred, oof_probabilities)
        ctx.emit.log(
            f"Out-of-fold metrics ({strategy}): accuracy={metrics['accuracy']:.4f}, "
            f"macro_f1={metrics['macro_f1']:.4f}, recall_malicious={metrics['recall_malicious']:.4f}, "
            f"roc_auc={metrics['roc_auc'] if metrics['roc_auc'] is not None else 'n/a'}"
        )
        validation_status = "validated_oof" if case_aware else "unvalidated"
    else:
        validation_status = "unvalidated"
        ctx.emit.log("Skipping out-of-fold validation; candidate is unvalidated.", "warn")

    if not case_aware:
        warnings.append(
            "Validation was not grouped by host/case; the candidate is registered as unvalidated and must be "
            "reviewed on the Test Bench before any promotion."
        )
    warnings.append(
        "Out-of-fold metrics come from the training dataset only; there is no independent machine/campaign holdout. "
        "Candidate output never modifies or promotes an active model."
    )

    ctx.emit.phase("fit", "Training final candidate on all rows", 0.82)
    model = xgb.XGBClassifier(**params)
    try:
        model.fit(X, y)
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Candidate training failed: {error}") from error
    ctx.emit.progress(0.94, "Final candidate model fitted")

    created_at = utc_now()
    compact = compact_utc()
    candidate_id = f"cand-{engine}-{compact}-{uuid.uuid4().hex[:8]}"
    candidates_dir = ctx.workspace / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)
    final_dir = candidates_dir / candidate_id
    staging_dir = candidates_dir / f".staging-{candidate_id}"
    if final_dir.exists():
        raise JobError(f"Candidate directory already exists: {final_dir}")
    model_filename = f"xgboost_{engine}_candidate.json"
    ctx.emit.phase("write", "Writing candidate artifacts to a fresh versioned folder", 0.96)
    try:
        staging_dir.mkdir(parents=True, exist_ok=False)
        staging_model = staging_dir / model_filename
        model.save_model(str(staging_model))
        model_sha = sha256_file(staging_model)
        split_record = {
            "strategy": strategy,
            "folds": len(folds) if folds else 0,
            "fit_scope": "all_rows_refit" if folds else "all_rows_only",
            "case_aware": bool(case_aware),
            "group_column": groups.name if groups is not None else None,
            "groups": int(groups.nunique()) if groups is not None else None,
            "notes": (
                "Folds are grouped so rows from one capture/host never appear in both train and test; "
                "the saved model is refit on all rows."
                if case_aware
                else "Validation was not grouped; the saved model is refit on all rows and metrics are optimistic."
            )
            if folds
            else "Insufficient data for out-of-fold validation; model fitted on all rows.",
        }
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "engine": engine,
            "provenance_source": "training_studio",
            "generated_at_utc": created_at,
            "code_commit": ctx.job.get("code_commit"),
            "model": {
                "path": str(final_dir / model_filename),
                "sha256": model_sha,
                "trained_at_utc": created_at,
            },
            "dataset": {
                "name": dataset_path.name,
                "path": str(dataset_path),
                "sha256": dataset_sha256,
                "rows": rows,
                "label_counts": label_counts,
            },
            "features": {
                "schema_version": feature_schema,
                "names": list(feature_names),
                "mode": feature_mode,
            },
            "split": split_record,
            "params": params,
            "metrics": metrics,
            "seed": seed,
            "notes": (
                "Candidate-only output from Training Studio. Thresholds stay at 80 MALICIOUS / 65-55 SUSPICIOUS. "
                "No active model or registry entry was modified."
            ),
            "warnings": warnings,
        }
        manifest_path = staging_dir / "manifest.json"
        import json

        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            os.replace(staging_dir, final_dir)
        except OSError:
            # Different-volume or locked rename fallback: copy into final folder only once.
            shutil.copytree(staging_dir, final_dir)
            shutil.rmtree(staging_dir, ignore_errors=True)
    except JobError:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    except Exception as error:  # noqa: BLE001
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise JobError(f"Failed to write candidate artifacts: {error}") from error

    final_model = final_dir / model_filename
    final_manifest = final_dir / "manifest.json"
    if sha256_file(final_model) != model_sha:
        raise JobError("Candidate model hash verification failed after writing.")
    manifest["model"]["path"] = str(final_model)

    ctx.emit.log(f"Candidate written: {candidate_id}")
    ctx.emit.log(f"Model SHA-256: {model_sha}")
    ctx.emit.log("Active model registry was not modified.")
    ctx.emit.phase("complete", "Candidate ready for Test Bench review", 1.0)

    return {
        "candidate_id": candidate_id,
        "engine": engine,
        "name": f"{engine}-candidate-{compact}",
        "model_path": str(final_model),
        "manifest_path": str(final_manifest),
        "manifest": manifest,
        "metrics": metrics,
        "warnings": warnings,
        "dataset_path": str(dataset_path),
        "dataset_sha256": dataset_sha256,
        "validation_status": validation_status,
        "rows": rows,
        "label_counts": label_counts,
        "created_at": created_at,
        "params": params,
        "feature_schema": feature_schema,
        "split": split_record,
        "candidate_only": True,
    }
