"""Candidate-only trainer for the fourth (Behavior Trace) engine.

Trains a multiclass XGBoost malware-family classifier from either:
  * a prebuilt ``trace-behavior-v1`` feature-store file
    (``.jsonl`` / ``.jsonl.gz`` / ``.csv`` / ``.csv.gz``), or
  * raw WinMET/MALVADA CAPE JSON reports (one file or an extracted folder),
    optionally with ``reports_consensus_label.json`` / an explicit label map.

Labels are family names only; ``(n/a)`` and unlabeled samples are excluded.
Rows are deduplicated/groups by ``sample_sha256`` before validation/training.
Output is always a new candidate folder; active models and the registry are
never touched.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import pandas as pd
import xgboost as xgb

from context import JobContext, JobError, compact_utc, sha256_file, utc_now
from trace_features import TRACE_FEATURE_NAMES, TRACE_FEATURE_SCHEMA
from trace_parser import (
    MAX_REPORT_BYTES,
    TraceParseError,
    analyze_report,
    canonical_family,
    find_consensus_file,
    iter_report_paths,
    load_consensus_labels,
    read_report_file,
    select_label,
)
from trace_scoring import LABEL_SOURCE_MODES

DEFAULT_PARAMS: dict[str, Any] = {
    "n_estimators": 300,
    "max_depth": 5,
    "learning_rate": 0.05,
    "subsample": 0.9,
    "colsample_bytree": 0.9,
    "min_child_weight": 1.0,
    "objective": "multi:softprob",
    "eval_metric": "mlogloss",
    "tree_method": "hist",
    "n_jobs": -1,
}
LABEL_COLUMNS = ("label", "family", "family_label", "class", "family_name")
SAMPLE_COLUMNS = ("sample_sha256", "sample_sha", "sha256")
RARE_CLASS_THRESHOLD = 5
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_FEATURE_SET = frozenset(TRACE_FEATURE_NAMES)


def _payload(ctx: JobContext) -> Mapping[str, Any]:
    raw = ctx.job.get("payload")
    return raw if isinstance(raw, Mapping) else {}


def _resolve_label_source(payload: Mapping[str, Any]) -> str:
    mode = str(payload.get("label_source") or "auto").strip().lower()
    if mode not in LABEL_SOURCE_MODES:
        raise JobError(
            f"Unsupported label_source {mode!r}; expected one of {', '.join(LABEL_SOURCE_MODES)}."
        )
    return mode


def _merge_params(raw: Any, seed: int) -> dict[str, Any]:
    params = dict(DEFAULT_PARAMS)
    if isinstance(raw, Mapping):
        for key in ("n_estimators", "max_depth", "learning_rate"):
            if key not in raw or raw[key] is None:
                continue
            try:
                number = float(raw[key])
            except (TypeError, ValueError):
                continue
            if key == "n_estimators":
                params[key] = int(min(5000, max(10, number)))
            elif key == "max_depth":
                params[key] = int(min(16, max(1, number)))
            else:
                params[key] = float(min(0.5, max(0.001, number)))
    params["random_state"] = int(seed)
    return params


def _find_key(keys: list[str] | tuple[str, ...], candidates: tuple[str, ...]) -> str | None:
    lower = {str(key).casefold(): str(key) for key in keys}
    for candidate in candidates:
        if candidate.casefold() in lower:
            return lower[candidate.casefold()]
    return None


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and np.isnan(value):
        return True
    try:
        missing = pd.isna(value)
        return bool(missing) if isinstance(missing, (bool, np.bool_)) else False
    except (TypeError, ValueError):
        return False


def _label_text(value: Any) -> tuple[str | None, str | None]:
    """Return (canonical, display) family label or (None, None) if excluded."""
    if _is_missing(value):
        return None, None
    if isinstance(value, bool):
        return None, None
    text = str(value).strip()
    canonical = canonical_family(text)
    if canonical is None:
        return None, None
    return canonical, re.sub(r"\s+", " ", text)


def _normalize_sha(value: Any) -> str | None:
    if _is_missing(value):
        return None
    text = str(value).strip().lower()
    return text if _HEX64.match(text) else None


def _row_feature_values(record: Mapping[str, Any]) -> tuple[Mapping[str, Any], dict[str, Any]]:
    nested = record.get("features")
    if isinstance(nested, Mapping):
        merged = dict(record)
        merged.pop("features", None)
        merged.update(nested)
        return record, merged
    return record, record


# ---------------------------------------------------------------------------
# Feature-store input
# ---------------------------------------------------------------------------
def _load_records_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        handle = (
            gzip.open(path, "rt", encoding="utf-8-sig")
            if path.name.lower().endswith(".gz")
            else path.open("r", encoding="utf-8-sig")
        )
        with handle:
            for line_number, line in enumerate(handle, start=1):
                text = line.strip()
                if not text:
                    continue
                try:
                    item = json.loads(text)
                except (json.JSONDecodeError, ValueError) as error:
                    raise JobError(f"Feature store {path.name} line {line_number} is not valid JSON: {error}") from error
                if not isinstance(item, dict):
                    raise JobError(f"Feature store {path.name} line {line_number} must be a JSON object.")
                records.append(item)
    except JobError:
        raise
    except (OSError, UnicodeDecodeError, EOFError) as error:
        raise JobError(f"Could not read feature store {path.name}: {error}") from error
    return records


def _load_feature_store(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Return (normalized flat rows, source column names)."""
    lower_name = path.name.lower()
    if lower_name.endswith(".jsonl") or lower_name.endswith(".jsonl.gz"):
        raw_records = _load_records_jsonl(path)
        if not raw_records:
            raise JobError("Feature-store schema validation failed: the file contains no rows.")
        keys: set[str] = set()
        for record in raw_records:
            keys.update(str(key) for key in record.keys())
            nested = record.get("features")
            if isinstance(nested, Mapping):
                keys.update(str(key) for key in nested.keys())
        keys.discard("features")
        return raw_records, sorted(keys)
    try:
        frame = pd.read_csv(path, compression="infer", low_memory=False)
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Could not read feature store {path.name} as CSV: {error}") from error
    if len(frame) == 0:
        raise JobError("Feature-store schema validation failed: the file contains no rows.")
    return frame.to_dict(orient="records"), [str(column) for column in frame.columns]


def _collect_feature_store(
    rows: list[dict[str, Any]], columns: list[str]
) -> tuple[list[dict[str, Any]], dict[str, int], list[str]]:
    warnings: list[str] = []
    sample_column = _find_key(columns, SAMPLE_COLUMNS)
    if sample_column is None:
        raise JobError(
            "Feature-store schema validation failed: no sample_sha256 column found "
            f"(found columns: {', '.join(columns[:20])})."
        )
    label_column = _find_key(columns, LABEL_COLUMNS)
    if label_column is None:
        raise JobError(
            "Feature-store schema validation failed: no family label column found. Expected one of "
            f"{', '.join(LABEL_COLUMNS)} (found columns: {', '.join(columns[:20])})."
        )
    missing_features = [name for name in TRACE_FEATURE_NAMES if name not in set(columns)]
    if missing_features:
        raise JobError(
            f"Feature-store schema validation failed for {TRACE_FEATURE_SCHEMA}: missing "
            f"{len(missing_features)} required feature column(s): {', '.join(missing_features[:12])}"
            + (" ..." if len(missing_features) > 12 else "")
        )

    skipped = {"invalid_sample_sha256": 0, "unlabeled": 0, "excluded_label": 0}
    clean: list[dict[str, Any]] = []
    for index, raw_record in enumerate(rows, start=1):
        if not isinstance(raw_record, Mapping):
            raise JobError(f"Feature-store row {index} is not an object.")
        outer, flat = _row_feature_values(raw_record)
        sha = _normalize_sha(flat.get(sample_column, outer.get(sample_column)))
        if sha is None:
            skipped["invalid_sample_sha256"] += 1
            continue
        raw_label = flat.get(label_column, outer.get(label_column))
        if _is_missing(raw_label) or (isinstance(raw_label, str) and not raw_label.strip()):
            skipped["unlabeled"] += 1
            continue
        label, _display = _label_text(raw_label)
        if label is None:
            skipped["excluded_label"] += 1
            continue
        feature_values: dict[str, float] = {}
        for name in TRACE_FEATURE_NAMES:
            raw_value = flat.get(name, outer.get(name))
            if _is_missing(raw_value) or isinstance(raw_value, bool):
                raise JobError(
                    f"Feature-store schema validation failed: row {index} (sample {sha[:12]}…) has an "
                    f"empty/non-numeric value for feature '{name}'. The trainer refuses to impute silently."
                )
            try:
                number = float(raw_value)
            except (TypeError, ValueError) as error:
                raise JobError(
                    f"Feature-store schema validation failed: row {index} (sample {sha[:12]}…) feature "
                    f"'{name}' is not numeric."
                ) from error
            if not np.isfinite(number):
                raise JobError(
                    f"Feature-store schema validation failed: row {index} feature '{name}' is NaN/Infinity."
                )
            feature_values[name] = number
        clean.append({"sample_sha256": sha, "label": label, "features": feature_values})
    if not clean:
        raise JobError(
            "Feature-store schema validation failed: no labeled rows remain after excluding unlabeled or "
            f"(n/a) entries ({skipped})."
        )
    matched = {key: value for key, value in skipped.items() if value}
    if matched:
        warnings.append(
            f"Skipped {sum(matched.values())} feature-store row(s) before deduplication: "
            + ", ".join(f"{key}={value}" for key, value in matched.items())
            + "."
        )
    return clean, skipped, warnings


# ---------------------------------------------------------------------------
# Raw-report input
# ---------------------------------------------------------------------------
def _load_external_label_map(path: Path, label_source_mode: str) -> dict[str, str]:
    labels: dict[str, str] = {}
    lower_name = path.name.lower()
    try:
        if lower_name.endswith(".jsonl") or lower_name.endswith(".jsonl.gz"):
            for record in _load_records_jsonl(path):
                sha = _normalize_sha(
                    record.get("sample_sha256", record.get("sample_sha", record.get("sha256")))
                )
                if sha is None:
                    continue
                raw_label = record.get("label", record.get("family", record.get("class")))
                canonical, _display = _label_text(raw_label)
                if canonical:
                    labels[sha] = canonical
            return labels
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except JobError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise JobError(f"Could not read labels file {path.name}: {error}") from error
    if not isinstance(payload, dict):
        raise JobError(f"Labels file {path.name} must be a JSON object keyed by sample SHA-256 or JSONL.")
    for raw_key, value in payload.items():
        if not isinstance(raw_key, str) or not _HEX64.match(raw_key.strip()):
            continue
        sha = raw_key.strip().lower()
        canonical: str | None = None
        if isinstance(value, Mapping):
            for field in ("label", "family", "family_label", "class"):
                if field in value:
                    canonical, _ = _label_text(value.get(field))
                    break
            else:
                av = canonical_family(value.get("avclass"))
                cape = canonical_family(value.get("cape"))
                if label_source_mode == "cape":
                    canonical = cape or av
                else:
                    canonical = av or cape
        elif isinstance(value, str):
            canonical, _ = _label_text(value)
        if canonical:
            labels[sha] = canonical
    return labels


def _collect_raw_reports(
    ctx: JobContext,
    source: Path,
    payload: Mapping[str, Any],
    label_source: str,
) -> tuple[list[dict[str, Any]], dict[str, int], list[str], dict[str, Any]]:
    warnings: list[str] = []
    skipped = {
        "unlabeled": 0,
        "excluded_label": 0,
        "failed_parse": 0,
        "skipped_oversized": 0,
    }
    if source.is_file():
        if source.suffix.lower() != ".json":
            raise JobError(
                f"Unsupported raw trace dataset '{source.name}'. Provide a CAPE JSON report or an extracted "
                "folder of JSON reports (extract .7z archives first)."
            )
        files = [source]
        max_files: int | None = None
    else:
        files = iter_report_paths(source)
        if payload.get("max_files") not in (None, ""):
            try:
                max_files = max(1, int(payload.get("max_files")))
            except (TypeError, ValueError):
                max_files = None
        else:
            max_files = None
        if max_files is not None and len(files) > max_files:
            warnings.append(
                f"Raw dataset contains {len(files):,} JSON report(s); only the first {max_files:,} "
                "are processed because max_files was set."
            )
            files = files[:max_files]
        if not files:
            raise JobError(
                f"No JSON report files were found under {source}. Extract .7z archives first if needed."
            )
        if any(item.suffix.lower() == ".7z" for item in source.rglob("*.7z") if item.is_file()):
            warnings.append(
                "One or more .7z archives are present and were ignored; extract them first "
                "(WinMET Zenodo password: 'infected')."
            )

    consensus: dict[str, dict[str, str]] | None = None
    consensus_path: Path | None = None
    explicit_consensus = payload.get("consensus_labels_path")
    if explicit_consensus not in (None, ""):
        consensus_path = ctx.resolve_path(str(explicit_consensus))
        if consensus_path is None or not consensus_path.is_file():
            raise JobError(f"Consensus labels file not found: {explicit_consensus}")
    else:
        consensus_path = find_consensus_file(source if source.is_dir() else source.parent)
    if consensus_path is not None:
        try:
            consensus = load_consensus_labels(consensus_path)
        except TraceParseError as error:
            raise JobError(str(error)) from error
        ctx.emit.log(f"Consensus labels: {consensus_path} ({len(consensus):,} sample hashes)")

    external_labels: dict[str, str] = {}
    explicit_labels = payload.get("labels_path")
    if explicit_labels not in (None, ""):
        labels_path = ctx.resolve_path(str(explicit_labels))
        if labels_path is None or not labels_path.is_file():
            raise JobError(f"Labels file not found: {explicit_labels}")
        external_labels = _load_external_label_map(labels_path, label_source)
        ctx.emit.log(f"External label map: {labels_path} ({len(external_labels):,} sample hashes)")

    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    hasher = hashlib.sha256()
    report_count = len(files)
    for index, path in enumerate(files, start=1):
        relative = path.name if source.is_file() else str(path.relative_to(source))
        try:
            if path.stat().st_size > MAX_REPORT_BYTES:
                skipped["skipped_oversized"] += 1
                if len(errors) < 20:
                    errors.append(f"{relative}: exceeds 64 MiB parser bound")
                continue
            report, raw_sha = read_report_file(path)
            parsed = analyze_report(report, report_digest=raw_sha)
        except (TraceParseError, OSError) as error:
            skipped["failed_parse"] += 1
            if len(errors) < 20:
                errors.append(f"{relative}: {str(error)[:300]}")
            continue
        hasher.update(relative.replace("\\", "/").encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(raw_sha.encode("ascii"))
        hasher.update(b"\n")
        sample_hash = parsed["sample_sha256"]

        override = external_labels.get(sample_hash)
        if override:
            label, label_display, selected_source = override, None, "external_labels"
        else:
            try:
                choice = select_label(
                    report, sample_hash, consensus=consensus, label_source=label_source
                )
            except ValueError as error:
                raise JobError(str(error)) from error
            label = choice["label"]
            label_display = choice["label_display"]
            selected_source = choice["label_source"]
        del label_display, selected_source
        if label is None:
            # Distinguish explicit (n/a) labels from genuinely unlabeled rows.
            candidates = select_label(report, sample_hash, consensus=consensus, label_source="embedded")
            has_any_label_hint = bool(candidates.get("candidates", {}).get("embedded_avclass")) or bool(
                candidates.get("candidates", {}).get("embedded_cape")
            ) or bool(consensus and (consensus.get(sample_hash) or {}).get("avclass")) or bool(
                consensus and (consensus.get(sample_hash) or {}).get("cape")
            )
            # Also treat consensus rows whose only value is (n/a) as excluded.
            raw_cons = consensus.get(sample_hash) if consensus else None
            if consensus is not None and sample_hash in consensus and is_na_only(raw_cons):
                skipped["excluded_label"] += 1
            elif has_any_label_hint:
                skipped["excluded_label"] += 1
            else:
                skipped["unlabeled"] += 1
            continue
        rows.append({"sample_sha256": sample_hash, "label": label, "features": parsed["features"]})
        if index % 250 == 0 or index == report_count:
            ctx.emit.progress(
                0.15 + 0.35 * index / max(1, report_count),
                f"Parsed {index}/{report_count} report(s) · {len(rows)} labeled · {sum(skipped.values())} skipped",
            )
    if not rows:
        detail = errors[0] if errors else "no labeled reports found"
        raise JobError(
            "Raw trace dataset produced no labeled training rows "
            f"({detail}; skipped={skipped}). Check the consensus labels file or label_source."
        )
    if errors:
        warnings.append(
            f"{skipped['failed_parse']} report(s) failed to parse and {skipped['skipped_oversized']} "
            f"exceeded the size bound. First errors: {'; '.join(errors[:3])}"
        )
    if consensus_path is None and not external_labels:
        warnings.append(
            "No consensus label file or external label map was provided; labels come from embedded "
            "avclass/CAPE fields only and may be single-source."
        )
    if not source.is_file():
        dataset_hash = hasher.hexdigest()
        dataset_kind = "raw_reports_folder"
    else:
        dataset_hash = hasher.hexdigest()
        dataset_kind = "raw_report_single"
    meta = {
        "kind": dataset_kind,
        "consensus_labels_path": str(consensus_path) if consensus_path else None,
        "external_labels_used": bool(external_labels),
        "reports_scanned": report_count,
    }
    return rows, skipped, warnings, {"sha256": dataset_hash, "meta": meta}


def is_na_only(entry: Any) -> bool:
    if not isinstance(entry, Mapping):
        return False
    values = [str(entry.get("avclass") or "").strip().casefold(), str(entry.get("cape") or "").strip().casefold()]
    return all(value in {"", "(n/a)", "n/a"} for value in values)


# ---------------------------------------------------------------------------
# Dedupe and metrics
# ---------------------------------------------------------------------------
def _dedupe_rows(
    rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, int, list[str]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for row in rows:
        sha = row["sample_sha256"]
        if sha not in grouped:
            grouped[sha] = []
            order.append(sha)
        grouped[sha].append(row)
    warnings: list[str] = []
    deduped: list[dict[str, Any]] = []
    duplicate_rows = 0
    conflict_samples = 0
    for sha in order:
        group = grouped[sha]
        if len(group) == 1:
            deduped.append(group[0])
            continue
        duplicate_rows += len(group) - 1
        counts = Counter(item["label"] for item in group)
        if len(counts) > 1:
            conflict_samples += 1
        # Majority label, ties broken by first occurrence order.
        best_label = max(counts, key=lambda label: (counts[label], -next(
            index for index, item in enumerate(group) if item["label"] == label
        )))
        chosen = next(item for item in group if item["label"] == best_label)
        deduped.append({"sample_sha256": sha, "label": best_label, "features": chosen["features"]})
    if duplicate_rows:
        warnings.append(
            f"Deduplicated {duplicate_rows} duplicate report row(s) into {len(deduped)} unique "
            "sample_sha256 training rows."
        )
    if conflict_samples:
        warnings.append(
            f"{conflict_samples} sample(s) had conflicting family labels across duplicate reports; "
            "the majority label was kept."
        )
    return deduped, duplicate_rows, conflict_samples, warnings


def _build_folds(
    X: pd.DataFrame, y: pd.Series, seed: int
) -> tuple[list[tuple[np.ndarray, np.ndarray]], str, list[str]]:
    from sklearn.model_selection import StratifiedKFold

    warnings: list[str] = []
    class_counts = y.value_counts()
    min_class_count = int(class_counts.min()) if len(class_counts) else 0
    n_classes = int(y.nunique())
    if min_class_count < 2 or len(y) < 4:
        warnings.append(
            "Dataset has fewer than 2 deduplicated examples for at least one family; out-of-fold "
            "validation is unavailable and the candidate is unvalidated."
        )
        return [], "none", warnings
    n_splits = int(min(5, min_class_count))
    try:
        splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        folds = [
            (np.asarray(train_idx), np.asarray(test_idx))
            for train_idx, test_idx in splitter.split(X, y)
        ]
    except (ValueError, TypeError) as error:
        warnings.append(
            f"Stratified folds could not be constructed ({error}); out-of-fold validation is unavailable."
        )
        return [], "none", warnings
    for train_idx, test_idx in folds:
        if len(test_idx) == 0 or len(np.unique(y.iloc[train_idx])) < n_classes:
            warnings.append(
                "Stratified folds could not retain every family in each training split; out-of-fold "
                "validation is unavailable."
            )
            return [], "none", warnings
    return folds, "stratified_kfold_sample_dedup", warnings


def _oof_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    classes: list[str],
) -> dict[str, Any]:
    from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support

    class_count = len(classes)
    y_pred = y_prob.argmax(axis=1)
    labels = list(range(class_count))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    per_family: dict[str, dict[str, Any]] = {}
    for index, family in enumerate(classes):
        per_family[family] = {
            "precision": round(float(precision[index]), 6),
            "recall": round(float(recall[index]), 6),
            "f1": round(float(f1[index]), 6),
            "support": int(support[index]),
        }
    top_k = min(3, class_count)
    top_indices = np.argsort(-y_prob, axis=1)[:, :top_k]
    top_k_hits = sum(1 for row_index, true_index in enumerate(y_true) if true_index in top_indices[row_index])
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    off_diagonal: list[dict[str, Any]] = []
    off_total = 0
    for actual in range(class_count):
        for predicted in range(class_count):
            if actual == predicted:
                continue
            count = int(matrix[actual, predicted])
            if count <= 0:
                continue
            off_total += count
            off_diagonal.append({
                "actual": classes[actual],
                "predicted": classes[predicted],
                "count": count,
            })
    off_diagonal.sort(key=lambda item: (-item["count"], item["actual"], item["predicted"]))
    accuracy = float(np.mean(y_pred == y_true))
    return {
        "test_rows": int(len(y_true)),
        "class_count": class_count,
        "accuracy": round(accuracy, 6),
        "macro_f1": round(float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)), 6),
        "weighted_f1": round(float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)), 6),
        "top3_accuracy": round(float(top_k_hits / max(1, len(y_true))), 6),
        "per_family": per_family,
        "confusion_top_offdiag": off_diagonal[:25],
        "confusion_offdiag_total": int(off_total),
        "roc_auc": None,
        "pr_auc": None,
    }


def _looks_like_feature_store(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith((".jsonl", ".jsonl.gz", ".csv", ".csv.gz"))


def run_train_trace(ctx: JobContext) -> dict[str, Any]:
    payload = _payload(ctx)
    raw_dataset = payload.get("dataset_path")
    if not raw_dataset:
        raise JobError("No dataset_path was provided to the trace training job.")
    source = ctx.resolve_path(str(raw_dataset))
    if source is None or not source.exists():
        raise JobError(f"Trace training dataset not found: {raw_dataset}")
    if source.is_file() and (source.suffix.lower() == ".7z" or source.name.lower().endswith(".7z")):
        raise JobError(
            "7z archives cannot be trained on directly. Extract the WinMET/MALVADA archive first "
            "(Zenodo password: 'infected')."
        )
    if source.is_file() and not (
        _looks_like_feature_store(source) or source.suffix.lower() == ".json"
    ):
        raise JobError(
            f"Unsupported trace training dataset '{source.name}'. Provide .jsonl/.jsonl.gz/.csv/.csv.gz "
            "feature-store rows, a raw CAPE JSON report, or an extracted folder of reports."
        )
    label_source = _resolve_label_source(payload)
    seed = 42
    raw_params = payload.get("params")
    if isinstance(raw_params, Mapping):
        try:
            seed = int(raw_params.get("seed", 42))
        except (TypeError, ValueError):
            seed = 42
    params = _merge_params(raw_params, seed)

    ctx.emit.phase("validate", "Validating Behavior Trace training input", 0.03)
    ctx.emit.log(f"Dataset: {source}")
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []
    skipped: dict[str, int] = {}
    raw_rows = 0
    if source.is_file() and _looks_like_feature_store(source):
        dataset_kind = "feature_store"
        dataset_sha = sha256_file(source)
        ctx.emit.log(f"Feature-store SHA-256: {dataset_sha} ({source.stat().st_size:,} bytes)")
        ctx.emit.phase("load", "Loading prebuilt feature-store rows", 0.12)
        raw_records, columns = _load_feature_store(source)
        raw_rows = len(raw_records)
        rows, skipped, store_warnings = _collect_feature_store(raw_records, columns)
        warnings.extend(store_warnings)
        dataset_meta = {"kind": dataset_kind}
    else:
        dataset_kind = "raw_reports"
        ctx.emit.phase("load", "Streaming raw CAPE JSON reports and extracting trace-behavior-v1 features", 0.12)
        rows, skipped, raw_warnings, extra = _collect_raw_reports(ctx, source, payload, label_source)
        raw_rows = len(rows) + sum(int(value) for value in skipped.values())
        warnings.extend(raw_warnings)
        dataset_sha = str(extra["sha256"])
        dataset_meta = dict(extra["meta"])
        dataset_kind = str(dataset_meta.get("kind") or dataset_kind)
    ctx.emit.log(f"Dataset SHA-256: {dataset_sha}")
    ctx.emit.log(
        f"Raw rows: {raw_rows:,}; labeled before dedupe: {len(rows):,}; skipped: "
        + (", ".join(f"{key}={value}" for key, value in skipped.items() if value) or "none")
    )

    ctx.emit.phase("validate", "Deduplicating by sample_sha256 and checking family labels", 0.26)
    rows, duplicate_rows, conflict_samples, dedupe_warnings = _dedupe_rows(rows)
    warnings.extend(dedupe_warnings)
    if len(rows) < 2:
        raise JobError(
            f"Trace training requires at least two deduplicated labeled samples (found {len(rows)})."
        )
    classes = sorted({row["label"] for row in rows})
    if len(classes) < 2:
        raise JobError(
            "Trace dataset schema validation failed: at least two malware families are required "
            f"(found only {classes})."
        )
    class_to_index = {family: index for index, family in enumerate(classes)}
    # xgboost 3.x does not infer num_class for a two-family multi:softprob model.
    params["num_class"] = len(classes)
    class_counts_counter = Counter(row["label"] for row in rows)
    label_counts = {family: int(class_counts_counter[family]) for family in classes}
    min_class_count = min(label_counts.values())
    rare_classes = [family for family in classes if label_counts[family] < RARE_CLASS_THRESHOLD]
    if rare_classes:
        warnings.append(
            f"{len(rare_classes)} famil{'y has' if len(rare_classes) == 1 else 'ies have'} fewer than "
            f"{RARE_CLASS_THRESHOLD} deduplicated samples (minimum {min_class_count}: "
            f"{', '.join(rare_classes[:8])}{' ...' if len(rare_classes) > 8 else ''}); per-family metrics are unstable."
        )
    ratio = max(label_counts.values()) / max(1, min_class_count)
    if ratio >= 20:
        warnings.append(
            f"Family class imbalance is {ratio:.1f}:1 (largest {max(label_counts.values())} vs "
            f"smallest {min_class_count}); inspect per-family recall, not accuracy alone."
        )
    ctx.emit.log(
        f"{len(rows):,} deduplicated samples · {len(classes):,} families · min_class_count={min_class_count}"
    )
    ctx.emit.log(
        "Top families by count: "
        + ", ".join(f"{name}={count}" for name, count in sorted(label_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:10])
    )
    for warning in warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    X = pd.DataFrame(
        [[row["features"][name] for name in TRACE_FEATURE_NAMES] for row in rows],
        columns=list(TRACE_FEATURE_NAMES),
        dtype="float64",
    )
    y = pd.Series([class_to_index[row["label"]] for row in rows], dtype="int64")
    if not np.isfinite(X.to_numpy()).all():
        raise JobError("Trace training feature matrix contains NaN/Infinity values.")

    folds, strategy, fold_warnings = _build_folds(X, y, seed)
    warnings.extend(fold_warnings)
    for warning in fold_warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    oof_probabilities = np.zeros((len(y), len(classes)), dtype=float)
    metrics: dict[str, Any] | None = None
    if folds:
        ctx.emit.phase("validate_split", f"Out-of-fold validation · {strategy} ({len(folds)} folds)", 0.32)
        for index, (train_idx, test_idx) in enumerate(folds, start=1):
            ctx.emit.log(
                f"Fold {index}/{len(folds)}: training on {len(train_idx):,} samples, scoring {len(test_idx):,} held-out samples"
            )
            fold_model = xgb.XGBClassifier(**params)
            try:
                fold_model.fit(X.iloc[train_idx], y.iloc[train_idx])
                fold_probabilities = fold_model.predict_proba(X.iloc[test_idx])
            except Exception as error:  # noqa: BLE001
                raise JobError(f"Trace fold {index} training failed: {error}") from error
            if fold_probabilities.shape[1] != len(classes):
                raise JobError(
                    f"Trace fold {index} returned {fold_probabilities.shape[1]} classes, expected {len(classes)}."
                )
            oof_probabilities[test_idx] = fold_probabilities
            ctx.emit.progress(0.32 + 0.46 * index / len(folds), f"Out-of-fold fold {index}/{len(folds)} complete")
        metrics = _oof_metrics(y.to_numpy(), oof_probabilities, classes)
        ctx.emit.log(
            f"Out-of-fold metrics ({strategy}): accuracy={metrics['accuracy']:.4f}, "
            f"macro_f1={metrics['macro_f1']:.4f}, top3={metrics['top3_accuracy']:.4f}, "
            f"families={metrics['class_count']}"
        )
        validation_status = "validated_oof"
    else:
        validation_status = "unvalidated"
        ctx.emit.log("Skipping out-of-fold validation; candidate is unvalidated.", "warn")

    if validation_status != "validated_oof":
        warnings.append(
            "Out-of-fold validation was not possible for every family; the candidate is registered as "
            "unvalidated and must be reviewed before any promotion."
        )
    warnings.append(
        "Out-of-fold metrics come from the deduplicated training dataset only; there is no independent "
        "campaign holdout. Candidate output never modifies or promotes an active model. This is a "
        "malware-family classifier only — it does not produce a benign/malicious verdict."
    )

    ctx.emit.phase("fit", "Training final multiclass candidate on all deduplicated samples", 0.82)
    final_model = xgb.XGBClassifier(**params)
    try:
        final_model.fit(X, y)
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Trace candidate training failed: {error}") from error
    booster = final_model.get_booster()
    booster.set_attr(
        trace_class_names=json.dumps(classes, ensure_ascii=True),
        trace_feature_schema=TRACE_FEATURE_SCHEMA,
        trace_family_only="true",
    )
    ctx.emit.progress(0.94, "Final trace candidate fitted")

    created_at = utc_now()
    compact = compact_utc()
    candidate_id = f"cand-trace-{compact}-{uuid.uuid4().hex[:8]}"
    candidates_dir = ctx.workspace / "candidates"
    candidates_dir.mkdir(parents=True, exist_ok=True)
    final_dir = candidates_dir / candidate_id
    staging_dir = candidates_dir / f".staging-{candidate_id}"
    if final_dir.exists():
        raise JobError(f"Candidate directory already exists: {final_dir}")
    model_filename = "xgboost_trace_candidate.json"
    ctx.emit.phase("write", "Writing trace candidate artifacts to a fresh versioned folder", 0.96)
    try:
        staging_dir.mkdir(parents=True, exist_ok=False)
        staging_model = staging_dir / model_filename
        final_model.save_model(str(staging_model))
        model_sha = sha256_file(staging_model)
        split_record = {
            "strategy": strategy,
            "folds": len(folds) if folds else 0,
            "fit_scope": "all_rows_refit" if folds else "all_rows_only",
            "case_aware": bool(folds),
            "sample_grouped": True,
            "deduplicated_by": "sample_sha256",
            "groups": int(len(rows)),
            "raw_rows": int(raw_rows),
            "duplicate_rows_dropped": int(duplicate_rows),
            "conflicting_label_samples": int(conflict_samples),
            "min_class_count": int(min_class_count),
            "notes": (
                "Rows are deduplicated/grouped by sample_sha256 so one sample never appears in both train "
                "and test; the saved model is refit on all deduplicated samples."
                if folds
                else "Insufficient per-family samples for out-of-fold validation; the model was fitted on all deduplicated samples."
            ),
        }
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "engine": "trace",
            "provenance_source": "training_studio",
            "generated_at_utc": created_at,
            "code_commit": ctx.job.get("code_commit"),
            "model": {
                "path": str(final_dir / model_filename),
                "sha256": model_sha,
                "trained_at_utc": created_at,
            },
            "dataset": {
                "name": source.name,
                "path": str(source),
                "sha256": dataset_sha,
                "kind": dataset_kind,
                "rows": int(len(rows)),
                "raw_rows": int(raw_rows),
                "duplicate_rows_dropped": int(duplicate_rows),
                "label_counts": label_counts,
                "class_count": len(classes),
                "min_class_count": int(min_class_count),
                "skipped": {key: int(value) for key, value in skipped.items()},
                **dataset_meta,
            },
            "features": {
                "schema_version": TRACE_FEATURE_SCHEMA,
                "names": list(TRACE_FEATURE_NAMES),
                "mode": "trace-behaviour",
                "classes": list(classes),
                "class_count": len(classes),
            },
            "split": split_record,
            "params": params,
            "metrics": metrics,
            "seed": seed,
            "family_only": True,
            "notes": (
                "Candidate-only output from Training Studio. Family-only malware-family classifier; no "
                "benign/malicious verdict or decision thresholds are produced. No active model or registry "
                "entry was modified."
            ),
            "warnings": warnings,
        }
        manifest_path = staging_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            os.replace(staging_dir, final_dir)
        except OSError:
            shutil.copytree(staging_dir, final_dir)
            shutil.rmtree(staging_dir, ignore_errors=True)
    except JobError:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    except Exception as error:  # noqa: BLE001
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise JobError(f"Failed to write trace candidate artifacts: {error}") from error

    final_model_path = final_dir / model_filename
    final_manifest_path = final_dir / "manifest.json"
    if sha256_file(final_model_path) != model_sha:
        raise JobError("Trace candidate model hash verification failed after writing.")
    manifest["model"]["path"] = str(final_model_path)

    ctx.emit.log(f"Candidate written: {candidate_id}")
    ctx.emit.log(f"Model SHA-256: {model_sha}")
    ctx.emit.log("Active model registry was not modified.")
    ctx.emit.phase("complete", "Trace candidate ready for review", 1.0)

    return {
        "candidate_id": candidate_id,
        "engine": "trace",
        "name": f"trace-candidate-{compact}",
        "model_path": str(final_model_path),
        "manifest_path": str(final_manifest_path),
        "manifest": manifest,
        "metrics": metrics,
        "warnings": warnings,
        "dataset_path": str(source),
        "dataset_sha256": dataset_sha,
        "validation_status": validation_status,
        "rows": int(len(rows)),
        "raw_rows": int(raw_rows),
        "label_counts": label_counts,
        "classes": list(classes),
        "class_count": len(classes),
        "min_class_count": int(min_class_count),
        "skipped": {key: int(value) for key, value in skipped.items()},
        "duplicate_rows_dropped": int(duplicate_rows),
        "created_at": created_at,
        "params": params,
        "feature_schema": TRACE_FEATURE_SCHEMA,
        "split": split_record,
        "candidate_only": True,
        "family_only": True,
    }


__all__ = ["DEFAULT_PARAMS", "run_train_trace"]
