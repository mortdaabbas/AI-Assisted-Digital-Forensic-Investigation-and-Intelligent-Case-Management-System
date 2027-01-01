"""Trace Lab extraction and family-only scoring jobs.

``trace_extract`` works without any model and returns one analysis per report
(or a folder bundle) ready to be stored in ``ws_trace_analyses``.
``trace_test`` requires an active ``trace`` model and returns malware-family
probabilities plus per-family feature contributions.  It never produces a
benign/malicious verdict or risk score.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import pandas as pd
import xgboost as xgb

from context import JobContext, JobError, utc_now
from trace_features import TRACE_FEATURE_NAMES, TRACE_FEATURE_SCHEMA
from trace_parser import (
    MAX_REPORT_BYTES,
    TraceParseError,
    analyze_report,
    find_consensus_file,
    iter_report_paths,
    load_consensus_labels,
    read_report_file,
    select_label,
)

LABEL_SOURCE_MODES = ("auto", "avclass", "cape", "embedded")
DEFAULT_FOLDER_MAX_FILES = 500
MAX_FOLDER_MAX_FILES = 5000


def _payload(ctx: JobContext) -> Mapping[str, Any]:
    raw = ctx.job.get("payload")
    return raw if isinstance(raw, Mapping) else {}


def _resolve_existing(ctx: JobContext, raw: Any, label: str) -> Path:
    if raw is None or str(raw).strip() == "":
        raise JobError(f"No {label} was provided.")
    resolved = ctx.resolve_path(str(raw))
    if resolved is None or not resolved.exists():
        raise JobError(f"{label} not found: {raw}")
    return resolved


def _resolve_label_source(payload: Mapping[str, Any]) -> str:
    mode = str(payload.get("label_source") or "auto").strip().lower()
    if mode not in LABEL_SOURCE_MODES:
        raise JobError(
            f"Unsupported label_source {mode!r}; expected one of {', '.join(LABEL_SOURCE_MODES)}."
        )
    return mode


def _load_consensus_for_path(
    ctx: JobContext, payload: Mapping[str, Any], path: Path
) -> tuple[dict[str, dict[str, str]] | None, Path | None]:
    explicit = payload.get("consensus_labels_path")
    target: Path | None = None
    if explicit not in (None, ""):
        target = _resolve_existing(ctx, explicit, "Consensus labels file")
        if not target.is_file():
            raise JobError(f"Consensus labels path is not a file: {target}")
    else:
        target = find_consensus_file(path if path.is_dir() else path.parent)
    if target is None:
        return None, None
    try:
        return load_consensus_labels(target), target
    except TraceParseError as error:
        raise JobError(str(error)) from error


def _analysis_result(
    ctx: JobContext,
    path: Path,
    report: Mapping[str, Any],
    report_digest: str,
    consensus: Mapping[str, Any] | None,
    label_source: str,
) -> dict[str, Any]:
    try:
        parsed = analyze_report(report, report_digest=report_digest)
        label = select_label(
            report,
            parsed["sample_sha256"],
            consensus=consensus,
            label_source=label_source,
        )
    except (TraceParseError, ValueError) as error:
        raise JobError(str(error)) from error
    try:
        file_size = path.stat().st_size
    except OSError:
        file_size = None
    return {
        "kind": "trace_analysis",
        "generated_at": utc_now(),
        "sample_sha256": parsed["sample_sha256"],
        "sample_sha_derived": parsed["sample_sha_derived"],
        "report_sha256": parsed["report_sha256"],
        "file_name": path.name,
        "file_size": file_size,
        "label": label["label"],
        "label_display": label["label_display"],
        "label_source": label["label_source"],
        "labels": {
            "selected": label["label"],
            "selected_display": label["label_display"],
            "source": label["label_source"],
            "source_mode": label["label_source_mode"],
            "candidates": label["candidates"],
        },
        "feature_schema": TRACE_FEATURE_SCHEMA,
        "features": parsed["features"],
        "summary": parsed["summary"],
        "view": parsed["view"],
        "warnings": list(parsed["warnings"]),
        "family_only": True,
    }


def _failed_folder_result(
    ctx: JobContext,
    root: Path,
    total_found: int,
    selected: int,
    omitted: int,
    failed: int,
    skipped_oversized: int,
    label_source: str,
    consensus_path: Path | None,
    analyses: list[dict[str, Any]],
    errors: list[dict[str, Any]],
    warnings: list[str],
) -> dict[str, Any]:
    label_counts = Counter(
        item["label"] for item in analyses if isinstance(item.get("label"), str) and item.get("label")
    )
    return {
        "mode": "folder",
        "kind": "trace_analysis_batch",
        "generated_at": utc_now(),
        "input_path": str(root),
        "total_files": total_found,
        "selected_files": selected,
        "processed": len(analyses),
        "failed": failed,
        "skipped_oversized": skipped_oversized,
        "omitted": omitted,
        "unlabeled": sum(1 for item in analyses if not item.get("label")),
        "label_counts": dict(sorted(label_counts.items(), key=lambda pair: (-pair[1], pair[0]))),
        "consensus_labels_used": consensus_path is not None,
        "label_source_mode": label_source,
        "analyses": analyses,
        "errors": errors,
        "warnings": warnings,
    }


def run_trace_extract(ctx: JobContext) -> dict[str, Any]:
    payload = _payload(ctx)
    raw_path = payload.get("path") or payload.get("input_path") or payload.get("report_path")
    source = _resolve_existing(ctx, raw_path, "Trace input path")
    label_source = _resolve_label_source(payload)

    if source.suffix.lower() == ".7z" or source.name.lower().endswith(".7z"):
        raise JobError(
            "7z archives cannot be read directly. Extract the WinMET/MALVADA archive first "
            "(the Zenodo volumes use password 'infected') and point Trace Lab at the extracted folder."
        )

    ctx.emit.phase("load", "Loading trace input and label reference", 0.05)
    consensus, consensus_path = _load_consensus_for_path(ctx, payload, source)
    if consensus_path is not None:
        ctx.emit.log(f"Consensus labels: {consensus_path} ({len(consensus or {}):,} sample hashes)")

    if source.is_file():
        if source.suffix.lower() != ".json":
            raise JobError(
                f"Trace Lab reads raw CAPE JSON reports, not '{source.suffix or source.name}'. "
                "Extract a .7z archive first or pass a JSON report."
            )
        ctx.emit.phase("parse", "Parsing CAPE report with bounded JSON loader", 0.2)
        try:
            report, raw_sha = read_report_file(source)
        except TraceParseError as error:
            raise JobError(str(error)) from error
        ctx.emit.phase("features", "Extracting trace-behavior-v1 features and pruned view", 0.55)
        result = _analysis_result(ctx, source, report, raw_sha, consensus, label_source)
        result["mode"] = "single"
        result["input_path"] = str(source)
        ctx.emit.log(
            f"Parsed {source.name}: {result['summary']['calls']['total']:,} calls, "
            f"{result['summary']['processes']['count']} processes, label={result['label'] or 'unlabeled'}"
        )
        if result["warnings"]:
            for warning in result["warnings"]:
                ctx.emit.log(f"Warning: {warning}", "warn")
        ctx.emit.phase("complete", "Trace analysis ready", 1.0)
        return result

    if not source.is_dir():
        raise JobError(f"Trace input is neither a JSON report nor a folder: {source}")

    try:
        max_files = int(payload.get("max_files") or DEFAULT_FOLDER_MAX_FILES)
    except (TypeError, ValueError):
        max_files = DEFAULT_FOLDER_MAX_FILES
    max_files = max(1, min(MAX_FOLDER_MAX_FILES, max_files))

    paths = iter_report_paths(source)
    total_found = len(paths)
    selected = paths[:max_files]
    omitted = max(0, total_found - len(selected))
    ctx.emit.log(
        f"Folder scan: {total_found:,} JSON report(s) found; processing {len(selected):,}"
        + (f" ({omitted:,} omitted by max_files={max_files})" if omitted else "")
    )
    archive_files = [
        item for item in source.rglob("*.7z") if item.is_file()
    ]
    warnings: list[str] = []
    if archive_files:
        warnings.append(
            f"{len(archive_files)} .7z archive(s) are present in this folder and were ignored; "
            "extract them first (Zenodo password: infected)."
        )
        ctx.emit.log(f"Warning: {warnings[-1]}", "warn")
    if not selected:
        raise JobError(
            f"No JSON report files were found under {source}. Extract .7z archives first if needed."
        )

    analyses: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    failed = 0
    skipped_oversized = 0
    for index, path in enumerate(selected, start=1):
        relative = str(path.relative_to(source))
        try:
            if path.stat().st_size > MAX_REPORT_BYTES:
                skipped_oversized += 1
                if len(errors) < 50:
                    errors.append({"file": relative, "error": "file exceeds 64 MiB parser bound"})
                continue
            report, raw_sha = read_report_file(path)
            result = _analysis_result(ctx, path, report, raw_sha, consensus, label_source)
            result["relative_path"] = relative
            analyses.append(result)
        except (TraceParseError, OSError, JobError) as error:
            failed += 1
            if len(errors) < 50:
                errors.append({"file": relative, "error": str(error)[:400]})
        if index % 25 == 0 or index == len(selected):
            ctx.emit.progress(
                0.1 + 0.82 * index / len(selected),
                f"Processed {index}/{len(selected)} report(s) · {len(analyses)} parsed · {failed + skipped_oversized} skipped",
            )

    if not analyses:
        first_error = errors[0]["error"] if errors else "no parseable reports"
        raise JobError(f"No usable WinMET/MALVADA reports were parsed from {source} ({first_error}).")

    if failed or skipped_oversized:
        warnings.append(
            f"{failed} report(s) failed to parse and {skipped_oversized} exceeded the size bound; "
            "only successfully parsed analyses are included."
        )
    if not consensus_path:
        warnings.append(
            "No reports_consensus_label.json was found in the folder or its parent; labels use embedded "
            "avclass/CAPE fields only."
        )
    outcome = _failed_folder_result(
        ctx,
        source,
        total_found,
        len(selected),
        omitted,
        failed,
        skipped_oversized,
        label_source,
        consensus_path,
        analyses,
        errors,
        warnings,
    )
    ctx.emit.log(
        f"Folder complete: {len(analyses)} parsed, {failed} failed, {skipped_oversized} oversized, "
        f"{outcome['unlabeled']} unlabeled"
    )
    ctx.emit.phase("complete", "Trace folder analysis ready", 1.0)
    return outcome


# ---------------------------------------------------------------------------
# Family-only scoring
# ---------------------------------------------------------------------------
def _booster_attr(booster: xgb.Booster, key: str) -> str | None:
    """Read one booster attribute; xgboost asserts if a stored value is empty."""
    try:
        raw = booster.attr(key)
    except Exception:  # noqa: BLE001 - xgboost raises bare AssertionError on empty values
        return None
    return raw or None


def _json_attr(booster: xgb.Booster, key: str) -> Any:
    raw = _booster_attr(booster, key)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _model_manifest(ctx: JobContext, model: Mapping[str, Any], artifact_path: Path) -> dict[str, Any]:
    candidates: list[Path] = []
    raw_manifest = model.get("manifest_path")
    if raw_manifest:
        resolved = ctx.resolve_path(str(raw_manifest))
        if resolved is not None:
            candidates.append(resolved)
    candidates.append(artifact_path.parent / "manifest.json")
    for candidate in candidates:
        try:
            if candidate.is_file():
                payload = json.loads(candidate.read_text(encoding="utf-8-sig"))
                if isinstance(payload, dict):
                    return payload
        except (OSError, ValueError):
            continue
    return {}


def _resolve_classes_and_schema(
    ctx: JobContext,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    artifact_path: Path,
) -> tuple[list[str], str]:
    base = booster.get_booster()
    manifest = _model_manifest(ctx, model, artifact_path)
    manifest_features = manifest.get("features") if isinstance(manifest.get("features"), Mapping) else {}

    classes: Any = _json_attr(base, "trace_class_names")
    if not isinstance(classes, list) or not classes:
        classes = manifest_features.get("classes")
    if not isinstance(classes, list) or not classes:
        raise JobError(
            f"Active trace model #{model.get('id')} has no recorded family class names "
            "(expected trace_class_names booster attribute or manifest features.classes)."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for item in classes:
        if not isinstance(item, str) or not item.strip():
            raise JobError(f"Active trace model #{model.get('id')} has an invalid class entry.")
        key = item.strip().casefold()
        if key in seen:
            raise JobError(f"Active trace model #{model.get('id')} has duplicate class name {key!r}.")
        seen.add(key)
        normalized.append(key)

    schema = (
        _booster_attr(base, "trace_feature_schema")
        or manifest_features.get("schema_version")
        or model.get("feature_schema_version")
        or ""
    )
    schema = str(schema).strip()
    if schema != TRACE_FEATURE_SCHEMA:
        raise JobError(
            f"Active trace model #{model.get('id')} expects feature schema {schema or 'unknown'!r}; "
            f"Trace Lab scoring supports {TRACE_FEATURE_SCHEMA!r} only."
        )
    return normalized, schema


def _probabilities_frame(
    booster: xgb.XGBClassifier,
    features: list[str],
    values: Mapping[str, Any],
) -> pd.DataFrame:
    if list(features) != list(TRACE_FEATURE_NAMES):
        missing_expected = [name for name in TRACE_FEATURE_NAMES if name not in features]
        unexpected = [name for name in features if name not in TRACE_FEATURE_NAMES]
        raise JobError(
            "Active trace model feature list does not match trace-behavior-v1 "
            f"({len(TRACE_FEATURE_NAMES)} features). Missing: {', '.join(missing_expected[:5]) or 'none'}; "
            f"unexpected: {', '.join(unexpected[:5]) or 'none'}."
        )
    row: dict[str, float] = {}
    missing: list[str] = []
    invalid: list[str] = []
    for name in features:
        raw = values.get(name)
        if raw is None:
            missing.append(name)
            continue
        if isinstance(raw, bool):
            row[name] = 1.0 if raw else 0.0
            continue
        try:
            number = float(raw)
        except (TypeError, ValueError):
            invalid.append(name)
            continue
        if not math.isfinite(number):
            invalid.append(name)
            continue
        row[name] = number
    if missing:
        raise JobError(
            "Trace scoring requires the full trace-behavior-v1 feature vector; missing: "
            + ", ".join(missing[:10])
            + (" ..." if len(missing) > 10 else "")
        )
    if invalid:
        raise JobError(
            "Trace scoring received non-numeric or non-finite feature values: "
            + ", ".join(invalid[:10])
            + (" ..." if len(invalid) > 10 else "")
        )
    return pd.DataFrame([[row[name] for name in features]], columns=features, dtype="float64")


def _no_model_error() -> JobError:
    return JobError(
        "No active Behavior Trace model is registered for this workspace. Trace Lab can still extract "
        "features without a model; register and activate a trace model before family scoring."
    )


def run_trace_test(ctx: JobContext) -> dict[str, Any]:
    payload = _payload(ctx)
    nested = payload.get("analysis")
    source: Mapping[str, Any] = nested if isinstance(nested, Mapping) else payload
    features_value = source.get("features")
    sample_hash = source.get("sample_sha256") or payload.get("sample_sha256")
    report_hash = source.get("report_sha256") or payload.get("report_sha256")
    file_name = source.get("file_name") or payload.get("file_name")
    file_size = source.get("file_size") if source.get("file_size") is not None else payload.get("file_size")

    if not isinstance(features_value, Mapping):
        raw_path = payload.get("path") or payload.get("report_path") or payload.get("input_path")
        if raw_path:
            path = _resolve_existing(ctx, raw_path, "Trace report path")
            if not path.is_file() or path.suffix.lower() != ".json":
                raise JobError("Trace scoring fallback path must point to one CAPE JSON report.")
            try:
                report, raw_sha = read_report_file(path)
                parsed = analyze_report(report, report_digest=raw_sha)
            except (TraceParseError, ValueError) as error:
                raise JobError(str(error)) from error
            features_value = parsed["features"]
            sample_hash = parsed["sample_sha256"]
            report_hash = raw_sha
            file_name = path.name
            try:
                file_size = path.stat().st_size
            except OSError:
                file_size = None
        else:
            raise JobError(
                "trace_test requires a features object from a Trace Lab analysis (or a path to a CAPE JSON report)."
            )

    ctx.emit.phase("load", "Loading active Behavior Trace model", 0.1)
    connection = ctx.connect()
    try:
        models = ctx.active_models(connection, "trace")
    finally:
        connection.close()
    if not models:
        raise _no_model_error()
    warnings: list[str] = []
    model = models[-1]
    if len(models) > 1:
        warnings.append(
            f"Multiple active Behavior Trace registry entries found; using model #{model.get('id')}."
        )

    booster, model_features, artifact_path = ctx.load_model(model)
    if not model_features:
        raise JobError(f"Active Behavior Trace model #{model.get('id')} has no recorded feature names.")
    classes, feature_schema = _resolve_classes_and_schema(ctx, model, booster, artifact_path)
    ctx.emit.log(
        f"Active trace model #{model.get('id')} ({model.get('version') or 'unversioned'}): "
        f"{len(classes)} families · {len(model_features)} features"
    )

    ctx.emit.phase("score", "Scoring family probabilities and feature contributions", 0.45)
    frame = _probabilities_frame(booster, list(model_features), features_value)
    try:
        probabilities = np.asarray(booster.predict_proba(frame), dtype=float)
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Behavior Trace model inference failed: {error}") from error
    if probabilities.ndim == 1:
        probabilities = probabilities.reshape(1, -1)
    if probabilities.shape[0] != 1 or probabilities.shape[1] != len(classes):
        raise JobError(
            f"Behavior Trace model returned {probabilities.shape[1]} probabilities for {len(classes)} "
            "recorded family classes; the artifact and class metadata disagree."
        )

    ctx.emit.phase("explain", "Computing per-family feature contributions", 0.72)
    base = booster.get_booster()
    try:
        dmatrix = xgb.DMatrix(frame, feature_names=list(model_features))
        contribs = np.asarray(
            base.predict(dmatrix, pred_contribs=True, strict_shape=True),
            dtype=float,
        )
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Behavior Trace contribution computation failed: {error}") from error
    class_count = len(classes)
    feature_count = len(model_features)
    expected_shape = (1, class_count, feature_count + 1)
    if contribs.shape != expected_shape:
        raise JobError(
            f"Behavior Trace contribution tensor has shape {contribs.shape}, expected {expected_shape}."
        )

    prob_row = probabilities[0]
    order = sorted(range(class_count), key=lambda idx: (-float(prob_row[idx]), idx))
    ranked = [
        {
            "rank": rank,
            "family": classes[idx],
            "probability": round(float(prob_row[idx]), 8),
        }
        for rank, idx in enumerate(order, start=1)
    ]
    top_families = ranked[: min(3, class_count)]
    predicted = top_families[0]

    try:
        top_n = int(payload.get("top_features") or 8)
    except (TypeError, ValueError):
        top_n = 8
    top_n = max(1, min(20, top_n))
    feature_values = [float(frame.iloc[0][name]) for name in model_features]
    contributions: dict[str, Any] = {}
    for item in top_families:
        class_idx = classes.index(item["family"])
        class_contrib = contribs[0, class_idx]
        feature_contrib = class_contrib[:feature_count]
        bias = float(class_contrib[feature_count])
        top_indices = sorted(
            range(feature_count),
            key=lambda idx: (-float(feature_contrib[idx]), model_features[idx]),
        )[:top_n]
        contributions[item["family"]] = {
            "bias": round(bias, 6),
            "features": [
                {
                    "feature": model_features[idx],
                    "value": round(feature_values[idx], 6),
                    "contribution": round(float(feature_contrib[idx]), 6),
                }
                for idx in top_indices
            ],
        }

    warnings.extend(ctx.validation_warnings(model, prefix="Active Behavior Trace model: "))
    meta = ctx.model_metadata(model)
    meta.update({
        "sha256": model.get("sha256"),
        "artifact_name": artifact_path.name,
        "class_count": class_count,
        "feature_schema": feature_schema,
    })

    ctx.emit.phase("complete", "Family classification ready", 1.0)
    ctx.emit.log(
        f"Top family: {predicted['family']} ({predicted['probability']:.4f}); "
        "family-only output — no benign/malicious verdict."
    )
    return {
        "engine": "trace",
        "mode": "trace_test",
        "family_only": True,
        "semantics": (
            "Malware-family classification only. Probabilities describe relative membership among the "
            "model's known families; they are not a benign/malicious verdict or risk score."
        ),
        "generated_at": utc_now(),
        "sample_sha256": sample_hash,
        "report_sha256": report_hash,
        "file_name": file_name,
        "file_size": file_size,
        "feature_schema": feature_schema,
        "model": meta,
        "predicted_family": predicted["family"],
        "top_probability": predicted["probability"],
        "top_families": top_families,
        "probabilities": ranked,
        "feature_contributions": contributions,
        "warnings": warnings,
    }


__all__ = [
    "LABEL_SOURCE_MODES",
    "run_trace_extract",
    "run_trace_test",
]
