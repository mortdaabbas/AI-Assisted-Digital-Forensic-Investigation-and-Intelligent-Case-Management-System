"""Test Bench scoring jobs: single capture, registered captures batch, dataset batch.

Every job loads the active (registry) model for the requested engine, applies
the recorded 80 / 65 / 55 thresholds and the corroboration policy, and reports
probabilities, flags, evidence and validation warnings. Nothing in this module
writes to the database or modifies the model registry.
"""
from __future__ import annotations

import math
import sqlite3
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
import xgboost as xgb

from context import (
    MEMORY_STATS_FILES,
    JobContext,
    JobError,
    finalize_eventlog_score,
    finalize_memory_score,
    find_memory_model,
    memory_payload_features,
    parse_json_field,
    score_cmdline,
    score_eventlog_payload,
    score_memory_features,
    select_eventlog_feature,
    utc_now,
    _to_float,
)
from features import (
    FAMILIES,
    MODEL_FEATURES,
    SIGNALS,
    THRESHOLD_RECORD,
    behaviour_evidence,
    cmdline_features,
    derive_model_features,
    normalize_label_series,
    normalize_eventlog_payload,
    tokenize,
    verdict_for,
)
from train import LABEL_CANDIDATES, _find_column

CMD_THRESHOLDS = {"malicious": 80.0, "suspicious": 55.0}


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
def _row_label(row: Mapping[str, Any], label_column: str | None) -> int | None:
    if label_column is None:
        return None
    raw = row.get(label_column)
    if raw is None:
        return None
    try:
        if pd.isna(raw):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(raw, str) and raw.strip() == "":
        return None
    try:
        return int(normalize_label_series([raw])[0])
    except ValueError:
        return None


def _model_meta(ctx: JobContext, model: Mapping[str, Any]) -> dict[str, Any]:
    return ctx.model_metadata(model)


def _capture_from_score(
    score: Mapping[str, Any],
    *,
    engine: str,
    capture: str,
    case_id: int | None = None,
    label: int | None = None,
    source: str | None = None,
    feature_id: int | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "capture": capture,
        "case_id": case_id,
        "engine": engine,
        "verdict": score["verdict"],
        "risk": score["risk"],
        "probability": score["probability"],
        "threat_level": score["threat_level"],
        "flags": score.get("flags", []),
        "evidence": score.get("evidence"),
        "reasons": score.get("reasons"),
        "warnings": list(score.get("warnings") or []),
        "label": label,
        "source": source,
        "feature_id": feature_id,
        "policy_adjustment": score.get("policy_adjustment"),
        "corroborated": score.get("corroborated"),
        "corroboration_reasons": score.get("corroboration_reasons") or [],
    }
    if extra:
        payload.update(extra)
    return payload


def summarize_captures(captures: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    verdict_counts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "BENIGN": 0}
    labelled = correct = 0
    tp = fp = fn = tn = 0
    suspicious_unresolved = 0
    for capture in captures:
        verdict = capture.get("verdict")
        if verdict in verdict_counts:
            verdict_counts[verdict] += 1
        label = capture.get("label")
        if label not in (0, 1):
            continue
        if not verdict:
            continue
        labelled += 1
        if label == 1:
            if verdict == "MALICIOUS":
                correct += 1
                tp += 1
            else:
                fn += 1
        else:
            if verdict == "MALICIOUS":
                fp += 1
            elif verdict == "BENIGN":
                correct += 1
                tn += 1
            else:
                # SUSPICIOUS is neither a benign call nor a malicious call; it is
                # counted as labelled but excluded from the binary matrix and accuracy.
                suspicious_unresolved += 1
    return {
        "captures": len(captures),
        "labelled": labelled,
        "correct": correct,
        "accuracy": round(correct / labelled, 6) if labelled else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}
        if labelled
        else None,
        "suspicious_unresolved": suspicious_unresolved,
        "verdict_counts": verdict_counts,
    }


def _normalize_engine(value: Any) -> str:
    engine = str(value or "").strip().lower()
    if engine not in {"eventlog", "memory", "cmdline"}:
        raise JobError(f"Unsupported engine: {value!r}. Expected eventlog, memory or cmdline.")
    return engine


# --------------------------------------------------------------------------
# Event-log scoring
# --------------------------------------------------------------------------
def _active_eventlog_model(
    ctx: JobContext, connection: sqlite3.Connection
) -> tuple[dict[str, Any], xgb.XGBClassifier, list[str], Path]:
    models = ctx.active_models(connection, "eventlog")
    if not models:
        raise JobError(
            "No active Event Log model is registered for this workspace. "
            "Test Bench refuses to score without an active model."
        )
    model = models[0]
    booster, features, path = ctx.load_model(model)
    if not features:
        raise JobError(
            f"Active Event Log model #{model.get('id')} has no recorded feature names."
        )
    if len(models) > 1:
        ctx.emit.log(
            f"Multiple active Event Log registry entries found; using model #{model.get('id')}.",
            "warn",
        )
    return model, booster, list(features), path


def _eventlog_model_warnings(ctx: JobContext, model: Mapping[str, Any]) -> list[str]:
    return ctx.validation_warnings(model)


def _score_case_eventlog(
    ctx: JobContext,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    model_features: list[str],
    case: Mapping[str, Any],
    feature_row: Mapping[str, Any],
) -> dict[str, Any]:
    payload = parse_json_field(feature_row.get("payload_json"), {}) or {}
    capture = str(case.get("name") or f"case #{case.get('id')}")
    result = score_eventlog_payload(booster, model_features, payload, capture)
    warnings = list(result.get("warnings") or [])
    if not payload.get("window_minutes"):
        warnings.append(
            "Stored Event Log payload has no window_minutes; rate features were normalized to a 1-minute window."
        )
    if not (isinstance(payload.get("signals"), Mapping) or any(s in payload for s in SIGNALS)):
        warnings.append(
            "Stored Event Log payload has no high-signal event counts; corroboration used zero counts."
        )
    result["warnings"] = warnings
    return _capture_from_score(
        result,
        engine="eventlog",
        capture=capture,
        case_id=int(case["id"]),
        label=case.get("label"),
        source=case.get("source"),
        feature_id=feature_row.get("id"),
    )


def _score_cases_eventlog(
    ctx: JobContext,
    connection: sqlite3.Connection,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    model_features: list[str],
    case_ids: Sequence[int],
) -> tuple[list[dict[str, Any]], list[str]]:
    captures: list[dict[str, Any]] = []
    warnings: list[str] = []
    total = max(1, len(case_ids))
    for index, case_id in enumerate(case_ids):
        case_row = connection.execute(
            "SELECT * FROM cases WHERE id = ?", (int(case_id),)
        ).fetchone()
        if case_row is None:
            captures.append({
                "capture": f"case #{case_id} (not found)",
                "case_id": int(case_id),
                "engine": "eventlog",
                "verdict": None,
                "risk": None,
                "probability": None,
                "warnings": [f"Case #{case_id} was not found in the workspace database."],
            })
            continue
        case = dict(case_row)
        feature_rows = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM features WHERE case_id = ? AND engine = 'eventlog'",
                (int(case_id),),
            ).fetchall()
        ]
        selected = select_eventlog_feature(feature_rows, model.get("feature_schema_version"))
        if selected is None:
            captures.append({
                "capture": str(case.get("name") or f"case #{case_id}"),
                "case_id": int(case_id),
                "engine": "eventlog",
                "verdict": None,
                "risk": None,
                "probability": None,
                "label": case.get("label"),
                "source": case.get("source"),
                "warnings": [
                    f"Case #{case_id} has no Event Log feature payload; it was not scored."
                ],
            })
            continue
        try:
            captures.append(
                _score_case_eventlog(ctx, model, booster, model_features, case, selected)
            )
        except JobError as error:
            captures.append({
                "capture": str(case.get("name") or f"case #{case_id}"),
                "case_id": int(case_id),
                "engine": "eventlog",
                "verdict": None,
                "risk": None,
                "probability": None,
                "label": case.get("label"),
                "source": case.get("source"),
                "warnings": [str(error)],
            })
            warnings.append(f"Case #{case_id}: {error}")
        if index % 5 == 0 or index == len(case_ids) - 1:
            ctx.emit.progress(0.2 + 0.7 * (index + 1) / total, f"Scored {index + 1}/{len(case_ids)} captures")
    return captures, warnings


def _eventlog_payload_from_row(
    row: Mapping[str, Any],
    colmap: Mapping[str, str],
    model_features: Sequence[str],
    *,
    direct: bool,
    has_signals: bool,
    has_baseline_families: bool,
    has_baseline_signals: bool,
) -> tuple[dict[str, Any], dict[str, float], list[str]]:
    """Build a scoring payload and explicit feature vector for one dataset row."""
    def number(name: str) -> float:
        column = colmap.get(name.lower())
        if column is None:
            return 0.0
        return _safe_number(row.get(column), name)

    payload: dict[str, Any] = {
        "capture": None,
        "source": "Test Bench dataset",
    }
    families = {family: number(family) for family in FAMILIES}
    total_events = number("total_events") if "total_events" in colmap else sum(families.values())
    window_minutes = number("window_minutes") if "window_minutes" in colmap else 1.0
    if window_minutes <= 0:
        window_minutes = 1.0
    payload.update({
        "total_events": total_events,
        "window_minutes": window_minutes,
        "family_totals": families,
    })
    if has_signals:
        payload["signals"] = {signal: number(signal) for signal in SIGNALS}
    if "baseline_total_events" in colmap:
        payload["baseline_total_events"] = number("baseline_total_events")
    if "baseline_minutes" in colmap:
        payload["baseline_minutes"] = number("baseline_minutes")
    if has_baseline_families:
        payload["baseline_family_totals"] = {
            family: number(f"baseline_{family}") for family in FAMILIES
        }
    if has_baseline_signals:
        payload["baseline_signals"] = {
            signal: number(f"baseline_{signal}") for signal in SIGNALS
        }

    warnings: list[str] = []
    if direct:
        direct_vector: dict[str, float] = {}
        for name in model_features:
            column = colmap.get(name.lower())
            if column is None:
                raise JobError(
                    f"Dataset is missing required derived Event Log feature column '{name}'."
                )
            direct_vector[name] = _safe_number(row.get(column), name)
        payload["features"] = direct_vector
        vector = {name: direct_vector[name] for name in model_features}
        if not has_signals:
            warnings.append(
                "Dataset carries derived Event Log features without high-signal event counts; "
                "corroboration uses zero counts and may downgrade MALICIOUS scores."
            )
        return payload, vector, warnings

    normalized = {
        "total_events": total_events,
        "window_minutes": window_minutes,
        "family_totals": families,
        "signals": payload.get("signals", {signal: 0.0 for signal in SIGNALS}),
        "baseline_total_events": payload.get("baseline_total_events", 0.0),
        "baseline_minutes": payload.get("baseline_minutes", window_minutes),
        "baseline_family_totals": payload.get(
            "baseline_family_totals", {family: 0.0 for family in FAMILIES}
        ),
        "baseline_signals": payload.get(
            "baseline_signals", {signal: 0.0 for signal in SIGNALS}
        ),
    }
    derived = derive_model_features(normalized)
    return payload, {name: float(derived[name]) for name in model_features}, warnings


def _safe_number(value: Any, column: str) -> float:
    if value is None:
        raise JobError(f"Dataset column '{column}' contains an empty value.")
    try:
        number = float(value)
    except (TypeError, ValueError) as error:
        raise JobError(
            f"Dataset column '{column}' contains a non-numeric value: {value!r}."
        ) from error
    if not math.isfinite(number):
        raise JobError(
            f"Dataset column '{column}' contains a non-finite value: {value!r}."
        )
    return number


def _score_dataset_eventlog(
    ctx: JobContext,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    model_features: list[str],
    frame: pd.DataFrame,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    columns = {str(column).lower(): str(column) for column in frame.columns}
    label_column = _find_column(frame, LABEL_CANDIDATES)
    if label_column is not None:
        label_column = columns.get(label_column.lower(), label_column)
    capture_col = _find_column(frame, ("capture", "case", "host", "filename", "file", "source"))
    source_col = columns.get("source")

    direct = all(name.lower() in columns for name in model_features)
    has_families = all(family.lower() in columns for family in FAMILIES)
    if not direct and not has_families:
        missing_families = [family for family in FAMILIES if family.lower() not in columns]
        raise JobError(
            "Dataset schema validation failed for Event Log batch scoring: expected either the "
            f"derived Event Log features ({', '.join(model_features[:4])}, …) or the 7 raw "
            f"family count columns. Missing family columns: {', '.join(missing_families)}."
        )
    has_signals = all(signal.lower() in columns for signal in SIGNALS)
    has_baseline_families = all(
        f"baseline_{family}".lower() in columns for family in FAMILIES
    )
    has_baseline_signals = all(
        f"baseline_{signal}".lower() in columns for signal in SIGNALS
    )

    result_warnings: list[str] = []
    if not has_signals:
        result_warnings.append(
            "Dataset has no high-signal event count columns (injection, log_clear, …); "
            "corroboration uses zero counts, so MALICIOUS scores may be downgraded by policy."
        )
    if "window_minutes" not in columns:
        result_warnings.append(
            "Dataset has no window_minutes column; per-minute rate features were normalized to a 1-minute window."
        )
    per_row_warnings: set[str] = set()
    payloads: list[dict[str, Any]] = []
    vectors: list[list[float]] = []
    total = len(frame)
    records = frame.to_dict(orient="records")
    for index, row in enumerate(records):
        try:
            payload, vector, warnings = _eventlog_payload_from_row(
                row,
                columns,
                model_features,
                direct=direct,
                has_signals=has_signals,
                has_baseline_families=has_baseline_families,
                has_baseline_signals=has_baseline_signals,
            )
        except JobError as error:
            raise JobError(f"Row {index + 1}: {error}") from error
        per_row_warnings.update(warnings)
        payloads.append(payload)
        vectors.append([vector[name] for name in model_features])
        if total and (index + 1) % 250 == 0:
            ctx.emit.progress(0.25 + 0.5 * (index + 1) / total, f"Derived features {index + 1}/{total}")
    for warning in sorted(per_row_warnings):
        if warning not in result_warnings:
            result_warnings.append(warning)

    ctx.emit.phase("score", f"Scoring {total:,} dataset rows with the active Event Log model", 0.76)
    matrix = np.asarray(vectors, dtype=float)
    frame_x = pd.DataFrame(matrix, columns=model_features)
    try:
        probabilities = booster.predict_proba(frame_x)[:, 1]
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Event Log batch inference failed: {error}") from error

    captures: list[dict[str, Any]] = []
    for index, (row, payload, probability) in enumerate(zip(records, payloads, probabilities)):
        capture_name = (
            str(row.get(capture_col)) if capture_col and row.get(capture_col) not in (None, "") else ""
        )
        if not capture_name or capture_name.lower() == "nan":
            capture_name = f"row {index + 1}"
        payload["capture"] = capture_name
        source = str(row.get(source_col)) if source_col and row.get(source_col) not in (None, "") else None
        normalized, norm_warnings, direct_vector = normalize_eventlog_payload(payload)
        derived = derive_model_features(normalized)
        use_direct = direct and direct_vector is not None and all(
            name in direct_vector for name in model_features
        )
        vector_source = direct_vector if use_direct else derived
        vector_dict = {name: float(vector_source[name]) for name in model_features}
        score = finalize_eventlog_score(
            float(probability),
            payload,
            model_features,
            source_vector=vector_dict,
            derived=derived,
            use_direct=use_direct,
            warnings=list(norm_warnings),
            capture=capture_name,
        )
        captures.append(
            _capture_from_score(
                score,
                engine="eventlog",
                capture=capture_name,
                label=_row_label(row, label_column),
                source=source,
                extra={"row": index + 1},
            )
        )
        if total and (index + 1) % 500 == 0:
            ctx.emit.progress(0.76 + 0.14 * (index + 1) / total, f"Finalized {index + 1}/{total} captures")
    return captures, result_warnings, {"dataset_rows": total}


# --------------------------------------------------------------------------
# Memory scoring
# --------------------------------------------------------------------------
def _active_memory_models(
    ctx: JobContext, connection: sqlite3.Connection
) -> list[dict[str, Any]]:
    models = ctx.active_models(connection, "memory")
    if not models:
        raise JobError(
            "No active Memory model is registered for this workspace. "
            "Test Bench refuses to score without an active model."
        )
    return models


def _score_case_memory(
    ctx: JobContext,
    models: list[dict[str, Any]],
    case: Mapping[str, Any],
    feature_row: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = parse_json_field(feature_row.get("payload_json"), {}) or {}
    features = memory_payload_features(payload)
    present = {
        name for name, value in features.items() if _to_float(value) is not None
    }
    found = find_memory_model(ctx, models, present)
    if found is None:
        missing_note = "none" if not present else ", ".join(sorted(present)[:6]) + " …"
        raise JobError(
            f"Case #{case.get('id')} has {len(present)} numeric memory feature(s) ({missing_note}) "
            "but no active Memory model matches the available feature set."
        )
    model, booster, required, model_path = found
    capture = str(case.get("name") or f"case #{case.get('id')}")
    score = score_memory_features(
        ctx, model, booster, required, model_path, features, capture
    )
    capture_result = _capture_from_score(
        score,
        engine="memory",
        capture=capture,
        case_id=int(case["id"]),
        label=case.get("label"),
        source=case.get("source"),
        feature_id=feature_row.get("id"),
        extra={"model_feature_count": len(required)},
    )
    return capture_result, model


def _score_cases_memory(
    ctx: JobContext,
    connection: sqlite3.Connection,
    models: list[dict[str, Any]],
    case_ids: Sequence[int],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    captures: list[dict[str, Any]] = []
    warnings: list[str] = []
    used_models: dict[int, dict[str, Any]] = {}
    total = max(1, len(case_ids))
    for index, case_id in enumerate(case_ids):
        case_row = connection.execute(
            "SELECT * FROM cases WHERE id = ?", (int(case_id),)
        ).fetchone()
        if case_row is None:
            captures.append({
                "capture": f"case #{case_id} (not found)",
                "case_id": int(case_id),
                "engine": "memory",
                "verdict": None,
                "risk": None,
                "probability": None,
                "warnings": [f"Case #{case_id} was not found in the workspace database."],
            })
            continue
        case = dict(case_row)
        feature_rows = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM features WHERE case_id = ? AND engine = 'memory'",
                (int(case_id),),
            ).fetchall()
        ]
        if not feature_rows:
            captures.append({
                "capture": str(case.get("name") or f"case #{case_id}"),
                "case_id": int(case_id),
                "engine": "memory",
                "verdict": None,
                "risk": None,
                "probability": None,
                "label": case.get("label"),
                "source": case.get("source"),
                "warnings": [f"Case #{case_id} has no Memory feature payload; it was not scored."],
            })
            continue
        # Prefer a feature payload matching the longest active model schema.
        scored: dict[str, Any] | None = None
        errors: list[str] = []
        for feature_row in sorted(
            feature_rows, key=lambda item: int(item.get("id") or 0), reverse=True
        ):
            try:
                scored, model = _score_case_memory(ctx, models, case, feature_row)
                used_models[int(model["id"])] = model
                break
            except JobError as error:
                errors.append(str(error))
        if scored is None:
            captures.append({
                "capture": str(case.get("name") or f"case #{case_id}"),
                "case_id": int(case_id),
                "engine": "memory",
                "verdict": None,
                "risk": None,
                "probability": None,
                "label": case.get("label"),
                "source": case.get("source"),
                "warnings": errors or ["No memory feature payload could be scored."],
            })
            warnings.extend(f"Case #{case_id}: {item}" for item in errors)
        else:
            captures.append(scored)
        if index % 5 == 0 or index == len(case_ids) - 1:
            ctx.emit.progress(0.2 + 0.7 * (index + 1) / total, f"Scored {index + 1}/{len(case_ids)} captures")
    return captures, warnings, list(used_models.values())


def _load_memory_stats(ctx: JobContext, model_path: Path) -> tuple[dict[str, dict[str, float]], str | None]:
    stats_path = ctx.memory_stats_path(model_path)
    if stats_path is None or not stats_path.is_file():
        return {}, None
    payload = parse_json_field(stats_path.read_text(encoding="utf-8-sig"), {}) or {}
    stats = payload.get("stats") if isinstance(payload, dict) else None
    if not isinstance(stats, dict):
        return {}, stats_path.name
    bounds: dict[str, dict[str, float]] = {}
    for name, item in stats.items():
        if not isinstance(item, dict):
            continue
        low = _to_float(item.get("p01"))
        high = _to_float(item.get("p99"))
        if low is not None and high is not None:
            bounds[str(name)] = {"p01": low, "p99": high}
    return bounds, stats_path.name


def _score_dataset_memory(
    ctx: JobContext,
    models: list[dict[str, Any]],
    frame: pd.DataFrame,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any], dict[str, Any]]:
    columns = {str(column).lower(): str(column) for column in frame.columns}
    label_column = _find_column(frame, LABEL_CANDIDATES)
    if label_column is not None:
        label_column = columns.get(label_column.lower(), label_column)
    capture_col = _find_column(frame, ("case_id", "case", "filename", "file", "source_file", "source"))
    source_col = _find_column(frame, ("source_file", "source", "file", "filename"))

    chosen: tuple[dict[str, Any], xgb.XGBClassifier, list[str], Path] | None = None
    for model in models:
        booster, required, path = ctx.load_model(model)
        if required and all(name.lower() in columns for name in required):
            chosen = (model, booster, required, path)
            break
    if chosen is None:
        expected = []
        for model in models:
            booster, required, _path = ctx.load_model(model)
            expected.append(f"#{model.get('id')}: {len(required)} features")
        raise JobError(
            "Dataset schema validation failed for Memory: no active Memory model schema is "
            f"present in the dataset columns. Active models expect: {'; '.join(expected)}."
        )
    model, booster, required, model_path = chosen
    stats_bounds, stats_name = _load_memory_stats(ctx, model_path)
    raw_columns = {name: columns[name.lower()] for name in required}
    numeric = frame[[raw_columns[name] for name in required]].apply(pd.to_numeric, errors="coerce")
    if numeric.isna().any().any():
        bad = [name for name in required if numeric[raw_columns[name]].isna().any()]
        raise JobError(
            "Dataset schema validation failed for Memory: feature columns contain empty/non-numeric "
            "values: " + ", ".join(bad[:12])
        )
    matrix = numeric.to_numpy(dtype=float)
    if not np.isfinite(matrix).all():
        raise JobError("Dataset schema validation failed for Memory: feature values contain NaN/Infinity.")
    clamped_mask = np.zeros(matrix.shape, dtype=bool)
    for column_index, name in enumerate(required):
        bounds = stats_bounds.get(name)
        if not bounds:
            continue
        low, high = bounds["p01"], bounds["p99"]
        column_values = matrix[:, column_index]
        out_of_range = (column_values < low) | (column_values > high)
        clamped_mask[:, column_index] = out_of_range
        matrix[:, column_index] = np.clip(column_values, low, high)
    ctx.emit.phase("score", f"Scoring {len(frame):,} dataset rows with active Memory model #{model.get('id')}", 0.76)
    frame_x = pd.DataFrame(matrix, columns=required)
    try:
        probabilities = booster.predict_proba(frame_x)[:, 1]
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Memory batch inference failed: {error}") from error

    result_warnings: list[str] = []
    if not stats_bounds:
        result_warnings.append(
            "No memory feature clamping statistics were found beside the active model; values were used as recorded."
        )
    captures: list[dict[str, Any]] = []
    records = frame.to_dict(orient="records")
    total = len(records)
    for index, (row, probability) in enumerate(zip(records, probabilities)):
        features = {
            name: float(matrix[index, column_index])
            for column_index, name in enumerate(required)
        }
        clamped = [
            required[column_index]
            for column_index in range(len(required))
            if clamped_mask[index, column_index]
        ]
        score = finalize_memory_score(
            float(probability),
            features,
            required,
            features,
            clamped,
            stats_name,
        )
        capture_name = ""
        if capture_col and row.get(capture_col) not in (None, ""):
            capture_name = str(row.get(capture_col))
        if not capture_name or capture_name.lower() == "nan":
            capture_name = f"row {index + 1}"
        source = None
        if source_col and row.get(source_col) not in (None, ""):
            source = str(row.get(source_col))
        captures.append(
            _capture_from_score(
                score,
                engine="memory",
                capture=capture_name,
                label=_row_label(row, label_column),
                source=source,
                extra={"row": index + 1, "feature_count": len(required)},
            )
        )
        if total and (index + 1) % 1000 == 0:
            ctx.emit.progress(0.76 + 0.14 * (index + 1) / total, f"Finalized {index + 1}/{total} captures")
    return captures, result_warnings, _model_meta(ctx, model), {"dataset_rows": total}


# --------------------------------------------------------------------------
# Command-line scoring
# --------------------------------------------------------------------------
def _active_cmdline_model(
    ctx: JobContext, connection: sqlite3.Connection
) -> tuple[dict[str, Any], xgb.XGBClassifier, list[str], Path]:
    models = ctx.active_models(connection, "cmdline")
    if not models:
        raise JobError(
            "No active Command Line model is registered for this workspace. "
            "Test Bench refuses to score without an active model."
        )
    model = models[0]
    booster, features, path = ctx.load_model(model)
    if not features:
        raise JobError(
            f"Active Command Line model #{model.get('id')} has no recorded feature names."
        )
    return model, booster, list(features), path


def _score_cases_cmdline(
    ctx: JobContext,
    connection: sqlite3.Connection,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    model_features: list[str],
    case_ids: Sequence[int],
) -> tuple[list[dict[str, Any]], list[str]]:
    captures: list[dict[str, Any]] = []
    warnings: list[str] = []
    total = max(1, len(case_ids))
    for index, case_id in enumerate(case_ids):
        case_row = connection.execute(
            "SELECT * FROM cases WHERE id = ?", (int(case_id),)
        ).fetchone()
        if case_row is None:
            captures.append({
                "capture": f"case #{case_id} (not found)",
                "case_id": int(case_id),
                "engine": "cmdline",
                "verdict": None,
                "risk": None,
                "probability": None,
                "warnings": [f"Case #{case_id} was not found in the workspace database."],
            })
            continue
        case = dict(case_row)
        feature_rows = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM features WHERE case_id = ? AND engine = 'cmdline'",
                (int(case_id),),
            ).fetchall()
        ]
        command = None
        feature_row: dict[str, Any] | None = None
        for item in feature_rows:
            payload = parse_json_field(item.get("payload_json"), {}) or {}
            for key in ("command", "cmdline", "command_line", "text"):
                if isinstance(payload.get(key), str) and payload[key].strip():
                    command = payload[key]
                    feature_row = item
                    break
            if command:
                break
        if not command:
            captures.append({
                "capture": str(case.get("name") or f"case #{case_id}"),
                "case_id": int(case_id),
                "engine": "cmdline",
                "verdict": None,
                "risk": None,
                "probability": None,
                "label": case.get("label"),
                "source": case.get("source"),
                "warnings": [
                    f"Case #{case_id} has no stored command-line text payload; it was not scored."
                ],
            })
            continue
        capture_name = str(case.get("name") or f"case #{case_id}")
        score = score_cmdline(booster, model_features, command, capture_name)
        captures.append(
            _capture_from_score(
                score,
                engine="cmdline",
                capture=capture_name,
                case_id=int(case_id),
                label=case.get("label"),
                source=case.get("source"),
                feature_id=feature_row.get("id") if feature_row else None,
                extra={"command": command},
            )
        )
        if index % 5 == 0 or index == len(case_ids) - 1:
            ctx.emit.progress(0.2 + 0.7 * (index + 1) / total, f"Scored {index + 1}/{len(case_ids)} captures")
    return captures, warnings


def _score_dataset_cmdline(
    ctx: JobContext,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    model_features: list[str],
    frame: pd.DataFrame,
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    columns = {str(column).lower(): str(column) for column in frame.columns}
    label_column = _find_column(frame, LABEL_CANDIDATES)
    if label_column is not None:
        label_column = columns.get(label_column.lower(), label_column)
    command_column = _find_column(frame, ("command", "cmdline", "command_line", "text"))
    if command_column is None:
        raise JobError(
            "Dataset schema validation failed for Command Line: no 'command' column found "
            f"(found: {', '.join(map(str, frame.columns[:20]))})."
        )
    source_col = columns.get("source")
    unsupported = [name for name in model_features if name not in cmdline_features("x")]
    if unsupported:
        raise JobError(
            "Active Command Line model expects unsupported features: " + ", ".join(unsupported)
        )
    ctx.emit.phase("derive", f"Deriving command-line features for {len(frame):,} rows", 0.4)
    records = frame.to_dict(orient="records")
    matrix = np.zeros((len(records), len(model_features)), dtype=float)
    derived: list[dict[str, float]] = []
    for index, row in enumerate(records):
        raw_command = row.get(command_column)
        command = "" if raw_command is None or (isinstance(raw_command, float) and math.isnan(raw_command)) else str(raw_command)
        values = cmdline_features(command)
        derived.append(values)
        matrix[index, :] = [values[name] for name in model_features]
        if len(records) and (index + 1) % 1000 == 0:
            ctx.emit.progress(0.4 + 0.3 * (index + 1) / len(records), f"Derived features {index + 1}/{len(records)}")

    ctx.emit.phase("score", f"Scoring {len(records):,} command lines with active model #{model.get('id')}", 0.74)
    frame_x = pd.DataFrame(matrix, columns=model_features)
    try:
        probabilities = booster.predict_proba(frame_x)[:, 1]
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Command-line batch inference failed: {error}") from error

    captures: list[dict[str, Any]] = []
    for index, (row, probability_value, metrics) in enumerate(zip(records, probabilities, derived)):
        raw_command = row.get(command_column)
        command = "" if raw_command is None or (isinstance(raw_command, float) and math.isnan(raw_command)) else str(raw_command)
        probability = float(probability_value)
        risk = round(probability * 100.0, 2)
        if probability >= 0.80:
            verdict, level = "MALICIOUS", "CRITICAL"
        elif probability >= 0.55:
            verdict, level = "SUSPICIOUS", "ELEVATED"
        else:
            verdict, level = "BENIGN", "LOW"
        matched = behaviour_evidence(tokenize(command))
        flags = [
            {
                "label": item,
                "reason": "command-line behaviour observed in argv tokens",
                "severity": "behaviour",
            }
            for item in matched
        ]
        score = {
            "verdict": verdict,
            "risk": risk,
            "probability": round(probability, 4),
            "threat_level": level,
            "flags": flags,
            "evidence": {
                "command": command,
                "matched_tokens": matched,
                "metrics": {name: round(metrics[name], 4) for name in model_features},
            },
            "reasons": {
                "score_source": "active_cmdline_model",
                "model_score": round(probability, 6),
                "risk_score": risk,
                "thresholds": CMD_THRESHOLDS,
                "note": "Command-line engine uses 80% malicious and 55% suspicious probability thresholds.",
            },
            "warnings": [],
            "policy_adjustment": None,
            "corroborated": False,
            "corroboration_reasons": [],
        }
        capture_name = command[:160] if command else f"row {index + 1} (empty command)"
        source = None
        if source_col and row.get(source_col) not in (None, ""):
            source = str(row.get(source_col))
        captures.append(
            _capture_from_score(
                score,
                engine="cmdline",
                capture=capture_name,
                label=_row_label(row, label_column),
                source=source,
                extra={"row": index + 1, "command": command},
            )
        )
        if len(records) and (index + 1) % 1000 == 0:
            ctx.emit.progress(0.74 + 0.16 * (index + 1) / len(records), f"Finalized {index + 1}/{len(records)} captures")
    return captures, [], {"dataset_rows": len(records)}


# --------------------------------------------------------------------------
# Job entrypoints
# --------------------------------------------------------------------------
def run_test_single(ctx: JobContext) -> dict[str, Any]:
    payload = ctx.job.get("payload") or {}
    engine = _normalize_engine(payload.get("engine"))
    try:
        case_id = int(payload.get("case_id"))
    except (TypeError, ValueError) as error:
        raise JobError("A numeric case_id is required for a single-capture test.") from error

    ctx.emit.phase("load", "Loading workspace, active model and stored features", 0.1)
    connection = ctx.connect()
    extra_warnings: list[str] = []
    extra_info: dict[str, Any] = {"mode": "single"}
    try:
        case_row = connection.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if case_row is None:
            raise JobError(f"Case #{case_id} was not found in the workspace database.")
        case = dict(case_row)

        if engine == "eventlog":
            model, booster, model_features, _path = _active_eventlog_model(ctx, connection)
            feature_rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM features WHERE case_id = ? AND engine = 'eventlog'",
                    (case_id,),
                ).fetchall()
            ]
            selected = select_eventlog_feature(feature_rows, model.get("feature_schema_version"))
            if selected is None:
                raise JobError(
                    f"Case #{case_id} has no stored Event Log feature payload. "
                    "Select a capture with Event Log features."
                )
            ctx.emit.phase("score", "Applying the active Event Log model and corroboration policy", 0.55)
            capture = _score_case_eventlog(ctx, model, booster, model_features, case, selected)
            model_info = _model_meta(ctx, model)
            engine_warnings = _eventlog_model_warnings(ctx, model)
            thresholds = THRESHOLD_RECORD
        elif engine == "memory":
            models = _active_memory_models(ctx, connection)
            feature_rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM features WHERE case_id = ? AND engine = 'memory'",
                    (case_id,),
                ).fetchall()
            ]
            if not feature_rows:
                raise JobError(
                    f"Case #{case_id} has no stored Memory feature payload. "
                    "Select a capture with Memory features."
                )
            ctx.emit.phase("score", "Matching the stored memory feature schema to an active model", 0.55)
            errors: list[str] = []
            capture = None
            model = None
            for row in sorted(feature_rows, key=lambda item: int(item.get("id") or 0), reverse=True):
                try:
                    capture, model = _score_case_memory(ctx, models, case, row)
                    break
                except JobError as error:
                    errors.append(str(error))
            if capture is None or model is None:
                raise JobError(errors[0] if errors else "Memory capture could not be scored.")
            model_info = _model_meta(ctx, model)
            engine_warnings = _eventlog_model_warnings(ctx, model)
            thresholds = THRESHOLD_RECORD
        else:
            model, booster, model_features, _path = _active_cmdline_model(ctx, connection)
            feature_rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM features WHERE case_id = ? AND engine = 'cmdline'",
                    (case_id,),
                ).fetchall()
            ]
            command = None
            feature_row = None
            for item in feature_rows:
                item_payload = parse_json_field(item.get("payload_json"), {}) or {}
                for key in ("command", "cmdline", "command_line", "text"):
                    if isinstance(item_payload.get(key), str) and item_payload[key].strip():
                        command = item_payload[key]
                        feature_row = item
                        break
                if command:
                    break
            if not command:
                raise JobError(
                    f"Case #{case_id} has no stored command-line text payload for Command Line scoring."
                )
            capture_name = str(case.get("name") or f"case #{case_id}")
            ctx.emit.phase("score", "Scoring the stored command line with the active model", 0.55)
            score = score_cmdline(booster, model_features, command, capture_name)
            capture = _capture_from_score(
                score,
                engine="cmdline",
                capture=capture_name,
                case_id=case_id,
                label=case.get("label"),
                source=case.get("source"),
                feature_id=feature_row.get("id") if feature_row else None,
                extra={"command": command},
            )
            model_info = _model_meta(ctx, model)
            engine_warnings = _eventlog_model_warnings(ctx, model)
            thresholds = CMD_THRESHOLDS
    finally:
        connection.close()

    captures = [capture]
    ctx.emit.phase("summarize", "Summarizing results", 0.9)
    result = {
        "engine": engine,
        "mode": "single",
        "model": model_info,
        "warnings": list(engine_warnings),
        "captures": captures,
        "summary": summarize_captures(captures),
        "generated_at": utc_now(),
        "thresholds": thresholds,
        **extra_info,
    }
    for warning in engine_warnings:
        ctx.emit.log(f"Validation warning: {warning}", "warn")
    ctx.emit.log(
        f"{capture['capture']}: verdict={capture.get('verdict')} risk={capture.get('risk')} "
        f"probability={capture.get('probability')}"
    )
    ctx.emit.phase("complete", "Scoring complete", 1.0)
    return result


def run_test_batch(ctx: JobContext) -> dict[str, Any]:
    payload = ctx.job.get("payload") or {}
    engine = _normalize_engine(payload.get("engine"))
    scope = str(payload.get("scope") or "cases").strip().lower()
    if scope not in {"cases", "dataset"}:
        raise JobError(f"Unsupported batch scope: {scope!r}. Expected 'cases' or 'dataset'.")

    ctx.emit.phase("load", "Loading workspace and active model", 0.08)
    connection = ctx.connect()
    try:
        extra_warnings: list[str] = []
        thresholds = CMD_THRESHOLDS if engine == "cmdline" else THRESHOLD_RECORD
        if scope == "cases":
            raw_ids = payload.get("case_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                raise JobError("Batch scope 'cases' requires a non-empty case_ids list.")
            try:
                case_ids = [int(item) for item in raw_ids]
            except (TypeError, ValueError) as error:
                raise JobError("case_ids must contain numeric case identifiers.") from error
            ctx.emit.log(f"Batch scope: {len(case_ids)} registered capture(s)")
            model_infos: list[dict[str, Any]] = []
            engine_warnings: list[str] = []
            if engine == "eventlog":
                model, booster, model_features, _path = _active_eventlog_model(ctx, connection)
                model_infos = [_model_meta(ctx, model)]
                engine_warnings = _eventlog_model_warnings(ctx, model)
                ctx.emit.phase("score", f"Scoring {len(case_ids)} registered Event Log captures", 0.2)
                captures, warnings = _score_cases_eventlog(
                    ctx, connection, model, booster, model_features, case_ids
                )
                extra_warnings.extend(warnings)
            elif engine == "memory":
                models = _active_memory_models(ctx, connection)
                captures, warnings, used = _score_cases_memory(ctx, connection, models, case_ids)
                model_infos = [_model_meta(ctx, item) for item in used]
                for item in used:
                    engine_warnings.extend(_eventlog_model_warnings(ctx, item))
                extra_warnings.extend(warnings)
            else:
                model, booster, model_features, _path = _active_cmdline_model(ctx, connection)
                model_infos = [_model_meta(ctx, model)]
                engine_warnings = _eventlog_model_warnings(ctx, model)
                ctx.emit.phase("score", f"Scoring {len(case_ids)} registered command lines", 0.2)
                captures, warnings = _score_cases_cmdline(
                    ctx, connection, model, booster, model_features, case_ids
                )
                extra_warnings.extend(warnings)
            mode_extra: dict[str, Any] = {"scope": "cases", "requested_cases": len(case_ids)}
        else:
            raw_path = payload.get("dataset_path")
            if not raw_path:
                raise JobError("Batch scope 'dataset' requires a dataset_path.")
            dataset_path = ctx.resolve_path(str(raw_path))
            if dataset_path is None or not dataset_path.is_file():
                raise JobError(f"Batch dataset not found: {raw_path}")
            ctx.emit.phase("hash", "Hashing batch dataset", 0.12)
            from context import sha256_file

            dataset_sha256 = sha256_file(dataset_path)
            ctx.emit.log(f"Dataset: {dataset_path} · SHA-256 {dataset_sha256}")
            ctx.emit.phase("load", "Reading batch dataset", 0.18)
            try:
                frame = pd.read_csv(dataset_path, compression="infer", low_memory=False)
            except Exception as error:  # noqa: BLE001
                raise JobError(f"Could not read batch dataset as CSV: {error}") from error
            if frame.empty:
                raise JobError("Batch dataset contains no rows.")
            ctx.emit.log(f"Loaded {len(frame):,} rows × {len(frame.columns)} columns")

            if engine == "eventlog":
                model, booster, model_features, _path = _active_eventlog_model(ctx, connection)
                engine_warnings = _eventlog_model_warnings(ctx, model)
                captures, schema_warnings, mode_extra = _score_dataset_eventlog(
                    ctx, model, booster, model_features, frame
                )
                model_infos = [_model_meta(ctx, model)]
                extra_warnings.extend(schema_warnings)
            elif engine == "memory":
                models = _active_memory_models(ctx, connection)
                captures, schema_warnings, model_info, mode_extra = _score_dataset_memory(
                    ctx, models, frame
                )
                ctx.emit.log(f"Matched active memory model: #{model_info.get('id')} {model_info.get('version')}")
                engine_warnings = _eventlog_model_warnings(ctx, model_info)
                model_infos = [model_info]
                extra_warnings.extend(schema_warnings)
            else:
                model, booster, model_features, _path = _active_cmdline_model(ctx, connection)
                engine_warnings = _eventlog_model_warnings(ctx, model)
                captures, schema_warnings, mode_extra = _score_dataset_cmdline(
                    ctx, model, booster, model_features, frame
                )
                model_infos = [_model_meta(ctx, model)]
                extra_warnings.extend(schema_warnings)
            mode_extra.update({
                "dataset_path": str(dataset_path),
                "dataset_sha256": dataset_sha256,
                "scope": "dataset",
            })
    finally:
        connection.close()

    ctx.emit.phase("summarize", f"Summarizing {len(captures)} scored captures", 0.94)
    summary = summarize_captures(captures)
    all_warnings = list(engine_warnings)
    for warning in extra_warnings:
        if warning not in all_warnings:
            all_warnings.append(warning)
    result = {
        "engine": engine,
        "mode": "batch",
        "model": model_infos[0] if model_infos else None,
        "models": model_infos,
        "warnings": all_warnings,
        "captures": captures,
        "summary": summary,
        "generated_at": utc_now(),
        "thresholds": thresholds,
        **mode_extra,
    }
    for warning in all_warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")
    ctx.emit.log(
        f"Scored {summary['captures']} capture(s), {summary['labelled']} labelled, "
        f"accuracy={summary['accuracy'] if summary['accuracy'] is not None else 'n/a'}"
    )
    ctx.emit.phase("complete", "Batch scoring complete", 1.0)
    return result
