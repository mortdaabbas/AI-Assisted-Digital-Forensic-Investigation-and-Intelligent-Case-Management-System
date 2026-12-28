"""Job context: path resolution, SQLite access, model loading and scoring."""
from __future__ import annotations

import json
import math
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd
import xgboost as xgb

from features import (
    CMD_FEATURE_NAMES,
    EVENTLOG_DERIVED_SCHEMA,
    MODEL_FEATURES,
    THRESHOLD_RECORD,
    assess_case,
    behaviour_evidence,
    cmdline_features,
    derive_model_features,
    eventlog_corroboration,
    eventlog_flags,
    eventlog_payload_families,
    looks_like_derived_vector,
    normalize_eventlog_payload,
    tokenize,
    verdict_for,
)

MEMORY_FULL_FEATURES = [
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.nprocs64bit",
    "pslist.avg_handlers", "dlllist.ndlls", "dlllist.avg_dlls_per_proc",
    "handles.nhandles", "handles.avg_handles_per_proc", "handles.nport",
    "handles.nfile", "handles.nevent", "handles.ndesktop", "handles.nkey",
    "handles.nthread", "handles.ndirectory", "handles.nsemaphore", "handles.ntimer",
    "handles.nsection", "handles.nmutant", "ldrmodules.not_in_load",
    "ldrmodules.not_in_init", "ldrmodules.not_in_mem", "ldrmodules.not_in_load_avg",
    "ldrmodules.not_in_init_avg", "ldrmodules.not_in_mem_avg", "malfind.ninjections",
    "malfind.commitCharge", "malfind.protection", "malfind.uniqueInjections",
    "psxview.not_in_pslist", "psxview.not_in_eprocess_pool",
    "psxview.not_in_ethread_pool", "psxview.not_in_csrss_handles",
    "psxview.not_in_pslist_false_avg", "psxview.not_in_eprocess_pool_false_avg",
    "psxview.not_in_ethread_pool_false_avg", "psxview.not_in_csrss_handles_false_avg",
    "modules.nmodules", "svcscan.nservices", "svcscan.kernel_drivers",
    "svcscan.fs_drivers", "svcscan.process_services", "svcscan.shared_process_services",
    "svcscan.interactive_process_services", "svcscan.nactive", "callbacks.ncallbacks",
    "callbacks.nanonymous", "callbacks.ngeneric",
]
MEMORY_PARTIAL_FEATURES = [
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.avg_handlers",
    "handles.nhandles", "handles.avg_handles_per_proc", "malfind.ninjections",
    "malfind.commitCharge", "malfind.protection", "malfind.uniqueInjections",
]
MEMORY_FULL_SCHEMA = "memory-full-v1"
MEMORY_PARTIAL_SCHEMA = "memory-partial-v1"
MEMORY_STATS_FILES = {
    "xgboost_memory_full_model.json": "memory_feature_stats_full.json",
    "xgboost_memory_model.json": "memory_feature_stats.json",
}


class JobError(RuntimeError):
    """A job-level failure that should be surfaced in the console."""


class Emitter:
    """Emit job-scoped JSON events on stdout (one JSON object per line)."""

    def __init__(self, job_id: str) -> None:
        self.job_id = str(job_id)

    def send(self, event_type: str, **fields: Any) -> None:
        payload = {"type": event_type, "job_id": self.job_id, **fields}
        # ASCII-escaped JSON stays valid even if stdout uses a legacy code page.
        sys.stdout.write(json.dumps(payload, ensure_ascii=True, default=str) + "\n")
        sys.stdout.flush()

    def phase(self, phase: str, label: str, progress: float | None = None) -> None:
        fields: dict[str, Any] = {"phase": phase, "label": label}
        if progress is not None:
            fields["progress"] = round(max(0.0, min(1.0, float(progress))), 4)
        self.send("phase", **fields)

    def progress(self, value: float, label: str | None = None) -> None:
        fields: dict[str, Any] = {"progress": round(max(0.0, min(1.0, float(value))), 4)}
        if label:
            fields["label"] = label
        self.send("progress", **fields)

    def log(self, message: str, level: str = "info") -> None:
        self.send("log", level=level, message=str(message))

    def result(self, data: Any) -> None:
        self.send("result", data=data)

    def error(self, message: str) -> None:
        self.send("error", message=str(message))

    def done(self, ok: bool = True) -> None:
        self.send("done", ok=bool(ok))


def utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def compact_utc() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class JobContext:
    def __init__(self, job: Mapping[str, Any], emitter: Emitter) -> None:
        self.job = job
        self.emit = emitter
        workspace_value = job.get("workspace")
        if workspace_value:
            self.workspace = Path(str(workspace_value)).expanduser().resolve()
        else:
            self.workspace = Path.cwd().resolve()
        project_value = job.get("project_root")
        self.project_root = (
            Path(str(project_value)).expanduser().resolve() if project_value else self.workspace
        )
        db_value = job.get("db_path")
        if db_value:
            self.db_path = Path(str(db_value)).expanduser()
            if not self.db_path.is_absolute():
                self.db_path = self.workspace / self.db_path
        else:
            self.db_path = self._default_db_path()
        self.model_roots = self._collect_roots(job.get("model_roots"))
        self._roots = self._search_roots()
        self._model_cache: dict[str, tuple[float, xgb.XGBClassifier, list[str]]] = {}
        self._model_hashes: dict[str, tuple[float, str]] = {}

    def _default_db_path(self) -> Path:
        candidates = [
            self.workspace / "data" / "cases.db",
            self.workspace / "cases.db",
            self.workspace / "workspace.db",
        ]
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return self.workspace / "data" / "cases.db"

    @staticmethod
    def _collect_roots(values: Any) -> list[Path]:
        if not isinstance(values, list):
            return []
        unique: list[Path] = []
        seen: set[str] = set()
        for value in values:
            if not value:
                continue
            try:
                resolved = Path(str(value)).expanduser().resolve()
            except OSError:
                continue
            key = str(resolved).lower()
            if key not in seen and resolved.is_dir():
                seen.add(key)
                unique.append(resolved)
        return unique

    def _search_roots(self) -> list[Path]:
        roots: list[Path] = []
        env_roots = self.job.get("search_roots") or []
        if isinstance(env_roots, list):
            roots.extend(Path(str(item)) for item in env_roots)
        roots.extend(
            [
                self.project_root,
                self.workspace,
                Path.cwd(),
                Path(__file__).resolve().parent.parent,
                Path(__file__).resolve().parent.parent.parent,
            ]
        )
        roots.extend(self.model_roots)
        unique: list[Path] = []
        seen: set[str] = set()
        for root in roots:
            try:
                resolved = root.expanduser().resolve()
            except OSError:
                continue
            key = str(resolved).lower()
            if key not in seen and resolved.exists():
                seen.add(key)
                unique.append(resolved)
        return unique

    def resolve_path(self, value: str | Path | None) -> Path | None:
        if value is None or str(value).strip() == "":
            return None
        candidate = Path(str(value)).expanduser()
        if candidate.is_absolute():
            if candidate.exists():
                return candidate
            # Fall through to cache locations by basename (e.g. synced artifacts).
        else:
            for root in self._roots:
                joined = root / candidate
                if joined.exists():
                    return joined
        # Synced artifact locations: <workspace>/models/<name>, <project>/backend/app/models/<name>
        name = candidate.name
        for extra in (
            self.workspace / "models" / name,
            self.project_root / "models" / name,
            self.project_root / "backend" / "app" / "models" / name,
            self.workspace / "backend" / "app" / "models" / name,
        ):
            if extra.exists():
                return extra
        # Bundled read-only model resources shipped with the installed app.
        for root in self.model_roots:
            if not candidate.is_absolute():
                direct = root / candidate
                if direct.is_file():
                    return direct
            bundled = root / name
            if bundled.is_file():
                return bundled
        if candidate.is_absolute():
            return candidate
        return (self.workspace / candidate) if self.workspace.exists() else candidate

    def connect(self) -> sqlite3.Connection:
        if not self.db_path.is_file():
            raise JobError(f"Workstation database not found: {self.db_path}")
        connection = sqlite3.connect(str(self.db_path), timeout=30.0)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA query_only = ON")
        except sqlite3.Error:
            pass
        return connection

    # ------------------------------------------------------------- active models
    def active_models(self, connection: sqlite3.Connection, engine: str) -> list[dict[str, Any]]:
        try:
            rows = connection.execute(
                "SELECT m.* FROM model_registry r JOIN models m ON m.id = r.model_id "
                "WHERE r.engine = ? AND m.retired_at IS NULL ORDER BY m.id ASC",
                (engine,),
            ).fetchall()
        except sqlite3.Error:
            rows = connection.execute(
                "SELECT * FROM models WHERE engine = ? AND retired_at IS NULL ORDER BY id ASC",
                (engine,),
            ).fetchall()
        models: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            if not item.get("engine"):
                item["engine"] = engine
            models.append(item)
        return models

    def model_metadata(self, model: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": model.get("id"),
            "engine": model.get("engine"),
            "version": model.get("version"),
            "path": model.get("path"),
            "validation_status": model.get("validation_status"),
            "validation_note": model.get("validation_note"),
            "feature_schema_version": model.get("feature_schema_version"),
            "metrics": _parse_json(model.get("metrics_json"), None),
        }

    def validation_warnings(self, model: Mapping[str, Any], prefix: str = "") -> list[str]:
        status = model.get("validation_status")
        if status in {"validated_oof", "holdout_independent"}:
            return []
        note = model.get("validation_note")
        if status == "failed_test":
            base = (
                "The active model failed its held-out validation. Scores are displayed as recorded "
                "but must not be treated as reliable."
            )
        else:
            base = (
                "The active model is not out-of-fold validated. Treat probabilities as uncalibrated "
                "and inspect the evidence before relying on the verdict."
            )
        text = f"{base} {note}" if note else base
        return [prefix + text]

    def load_model(self, model: Mapping[str, Any]) -> tuple[xgb.XGBClassifier, list[str], Path]:
        path = self.resolve_path(model.get("path"))
        if path is None or not path.is_file():
            raise JobError(
                f"Active model artifact is missing for {model.get('engine')} model #{model.get('id')}: "
                f"{model.get('path')}"
            )
        key = str(path.resolve()).lower()
        mtime = path.stat().st_mtime
        cached = self._model_cache.get(key)
        if cached and cached[0] == mtime:
            expected_sha = str(model.get("sha256") or "").strip().lower()
            if expected_sha:
                hash_entry = self._model_hashes.get(key)
                actual_sha = hash_entry[1] if hash_entry and hash_entry[0] == mtime else sha256_file(path).lower()
                self._model_hashes[key] = (mtime, actual_sha)
                if actual_sha != expected_sha:
                    raise JobError(
                        f"Active model artifact integrity check failed for {model.get('engine')} model "
                        f"#{model.get('id')}: expected SHA-256 {expected_sha}, got {actual_sha} ({path.name})"
                    )
            return cached[1], cached[2], path
        expected_sha = str(model.get("sha256") or "").strip().lower()
        if expected_sha:
            actual_sha = sha256_file(path).lower()
            self._model_hashes[key] = (mtime, actual_sha)
            if actual_sha != expected_sha:
                raise JobError(
                    f"Active model artifact integrity check failed for {model.get('engine')} model "
                    f"#{model.get('id')}: expected SHA-256 {expected_sha}, got {actual_sha} ({path.name})"
                )
        try:
            booster = xgb.XGBClassifier()
            booster.load_model(str(path))
        except Exception as error:  # noqa: BLE001 - xgboost raises several loader errors
            raise JobError(f"Could not load model artifact {path.name}: {error}") from error
        features = list(booster.get_booster().feature_names or [])
        self._model_cache[key] = (mtime, booster, features)
        return booster, features, path

    def memory_stats_path(self, model_path: Path) -> Path | None:
        filename = MEMORY_STATS_FILES.get(model_path.name.lower())
        if not filename:
            return None
        candidates = [
            model_path.parent / filename,
            self.project_root / "backend" / "app" / "models" / filename,
            self.workspace / "models" / filename,
            self.workspace / "backend" / "app" / "models" / filename,
        ]
        candidates.extend(root / filename for root in self.model_roots)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None


def _parse_json(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def parse_json_field(value: Any, default: Any = None) -> Any:
    return _parse_json(value, default)


# ---------------------------------------------------------------------------
# Event-log scoring
# ---------------------------------------------------------------------------
def select_eventlog_feature(
    features: list[Mapping[str, Any]], model_schema: str | None
) -> Mapping[str, Any] | None:
    if not features:
        return None

    def rank(feature: Mapping[str, Any]) -> tuple[int, int, int, int]:
        payload = parse_json_field(feature.get("payload_json"), {}) or {}
        schema = str(feature.get("schema_version") or payload.get("schema_version") or "")
        nested = payload.get("features") if isinstance(payload.get("features"), Mapping) else None
        derived = looks_like_derived_vector(nested)
        schema_match = int(bool(model_schema) and schema == model_schema)
        model_vector = int(feature.get("feature_status") == "model_vector" or derived)
        complete_raw = int(
            bool(payload.get("window_minutes"))
            and isinstance(payload.get("signals"), Mapping)
            and bool(payload.get("baseline_family_totals"))
        )
        return (schema_match, model_vector, complete_raw, int(feature.get("id") or 0))

    return max(features, key=rank)


def finalize_eventlog_score(
    probability: float,
    payload: Mapping[str, Any],
    model_features: Sequence[str],
    *,
    source_vector: Mapping[str, float] | None,
    derived: Mapping[str, float],
    use_direct: bool,
    warnings: list[str],
    capture: str,
) -> dict[str, Any]:
    """Apply thresholds and the corroboration policy to one event-log probability."""
    normalized, _norm_warnings, _direct = normalize_eventlog_payload(payload)
    risk = round(probability * 100.0, 2)
    raw_verdict, raw_level = verdict_for(risk)
    corroborated, corr_reasons = eventlog_corroboration(normalized)
    verdict, level = raw_verdict, raw_level
    policy_note: str | None = None
    if raw_verdict == "MALICIOUS" and not corroborated:
        verdict, level = "SUSPICIOUS", "HIGH"
        policy_note = (
            "downgraded from MALICIOUS/CRITICAL: the aggregate score has no concrete artefact "
            "(injection, log clear, Defender event or dense script-block logging) and no baseline-rate spike"
        )
    flags = eventlog_flags(payload)
    evidence = {
        "signal_counts": normalized.get("signals") or {},
        "family_counts": eventlog_payload_families(payload),
        "window_minutes": normalized.get("window_minutes"),
        "total_events": normalized.get("total_events"),
        "baseline_total_events": normalized.get("baseline_total_events"),
        "baseline_available": bool(normalized.get("baseline_total_events")),
        "flags": flags,
        "feature_vector_mode": "stored-derived-vector" if use_direct else "derived-from-counts",
        "derived_features": dict(derived) if not use_direct else None,
    }
    reasons = {
        "score_source": "active_eventlog_model",
        "model_score": round(probability, 6),
        "risk_score": risk,
        "thresholds": THRESHOLD_RECORD,
        "raw_verdict": raw_verdict,
        "raw_threat_level": raw_level,
        "corroborated": corroborated,
        "corroboration_reasons": corr_reasons,
        "policy_adjustment": policy_note,
        "payload_warnings": warnings,
        "feature_source": "stored-derived-vector" if use_direct else "derived-v2-counts",
        "model_features": list(model_features),
        "capture": capture,
    }
    return {
        "verdict": verdict,
        "risk": risk,
        "probability": round(probability, 4),
        "threat_level": level,
        "flags": flags,
        "evidence": evidence,
        "reasons": reasons,
        "warnings": list(warnings),
        "policy_adjustment": policy_note,
        "corroborated": corroborated,
        "corroboration_reasons": corr_reasons,
    }


def score_eventlog_payload(
    booster: xgb.XGBClassifier,
    model_features: list[str],
    payload: Mapping[str, Any],
    capture: str,
) -> dict[str, Any]:
    normalized, warnings, direct_vector = normalize_eventlog_payload(payload)
    derived = derive_model_features(normalized)
    vector: dict[str, float] = {}
    missing_features: list[str] = []

    use_direct = direct_vector is not None and all(name in direct_vector for name in model_features)
    source_vector = direct_vector if use_direct else derived
    if direct_vector is not None and not use_direct:
        warnings.append(
            "Stored model vector is missing required model features; recomputed from available count fields."
        )
    for name in model_features:
        if name in source_vector:
            vector[name] = float(source_vector[name])
        else:
            missing_features.append(name)
            vector[name] = 0.0
    if missing_features:
        warnings.append(
            "Model features absent from derived payload (zero-filled for scoring): "
            + ", ".join(missing_features)
        )

    frame = pd.DataFrame([[vector[name] for name in model_features]], columns=model_features)
    try:
        probability = float(booster.predict_proba(frame)[0][1])
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Event Log model inference failed for {capture}: {error}") from error

    return finalize_eventlog_score(
        probability,
        payload,
        model_features,
        source_vector=vector,
        derived=derived,
        use_direct=use_direct,
        warnings=warnings,
        capture=capture,
    )


# ---------------------------------------------------------------------------
# Memory scoring
# ---------------------------------------------------------------------------
def memory_payload_features(payload: Mapping[str, Any]) -> dict[str, Any]:
    nested = payload.get("features")
    if isinstance(nested, Mapping):
        return dict(nested)
    return dict(payload)


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def find_memory_model(
    ctx: JobContext,
    models: list[dict[str, Any]],
    feature_names_present: set[str],
    *,
    require_exact: bool = False,
) -> tuple[dict[str, Any], xgb.XGBClassifier, list[str], Path] | None:
    for model in models:
        artifact = ctx.resolve_path(model.get("path"))
        if artifact is None or not artifact.is_file():
            continue
        booster, required, path = ctx.load_model(model)
        if not required:
            continue
        if require_exact:
            if set(required) == feature_names_present:
                return model, booster, required, path
            continue
        if all(name in feature_names_present for name in required):
            return model, booster, required, path
    return None


def score_memory_features(
    ctx: JobContext,
    model: Mapping[str, Any],
    booster: xgb.XGBClassifier,
    required: list[str],
    model_path: Path,
    features: Mapping[str, Any],
    capture: str,
) -> dict[str, Any]:
    warnings: list[str] = []
    row: dict[str, float] = {}
    missing: list[str] = []
    for name in required:
        value = _to_float(features.get(name))
        if value is None:
            missing.append(name)
        else:
            row[name] = value
    if missing:
        raise JobError(
            f"Memory model #{model.get('id')} cannot score {capture}; missing features: {', '.join(missing)}"
        )

    clamped: list[str] = []
    stats_path = ctx.memory_stats_path(model_path)
    if stats_path is not None:
        stats_payload = _parse_json(stats_path.read_text(encoding="utf-8-sig"), {}) or {}
        stats = stats_payload.get("stats", {}) if isinstance(stats_payload, dict) else {}
        for name in required:
            bounds = stats.get(name) if isinstance(stats, dict) else None
            if not isinstance(bounds, dict):
                continue
            low = _to_float(bounds.get("p01"))
            high = _to_float(bounds.get("p99"))
            if low is None or high is None:
                continue
            if row[name] < low:
                row[name] = low
                clamped.append(name)
            elif row[name] > high:
                row[name] = high
                clamped.append(name)
    if clamped:
        warnings.append(
            f"{len(clamped)} feature(s) were outside the model's training p01-p99 range and were clamped."
        )

    frame = pd.DataFrame([[row[name] for name in required]], columns=required)
    try:
        probability = float(booster.predict_proba(frame)[0][1])
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Memory model inference failed for {capture}: {error}") from error
    return finalize_memory_score(
        probability,
        features,
        required,
        row,
        clamped,
        stats_path.name if stats_path else None,
    )


def finalize_memory_score(
    probability: float,
    features: Mapping[str, Any],
    required: list[str],
    row: Mapping[str, float],
    clamped: list[str],
    stats_name: str | None,
) -> dict[str, Any]:
    warnings: list[str] = []
    if clamped:
        warnings.append(
            f"{len(clamped)} feature(s) were outside the model's training p01-p99 range and were clamped."
        )
    risk = round(probability * 100.0, 2)
    verdict, level = verdict_for(risk)
    injections = _to_float(features.get("malfind.ninjections")) or 0.0
    corroborated = injections > 0
    corr_reasons = [f"malfind injections={int(injections)}"] if corroborated else []
    flags: list[dict[str, Any]] = []
    if injections > 0:
        flags.append({
            "label": "malfind injected regions",
            "reason": f"{int(injections)} region(s) reported by windows.malfind",
            "severity": "strong",
            "count": int(injections),
        })
    if clamped:
        flags.append({
            "label": "feature clamping",
            "reason": f"{len(clamped)} feature(s) clamped to training p01/p99 bounds",
            "severity": "info",
            "count": len(clamped),
        })
    evidence = {
        "model_features": dict(row),
        "feature_count": len(required),
        "clamped_features": list(clamped),
        "stats_applied": stats_name,
        "malfind_injections": injections,
    }
    reasons = {
        "score_source": "active_memory_model",
        "model_score": round(probability, 6),
        "risk_score": risk,
        "thresholds": THRESHOLD_RECORD,
        "corroborated": corroborated,
        "corroboration_reasons": corr_reasons,
        "clamped_features": list(clamped),
    }
    return {
        "verdict": verdict,
        "risk": risk,
        "probability": round(probability, 4),
        "threat_level": level,
        "flags": flags,
        "evidence": evidence,
        "reasons": reasons,
        "warnings": warnings,
        "policy_adjustment": None,
        "corroborated": corroborated,
        "corroboration_reasons": corr_reasons,
    }


# ---------------------------------------------------------------------------
# Command-line scoring
# ---------------------------------------------------------------------------
def score_cmdline(
    booster: xgb.XGBClassifier,
    model_features: list[str],
    command: str,
    capture: str,
) -> dict[str, Any]:
    values = cmdline_features(command)
    missing = [name for name in model_features if name not in values]
    if missing:
        raise JobError(
            f"Command-line model #{capture} expects unsupported features: {', '.join(missing)}"
        )
    frame = pd.DataFrame([[values[name] for name in model_features]], columns=model_features)
    try:
        probability = float(booster.predict_proba(frame)[0][1])
    except Exception as error:  # noqa: BLE001
        raise JobError(f"Command-line model inference failed for {capture}: {error}") from error
    risk = round(probability * 100.0, 2)
    if probability >= 0.80:
        verdict, level = "MALICIOUS", "CRITICAL"
    elif probability >= 0.55:
        verdict, level = "SUSPICIOUS", "ELEVATED"
    else:
        verdict, level = "BENIGN", "LOW"
    tokens = tokenize(command)
    matched = behaviour_evidence(tokens)
    flags = [
        {
            "label": item,
            "reason": "command-line behaviour observed in argv tokens",
            "severity": "behaviour",
        }
        for item in matched
    ]
    evidence = {
        "command": command,
        "matched_tokens": matched,
        "metrics": {name: round(values[name], 4) for name in CMD_FEATURE_NAMES},
    }
    reasons = {
        "score_source": "active_cmdline_model",
        "model_score": round(probability, 6),
        "risk_score": risk,
        "thresholds": {"malicious": 80.0, "suspicious": 55.0},
        "note": "Command-line engine uses 80% malicious and 55% suspicious probability thresholds.",
    }
    return {
        "verdict": verdict,
        "risk": risk,
        "probability": round(probability, 4),
        "threat_level": level,
        "flags": flags,
        "evidence": evidence,
        "reasons": reasons,
        "warnings": [],
        "policy_adjustment": None,
        "corroborated": False,
        "corroboration_reasons": [],
    }


# ---------------------------------------------------------------------------
# Combined case assessment
# ---------------------------------------------------------------------------
def combine_engine_results(results: dict[str, dict[str, Any]]) -> dict[str, Any]:
    combined = assess_case(results)
    risks = [
        float(result.get("risk_score"))
        for result in results.values()
        if result.get("available", True) and isinstance(result.get("risk_score"), (int, float))
    ]
    combined["risk_score"] = round(max(risks), 2) if risks else None
    return combined


__all__ = [
    "CMD_FEATURE_NAMES",
    "EVENTLOG_DERIVED_SCHEMA",
    "Emitter",
    "JobContext",
    "JobError",
    "MEMORY_FULL_FEATURES",
    "MEMORY_FULL_SCHEMA",
    "MEMORY_PARTIAL_FEATURES",
    "MEMORY_PARTIAL_SCHEMA",
    "MEMORY_STATS_FILES",
    "MODEL_FEATURES",
    "compact_utc",
    "combine_engine_results",
    "finalize_eventlog_score",
    "finalize_memory_score",
    "find_memory_model",
    "memory_payload_features",
    "parse_json_field",
    "score_cmdline",
    "score_eventlog_payload",
    "score_memory_features",
    "select_eventlog_feature",
    "sha256_file",
    "utc_now",
]
