"""Backfill the case database from data already on disk.

Scans:
  - data/parsed_json/<case>/*features*.json       -> features (+ artifacts if host_web/)
  - data/parsed_json/**/investigation_case_summary.json -> runs + alerts
  - data/results/atomic_red_scoring.json          -> capture cases + features + runs
  - backend/app/models/xgboost_*_model.json       -> models (active registry + history)
  - DATASET_REGISTRY                              -> datasets (incl. missing)

Idempotent: re-running skips identical features, artifacts, runs and scores.

Usage:
    python scripts/db_backfill.py
    python scripts/db_backfill.py --skip-models
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import tarfile
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.db import connect, init_db  # noqa: E402
from app.db import store  # noqa: E402
from app.db.ingest import (  # noqa: E402
    discover_feature_files,
    feature_engine,
    iter_artifact_rows,
    load_feature_payload,
    sha256_file,
)
from model_manifest import manifest_path_for, read_manifest  # noqa: E402

VERDICT_RANK = {"BENIGN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
THRESHOLDS = {
    "malicious": 80.0,
    "suspicious_high": 65.0,
    "suspicious_medium": 55.0,
}
MODEL_HINT_RE = re.compile(r"(xgboost_[A-Za-z0-9_]+\.json)")
CASE_ROOT = PROJECT_ROOT / "data" / "parsed_json"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
RESULTS_DIR = PROJECT_ROOT / "data" / "results"
SCORING_PATH = RESULTS_DIR / "atomic_red_scoring.json"
TEST_SAMPLES_PATH = RESULTS_DIR / "test_samples_results.json"

PROVENANCE_GAP_NOTE = {
    "cmdline": (
        "Exact training archive is not present locally; feature schema and "
        "params are recoverable from the model artifact."
    ),
    "memory": (
        "Original parquet training input is not present locally; feature "
        "schema and params are recoverable from the model artifact."
    ),
    "host_web": "Host/web training CSV is not present locally.",
}

# Original dataset location. Override with AI_DATASET_ROOT on other machines.
DATASET_ORIGIN_ROOT = Path(os.environ.get("AI_DATASET_ROOT", "E:/AI-dataset"))

# Every dataset the pipelines train on. Raw files are gitignored and may be
# absent on a given machine; the row is still registered so the UI can show
# what the model was trained on.
#
# ``path``   working copy inside the repo (used for counting first, if present)
# ``origin`` original location relative to DATASET_ORIGIN_ROOT (shown in the UI)
DATASET_REGISTRY: list[dict] = [
    {
        "name": "eventlog_training_data",
        "engine": "eventlog",
        "path": "backend/app/models/eventlog_training_data.csv",
        "kind": "csv",
        "origin": "windows-apt-2025/Windows-APT 2025 A Dataset for APT-Inspired Attack/combined.csv",
    },
    {
        "name": "host_training_data",
        "engine": "host",
        "path": "backend/app/models/host_training_data.csv",
        "kind": "csv",
        "origin": "host_artifacts",
    },
    {
        "name": "memory_training_data",
        "engine": "memory",
        "path": "archive/Obfuscated-MalMem2022.parquet",
        "kind": "parquet",
        "origin": "archive/Obfuscated-MalMem2022.parquet",
        "estimated_rows": 57866,
        "note": (
            "Estimate derived from xgboost model stats; "
            "public MalMem2022 has 58,596 records."
        ),
    },
    {
        "name": "cmdline_training_data",
        "engine": "cmdline",
        "path": "ast_ps1_by_label.tar.gz",
        "kind": "tar.gz",
        "origin": "ast_ps1_by_label.tar.gz",
        "estimated_rows": 60462,
        "note": "Estimate derived from xgboost model stats.",
    },
    {
        "name": "host_web_training_data",
        "engine": "host_web",
        "path": "datasets/host_web/host_web_training_data.csv",
        "kind": "csv",
        "origin": "host_artifacts",
        "note": (
            "Generate with scripts/build_host_features.py, then train with "
            "scripts/train_host_web_xgb.py."
        ),
    },
]


def origin_path(entry: dict) -> Path | None:
    """Absolute original location for a registry entry, if one is declared."""
    origin = entry.get("origin")
    if not origin:
        return None
    path = Path(origin)
    return path if path.is_absolute() else DATASET_ORIGIN_ROOT / path


def display_path(entry: dict) -> str:
    """Path shown in the UI: the original dataset location when known."""
    origin = origin_path(entry)
    if origin is not None:
        return str(origin).replace("\\", "/")
    return entry["path"]



def relative(path: Path) -> str:
    try:
        return str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def parse_score(value) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.split("/")[0].strip())
        except ValueError:
            return None
    return None


def worst_verdict(values) -> str | None:
    best = None
    best_rank = -1
    for value in values:
        if not value:
            continue
        text = str(value).upper()
        rank = VERDICT_RANK.get(text, -1)
        if rank > best_rank:
            best, best_rank = text, rank
    return best


def model_hint(items) -> str | None:
    """Filename of the model named by a case summary, when it records one."""
    for item in items:
        if not isinstance(item, dict):
            continue
        evidence = item.get("EvidenceModel")
        if isinstance(evidence, dict):
            diagnostics = evidence.get("dump_diagnostics")
            if isinstance(diagnostics, dict):
                match = MODEL_HINT_RE.search(str(diagnostics.get("model_used") or ""))
                if match:
                    return match.group(1)
        for key in ("model_used", "model", "model_file"):
            match = MODEL_HINT_RE.search(str(item.get(key) or ""))
            if match:
                return match.group(1)
    return None


def find_model(
    conn, engine: str, hint: str | None = None
) -> tuple[object | None, str | None]:
    """Resolve the model for an engine, preferring an explicit artifact name.

    Returns ``(row, link)`` where link is ``model_used``,
    ``active_model_registry``, ``active_model`` or ``inferred_latest``.
    """
    if hint:
        row = conn.execute(
            "SELECT * FROM models WHERE path LIKE ? OR version = ? "
            "ORDER BY (retired_at IS NULL) DESC, id DESC LIMIT 1",
            (f"%{hint}", Path(hint).stem),
        ).fetchone()
        if row:
            return row, "model_used"
    row = store.get_registered_model(conn, engine)
    if row:
        return row, "active_model_registry"
    row = conn.execute(
        "SELECT * FROM models WHERE engine = ? AND retired_at IS NULL "
        "ORDER BY id DESC LIMIT 1",
        (engine,),
    ).fetchone()
    if row:
        return row, "active_model"
    row = conn.execute(
        "SELECT * FROM models WHERE engine = ? ORDER BY id DESC LIMIT 1",
        (engine,),
    ).fetchone()
    return (row, "inferred_latest") if row else (None, None)


def find_run_model(conn, engine: str, items) -> tuple[object | None, str | None]:
    """Resolve the model named by a memory summary (or the active default)."""
    model, link = find_model(conn, engine, model_hint(items or []))
    if link == "model_used":
        link = "summary_model_used"
    return model, link


def link_run_model(conn, run_id: int, engine: str, items) -> bool:
    """Attach model, dataset and threshold provenance to an existing run."""
    model, link = find_run_model(conn, engine, items)
    if model is None:
        return False
    return store.update_run_provenance(
        conn,
        run_id,
        model_id=int(model["id"]),
        dataset_id=model["dataset_id"],
        thresholds=THRESHOLDS,
        feature_version=model["feature_schema_version"],
        model_link=link,
    )


def summary_items(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("processes", "results", "items", "findings"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return []


def ingest_summary(conn, path: Path, case_name: str, source: str) -> tuple[int, int, bool] | None:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    items = summary_items(payload)
    if not items:
        return None

    scores = [
        score
        for item in items
        if isinstance(item, dict)
        for score in [parse_score(item.get("ThreatScore") or item.get("risk_score"))]
        if score is not None
    ]
    verdict = worst_verdict(
        item.get("Verdict") or item.get("verdict")
        for item in items
        if isinstance(item, dict)
    )

    case_id = store.upsert_case(conn, case_name, source=source)
    config = {
        "source": path.name,
        "source_sha256": sha256_file(path),
        "processes": len(items),
    }
    config_json = json.dumps(config, ensure_ascii=False, default=str)
    model, model_link = find_run_model(conn, "memory", items)
    existing = conn.execute(
        "SELECT id FROM runs WHERE case_id = ? AND engine = ? AND config_json = ?",
        (case_id, "memory", config_json),
    ).fetchone()
    if existing:
        run_id = int(existing["id"])
        link_run_model(conn, run_id, "memory", items)
        return run_id, 0, False

    reasons = [
        {
            "process": item.get("Process") or item.get("process_name"),
            "pid": item.get("PID") or item.get("pid"),
            "verdict": item.get("Verdict") or item.get("verdict"),
            "score": parse_score(item.get("ThreatScore") or item.get("risk_score")),
        }
        for item in items
        if isinstance(item, dict)
    ]
    run_id = store.record_run(
        conn,
        case_id,
        "memory",
        model_id=int(model["id"]) if model is not None else None,
        config=config,
        risk=max(scores) if scores else None,
        verdict=verdict,
        reasons=reasons,
        dataset_id=model["dataset_id"] if model is not None else None,
        thresholds=THRESHOLDS,
        feature_version=model["feature_schema_version"] if model is not None else None,
        model_link=model_link,
    )

    alerts = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        item_verdict = str(item.get("Verdict") or item.get("verdict") or "").upper()
        if not item_verdict or item_verdict == "BENIGN":
            continue
        process = item.get("Process") or item.get("process_name") or "unknown"
        pid = item.get("PID") or item.get("pid")
        score = parse_score(item.get("ThreatScore") or item.get("risk_score"))
        store.record_alert(
            conn,
            run_id,
            severity=item.get("Severity") or item.get("severity"),
            rule="process_verdict",
            message=f"{process} (PID {pid}) {item_verdict} risk={score}",
            evidence={
                key: item.get(key)
                for key in ("PID", "Process", "Verdict", "ThreatScore", "Severity")
            },
        )
        alerts += 1
    return run_id, alerts, True


def engine_from_model(name: str) -> str:
    lower = name.lower()
    if "host_web" in lower:
        return "host_web"
    if "host" in lower:
        return "host"
    if "eventlog" in lower:
        return "eventlog"
    if "cmdline" in lower:
        return "cmdline"
    if "memory" in lower:
        return "memory"
    return "unknown"


def manifest_provenance(conn, model_path: Path, manifest: dict | None) -> dict:
    """Map a manifest onto columns in the ``models`` table."""
    if not manifest:
        return {}
    dataset = manifest.get("dataset") if isinstance(manifest.get("dataset"), dict) else {}
    features = manifest.get("features") if isinstance(manifest.get("features"), dict) else {}
    split = manifest.get("split") if isinstance(manifest.get("split"), dict) else None
    dataset_name = dataset.get("name")
    dataset_id = None
    if dataset_name:
        row = store.get_dataset_by_name(conn, str(dataset_name))
        if row:
            dataset_id = int(row["id"])
    fields = {
        "dataset_id": dataset_id,
        "dataset_name": dataset_name,
        "dataset_sha256": dataset.get("sha256"),
        "feature_schema_version": features.get("schema_version"),
        "split": split,
        "code_commit": manifest.get("code_commit"),
        "train_rows": split.get("train_rows") if split else None,
        "test_rows": split.get("test_rows") if split else None,
        "manifest_path": relative(manifest_path_for(model_path)),
        "provenance_source": manifest.get("provenance_source") or "training_run",
        "params": manifest.get("params"),
        "metrics": manifest.get("metrics"),
    }
    return {key: value for key, value in fields.items() if value is not None}


def _json_value(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def provenance_differs(existing, fields: dict) -> bool:
    for key, value in fields.items():
        column = store.MODEL_PROVENANCE_COLUMNS[key]
        current = _json_value(existing[column])
        wanted = _json_value(value)
        if current != wanted:
            return True
    return False


def ingest_model(
    conn, path: Path, engine_hint: str | None = None
) -> tuple[int, bool, bool]:
    """Import one model artifact and its manifest. Returns (id, created, updated)."""
    digest = sha256_file(path)
    rel = relative(path)
    manifest = read_manifest(path)
    fields = manifest_provenance(conn, path, manifest)
    engine = (
        (manifest or {}).get("engine")
        or (engine_hint if engine_hint and engine_hint != "unknown" else None)
        or engine_from_model(path.name)
    )
    existing = conn.execute(
        "SELECT * FROM models WHERE path = ? AND sha256 = ? ORDER BY id DESC LIMIT 1",
        (rel, digest),
    ).fetchone()
    if existing:
        model_id = int(existing["id"])
        if fields and provenance_differs(existing, fields):
            store.update_model_provenance(conn, model_id, **fields)
            return model_id, False, True
        return model_id, False, False

    model_id = store.record_model(
        conn,
        engine=engine,
        version=path.stem,
        path=rel,
        sha256=digest,
        trained_at=datetime.fromtimestamp(path.stat().st_mtime).isoformat(
            timespec="seconds"
        ),
        **fields,
    )
    return model_id, True, bool(fields)


def ingest_models(conn) -> tuple[int, int]:
    added = 0
    updated = 0
    if not MODELS_DIR.exists():
        return added, updated

    for path in sorted(MODELS_DIR.glob("xgboost_*_model.json")):
        _, created, changed = ingest_model(conn, path)
        added += 1 if created else 0
        updated += 1 if changed and not created else 0

    return added, updated


def link_models_to_datasets(conn) -> int:
    """Resolve dataset links once exported datasets have been imported.

    Models are often ingested before ``data/results`` datasets during a sync,
    so this second pass is what turns a recorded dataset name into a real FK.
    """
    cursor = conn.execute(
        """
        UPDATE models
        SET dataset_id = (
            SELECT d.id FROM datasets d
            WHERE d.name = models.dataset_name
            ORDER BY d.id LIMIT 1
        )
        WHERE dataset_id IS NULL AND dataset_name IS NOT NULL
        """
    )
    models_updated = cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 0
    conn.execute(
        """
        UPDATE runs
        SET dataset_id = (
            SELECT m.dataset_id FROM models m WHERE m.id = runs.model_id
        )
        WHERE dataset_id IS NULL AND model_id IS NOT NULL
        """
    )
    conn.execute(
        """
        UPDATE runs
        SET feature_version = (
            SELECT m.feature_schema_version FROM models m WHERE m.id = runs.model_id
        )
        WHERE feature_version IS NULL AND model_id IS NOT NULL
        """
    )
    conn.commit()
    return models_updated


def model_role(path_name: str | None) -> str:
    """``xgboost_memory_full_model.json`` -> ``full``; everything else default."""
    stem = Path(path_name or "").stem.lower()
    return "full" if stem.endswith("_full_model") else "default"


def refresh_model_registry(conn) -> dict[str, int]:
    """Choose the active model per engine/role and retire older artifacts.

    ``full`` variants (memory/host_web) are separate roles and stay active
    alongside the default artifact. Other rows in the same engine/role are
    historical; they remain queryable but are marked ``retired_at``.
    """
    rows = conn.execute(
        "SELECT id, engine, path, version, manifest_path FROM models ORDER BY id"
    ).fetchall()
    groups: dict[tuple[str, str], list] = {}
    for row in rows:
        engine = row["engine"] or "unknown"
        role = model_role(row["path"] or row["version"])
        groups.setdefault((engine, role), []).append(row)

    active = 0
    retired = 0
    valid: set[tuple[str, str]] = set()
    for (engine, role), members in groups.items():
        chosen = max(members, key=lambda item: int(item["id"]))
        chosen_id = int(chosen["id"])
        valid.add((engine, role))
        for member in members:
            member_id = int(member["id"])
            if member_id == chosen_id:
                note = None
                if not member["manifest_path"]:
                    note = PROVENANCE_GAP_NOTE.get(
                        engine, "No manifest recorded for this model."
                    )
                conn.execute(
                    "UPDATE models SET retired_at = NULL, provenance_note = ? "
                    "WHERE id = ?",
                    (note, member_id),
                )
                store.upsert_model_registry(conn, engine, member_id, role)
                active += 1
            else:
                conn.execute(
                    "UPDATE models SET retired_at = COALESCE(retired_at, datetime('now')), "
                    "provenance_note = ? WHERE id = ?",
                    (f"Historical artifact superseded by model #{chosen_id}.", member_id),
                )
                retired += 1

    for row in conn.execute("SELECT engine, role FROM model_registry").fetchall():
        key = (row["engine"], row["role"])
        if key not in valid:
            conn.execute(
                "DELETE FROM model_registry WHERE engine = ? AND role = ?", key
            )
    conn.commit()
    return {"models_active": active, "models_retired": retired}


def _capture_label(entry: dict) -> int | None:
    try:
        label = int(entry.get("label"))
    except (TypeError, ValueError):
        return None
    return label if label in (0, 1) else None


def _capture_probability(entry: dict) -> float | None:
    for key in ("eventlog_probability", "probability"):
        value = entry.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return None


def _capture_risk(entry: dict, probability: float | None) -> float | None:
    risk = parse_score(entry.get("risk_score"))
    if risk is not None:
        return risk
    return round(probability * 100, 2) if probability is not None else None


def _scoring_link(link: str | None) -> str | None:
    return "scoring_model_used" if link == "model_used" else link


def ingest_scoring(conn, path: str | Path | None = None) -> dict[str, int]:
    """Normalize a scoring export into capture cases, features and runs.

    The source JSON stays in ``documents``; only scores and feature vectors
    (already metadata) are normalized here. Idempotent on
    ``(engine, external_id)``.
    """
    source = Path(path) if path is not None else SCORING_PATH
    counts = {"scoring_runs": 0, "scoring_updated": 0, "scoring_features": 0}
    if not source.is_file():
        return counts
    try:
        payload = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return counts
    if not isinstance(payload, dict):
        return counts

    rel = relative(source)
    doc = conn.execute("SELECT id FROM documents WHERE path = ?", (rel,)).fetchone()
    source_document_id = int(doc["id"]) if doc else None

    for engine in ("eventlog", "host"):
        entries = payload.get(engine)
        if not isinstance(entries, dict):
            continue
        for capture, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            label = _capture_label(entry)
            case_name = f"AtomicRed/{capture}"
            existing_case = conn.execute(
                "SELECT id, label FROM cases WHERE name = ?", (case_name,)
            ).fetchone()
            case_label = label
            if (
                existing_case
                and existing_case["label"] is not None
                and label is not None
                and int(existing_case["label"]) != label
            ):
                case_label = None  # conflicting engine labels: keep the first
            case_id = store.upsert_case(
                conn,
                case_name,
                label=case_label,
                source=rel,
                notes="Atomic Red Team capture",
                kind="capture",
            )

            hint = entry.get("model_used")
            hint = hint if isinstance(hint, str) and hint else None
            model, link = find_model(conn, engine, hint)
            model_id = int(model["id"]) if model is not None else None
            dataset_id = model["dataset_id"] if model is not None else None
            feature_version = (
                model["feature_schema_version"] if model is not None else None
            )
            link = _scoring_link(link)

            probability = _capture_probability(entry)
            risk = _capture_risk(entry, probability)
            verdict = str(entry.get("verdict") or "").upper() or None
            external_id = f"{engine}:{capture}"
            config = {
                "capture": capture,
                "source": rel,
                "threat_level": entry.get("threat_level"),
            }
            if entry.get("total_events") is not None:
                config["total_events"] = entry.get("total_events")

            existing = conn.execute(
                "SELECT id, feature_id, model_id, dataset_id, source_document_id, "
                "external_id, thresholds_json, feature_version, model_link, "
                "probability, ground_truth_label, risk, verdict, config_json "
                "FROM runs WHERE engine = ? AND external_id = ?",
                (engine, external_id),
            ).fetchone()
            feature_id = (
                int(existing["feature_id"])
                if existing and existing["feature_id"]
                else None
            )
            if feature_id is None:
                features = entry.get("features")
                if not isinstance(features, dict):
                    features = {}
                feature_payload = {
                    "capture": capture,
                    "engine": engine,
                    "features": features,
                }
                if entry.get("total_events") is not None:
                    feature_payload["total_events"] = entry.get("total_events")
                before = conn.total_changes
                feature_id = store.record_features(
                    conn,
                    case_id,
                    engine,
                    feature_payload,
                    schema_version=feature_version,
                )
                if conn.total_changes > before:
                    counts["scoring_features"] += 1

            config_json = json.dumps(config, ensure_ascii=False, default=str)
            desired = {
                "model_id": model_id,
                "dataset_id": dataset_id,
                "feature_id": feature_id,
                "source_document_id": source_document_id,
                "external_id": external_id,
                "thresholds_json": json.dumps(THRESHOLDS, ensure_ascii=False),
                "feature_version": feature_version,
                "model_link": link,
                "probability": probability,
                "ground_truth_label": label,
                "risk": risk,
                "verdict": verdict,
                "config_json": config_json,
            }

            if existing:
                changed = any(
                    wanted is not None and existing[key] != wanted
                    for key, wanted in desired.items()
                )
                if not changed:
                    continue
                run_id = int(existing["id"])
                store.update_run_provenance(
                    conn,
                    run_id,
                    model_id=model_id,
                    dataset_id=dataset_id,
                    feature_id=feature_id,
                    source_document_id=source_document_id,
                    external_id=external_id,
                    thresholds=THRESHOLDS,
                    feature_version=feature_version,
                    model_link=link,
                    probability=probability,
                    ground_truth_label=label,
                )
                conn.execute(
                    "UPDATE runs SET risk = COALESCE(?, risk), "
                    "verdict = COALESCE(?, verdict), config_json = ? WHERE id = ?",
                    (risk, verdict, config_json, run_id),
                )
                conn.commit()
                counts["scoring_updated"] += 1
            else:
                store.record_run(
                    conn,
                    case_id,
                    engine,
                    model_id=model_id,
                    config=config,
                    risk=risk,
                    verdict=verdict,
                    dataset_id=dataset_id,
                    feature_id=feature_id,
                    source_document_id=source_document_id,
                    external_id=external_id,
                    thresholds=THRESHOLDS,
                    feature_version=feature_version,
                    model_link=link,
                    probability=probability,
                    ground_truth_label=label,
                )
                counts["scoring_runs"] += 1
    return counts


def _test_sample_label(capture: dict) -> int | None:
    for key in ("expected_class", "label"):
        value = capture.get(key)
        try:
            label = int(value)
        except (TypeError, ValueError):
            continue
        if label in (0, 1):
            return label
    return None


def _test_sample_probability(entry: dict) -> float | None:
    probabilities = entry.get("probabilities")
    if isinstance(probabilities, dict):
        value = probabilities.get("malicious")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    for key in ("dump_probability", "probability"):
        value = entry.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return None


def _model_artifact_name(value) -> str | None:
    text = str(value or "")
    match = MODEL_HINT_RE.search(text)
    if match:
        return match.group(1)
    return text.strip() or None


def ingest_test_samples(conn, path: str | Path | None = None) -> dict[str, int]:
    """Import per-engine scores from ``test_samples_results.json``.

    The export is produced by ``scripts/score_test_samples.py`` and contains
    independent captures with ground-truth labels, per-engine feature vectors
    and verdicts. Only metadata already present in the JSON is stored; raw
    images and dumps are never read. Idempotent on ``(engine, external_id)``.
    """
    counts = {"test_runs": 0, "test_updated": 0, "test_features": 0}
    source = Path(path) if path is not None else TEST_SAMPLES_PATH
    if not source.is_file():
        return counts
    try:
        payload = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return counts
    if not isinstance(payload, dict):
        return counts

    cases = payload.get("cases")
    if not isinstance(cases, dict):
        return counts

    rel = relative(source)
    doc = conn.execute("SELECT id FROM documents WHERE path = ?", (rel,)).fetchone()
    source_document_id = int(doc["id"]) if doc else None

    for case_name, entry in cases.items():
        if not isinstance(entry, dict):
            continue
        case_name = str(case_name)
        capture = entry.get("capture")
        if not isinstance(capture, dict):
            capture = {}
        label = _test_sample_label(capture)
        case_id = store.upsert_case(
            conn,
            case_name,
            label=label,
            source=rel,
            notes=(
                "Independent test capture; scores imported from "
                "test_samples_results.json."
            ),
            kind="case",
        )

        for engine in ("eventlog", "host", "memory"):
            result = entry.get(engine)
            if not isinstance(result, dict):
                continue
            if result.get("available") is False:
                continue

            verdict = str(result.get("verdict") or "").upper() or None
            probability = _test_sample_probability(result)
            risk = _capture_risk(result, probability)
            if verdict is None and probability is None and risk is None:
                continue

            hint = _model_artifact_name(result.get("model_used"))
            model, link = find_model(conn, engine, hint)
            model_id = int(model["id"]) if model is not None else None
            dataset_id = model["dataset_id"] if model is not None else None
            feature_version = (
                model["feature_schema_version"] if model is not None else None
            )
            if link == "model_used":
                link = "test_sample_model_used"

            feature_id = None
            features = result.get("features")
            if isinstance(features, dict) and features:
                feature_payload = {
                    "case": case_name,
                    "engine": engine,
                    "source": rel,
                    "features": features,
                }
                for key in (
                    "window_start",
                    "window_end",
                    "windowed",
                    "total_events",
                    "events_scanned",
                ):
                    if result.get(key) is not None:
                        feature_payload[key] = result[key]
                before = conn.total_changes
                feature_id = store.record_features(
                    conn,
                    case_id,
                    engine,
                    feature_payload,
                    schema_version=feature_version,
                )
                if conn.total_changes > before:
                    counts["test_features"] += 1

            external_id = f"test_samples:{engine}:{case_name}"
            config = {
                "case": case_name,
                "source": rel,
                "engine": engine,
                "capture": {
                    key: capture[key]
                    for key in (
                        "hostname",
                        "start_utc",
                        "end_utc",
                        "label",
                        "expected_class",
                        "memory_sha256",
                        "kape_files",
                        "kape_mb",
                    )
                    if capture.get(key) is not None
                },
                "case_assessment": entry.get("case_assessment"),
            }
            for key in (
                "available",
                "threat_level",
                "raw_verdict",
                "policy_adjustment",
                "dump_probability",
                "feature_coverage",
                "missing_features",
            ):
                if result.get(key) is not None:
                    config[key] = result[key]

            reasons = {
                key: result[key]
                for key in ("signals", "corroboration_reasons", "case_assessment")
                if result.get(key) is not None
            }
            if reasons.get("case_assessment") is None and entry.get("case_assessment"):
                reasons["case_assessment"] = entry["case_assessment"]

            config_json = json.dumps(config, ensure_ascii=False, default=str)
            reasons_json = json.dumps(reasons, ensure_ascii=False, default=str)
            thresholds_json = json.dumps(THRESHOLDS, ensure_ascii=False)

            existing = conn.execute(
                "SELECT id, model_id, dataset_id, feature_id, source_document_id, "
                "external_id, thresholds_json, feature_version, model_link, "
                "probability, ground_truth_label, risk, verdict, config_json, "
                "reasons_json FROM runs WHERE engine = ? AND external_id = ?",
                (engine, external_id),
            ).fetchone()

            desired = {
                "model_id": model_id,
                "dataset_id": dataset_id,
                "feature_id": feature_id,
                "source_document_id": source_document_id,
                "external_id": external_id,
                "thresholds_json": thresholds_json,
                "feature_version": feature_version,
                "model_link": link,
                "probability": probability,
                "ground_truth_label": label,
                "risk": risk,
                "verdict": verdict,
                "config_json": config_json,
                "reasons_json": reasons_json,
            }

            if existing:
                changed = any(
                    wanted is not None and existing[key] != wanted
                    for key, wanted in desired.items()
                )
                if not changed:
                    continue
                run_id = int(existing["id"])
                conn.execute(
                    """
                    UPDATE runs SET
                        model_id = ?,
                        dataset_id = ?,
                        feature_id = COALESCE(?, feature_id),
                        source_document_id = COALESCE(?, source_document_id),
                        external_id = ?,
                        thresholds_json = ?,
                        feature_version = ?,
                        model_link = ?,
                        probability = COALESCE(?, probability),
                        ground_truth_label = COALESCE(?, ground_truth_label),
                        risk = COALESCE(?, risk),
                        verdict = COALESCE(?, verdict),
                        config_json = ?,
                        reasons_json = ?
                    WHERE id = ?
                    """,
                    (
                        model_id,
                        dataset_id,
                        feature_id,
                        source_document_id,
                        external_id,
                        thresholds_json,
                        feature_version,
                        link,
                        probability,
                        label,
                        risk,
                        verdict,
                        config_json,
                        reasons_json,
                        run_id,
                    ),
                )
                conn.commit()
                counts["test_updated"] += 1
            else:
                store.record_run(
                    conn,
                    case_id,
                    engine,
                    model_id=model_id,
                    config=config,
                    risk=risk,
                    verdict=verdict,
                    reasons=reasons,
                    dataset_id=dataset_id,
                    feature_id=feature_id,
                    source_document_id=source_document_id,
                    external_id=external_id,
                    thresholds=THRESHOLDS,
                    feature_version=feature_version,
                    model_link=link,
                    probability=probability,
                    ground_truth_label=label,
                )
                counts["test_runs"] += 1

    return counts


def _count_csv(path: Path) -> tuple[int, dict[str, int]]:
    rows = 0
    labels: dict[str, int] = {}
    with open(path, newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            rows += 1
            label = str(row.get("label", "unknown")).strip() or "unknown"
            labels[label] = labels.get(label, 0) + 1
    return rows, labels


def _count_tar_gz(path: Path) -> tuple[int, dict[str, int]]:
    """Count script members and bucket them by '0'/'1' path component.

    Mirrors the labelling used by train_cmdline_xgb.archive_positives().
    """
    rows = 0
    labels: dict[str, int] = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.lower().endswith(".ps1"):
                continue
            rows += 1
            parts = Path(member.name).parts
            if "1" in parts:
                key = "1"
            elif "0" in parts:
                key = "0"
            else:
                key = "unknown"
            labels[key] = labels.get(key, 0) + 1
    return rows, labels


def _count_parquet(path: Path) -> int | None:
    """Read the Parquet row count from metadata; None if pyarrow is absent."""
    try:
        import pyarrow.parquet as pq
    except ImportError:
        return None
    try:
        return int(pq.read_metadata(str(path)).num_rows)
    except Exception:
        return None


def summarize_dataset(entry: dict) -> tuple[int | None, dict]:
    """Return (rows, label_counts) for a registry entry.

    ``label_counts`` doubles as the status carrier: a ``status`` key is always
    present, along with the original ``origin`` path shown in the UI and the
    repo-relative ``local_path``. Row counts are read from the repo working
    copy when it exists, otherwise from the original file.
    """
    local = PROJECT_ROOT / entry["path"]
    origin = origin_path(entry)
    note = entry.get("note")
    estimated = entry.get("estimated_rows")
    meta = {"origin": display_path(entry), "local_path": entry["path"]}

    if local.is_file():
        source: Path | None = local
    elif origin is not None and origin.is_file():
        source = origin
    else:
        source = None

    if source is None:
        summary: dict = {"status": "missing", **meta}
        if estimated is not None:
            summary["estimated_rows"] = estimated
        if note:
            summary["note"] = note
        return None, summary

    kind = entry.get("kind", "csv")
    rows: int | None = None
    labels: dict[str, int] | None = None

    if kind == "csv":
        rows, labels = _count_csv(source)
    elif kind == "tar.gz":
        rows, labels = _count_tar_gz(source)
    elif kind == "parquet":
        rows = _count_parquet(source)

    if rows is None:
        summary = {"status": "present_rows_unknown", **meta}
        if note:
            summary["note"] = note
        return None, summary

    summary = dict(labels or {})
    summary["status"] = "present"
    summary.update(meta)
    return rows, summary


def ingest_datasets(conn) -> tuple[int, int]:
    """Register every dataset in DATASET_REGISTRY. Idempotent."""
    added = 0
    updated = 0
    for entry in DATASET_REGISTRY:
        existing = store.get_dataset_by_name(conn, entry["name"])
        if existing and existing.get("path") != entry["path"]:
            # An exported results file (data/results) already supersedes this
            # registry entry; do not add a second missing placeholder.
            updated += 1
            continue
        rows, label_counts = summarize_dataset(entry)
        _, created = store.upsert_dataset(
            conn,
            name=entry["name"],
            path=entry["path"],
            rows=rows,
            label_counts=label_counts,
        )
        if created:
            added += 1
        else:
            updated += 1
    return added, updated


def run_backfill(conn, skip_models: bool = False) -> dict[str, int]:
    """Sync parsed JSON, models and dataset metadata into an open connection."""
    counts = {
        "features": 0,
        "artifacts": 0,
        "runs": 0,
        "alerts": 0,
        "models": 0,
        "models_updated": 0,
        "models_active": 0,
        "models_retired": 0,
        "scoring_runs": 0,
        "scoring_updated": 0,
        "scoring_features": 0,
        "test_runs": 0,
        "test_updated": 0,
        "test_features": 0,
        "datasets_added": 0,
        "datasets_updated": 0,
    }
    if CASE_ROOT.exists():
        for case_dir in sorted(path for path in CASE_ROOT.iterdir() if path.is_dir()):
            feature_files = discover_feature_files(case_dir)
            artifact_dir = case_dir / "host_web"
            if not feature_files and not artifact_dir.exists():
                continue

            case_id = store.upsert_case(conn, case_dir.name)
            for feature_file in feature_files:
                before = conn.total_changes
                store.record_features(
                    conn, case_id, feature_engine(feature_file),
                    load_feature_payload(feature_file),
                )
                if conn.total_changes > before:
                    counts["features"] += 1
            if artifact_dir.exists():
                counts["artifacts"] += store.add_artifacts(
                    conn, case_id, iter_artifact_rows(artifact_dir)
                )

            summary = case_dir / "investigation_case_summary.json"
            if summary.exists():
                result = ingest_summary(conn, summary, case_dir.name, "data/parsed_json")
                if result:
                    _, alerts, created = result
                    counts["runs"] += 1 if created else 0
                    counts["alerts"] += alerts

        legacy_summary = CASE_ROOT / "investigation_case_summary.json"
        if legacy_summary.exists():
            result = ingest_summary(
                conn, legacy_summary, "legacy_memory_summary", "data/parsed_json (root)"
            )
            if result:
                _, alerts, created = result
                counts["runs"] += 1 if created else 0
                counts["alerts"] += alerts

    if not skip_models:
        # Datasets first so a manifest's dataset name resolves to a real FK.
        added, updated = ingest_datasets(conn)
        counts["datasets_added"] = added
        counts["datasets_updated"] = updated
        models_added, models_updated = ingest_models(conn)
        counts["models"] = models_added
        counts["models_updated"] = models_updated
        link_models_to_datasets(conn)
        registry = refresh_model_registry(conn)
        counts["models_active"] = registry["models_active"]
        counts["models_retired"] = registry["models_retired"]

    # Scoring runs use the registry when a summary does not name its model, so
    # import after model ingestion. Safe to run when models are skipped.
    counts.update(ingest_scoring(conn))
    counts.update(ingest_test_samples(conn))
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill the case database.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument("--skip-models", action="store_true")
    args = parser.parse_args()

    db_path = init_db(args.db)
    conn = connect(db_path)
    try:
        counts = run_backfill(conn, skip_models=args.skip_models)
    finally:
        conn.close()

    print(f"Database        : {db_path}")
    print(f"Features added  : {counts['features']}")
    print(f"Artifacts added : {counts['artifacts']}")
    print(f"Runs added      : {counts['runs']}")
    print(f"Alerts added    : {counts['alerts']}")
    if not args.skip_models:
        print(f"Models added    : {counts['models']}")
        print(f"Models updated  : {counts['models_updated']}")
        print(f"Models active   : {counts['models_active']}")
        print(f"Models retired  : {counts['models_retired']}")
        print(f"Datasets added  : {counts['datasets_added']}")
        print(f"Datasets updated: {counts['datasets_updated']}")
    print(f"Scoring runs    : +{counts['scoring_runs']} ~{counts['scoring_updated']}")
    print(f"Scoring features: +{counts['scoring_features']}")
    print(f"Test runs       : +{counts['test_runs']} ~{counts['test_updated']}")
    print(f"Test features   : +{counts['test_features']}")


if __name__ == "__main__":
    main()
