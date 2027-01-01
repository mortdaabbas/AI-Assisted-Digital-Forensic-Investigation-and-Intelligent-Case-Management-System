"""Backfill the case database from data already on disk.

Scans:
  - data/parsed_json/<case>/*features*.json       -> features
  - data/parsed_json/**/investigation_case_summary.json -> runs + alerts
  - data/results/atomic_red_scoring.json          -> capture cases + features + runs
  - backend/app/models/xgboost_*_model.json       -> models (active registry + history)
  - DATASET_REGISTRY                              -> datasets (incl. missing)

Idempotent: re-running skips identical features, artifacts, runs and scores.

Usage:
    python scripts/db_backfill.py
    python scripts/db_backfill.py --skip-models
    python scripts/db_backfill.py --audit
"""
from __future__ import annotations

import argparse
import csv
import gzip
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
    load_feature_payload,
    sha256_file,
)
from app.parsers.eventlog_features import (  # noqa: E402
    MODEL_FEATURES as EVENTLOG_MODEL_FEATURES,
    derive_model_features,
)
from app.parsers.eventlog_taxonomy import FAMILIES as EVENTLOG_FAMILIES  # noqa: E402
from model_manifest import manifest_path_for, read_manifest  # noqa: E402

VERDICT_RANK = {"BENIGN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
THRESHOLDS = {
    "malicious": 80.0,
    "suspicious_high": 65.0,
    "suspicious_medium": 55.0,
}
EVENTLOG_DERIVED_SCHEMA = "eventlog-derived-v2"
EVENTLOG_RAW_SCHEMA = "eventlog-raw-v1"

# Active-model validation is a code-level audit conclusion, not a manifest
# field. It is stored so the reader cannot present an unvalidated model as if
# it had held-out evidence.
MODEL_VALIDATION = {
    "eventlog": (
        "validated_oof",
        "Grouped 5-fold out-of-fold by host only; no independent machine or "
        "campaign holdout. Adding neweventdataset rows (AAU MalData, SysRunLab, "
        "EchoLake ART, EVTX-to-MITRE, Zenodo baseline) grew the table to 13,546 "
        "rows and raised grouped OOF ROC AUC to 0.9951, PR AUC 0.9970, "
        "FPR@80 1.27%. AAU/SysRunLab labels are capture/run-level weak labels "
        "and many new rows are attack-only; OOF is not a cross-dataset "
        "generalisation estimate.",
    ),
    "memory": (
        "failed_test",
        "Grouped 5-fold out-of-fold ROC AUC 1.0000 on 58,611 real rows "
        "(MalMem2022 + 15 Volatility-3 rows extracted from Vedaang/Zenodo raw "
        "dumps; case_id groups). External Test1/Test2/Test4 previously scored "
        "BENIGN (0/3 parseable malicious captures detected; Test3 could not be "
        "parsed). Those external captures were not re-scored after the retrain, "
        "so validation status remains failed_test.",
    ),
    "cmdline": (
        "validated_oof",
        "Grouped 5-fold out-of-fold by host/case_id for command lines and by "
        "data_cmd/<content_sha256> for data_cmd scripts on 247,508 rows "
        "(216,793 Cerberus Trace NLME / AAU MalData / EchoLake ART / "
        "EVTX-to-MITRE command lines plus 30,715 data_cmd derived script "
        "features): ROC AUC 0.9726, PR AUC 0.9654, accuracy 0.9292; per-source "
        "OOF ROC AUC: AAU 0.9646, Cerberus 0.9885, data_cmd 0.9857; explicit "
        "held-out command-line host WKSTN-5.COFFEE.LOCAL ROC AUC 0.9885, PR "
        "AUC 0.9720. AAU/attack-source and data_cmd labels are capture-level "
        "weak labels; metrics are not a cross-dataset generalisation estimate "
        "and no external command-line test capture was scored.",
    ),
}
SUPPORTED_ENGINES = frozenset(MODEL_VALIDATION)
# Engines that no longer exist in the repository. Rows belonging to them are
# removed from the auditable DB instead of being shown as retired history.
REMOVED_ENGINES = frozenset({"host", "host_web"})
REMOVED_DATASET_NAMES = frozenset({"host_training_data", "host_web_training_data"})
REMOVED_PATH_TOKENS = (
    "host_training_data",
    "host_web_training_data",
    "xgboost_host_model",
    "host_feature_stats",
    "xgboost_host_web_model",
)
MODEL_HINT_RE = re.compile(r"(xgboost_[A-Za-z0-9_]+\.json)")
CASE_ROOT = PROJECT_ROOT / "data" / "parsed_json"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
RESULTS_DIR = PROJECT_ROOT / "data" / "results"
SCORING_PATH = RESULTS_DIR / "atomic_red_scoring.json"
TEST_SAMPLES_PATH = RESULTS_DIR / "test_samples_results.json"

PROVENANCE_GAP_NOTE = {
    "cmdline": (
        "No provenance manifest recorded for this model; dataset source and "
        "grouped split are not recoverable from the model artifact alone."
    ),
    "memory": (
        "No provenance manifest recorded for this model; dataset source and "
        "grouped split are not recoverable from the model artifact alone."
    ),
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
        "origin": (
            "windows-apt-2025/Windows-APT 2025 A Dataset for APT-Inspired "
            "Attack/combined.csv + atomic-red-team + Atomic-EVTX archive "
            "(atomic-evtx-main.zip) + AInception SL300 variants 7 and 10 "
            "(SL300_variant_7.zip, SL300_variant_10.zip) + Splunk attack_data "
            "archive (attack_data-master.zip) + OTRF Security-Datasets "
            "archive (Security-Datasets-master.zip) + neweventdataset archives "
            "(malwareDatasets-main.zip, SysRunLab-dataset-20261028-public.zip, "
            "echolake-datasets-main.zip, EVTX-to-MITRE-Attack-master.zip, "
            "zenodo-package.zip) read in place"
        ),
        "origin_display": (
            "Windows-APT 2025 combined.csv + atomic-red-team + Atomic-EVTX "
            "archive (atomic-evtx-main.zip) + AInception SL300 variants 7 "
            "and 10 (SL300_variant_7.zip, SL300_variant_10.zip) + Splunk "
            "attack_data archive (attack_data-master.zip) + OTRF "
            "Security-Datasets archive (Security-Datasets-master.zip) + "
            "neweventdataset archives (AAU MalData, SysRunLab, EchoLake ART, "
            "EVTX-to-MITRE, Zenodo baseline)"
        ),
    },
    {
        "name": "memory_training_data",
        "engine": "memory",
        "path": "MalMem2022.csv",
        "kind": "csv",
        "origin": (
            "MalMem2022.csv + Volatility 3 feature rows extracted from "
            "newmemorydataset raw dumps (Vedaang 4 benign / 7 ransomware; "
            "Zenodo attack-only dumps)"
        ),
        "origin_display": (
            "MalMem2022.csv + Volatility 3 features from Vedaang/Zenodo raw dumps"
        ),
        "estimated_rows": 58611,
        "note": (
            "CIC-MalMem-2022 feature table plus 15 real raw-dump feature rows "
            "(55 features); grouped by case_id/capture_id, with deterministic "
            "benign group IDs for MalMem2022 benign rows."
        ),
    },
    {
        "name": "cmdline_training_data",
        "engine": "cmdline",
        "path": "cerberus-trace-main.zip",
        "kind": "zip",
        "origin": (
            "cerberus-trace-main.zip + neweventdataset archives "
            "(malwareDatasets-main.zip, echolake-datasets-main.zip, "
            "EVTX-to-MITRE-Attack-master.zip) + neweventdataset data_cmd "
            "parquet shards read in place"
        ),
        "origin_display": (
            "cerberus-trace-main.zip (Cerberus Trace NLME) + neweventdataset "
            "archives (AAU MalData, EchoLake ART, EVTX-to-MITRE) + data_cmd "
            "derived features"
        ),
        "estimated_rows": 247508,
        "note": (
            "Cerberus Trace NLME Sysmon Event ID 1 command lines joined 1:1 "
            "to original NLME.csv event-level labels, plus real Sysmon EID 1 / "
            "Security 4688 CommandLine rows from AAU MalData, EchoLake ART and "
            "EVTX-to-MITRE (capture-level weak labels), plus 30,715 derived "
            "ten-feature rows from data_cmd PowerShell scripts (grouped by "
            "content_sha256; raw scripts not stored). Command lines grouped by "
            "host/case_id."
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
    if entry.get("origin_display"):
        return str(entry["origin_display"])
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


def _model_matches_hint(row, hint: str | None) -> bool:
    """Whether a model row's artifact path is described by an export hint.

    Event Log exports historically record only the generic artifact filename
    (``xgboost_eventlog_model.json``), which every retrained version shares.
    Such a hint identifies the artifact family, not a specific version.
    """
    if not hint:
        return True
    hint_norm = str(hint).strip().replace("\\", "/")
    path_norm = str(row["path"] or "").strip().replace("\\", "/")
    if not hint_norm or not path_norm:
        return False
    return (
        path_norm == hint_norm
        or path_norm.endswith("/" + hint_norm)
        or path_norm.rsplit("/", 1)[-1] == hint_norm
    )


def find_model_by_sha256(
    conn, engine: str, digest: str | None
) -> object | None:
    """Resolve a model row from an exported artifact SHA-256, when recorded."""
    if not isinstance(digest, str) or not digest.strip():
        return None
    return conn.execute(
        "SELECT * FROM models WHERE engine = ? AND lower(sha256) = lower(?) "
        "ORDER BY (retired_at IS NULL) DESC, id DESC LIMIT 1",
        (engine, digest.strip()),
    ).fetchone()


def _audit_model(conn, engine: str, payload: dict) -> object | None:
    """Resolve the exact model hash named by ``model_audit`` in a report."""
    audit = payload.get("model_audit")
    if not isinstance(audit, dict):
        return None
    artifacts = audit.get("artifacts")
    if not isinstance(artifacts, dict):
        return None
    artifact_name = None
    if engine == "eventlog":
        artifact_name = "xgboost_eventlog_model.json"
    elif engine == "memory":
        memory = audit.get("memory")
        if isinstance(memory, dict):
            selection = memory.get("model_selection")
            if isinstance(selection, str) and selection:
                artifact_name = selection
        if not artifact_name:
            for candidate in (
                "xgboost_memory_full_model.json",
                "xgboost_memory_model.json",
            ):
                if candidate in artifacts:
                    artifact_name = candidate
                    break
    if not artifact_name:
        return None
    info = artifacts.get(artifact_name)
    digest = info.get("sha256") if isinstance(info, dict) else None
    return find_model_by_sha256(conn, engine, digest)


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
        model_link=link,
        evaluation_kind="unknown",
        score_source="investigation_case_summary.json",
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
        model_link=model_link,
        evaluation_kind="unknown",
        score_source="investigation_case_summary.json",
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
          AND feature_id IS NOT NULL
        """
    )
    conn.commit()
    return models_updated


def model_role(path_name: str | None) -> str:
    """``xgboost_memory_full_model.json`` -> ``full``; everything else default."""
    stem = Path(path_name or "").stem.lower()
    return "full" if stem.endswith("_full_model") else "default"


def apply_validation_status(conn) -> int:
    """Attach the audited validation state to every active registry model."""
    updated = 0
    rows = conn.execute(
        "SELECT DISTINCT m.id, m.engine FROM model_registry r "
        "JOIN models m ON m.id = r.model_id"
    ).fetchall()
    for row in rows:
        status, note = MODEL_VALIDATION.get(
            row["engine"], ("unvalidated", "No validation recorded for this engine.")
        )
        conn.execute(
            "UPDATE models SET validation_status = ?, validation_note = ? WHERE id = ?",
            (status, note, int(row["id"])),
        )
        updated += 1
    conn.commit()
    return updated


_REMOVED_NESTED_TOKENS = (
    "xgboost_host",
    "host_feature",
    "host_training",
    "host_web",
    "host_model",
)
_REMOVED_NOTE_RE = re.compile(r"\bhost[ -]model\b", re.I)


def _scrub_removed_value(value, parent_key: str | None = None):
    """Drop nested references to removed engines from decoded JSON.

    Removed engines appear in three nested shapes in legacy outputs: a
    top-level ``host`` result block, per-case keys inside batch reports, and
    a removed-engine entry inside ``context_only`` maps or model artifact
    lists. Note/limitation sentences about the removed model are dropped as
    well so the audit text matches the engines that still exist.
    """
    if isinstance(value, dict):
        cleaned: dict = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            lower = key.lower()
            if lower in REMOVED_ENGINES:
                continue
            if any(token in lower for token in _REMOVED_NESTED_TOKENS):
                continue
            if lower == "context_only" and isinstance(raw_value, dict):
                kept = {
                    name: item
                    for name, item in raw_value.items()
                    if str(name).lower() not in REMOVED_ENGINES
                }
                cleaned[key] = kept
                continue
            if lower == "engine_match" and isinstance(raw_value, dict):
                kept = {
                    name: item
                    for name, item in raw_value.items()
                    if str(name).lower() not in REMOVED_ENGINES
                }
                cleaned[key] = kept
                continue
            cleaned[key] = _scrub_removed_value(raw_value, lower)
        return cleaned
    if isinstance(value, list):
        items = []
        for item in value:
            if isinstance(item, str) and _REMOVED_NOTE_RE.search(item):
                continue
            items.append(_scrub_removed_value(item, parent_key))
        return items
    if isinstance(value, str) and _REMOVED_NOTE_RE.search(value):
        sentences = re.split(r"(?<=[.!?])\s+", value)
        return " ".join(
            sentence for sentence in sentences if not _REMOVED_NOTE_RE.search(sentence)
        ).strip()
    return value


def _scrub_removed_nested(conn) -> int:
    """Scrub removed-engine blocks embedded in JSON columns of surviving rows."""
    updated = 0
    for row in conn.execute(
        "SELECT id, config_json, reasons_json FROM runs "
        "WHERE config_json LIKE '%host%' OR reasons_json LIKE '%host%'"
    ).fetchall():
        row_id = int(row["id"])
        changes: dict[str, str] = {}
        for column in ("config_json", "reasons_json"):
            raw = row[column]
            if not isinstance(raw, str) or "host" not in raw.lower():
                continue
            try:
                decoded = json.loads(raw)
            except (TypeError, ValueError):
                continue
            scrubbed = _scrub_removed_value(decoded)
            encoded = json.dumps(scrubbed, ensure_ascii=False)
            if encoded != raw:
                changes[column] = encoded
        if changes:
            assignments = ", ".join(f"{column} = ?" for column in changes)
            conn.execute(
                f"UPDATE runs SET {assignments} WHERE id = ?",
                (*changes.values(), row_id),
            )
            updated += 1

    for row in conn.execute(
        "SELECT id, payload_json, metadata_json FROM documents "
        "WHERE payload_json LIKE '%host%' OR metadata_json LIKE '%host%'"
    ).fetchall():
        row_id = int(row["id"])
        changes = {}
        for column in ("payload_json", "metadata_json"):
            raw = row[column]
            if not isinstance(raw, str) or "host" not in raw.lower():
                continue
            try:
                decoded = json.loads(raw)
            except (TypeError, ValueError):
                continue
            scrubbed = _scrub_removed_value(decoded)
            encoded = json.dumps(scrubbed, ensure_ascii=False)
            if encoded != raw:
                changes[column] = encoded
        if changes:
            assignments = ", ".join(f"{column} = ?" for column in changes)
            conn.execute(
                f"UPDATE documents SET {assignments} WHERE id = ?",
                (*changes.values(), row_id),
            )
            updated += 1
    return updated


def _removed_path_clause(columns: tuple[str, ...]) -> tuple[str, list[str]]:
    clauses: list[str] = []
    params: list[str] = []
    for column in columns:
        for token in REMOVED_PATH_TOKENS:
            clauses.append(f"lower(COALESCE({column}, '')) LIKE ?")
            params.append(f"%{token}%")
    return " OR ".join(clauses), params


def purge_removed_engines(conn) -> int:
    """Delete every row belonging to engines removed from the repository.

    The project keeps historical models for engines that still exist, but a
    removed engine is not history the reader should surface. Deletion order
    respects the foreign keys and only drops cases that become empty after the
    removed engine's runs/features are gone. Returns the number of deleted rows.
    """
    engines = tuple(sorted(REMOVED_ENGINES))
    names = tuple(sorted(REMOVED_DATASET_NAMES))
    eng_ph = ",".join("?" for _ in engines)
    name_ph = ",".join("?" for _ in names)
    total = 0

    touched_cases: set[int] = set()
    for table in ("runs", "features"):
        rows = conn.execute(
            f"SELECT DISTINCT case_id FROM {table} "
            f"WHERE lower(COALESCE(engine, '')) IN ({eng_ph}) AND case_id IS NOT NULL",
            engines,
        ).fetchall()
        touched_cases.update(int(row[0]) for row in rows)
    removed_model_ids = [
        int(row[0])
        for row in conn.execute(
            f"SELECT id FROM models WHERE lower(COALESCE(engine, '')) IN ({eng_ph})",
            engines,
        ).fetchall()
    ]
    removed_model_ph = ",".join("?" for _ in removed_model_ids) or "NULL"

    statements: list[tuple[str, tuple]] = [
        (
            f"DELETE FROM feature_values WHERE feature_id IN "
            f"(SELECT id FROM features WHERE lower(COALESCE(engine, '')) IN ({eng_ph}))",
            engines,
        ),
        (
            f"DELETE FROM alerts WHERE run_id IN "
            f"(SELECT id FROM runs WHERE lower(COALESCE(engine, '')) IN ({eng_ph}))",
            engines,
        ),
        (
            f"DELETE FROM runs WHERE lower(COALESCE(engine, '')) IN ({eng_ph})",
            engines,
        ),
    ]
    if removed_model_ids:
        statements.extend(
            [
                (
                    f"UPDATE runs SET model_id = NULL WHERE model_id IN ({removed_model_ph})",
                    tuple(removed_model_ids),
                ),
                (
                    f"UPDATE models SET dataset_id = NULL WHERE dataset_id IN "
                    f"(SELECT dataset_id FROM models WHERE id IN ({removed_model_ph}) "
                    "AND dataset_id IS NOT NULL)",
                    tuple(removed_model_ids),
                ),
            ]
        )
    statements.extend(
        [
            (
                f"DELETE FROM model_registry WHERE lower(COALESCE(engine, '')) IN ({eng_ph})"
                f"{' OR model_id IN (' + removed_model_ph + ')' if removed_model_ids else ''}",
                engines + tuple(removed_model_ids),
            ),
            (
                f"DELETE FROM features WHERE lower(COALESCE(engine, '')) IN ({eng_ph})",
                engines,
            ),
            (
                f"DELETE FROM models WHERE lower(COALESCE(engine, '')) IN ({eng_ph})",
                engines,
            ),
        ]
    )

    doc_path_sql, doc_path_params = _removed_path_clause(("path", "name"))
    statements.append(
        (
            f"DELETE FROM documents WHERE lower(COALESCE(engine, '')) IN ({eng_ph}) "
            f"OR {doc_path_sql}",
            engines + tuple(doc_path_params),
        )
    )
    dataset_path_sql, dataset_path_params = _removed_path_clause(("path",))
    statements.append(
        (
            f"DELETE FROM datasets WHERE lower(COALESCE(name, '')) IN ({name_ph}) "
            f"OR {dataset_path_sql}",
            names + tuple(dataset_path_params),
        )
    )
    artifact_path_sql, artifact_path_params = _removed_path_clause(("path", "name"))
    statements.append(
        (
            f"DELETE FROM artifacts WHERE lower(COALESCE(family, '')) IN ({eng_ph}) "
            f"OR {artifact_path_sql}",
            engines + tuple(artifact_path_params),
        )
    )
    sync_path_sql, sync_path_params = _removed_path_clause(("path",))
    statements.append(
        (
            f"DELETE FROM sync_state WHERE {sync_path_sql}",
            tuple(sync_path_params),
        )
    )

    for sql, params in statements:
        cursor = conn.execute(sql, params)
        if cursor.rowcount and cursor.rowcount > 0:
            total += int(cursor.rowcount)

    for case_id in sorted(touched_cases):
        still_used = conn.execute(
            "SELECT 1 FROM runs WHERE case_id = ? "
            "UNION ALL SELECT 1 FROM features WHERE case_id = ? "
            "UNION ALL SELECT 1 FROM artifacts WHERE case_id = ? "
            "UNION ALL SELECT 1 FROM documents WHERE case_id = ? LIMIT 1",
            (case_id, case_id, case_id, case_id),
        ).fetchone()
        if still_used is None:
            cursor = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            total += max(int(cursor.rowcount or 0), 0)
    total += _scrub_removed_nested(conn)
    conn.commit()
    return total


def _model_artifact_matches(row) -> bool:
    """Return True when the row's recorded hash matches the file on disk.

    A retrain after reverting to an earlier artifact can produce a row whose
    path and sha256 match an older registry entry. Selecting purely by highest
    id would leave that stale row active even though the artifact on disk is
    the earlier one.
    """
    path = row["path"]
    expected = row["sha256"]
    if not path or not expected:
        return False
    artifact = PROJECT_ROOT / str(path)
    try:
        return artifact.is_file() and sha256_file(artifact).lower() == str(expected).lower()
    except OSError:
        return False


def refresh_model_registry(conn) -> dict[str, int]:
    """Choose the active model per engine/role and retire older artifacts.

    ``full`` variants (memory) are separate roles and stay active
    alongside the default artifact. Other rows in the same engine/role are
    historical; they remain queryable but are marked ``retired_at``. Rows for
    engines removed from the repository are purged instead of retained.

    When the on-disk artifact matches one or more rows, prefer those rows over
    stale history with a higher id. Fall back to the newest id when the file is
    absent (for example in synthetic test databases).
    """
    purge_removed_engines(conn)
    rows = conn.execute(
        "SELECT id, engine, path, version, sha256, manifest_path, retired_at "
        "FROM models ORDER BY id"
    ).fetchall()
    groups: dict[tuple[str, str], list] = {}
    retired = 0
    for row in rows:
        engine = row["engine"] or "unknown"
        if engine not in SUPPORTED_ENGINES:
            continue
        role = model_role(row["path"] or row["version"])
        groups.setdefault((engine, role), []).append(row)

    active = 0
    valid: set[tuple[str, str]] = set()
    for (engine, role), members in groups.items():
        current = [member for member in members if _model_artifact_matches(member)]
        candidates = current or members
        chosen = max(candidates, key=lambda item: int(item["id"]))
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
    apply_validation_status(conn)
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


def _as_float(value, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _eventlog_feature_payload(
    entry: dict,
    capture: str,
    source: str,
    model_schema: str | None = None,
    case_name: str | None = None,
) -> tuple[dict, str, str]:
    """Return a payload whose ``features`` are the actual model input.

    The deployed eventlog model consumes 26 derived features. Raw family counts
    alone are not a model vector, so they are stored as ``eventlog-raw-v1`` and
    marked ``raw_counts`` rather than being mislabelled with the model schema.
    """
    families = entry.get("features")
    if not isinstance(families, dict) or not families:
        families = entry.get("family_totals")
    if not isinstance(families, dict):
        families = {}
    signals = entry.get("signals") if isinstance(entry.get("signals"), dict) else {}
    baseline_families = entry.get("baseline_family_totals")
    baseline_signals = entry.get("baseline_signals")
    baseline_total = _as_float(entry.get("baseline_total_events"))

    has_family_counts = any(name in families for name in EVENTLOG_FAMILIES)
    # Baseline deltas need baseline family counts. A positive baseline total
    # with no family breakdown is not enough to derive them honestly.
    can_derive = has_family_counts and (
        baseline_total <= 0 or isinstance(baseline_families, dict)
    )

    common = {
        "engine": "eventlog",
        "source": source,
        "signals": signals,
        "total_events": entry.get("total_events"),
        "window_minutes": entry.get("window_minutes"),
        "baseline_total_events": entry.get("baseline_total_events"),
        "baseline_minutes": entry.get("baseline_minutes"),
        "baseline_family_totals": baseline_families,
        "baseline_signals": baseline_signals,
    }
    common = {key: value for key, value in common.items() if value is not None}
    if case_name:
        common["case"] = case_name
    else:
        common["capture"] = capture

    if can_derive:
        derived = derive_model_features(
            {
                "total_events": entry.get("total_events"),
                "window_minutes": entry.get("window_minutes"),
                "family_totals": families,
                "signals": signals,
                "baseline_total_events": entry.get("baseline_total_events"),
                "baseline_minutes": entry.get("baseline_minutes"),
                "baseline_family_totals": baseline_families or {},
                "baseline_signals": baseline_signals or {},
            }
        )
        schema = model_schema or EVENTLOG_DERIVED_SCHEMA
        payload = {
            **common,
            "schema_version": schema,
            "derivation": "app.parsers.eventlog_features.derive_model_features",
            "features": derived,
            "raw_features": families,
        }
        return payload, schema, "model_vector"

    payload = {
        **common,
        "schema_version": EVENTLOG_RAW_SCHEMA,
        "features": families,
    }
    return payload, EVENTLOG_RAW_SCHEMA, "raw_counts"


def _ensure_feature(
    conn,
    case_id: int,
    engine: str,
    payload: dict,
    schema: str,
    status: str,
) -> tuple[int, bool]:
    """Reuse a feature row with the same vector, correcting its metadata.

    Returns ``(feature_id, created)``. Reusing by vector keeps re-imports
    idempotent while still fixing a row whose old schema label was wrong.
    """
    wanted = payload.get("features")
    if isinstance(wanted, dict) and wanted:
        rows = conn.execute(
            "SELECT id, payload_json, schema_version, feature_status FROM features "
            "WHERE case_id = ? AND engine = ? ORDER BY id",
            (case_id, engine),
        ).fetchall()
        for row in rows:
            try:
                existing = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                continue
            if isinstance(existing.get("features"), dict) and existing["features"] == wanted:
                if row["schema_version"] != schema or row["feature_status"] != status:
                    conn.execute(
                        "UPDATE features SET schema_version = ?, feature_status = ? "
                        "WHERE id = ?",
                        (schema, status, int(row["id"])),
                    )
                    conn.commit()
                return int(row["id"]), False
    before = conn.total_changes
    feature_id = store.record_features(
        conn,
        case_id,
        engine,
        payload,
        schema_version=schema,
        feature_status=status,
    )
    return feature_id, conn.total_changes > before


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

    for engine in ("eventlog",):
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
            case_meta = {
                "capture": capture,
                "training_membership": "in_sample",
            }
            for key in ("window_start", "total_events", "window_minutes"):
                if entry.get(key) is not None:
                    case_meta[key] = entry.get(key)
            case_id = store.upsert_case(
                conn,
                case_name,
                label=case_label,
                source=rel,
                notes=(
                    "Atomic Red Team capture; included in eventlog training, "
                    "so the deployed scores are in-sample."
                ),
                kind="capture",
                split_role="train",
                metadata=case_meta,
            )

            external_id = f"{engine}:{capture}"
            existing = conn.execute(
                "SELECT id, feature_id, model_id, dataset_id, source_document_id, "
                "external_id, thresholds_json, feature_version, model_link, "
                "probability, ground_truth_label, risk, verdict, config_json, "
                "evaluation_kind, score_source, holdout_kind, holdout_probability, "
                "holdout_risk, holdout_verdict "
                "FROM runs WHERE engine = ? AND external_id = ?",
                (engine, external_id),
            ).fetchone()

            hint = entry.get("model_used")
            hint = hint if isinstance(hint, str) and hint else None
            model = _audit_model(conn, engine, entry)
            link = "model_used" if model is not None else None
            if (
                model is None
                and existing is not None
                and existing["model_id"] is not None
            ):
                # Exports without a content-hash pin do not prove which
                # registry row produced old scores. Keep the recorded link
                # instead of silently reassigning history when a newer model
                # becomes active at the same artifact path.
                recorded = conn.execute(
                    "SELECT * FROM models WHERE id = ?",
                    (int(existing["model_id"]),),
                ).fetchone()
                if recorded is not None and _model_matches_hint(recorded, hint):
                    model = recorded
                    link = existing["model_link"]
            if model is None:
                model, link = find_model(conn, engine, hint)
            model_id = int(model["id"]) if model is not None else None
            dataset_id = model["dataset_id"] if model is not None else None
            model_schema = (
                model["feature_schema_version"] if model is not None else None
            )
            link = _scoring_link(link)

            probability = _capture_probability(entry)
            risk = _capture_risk(entry, probability)
            verdict = str(entry.get("verdict") or "").upper() or None
            config = {
                "capture": capture,
                "source": rel,
                "threat_level": entry.get("threat_level"),
            }
            if entry.get("total_events") is not None:
                config["total_events"] = entry.get("total_events")

            feature_payload, feature_schema, feature_status = (
                _eventlog_feature_payload(entry, capture, rel, model_schema)
            )
            feature_id = None
            if feature_payload.get("features"):
                feature_id, created = _ensure_feature(
                    conn, case_id, engine, feature_payload,
                    feature_schema, feature_status,
                )
                if created:
                    counts["scoring_features"] += 1
            feature_version = feature_schema if feature_id else None

            evaluation_kind = "in_sample"
            score_source = rel
            holdout_kind = None
            holdout_probability = None
            holdout_risk = None
            holdout_verdict = None
            if engine == "eventlog":
                loo = entry.get("leave_one_capture_out_probability")
                if isinstance(loo, (int, float)) and not isinstance(loo, bool):
                    holdout_kind = "leave_one_capture_out"
                    holdout_probability = float(loo)
                    holdout_risk = round(float(loo) * 100.0, 2)
                    holdout_verdict = (
                        str(entry.get("leave_one_capture_out_verdict") or "").upper()
                        or None
                    )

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
                "evaluation_kind": evaluation_kind,
                "score_source": score_source,
                "holdout_kind": holdout_kind,
                "holdout_probability": holdout_probability,
                "holdout_risk": holdout_risk,
                "holdout_verdict": holdout_verdict,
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
                    evaluation_kind=evaluation_kind,
                    score_source=score_source,
                    holdout_kind=holdout_kind,
                    holdout_probability=holdout_probability,
                    holdout_risk=holdout_risk,
                    holdout_verdict=holdout_verdict,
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
                    evaluation_kind=evaluation_kind,
                    score_source=score_source,
                    holdout_kind=holdout_kind,
                    holdout_probability=holdout_probability,
                    holdout_risk=holdout_risk,
                    holdout_verdict=holdout_verdict,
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
    labelled captures, per-engine feature vectors and verdicts. The captures
    are external to the repository, but they are not automatically independent
    of training; the stored split role says the independence is unverified.
    Only metadata already present in the JSON is stored; raw images and dumps
    are never read. Idempotent on ``(engine, external_id)``.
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
        case_meta = {
            key: capture[key]
            for key in (
                "hostname", "start_utc", "end_utc", "label", "expected_class",
                "memory_sha256", "kape_files", "kape_mb",
            )
            if capture.get(key) is not None
        }
        case_id = store.upsert_case(
            conn,
            case_name,
            label=label,
            source=rel,
            notes=(
                "External test capture; scores imported from "
                "test_samples_results.json. Independence from training is "
                "unverified (same-machine holdout suspected)."
            ),
            kind="case",
            split_role="holdout_same_machine_suspected",
            metadata=case_meta,
        )

        for engine in ("eventlog", "memory"):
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
            model = _audit_model(conn, engine, payload)
            if model is not None:
                link = "model_used"
            else:
                model, link = find_model(conn, engine, hint)
            model_id = int(model["id"]) if model is not None else None
            dataset_id = model["dataset_id"] if model is not None else None
            model_schema = (
                model["feature_schema_version"] if model is not None else None
            )
            if link == "model_used":
                link = "test_sample_model_used"

            feature_id = None
            feature_schema = None
            feature_payload = None
            if engine == "eventlog":
                feature_payload, feature_schema, feature_status = (
                    _eventlog_feature_payload(
                        result, case_name, rel, model_schema, case_name=case_name
                    )
                )
            if feature_payload is not None and feature_payload.get("features"):
                feature_id, created = _ensure_feature(
                    conn, case_id, engine, feature_payload,
                    feature_schema, feature_status,
                )
                if created:
                    counts["test_features"] += 1
            feature_version = feature_schema if feature_id else None
            evaluation_kind = "holdout_same_machine_suspected"
            score_source = rel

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
                "reasons_json, evaluation_kind, score_source FROM runs "
                "WHERE engine = ? AND external_id = ?",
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
                "evaluation_kind": evaluation_kind,
                "score_source": score_source,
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
                        reasons_json = ?,
                        evaluation_kind = ?,
                        score_source = ?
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
                        evaluation_kind,
                        score_source,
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
                    evaluation_kind=evaluation_kind,
                    score_source=score_source,
                )
                counts["test_runs"] += 1

    return counts


def _payload_features(payload: dict) -> dict | None:
    features = payload.get("features")
    if isinstance(features, dict):
        return features
    family_totals = payload.get("family_totals")
    return family_totals if isinstance(family_totals, dict) else None


def normalize_feature_metadata(conn) -> int:
    """Make each feature row's schema/status describe its actual payload."""
    updated = 0
    rows = conn.execute(
        "SELECT id, engine, payload_json, schema_version, feature_status FROM features"
    ).fetchall()
    for row in rows:
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            continue
        features = _payload_features(payload) if isinstance(payload, dict) else None
        schema = row["schema_version"]
        status = row["feature_status"]

        if row["engine"] == "eventlog":
            if features and all(name in features for name in EVENTLOG_MODEL_FEATURES):
                schema, status = EVENTLOG_DERIVED_SCHEMA, "model_vector"
            elif features and any(name in features for name in EVENTLOG_FAMILIES):
                schema, status = EVENTLOG_RAW_SCHEMA, "raw_counts"
            elif features:
                status = "unclassified"
        elif status is None:
            status = "unclassified"

        if schema != row["schema_version"] or status != row["feature_status"]:
            conn.execute(
                "UPDATE features SET schema_version = ?, feature_status = ? WHERE id = ?",
                (schema, status, int(row["id"])),
            )
            updated += 1
    conn.commit()
    return updated


def sync_feature_versions(conn) -> None:
    """Enforce ``runs.feature_version == features.schema_version``."""
    conn.execute(
        """
        UPDATE runs
        SET feature_version = (
            SELECT f.schema_version FROM features f WHERE f.id = runs.feature_id
        )
        WHERE feature_id IS NOT NULL
        """
    )
    conn.execute(
        "UPDATE runs SET feature_version = NULL WHERE feature_id IS NULL"
    )
    conn.commit()


def mark_missing_datasets(conn, root: Path = PROJECT_ROOT) -> int:
    """Mark present datasets whose local file disappeared as missing.

    Row and label metadata is retained for the audit trail; only the status
    changes so the reader cannot present a deleted source file as available.
    """
    updated = 0
    rows = conn.execute(
        "SELECT id, path, label_counts_json FROM datasets"
    ).fetchall()
    for row in rows:
        raw_path = str(row["path"] or "")
        if not raw_path:
            continue
        try:
            summary = json.loads(row["label_counts_json"] or "{}")
        except (TypeError, ValueError):
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        if summary.get("status") not in ("present", "present_rows_unknown"):
            continue
        path = Path(raw_path)
        target = path if path.is_absolute() else root / path
        if target.is_file():
            continue
        summary["status"] = "missing"
        conn.execute(
            "UPDATE datasets SET label_counts_json = ? WHERE id = ?",
            (json.dumps(summary, ensure_ascii=False, default=str), int(row["id"])),
        )
        updated += 1
    if updated:
        conn.commit()
    return updated


def finalize_provenance(conn, root: Path = PROJECT_ROOT) -> dict[str, int]:
    """Purge removed engines, normalize feature metadata and relink runs."""
    purged = purge_removed_engines(conn)
    normalized = normalize_feature_metadata(conn)
    sync_feature_versions(conn)
    missing_datasets = mark_missing_datasets(conn, root)
    return {
        "removed_purged": purged,
        "features_normalized": normalized,
        "datasets_missing": missing_datasets,
    }


def _training_hosts(conn, root: Path = PROJECT_ROOT) -> set[str]:
    """Read host names from the active eventlog training dataset.

    Only repo-relative dataset paths are opened; row data is read transiently
    and never stored. A missing or header-less file is skipped.
    """
    hosts: set[str] = set()
    rows = conn.execute(
        "SELECT DISTINCT d.path FROM datasets d "
        "JOIN models m ON m.dataset_id = d.id "
        "WHERE m.retired_at IS NULL AND m.engine = 'eventlog'"
    ).fetchall()
    for row in rows:
        path = Path(str(row["path"] or ""))
        if not path.name or path.is_absolute():
            continue
        target = root / path
        if not target.is_file():
            continue
        try:
            opener = gzip.open if target.suffix == ".gz" else open
            with opener(target, "rt", encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)
                if "host" not in (reader.fieldnames or []):
                    continue
                for record in reader:
                    host = str(record.get("host") or "").strip()
                    if host:
                        hosts.add(host.casefold())
        except (OSError, UnicodeDecodeError, csv.Error):
            continue
    return hosts


def audit_provenance(conn, root: Path = PROJECT_ROOT) -> list[dict]:
    """Return concrete provenance violations that make a run irreproducible."""
    issues: list[dict] = []
    rows = conn.execute(
        """
        SELECT r.id, r.engine, r.case_id, r.feature_id, r.feature_version,
               r.evaluation_kind, r.holdout_kind, r.holdout_probability,
               f.schema_version AS feature_schema, f.case_id AS feature_case,
               f.engine AS feature_engine, f.feature_status, f.payload_json
        FROM runs r
        LEFT JOIN features f ON f.id = r.feature_id
        ORDER BY r.id
        """
    ).fetchall()
    for row in rows:
        run_id = int(row["id"])
        if not row["evaluation_kind"]:
            issues.append({
                "kind": "missing_evaluation_kind", "run_id": run_id,
                "detail": "run does not say whether its score is in-sample or holdout",
            })
        if row["holdout_kind"] and row["holdout_probability"] is None:
            issues.append({
                "kind": "missing_holdout_score", "run_id": run_id,
                "detail": f"{row['holdout_kind']} declared without a probability",
            })
        if not row["feature_id"]:
            continue
        if row["feature_version"] != row["feature_schema"]:
            issues.append({
                "kind": "feature_version_mismatch", "run_id": run_id,
                "detail": (
                    f"run says {row['feature_version']!r}, feature row says "
                    f"{row['feature_schema']!r}"
                ),
            })
        if row["feature_case"] != row["case_id"] or row["feature_engine"] != row["engine"]:
            issues.append({
                "kind": "feature_link_mismatch", "run_id": run_id,
                "detail": "feature row belongs to a different case or engine",
            })
        if row["feature_status"] == "model_vector":
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                payload = {}
            features = _payload_features(payload) or {}
            if row["engine"] == "eventlog":
                expected = EVENTLOG_MODEL_FEATURES
            else:
                expected = ()
            missing = [name for name in expected if name not in features]
            if missing:
                issues.append({
                    "kind": "incomplete_model_vector", "run_id": run_id,
                    "detail": f"missing model features: {', '.join(missing[:6])}",
                })

    for row in conn.execute(
        "SELECT m.id, m.engine FROM model_registry r JOIN models m ON m.id = r.model_id "
        "WHERE m.validation_status IS NULL"
    ):
        issues.append({
            "kind": "missing_model_validation", "model_id": int(row["id"]),
            "detail": f"active {row['engine']} model has no validation status",
        })

    for row in conn.execute(
        "SELECT id, name FROM cases WHERE source LIKE '%test_samples_results.json' "
        "AND split_role IS NULL"
    ):
        issues.append({
            "kind": "missing_split_role", "case_id": int(row["id"]),
            "detail": f"test case {row['name']} has no split role",
        })

    # Leakage check: a holdout case whose host is present in a training dataset
    # is not a holdout at all.
    training_hosts = _training_hosts(conn, root)
    if training_hosts:
        for row in conn.execute(
            "SELECT id, name, metadata_json FROM cases "
            "WHERE split_role LIKE 'holdout%'"
        ):
            try:
                metadata = json.loads(row["metadata_json"] or "{}")
            except (TypeError, ValueError):
                metadata = {}
            host = metadata.get("hostname") or metadata.get("host")
            if host and str(host).casefold() in training_hosts:
                issues.append({
                    "kind": "holdout_host_in_training", "case_id": int(row["id"]),
                    "detail": (
                        f"{row['name']} holdout host {host!r} also appears in a "
                        "training dataset"
                    ),
                })
    return issues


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
        "features_normalized": 0,
        "removed_purged": 0,
        "datasets_added": 0,
        "datasets_updated": 0,
    }
    if CASE_ROOT.exists():
        for case_dir in sorted(path for path in CASE_ROOT.iterdir() if path.is_dir()):
            feature_files = discover_feature_files(case_dir)
            if not feature_files:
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
    # Imports can leave feature metadata stale; normalize once at the end so
    # the stored schema/status always describes the payload it sits beside.
    counts.update(finalize_provenance(conn))
    return counts


def print_audit(conn) -> int:
    """Print provenance violations and return the issue count."""
    issues = audit_provenance(conn)
    if not issues:
        print("Provenance audit: no issues")
        return 0
    print(f"Provenance audit: {len(issues)} issue(s)")
    for issue in issues:
        target = issue.get("run_id") or issue.get("model_id") or issue.get("case_id")
        print(f"  [{issue['kind']}] #{target}: {issue['detail']}")
    return len(issues)


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill the case database.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument("--skip-models", action="store_true")
    parser.add_argument(
        "--audit",
        action="store_true",
        help="only report provenance violations; do not import anything",
    )
    args = parser.parse_args()

    db_path = init_db(args.db)
    conn = connect(db_path)
    try:
        if args.audit:
            issue_count = print_audit(conn)
            raise SystemExit(1 if issue_count else 0)
        counts = run_backfill(conn, skip_models=args.skip_models)
        issue_count = print_audit(conn)
    finally:
        conn.close()

    print(f"Database        : {db_path}")
    print(f"Features added  : {counts['features']}")
    print(f"Features fixed  : {counts['features_normalized']}")
    print(f"Removed purged  : {counts.get('removed_purged', 0)}")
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
    raise SystemExit(1 if issue_count else 0)


if __name__ == "__main__":
    main()
