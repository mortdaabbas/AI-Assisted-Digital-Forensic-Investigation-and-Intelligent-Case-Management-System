"""Backfill the case database from data already on disk.

Scans:
  - data/parsed_json/<case>/*features*.json       -> features (+ artifacts if host_web/)
  - data/parsed_json/**/investigation_case_summary.json -> runs + alerts
  - backend/app/models/xgboost_*_model.json       -> models
  - DATASET_REGISTRY                              -> datasets (incl. missing)

Idempotent: re-running skips identical features, artifacts and runs.

Usage:
    python scripts/db_backfill.py
    python scripts/db_backfill.py --skip-models
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import tarfile
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, init_db  # noqa: E402
from app.db import store  # noqa: E402
from app.db.ingest import (  # noqa: E402
    discover_feature_files,
    feature_engine,
    iter_artifact_rows,
    load_feature_payload,
    sha256_file,
)

VERDICT_RANK = {"BENIGN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
CASE_ROOT = PROJECT_ROOT / "data" / "parsed_json"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"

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
        return str(path)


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
    existing = conn.execute(
        "SELECT id FROM runs WHERE case_id = ? AND engine = ? AND config_json = ?",
        (case_id, "memory", config_json),
    ).fetchone()
    if existing:
        return int(existing["id"]), 0, False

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
        config=config,
        risk=max(scores) if scores else None,
        verdict=verdict,
        reasons=reasons,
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


def ingest_models(conn) -> int:
    models = 0
    if not MODELS_DIR.exists():
        return models

    for path in sorted(MODELS_DIR.glob("xgboost_*_model.json")):
        digest = sha256_file(path)
        rel = relative(path)
        existing = conn.execute(
            "SELECT id FROM models WHERE path = ? AND sha256 = ?", (rel, digest)
        ).fetchone()
        if existing:
            continue
        store.record_model(
            conn,
            engine=engine_from_model(path.name),
            version=path.stem,
            path=rel,
            sha256=digest,
            trained_at=datetime.fromtimestamp(path.stat().st_mtime).isoformat(
                timespec="seconds"
            ),
        )
        models += 1

    return models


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
        counts["models"] = ingest_models(conn)
        added, updated = ingest_datasets(conn)
        counts["datasets_added"] = added
        counts["datasets_updated"] = updated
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
        print(f"Datasets added  : {counts['datasets_added']}")
        print(f"Datasets updated: {counts['datasets_updated']}")


if __name__ == "__main__":
    main()
