"""Backfill the case database from data already on disk.

Scans:
  - data/parsed_json/<case>/*features*.json       -> features (+ artifacts if host_web/)
  - data/parsed_json/**/investigation_case_summary.json -> runs + alerts
  - backend/app/models/xgboost_*_model.json       -> models
  - backend/app/models/*_training_data.csv        -> datasets

Idempotent: re-running skips identical features, artifacts and runs.

Usage:
    python scripts/db_backfill.py
    python scripts/db_backfill.py --skip-models
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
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


def ingest_models(conn) -> tuple[int, int]:
    models = 0
    datasets = 0
    if not MODELS_DIR.exists():
        return models, datasets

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

    for path in sorted(MODELS_DIR.glob("*_training_data.csv")):
        rel = relative(path)
        existing = conn.execute(
            "SELECT id FROM datasets WHERE name = ? AND path = ?",
            (path.stem, rel),
        ).fetchone()
        if existing:
            continue
        count = 0
        labels: dict[str, int] = {}
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                count += 1
                label = str(row.get("label", "unknown"))
                labels[label] = labels.get(label, 0) + 1
        store.record_dataset(
            conn, name=path.stem, path=rel, rows=count, label_counts=labels
        )
        datasets += 1

    return models, datasets


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill the case database.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument("--skip-models", action="store_true")
    args = parser.parse_args()

    db_path = init_db(args.db)
    conn = connect(db_path)
    feature_count = 0
    artifact_count = 0
    run_count = 0
    alert_count = 0

    try:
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
                    feature_count += 1
            if artifact_dir.exists():
                artifact_count += store.add_artifacts(
                    conn, case_id, iter_artifact_rows(artifact_dir)
                )

            summary = case_dir / "investigation_case_summary.json"
            if summary.exists():
                result = ingest_summary(conn, summary, case_dir.name, "data/parsed_json")
                if result:
                    _, alerts, created = result
                    run_count += 1 if created else 0
                    alert_count += alerts

        legacy_summary = CASE_ROOT / "investigation_case_summary.json"
        if legacy_summary.exists():
            result = ingest_summary(
                conn, legacy_summary, "legacy_memory_summary", "data/parsed_json (root)"
            )
            if result:
                _, alerts, created = result
                run_count += 1 if created else 0
                alert_count += alerts

        model_count = dataset_count = 0
        if not args.skip_models:
            model_count, dataset_count = ingest_models(conn)
    finally:
        conn.close()

    print(f"Database        : {db_path}")
    print(f"Features added  : {feature_count}")
    print(f"Artifacts added : {artifact_count}")
    print(f"Runs added      : {run_count}")
    print(f"Alerts added    : {alert_count}")
    if not args.skip_models:
        print(f"Models added    : {model_count}")
        print(f"Datasets added  : {dataset_count}")


if __name__ == "__main__":
    main()
