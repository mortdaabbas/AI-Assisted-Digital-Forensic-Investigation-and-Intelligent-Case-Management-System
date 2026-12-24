"""Smart, idempotent sync of training data and result files into the case DB.

What it does
------------
1. Re-runs the normal backfill (parsed JSON features, summaries, models and the
   dataset registry).
2. Scans ``data/results/`` (and any explicit ``--import`` paths) and classifies
   each file:
      * XGBoost model JSON          -> models + results
      * feature payload JSON        -> features + results
      * summary/verdict JSON        -> runs/alerts + results
      * feature stats JSON          -> results (metadata)
      * CSV/JSONL/JSON rows + label -> datasets + results (plain or .gz)
      * parquet / tar.gz            -> datasets + results
      * anything else               -> results (metadata only)
3. Skips unchanged files using a small ``sync_state`` table, so watch mode and
   git hooks are cheap.

The main case DB stays a metadata ledger. Large payloads are never copied:
only small JSON documents (<= 2 MB) are stored in ``documents.payload_json``.

Usage
-----
    python scripts\\db_sync.py                     # sync once
    python scripts\\db_sync.py --watch             # sync every 10 seconds
    python scripts\\db_sync.py --import path.json  # import one file now
    python scripts\\db_sync.py --install-hook      # auto-sync after git pull

Drop any result file into ``data/results/`` and it is picked up by the next
sync. Raw images, model blobs and dataset contents are never stored in the DB.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import os
import stat as stat_module
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import db_backfill  # noqa: E402
from app.db import connect, init_db, store  # noqa: E402
from app.db.ingest import sha256_file  # noqa: E402

RESULTS_ROOT = PROJECT_ROOT / "data" / "results"
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024

# Filenames that should be ignored by the inbox scanner.
IGNORED_NAMES = {"readme.md", ".gitkeep", ".gitignore", "desktop.ini"}

# Known dataset names.
KNOWN_DATASETS = {
    "eventlog": "eventlog_training_data",
    "cmdline": "cmdline_training_data",
    "memory": "memory_training_data",
}
ENGINE_ORDER = ("eventlog", "cmdline", "memory")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(PROJECT_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path.resolve()).replace("\\", "/")


def _modified_at(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds")


def _inner_suffix(path: Path) -> str:
    """Return the logical suffix, unwrapping one gzip layer."""
    name = path.name.lower()
    if name.endswith(".tar.gz"):
        return ".tar.gz"
    if name.endswith(".csv.gz"):
        return ".csv"
    if name.endswith(".jsonl.gz") or name.endswith(".ndjson.gz"):
        return ".jsonl"
    if name.endswith(".json.gz"):
        return ".json"
    return path.suffix.lower()


def _open_text(path: Path):
    """Open a plain or gzip text file for reading (UTF-8 with BOM tolerance)."""
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8-sig", newline="")
    return path.open(encoding="utf-8-sig", newline="")


def _read_json(path: Path) -> Any:
    with _open_text(path) as handle:
        return json.load(handle)


def _infer_engine(text: str) -> str | None:
    lower = text.lower()
    for engine in ENGINE_ORDER:
        if engine in lower:
            return engine
    return None


def _case_name(path: Path, payload: Any, explicit: str | None) -> str:
    if explicit:
        return explicit
    if isinstance(payload, dict):
        for key in ("case", "case_name", "Case"):
            value = payload.get(key)
            if value:
                return str(value)
    return path.stem or path.parent.name


def _dataset_name(path: Path, explicit: str | None, engine: str | None) -> str:
    if explicit:
        return explicit
    if engine in KNOWN_DATASETS:
        return KNOWN_DATASETS[engine]
    lower = path.stem.lower()
    for key in ENGINE_ORDER:
        if key in lower:
            return KNOWN_DATASETS[key]
    return path.stem


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------
def _summary_items(payload: Any) -> list[dict]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("processes", "results", "items", "findings", "alerts"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [payload]
    return []


def _looks_like_summary(payload: Any) -> bool:
    items = _summary_items(payload)
    if not items:
        return False
    keys = {"verdict", "Verdict", "risk_score", "ThreatScore", "severity", "Severity"}
    return any(keys.intersection(item.keys()) for item in items[:10])


def _looks_like_dataset_rows(payload: Any) -> bool:
    rows = payload
    if isinstance(payload, dict):
        rows = None
        for key in ("data", "rows", "records", "items"):
            if isinstance(payload.get(key), list):
                rows = payload[key]
                break
    if not isinstance(rows, list) or not rows:
        return False
    sample = [row for row in rows[:10] if isinstance(row, dict)]
    return bool(sample) and all("label" in row for row in sample)


def _json_kind(payload: Any, name: str) -> str:
    if isinstance(payload, dict):
        if "learner" in payload and "version" in payload:
            return "model"
        if "feature_names" in payload and "stats" in payload:
            return "feature_stats"
        if ("features" in payload or "values" in payload) and (
            "case" in payload or "engine" in payload
        ):
            return "features"
        if _looks_like_summary(payload):
            return "summary"
        if _looks_like_dataset_rows(payload):
            return "dataset"
    if isinstance(payload, list):
        if _looks_like_dataset_rows(payload):
            return "dataset"
        if _looks_like_summary(payload):
            return "summary"
    return "document"


# ---------------------------------------------------------------------------
# Row/label counting
# ---------------------------------------------------------------------------
def _count_json_rows(payload: Any) -> tuple[int, dict[str, int]]:
    rows = payload
    if isinstance(payload, dict):
        rows = None
        for key in ("data", "rows", "records", "items"):
            if isinstance(payload.get(key), list):
                rows = payload[key]
                break
    if not isinstance(rows, list):
        return 0, {}
    labels: dict[str, int] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        label = row.get("label")
        if label is None:
            continue
        key = str(label).strip() or "unknown"
        labels[key] = labels.get(key, 0) + 1
    return len(rows), labels


def _count_jsonl(path: Path) -> tuple[int, dict[str, int]]:
    rows = 0
    labels: dict[str, int] = {}
    with _open_text(path) as handle:
        for line in handle:
            text = line.strip()
            if not text:
                continue
            rows += 1
            try:
                item = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and item.get("label") is not None:
                key = str(item["label"]).strip() or "unknown"
                labels[key] = labels.get(key, 0) + 1
    return rows, labels


def _count_csv(path: Path) -> tuple[int, dict[str, int]]:
    rows = 0
    labels: dict[str, int] = {}
    with _open_text(path) as handle:
        for row in csv.DictReader(handle):
            rows += 1
            label = str(row.get("label", "unknown")).strip() or "unknown"
            labels[label] = labels.get(label, 0) + 1
    return rows, labels


def _count_dataset(path: Path) -> tuple[int | None, dict[str, int]]:
    suffix = _inner_suffix(path)
    if suffix == ".csv":
        return _count_csv(path)
    if suffix == ".jsonl":
        return _count_jsonl(path)
    if suffix == ".json":
        payload = _read_json(path)
        if _looks_like_dataset_rows(payload):
            return _count_json_rows(payload)
        return 0, {}
    if suffix == ".parquet":
        return db_backfill._count_parquet(path), {}
    if suffix == ".tar.gz":
        return db_backfill._count_tar_gz(path)
    return None, {}


# ---------------------------------------------------------------------------
# Importers
# ---------------------------------------------------------------------------
def _record_result(
    conn,
    path: Path,
    kind: str,
    digest: str,
    engine: str | None = None,
    case_id: int | None = None,
    payload: Any = None,
    metadata: dict | None = None,
) -> tuple[int, bool]:
    """Record the file in the Results tab, keeping payloads small."""
    stored_payload = None
    if payload is not None and kind in {"document", "feature_stats", "other"}:
        try:
            encoded = json.dumps(payload, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            encoded = ""
        if len(encoded.encode("utf-8")) <= MAX_PAYLOAD_BYTES:
            stored_payload = payload
    return store.upsert_document(
        conn,
        name=path.name,
        path=_relative(path),
        kind=kind,
        engine=engine,
        case_id=case_id,
        size_bytes=path.stat().st_size,
        sha256=digest,
        modified_at=_modified_at(path),
        payload=stored_payload,
        metadata=metadata,
    )


def _import_model(conn, path: Path, digest: str, payload: Any, engine: str | None) -> dict:
    model_id, created, updated = db_backfill.ingest_model(
        conn, path, engine_hint=engine
    )
    row = conn.execute("SELECT engine FROM models WHERE id = ?", (model_id,)).fetchone()
    engine = (row["engine"] if row else None) or engine or "unknown"
    feature_count = None
    try:
        feature_count = len(payload["learner"].get("feature_names") or [])
    except (KeyError, TypeError):
        pass
    _record_result(
        conn, path, "model", digest, engine=engine,
        metadata={"model_id": model_id, "version": path.stem, "features": feature_count},
    )
    return {
        "kind": "model",
        "created": created,
        "updated": updated,
        "id": model_id,
        "count": 1,
    }


def _import_features(
    conn, path: Path, digest: str, payload: Any, engine: str | None, case: str | None
) -> dict:
    case_name = _case_name(path, payload, case)
    engine = engine or (payload.get("engine") if isinstance(payload, dict) else None)
    engine = engine or _infer_engine(path.name) or "unknown"
    case_id = store.upsert_case(conn, case_name, source=_relative(path.parent))
    feature_id = store.record_features(conn, case_id, engine, payload)
    _record_result(
        conn, path, "features", digest, engine=engine, case_id=case_id,
        metadata={"feature_id": feature_id, "case": case_name},
    )
    return {"kind": "features", "created": True, "id": feature_id, "count": 1}


def _import_summary(
    conn, path: Path, digest: str, payload: Any, engine: str | None, case: str | None
) -> dict:
    case_name = _case_name(path, payload, case)
    engine = engine or _infer_engine(path.name) or "unknown"
    result = db_backfill.ingest_summary(conn, path, case_name, _relative(path))
    if result is not None:
        run_id, alerts, created = result
        _record_result(
            conn, path, "summary", digest, engine=engine,
            metadata={"run_id": run_id, "alerts": alerts},
        )
        return {
            "kind": "summary",
            "created": created,
            "id": run_id,
            "count": 1 if created else 0,
        }

    items = _summary_items(payload)
    scores = [
        score
        for item in items
        for score in [db_backfill.parse_score(
            item.get("ThreatScore") or item.get("risk_score")
        )]
        if score is not None
    ]
    verdict = db_backfill.worst_verdict(
        item.get("Verdict") or item.get("verdict") for item in items
    )
    case_id = store.upsert_case(conn, case_name, source=_relative(path.parent))
    config = {
        "source": _relative(path),
        "source_sha256": digest,
        "items": len(items),
    }
    config_json = json.dumps(config, ensure_ascii=False, default=str)
    existing = conn.execute(
        "SELECT id FROM runs WHERE case_id = ? AND engine = ? AND config_json = ?",
        (case_id, engine, config_json),
    ).fetchone()
    created = existing is None
    if existing:
        run_id = int(existing["id"])
        alerts = 0
    else:
        run_id = store.record_run(
            conn,
            case_id,
            engine,
            config=config,
            risk=max(scores) if scores else None,
            verdict=verdict,
            reasons=items,
        )
        alerts = 0
        for item in items:
            item_verdict = str(item.get("Verdict") or item.get("verdict") or "").upper()
            if not item_verdict or item_verdict == "BENIGN":
                continue
            store.record_alert(
                conn,
                run_id,
                severity=item.get("Severity") or item.get("severity"),
                rule="imported_verdict",
                message=str(item.get("message") or item.get("Process") or "imported finding"),
                evidence=item,
            )
            alerts += 1
    db_backfill.link_run_model(conn, run_id, engine, items)
    _record_result(
        conn, path, "summary", digest, engine=engine, case_id=case_id,
        metadata={"run_id": run_id, "alerts": alerts},
    )
    return {
        "kind": "summary",
        "created": created,
        "id": run_id,
        "count": 1 if created else 0,
    }


def _import_dataset(
    conn, path: Path, digest: str, engine: str | None, name: str | None
) -> dict:
    engine = engine or _infer_engine(path.name)
    dataset_name = _dataset_name(path, name, engine)
    rows, labels = _count_dataset(path)
    summary: dict[str, Any] = {
        "status": "present" if rows is not None else "present_rows_unknown",
        "source": _relative(path),
        "imported_from": "data/results",
        "local_path": _relative(path),
    }
    if rows is not None:
        summary["rows"] = rows
    if labels:
        summary.update(labels)
    rel_path = _relative(path)
    existing = store.get_dataset_by_name(conn, dataset_name)
    try:
        previous = json.loads((existing or {}).get("label_counts_json") or "{}")
    except (TypeError, ValueError):
        previous = {}
    registry_entry = next(
        (
            entry
            for entry in db_backfill.DATASET_REGISTRY
            if entry.get("name") == dataset_name
        ),
        None,
    )
    if registry_entry and registry_entry.get("origin"):
        summary["origin"] = db_backfill.display_path(registry_entry)
    elif previous.get("origin") and "origin" not in summary:
        summary["origin"] = previous["origin"]
    summary["local_path"] = rel_path
    if existing and existing.get("path") != rel_path:
        # A registry placeholder (for example archive/Obfuscated-MalMem2022.parquet)
        # is superseded by the exported results file, so keep one row per dataset.
        dataset_id = int(existing["id"])
        conn.execute(
            "UPDATE datasets SET path = ?, rows = ?, label_counts_json = ? WHERE id = ?",
            (
                rel_path,
                rows,
                json.dumps(summary, ensure_ascii=False, default=str),
                dataset_id,
            ),
        )
        conn.commit()
        created = False
    else:
        dataset_id, created = store.upsert_dataset(
            conn,
            name=dataset_name,
            path=rel_path,
            rows=rows,
            label_counts=summary,
        )
    _record_result(
        conn, path, "dataset", digest, engine=engine,
        metadata={
            "dataset_id": dataset_id,
            "dataset_name": dataset_name,
            "rows": rows,
            "labels": labels or None,
        },
    )
    return {
        "kind": "dataset",
        "created": created,
        "id": dataset_id,
        "count": 1 if created else 0,
    }


def _import_document(conn, path: Path, digest: str, payload: Any, kind: str) -> dict:
    metadata: dict[str, Any] = {
        "suffix": _inner_suffix(path),
        "size_bytes": path.stat().st_size,
        "sha256": digest,
    }
    if isinstance(payload, dict):
        metadata["keys"] = list(payload)[:40]
        metadata["type"] = "object"
    elif isinstance(payload, list):
        metadata["type"] = "array"
        metadata["items"] = len(payload)
    else:
        metadata["type"] = type(payload).__name__ if payload is not None else "unknown"
    document_id, created = _record_result(
        conn, path, kind, digest, engine=_infer_engine(path.name),
        payload=payload, metadata=metadata,
    )
    return {"kind": kind, "created": created, "id": document_id, "count": 1}


def import_file(
    conn,
    path: Path,
    name: str | None = None,
    engine: str | None = None,
    case: str | None = None,
) -> dict:
    """Classify and import one file. Returns a small summary dict."""
    path = path.resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    digest = sha256_file(path)
    suffix = _inner_suffix(path)

    if suffix == ".json":
        payload = _read_json(path)
        kind = _json_kind(payload, path.name)
        if kind == "model":
            return _import_model(conn, path, digest, payload, engine)
        if kind == "features":
            return _import_features(conn, path, digest, payload, engine, case)
        if kind == "summary":
            return _import_summary(conn, path, digest, payload, engine, case)
        if kind == "dataset":
            return _import_dataset(conn, path, digest, engine, name)
        if kind == "feature_stats":
            return _import_document(conn, path, digest, payload, "feature_stats")
        return _import_document(conn, path, digest, payload, "document")

    if suffix == ".jsonl":
        first = ""
        with _open_text(path) as handle:
            for line in handle:
                if line.strip():
                    first = line.strip()
                    break
        try:
            sample = json.loads(first) if first else None
        except json.JSONDecodeError:
            sample = None
        if isinstance(sample, dict) and "label" in sample:
            return _import_dataset(conn, path, digest, engine, name)
        return _import_document(conn, path, digest, sample, "document")

    if suffix == ".csv":
        with _open_text(path) as handle:
            header = next(csv.reader(handle), [])
        if "label" in [str(column).strip().lower() for column in header]:
            return _import_dataset(conn, path, digest, engine, name)
        return _import_document(conn, path, digest, None, "document")

    if suffix in {".parquet", ".tar.gz"}:
        return _import_dataset(conn, path, digest, engine, name)

    return _import_document(conn, path, digest, None, "other")


# ---------------------------------------------------------------------------
# Sync state and inbox scanning
# ---------------------------------------------------------------------------
def _state_matches(conn, path: Path, stat_result: os.stat_result) -> bool:
    row = conn.execute(
        "SELECT size_bytes, mtime_ns FROM sync_state WHERE path = ?",
        (_relative(path),),
    ).fetchone()
    if not row:
        return False
    return (
        int(row["size_bytes"] or -1) == stat_result.st_size
        and int(row["mtime_ns"] or -1) == stat_result.st_mtime_ns
    )


def _save_state(conn, path: Path, stat_result: os.stat_result, digest: str, kind: str) -> None:
    conn.execute(
        """
        INSERT INTO sync_state(path, size_bytes, mtime_ns, sha256, kind, updated_at)
        VALUES (?, ?, ?, ?, ?, datetime('now'))
        ON CONFLICT(path) DO UPDATE SET
            size_bytes = excluded.size_bytes,
            mtime_ns   = excluded.mtime_ns,
            sha256     = excluded.sha256,
            kind       = excluded.kind,
            updated_at = datetime('now')
        """,
        (_relative(path), stat_result.st_size, stat_result.st_mtime_ns, digest, kind),
    )
    conn.commit()


def _iter_files(root: Path):
    if not root.exists():
        return
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name.lower() in IGNORED_NAMES:
            continue
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        yield path


def sync_results(
    conn,
    roots: list[Path] | None = None,
    explicit: list[Path] | None = None,
    force: bool = False,
) -> dict[str, int]:
    roots = roots or [RESULTS_ROOT]
    counts = {"scanned": 0, "imported": 0, "unchanged": 0, "failed": 0}
    by_kind: dict[str, int] = {}

    files: list[Path] = []
    for root in roots:
        files.extend(_iter_files(root))
    if explicit:
        files.extend(path.resolve() for path in explicit)

    seen: set[str] = set()
    for path in files:
        key = str(path.resolve()).lower()
        if key in seen:
            continue
        seen.add(key)
        counts["scanned"] += 1
        try:
            stat_result = path.stat()
            if not force and _state_matches(conn, path, stat_result):
                counts["unchanged"] += 1
                continue
            result = import_file(conn, path)
            _save_state(
                conn, path, stat_result, sha256_file(path), result["kind"]
            )
            counts["imported"] += 1
            by_kind[result["kind"]] = by_kind.get(result["kind"], 0) + 1
        except Exception as exc:  # one bad file must not stop the sync
            counts["failed"] += 1
            print(f"  ! {_relative(path)}: {exc}", file=sys.stderr)
    counts["by_kind"] = by_kind  # type: ignore[assignment]
    return counts


# ---------------------------------------------------------------------------
# Main sync
# ---------------------------------------------------------------------------
def sync_once(
    db_path: str | None = None,
    skip_backfill: bool = False,
    quiet: bool = False,
    explicit: list[Path] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    resolved = init_db(db_path)
    conn = connect(resolved)
    backfill_counts: dict[str, int] = {}
    try:
        if not skip_backfill:
            backfill_counts = db_backfill.run_backfill(conn)
        results = sync_results(conn, explicit=explicit, force=force)
        db_backfill.link_models_to_datasets(conn)
        if not skip_backfill:
            # Re-run after documents exist so runs gain source_document_id.
            # Add the counts; a second no-op pass must not hide the first.
            for key, value in db_backfill.ingest_scoring(conn).items():
                backfill_counts[key] = backfill_counts.get(key, 0) + value
            for key, value in db_backfill.ingest_test_samples(conn).items():
                backfill_counts[key] = backfill_counts.get(key, 0) + value
        # The second import pass can create feature rows and change run links;
        # normalize metadata once more so the final DB state is auditable.
        for key, value in db_backfill.finalize_provenance(conn).items():
            backfill_counts[key] = backfill_counts.get(key, 0) + value
    finally:
        conn.close()

    if not quiet:
        print(f"Database        : {resolved}")
        if backfill_counts:
            print(
                "Backfill        : "
                f"features +{backfill_counts.get('features', 0)}, "
                f"runs +{backfill_counts.get('runs', 0)}, "
                f"alerts +{backfill_counts.get('alerts', 0)}, "
                f"models +{backfill_counts.get('models', 0)}"
                f"~{backfill_counts.get('models_updated', 0)}, "
                f"scoring +{backfill_counts.get('scoring_runs', 0)}"
                f"~{backfill_counts.get('scoring_updated', 0)}, "
                f"test +{backfill_counts.get('test_runs', 0)}"
                f"~{backfill_counts.get('test_updated', 0)}, "
                f"datasets +{backfill_counts.get('datasets_added', 0)}/"
                f"{backfill_counts.get('datasets_updated', 0)}"
            )
        print(f"Results scanned : {results['scanned']}")
        print(f"Imported        : {results['imported']}")
        if results["by_kind"]:
            print(
                "  by kind       : "
                + ", ".join(f"{k} {v}" for k, v in sorted(results["by_kind"].items()))
            )
        print(f"Unchanged       : {results['unchanged']}")
        if results["failed"]:
            print(f"Failed          : {results['failed']}")
    return {"backfill": backfill_counts, "results": results, "db_path": str(resolved)}


# ---------------------------------------------------------------------------
# Git hooks
# ---------------------------------------------------------------------------
HOOK_BODY = """#!/bin/sh
# Auto-sync the case DB after Git changes. Safe to fail: the DB is optional.
root="$(git rev-parse --show-toplevel)" || exit 0
cd "$root" || exit 0
if command -v python >/dev/null 2>&1; then
    python scripts/db_sync.py --once --quiet || true
fi
"""

HOOK_CHECKOUT = """#!/bin/sh
# Only run for branch checkouts, not for individual file checkouts.
[ "$3" = "1" ] || exit 0
""" + HOOK_BODY


def install_hooks() -> None:
    hooks_dir = PROJECT_ROOT / ".githooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    for name, content in (
        ("post-merge", HOOK_BODY),
        ("post-checkout", HOOK_CHECKOUT),
    ):
        path = hooks_dir / name
        path.write_text(content, encoding="utf-8", newline="\n")
        try:
            path.chmod(path.stat().st_mode | stat_module.S_IEXEC)
        except OSError:
            pass
    subprocess.run(
        ["git", "config", "core.hooksPath", ".githooks"],
        cwd=PROJECT_ROOT,
        check=True,
    )
    print(f"Installed Git hooks in {hooks_dir}")
    print("They run: python scripts/db_sync.py --once --quiet")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Smart import of training data and result files into the case DB."
    )
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument("--once", action="store_true", help="sync once (default)")
    parser.add_argument("--watch", action="store_true", help="sync continuously")
    parser.add_argument(
        "--interval", type=float, default=10.0, help="watch interval in seconds"
    )
    parser.add_argument("--quiet", action="store_true", help="suppress summary output")
    parser.add_argument(
        "--skip-backfill", action="store_true", help="only scan data/results"
    )
    parser.add_argument(
        "--import", dest="import_paths", action="append", default=[],
        metavar="PATH", help="import one file now (repeatable)",
    )
    parser.add_argument("--name", help="dataset name override for --import")
    parser.add_argument("--engine", help="engine override for --import")
    parser.add_argument("--case", help="case name override for --import")
    parser.add_argument("--force", action="store_true", help="re-import unchanged files")
    parser.add_argument(
        "--install-hook", action="store_true", help="install Git auto-sync hooks"
    )
    args = parser.parse_args()

    if args.install_hook:
        install_hooks()
        return

    if args.import_paths:
        resolved = init_db(args.db)
        conn = connect(resolved)
        imported = 0
        try:
            for raw in args.import_paths:
                path = Path(raw)
                result = import_file(
                    conn, path, name=args.name, engine=args.engine, case=args.case
                )
                stat_result = path.stat()
                _save_state(
                    conn, path, stat_result, sha256_file(path), result["kind"]
                )
                imported += 1
                if not args.quiet:
                    print(
                        f"{_relative(path)} -> {result['kind']} "
                        f"#{result['id']} (created={result['created']})"
                    )
        finally:
            conn.close()
        if not args.quiet:
            print(f"Imported {imported} file(s) into {resolved}")
        return

    if args.watch:
        RESULTS_ROOT.mkdir(parents=True, exist_ok=True)
        if not args.quiet:
            print(f"Watching {RESULTS_ROOT} every {args.interval:g}s (Ctrl+C to stop)")
        try:
            while True:
                sync_once(
                    db_path=args.db,
                    skip_backfill=args.skip_backfill,
                    quiet=args.quiet,
                    force=args.force,
                )
                time.sleep(max(1.0, args.interval))
        except KeyboardInterrupt:
            if not args.quiet:
                print("\nStopped.")
        return

    sync_once(
        db_path=args.db,
        skip_backfill=args.skip_backfill,
        quiet=args.quiet,
        force=args.force,
    )


if __name__ == "__main__":
    main()
