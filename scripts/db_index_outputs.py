"""Index a case's derived JSON outputs as artifact metadata.

This is for cases where raw host artifacts are unavailable. The rows are
recorded with family ``analysis_output`` and an explicit metadata note, so they
are never confused with raw host evidence such as EVTX, Prefetch or registry
hives.

Only ``*.json`` files under the case directory are indexed, including nested
folders such as ``eventlogs/``. A ``host_web/`` subdirectory is deliberately
skipped: when real artifacts arrive they are ingested by ``db_ingest.py`` with
their proper families.

Usage:
    python scripts\\db_index_outputs.py --case Lab2 --case Lab3 --hash
    python scripts\\db_index_outputs.py --all
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, init_db  # noqa: E402
from app.db import store  # noqa: E402
from app.db.ingest import sha256_file  # noqa: E402

PARSED_ROOT = PROJECT_ROOT / "data" / "parsed_json"
ANALYSIS_FAMILY = "analysis_output"
ANALYSIS_NOTE = "Derived analysis output; not a raw host artifact."


def iter_output_rows(
    case_dir: Path, case_name: str, hash_files: bool = False
) -> Iterable[dict[str, Any]]:
    """Yield artifact metadata for JSON outputs in one case."""
    for path in sorted(case_dir.rglob("*.json")):
        if not path.is_file():
            continue
        relative = path.relative_to(case_dir)
        if "host_web" in relative.parts:
            continue
        stat = path.stat()
        suffix = path.suffix.lower().lstrip(".")
        yield {
            "family": ANALYSIS_FAMILY,
            "type": suffix or "file",
            "name": path.name,
            "path": relative.as_posix(),
            "ext": suffix,
            "sha256": sha256_file(path) if hash_files else None,
            "size_bytes": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(
                timespec="seconds"
            ),
            "metadata_json": json.dumps(
                {
                    "kind": "derived_output",
                    "note": ANALYSIS_NOTE,
                    "source_root": f"data/parsed_json/{case_name}",
                },
                ensure_ascii=False,
            ),
        }


def index_case_outputs(
    conn,
    case_dir: Path,
    case_name: str,
    hash_files: bool = False,
    dry_run: bool = False,
) -> dict[str, Any] | None:
    """Index one case directory. Returns None when the case is not registered."""
    row = conn.execute("SELECT id FROM cases WHERE name = ?", (case_name,)).fetchone()
    if row is None:
        return None

    case_id = int(row[0])
    rows = list(iter_output_rows(case_dir, case_name, hash_files=hash_files))
    before = int(
        conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE case_id = ?", (case_id,)
        ).fetchone()[0]
    )
    if not dry_run:
        store.add_artifacts(conn, case_id, rows)
    after = int(
        conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE case_id = ?", (case_id,)
        ).fetchone()[0]
    )
    return {"case": case_name, "scanned": len(rows), "added": after - before}


def _case_names_from_disk() -> list[str]:
    if not PARSED_ROOT.exists():
        return []
    return sorted(path.name for path in PARSED_ROOT.iterdir() if path.is_dir())


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Index derived case JSON outputs as artifact metadata."
    )
    parser.add_argument(
        "--case",
        action="append",
        help="case name under data/parsed_json; repeat for multiple cases",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="index every case directory under data/parsed_json",
    )
    parser.add_argument(
        "--hash", action="store_true", help="compute SHA-256 for each output file"
    )
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument(
        "--dry-run", action="store_true", help="report what would be indexed"
    )
    args = parser.parse_args()

    if not args.case and not args.all:
        parser.error("pass --case NAME (repeatable) or --all")

    names = _case_names_from_disk() if args.all else args.case
    db_path = init_db(args.db)
    conn = connect(db_path)
    total_scanned = 0
    total_added = 0
    try:
        for name in names:
            if Path(name).name != name:
                print(f"Skip {name}: case name must be a single directory name.")
                continue
            case_dir = PARSED_ROOT / name
            if not case_dir.is_dir():
                print(f"Skip {name}: directory not found ({case_dir}).")
                continue
            result = index_case_outputs(
                conn,
                case_dir,
                name,
                hash_files=args.hash,
                dry_run=args.dry_run,
            )
            if result is None:
                print(f"Skip {name}: no matching row in the cases table.")
                continue
            total_scanned += result["scanned"]
            total_added += result["added"]
            suffix = " (dry run)" if args.dry_run else ""
            print(
                f"{name}: scanned {result['scanned']} file(s), "
                f"added {result['added']} artifact row(s){suffix}"
            )
    finally:
        conn.close()

    print(f"Database : {db_path}")
    print(f"Total    : scanned {total_scanned}, added {total_added}")


if __name__ == "__main__":
    main()
