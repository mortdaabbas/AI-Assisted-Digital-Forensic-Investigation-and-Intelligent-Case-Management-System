"""Ingest one case into the local SQLite case database.

Indexes artifact metadata (never file contents) and any *_features.json found
under the case folder.

Usage:
    python scripts/db_ingest.py --case Lab2 --label 1
    python scripts/db_ingest.py --case cfreds --label 1 --artifacts data/parsed_json/cfreds/host_web
    python scripts/db_ingest.py --case Lab2 --label 0 --hash --features data/parsed_json/Lab2/memory_features.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, init_db  # noqa: E402
from app.db.ingest import discover_feature_files, ingest_case  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest a case into the case database.")
    parser.add_argument("--case", required=True, help="case name / id")
    parser.add_argument("--label", type=int, choices=(0, 1), help="0=benign, 1=malicious")
    parser.add_argument("--os-version", help="e.g. 'Windows 10 22H2'")
    parser.add_argument("--source", help="dataset source")
    parser.add_argument("--notes", help="free-form notes")
    parser.add_argument(
        "--case-dir",
        help="case folder (default: data/parsed_json/<case>)",
    )
    parser.add_argument(
        "--artifacts",
        help="artifact directory to index (default: <case-dir>/host_web if present)",
    )
    parser.add_argument(
        "--features",
        nargs="*",
        help="explicit feature JSON files (default: auto-discover *_features.json)",
    )
    parser.add_argument("--hash", action="store_true", help="compute SHA-256 for artifacts")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    args = parser.parse_args()

    case_dir = Path(args.case_dir) if args.case_dir else (
        PROJECT_ROOT / "data" / "parsed_json" / args.case
    )
    artifacts_dir = Path(args.artifacts) if args.artifacts else None
    if artifacts_dir is None and (case_dir / "host_web").exists():
        artifacts_dir = case_dir / "host_web"

    feature_files = [Path(p) for p in args.features] if args.features else (
        discover_feature_files(case_dir) if case_dir.exists() else []
    )

    db_path = init_db(args.db)
    conn = connect(db_path)
    try:
        result = ingest_case(
            conn,
            case=args.case,
            label=args.label,
            os_version=args.os_version,
            source=args.source,
            notes=args.notes,
            artifacts_dir=artifacts_dir,
            feature_files=feature_files,
            hash_files=args.hash,
        )
    finally:
        conn.close()

    print(f"Case       : {args.case} (id={result['case_id']})")
    print(f"Database   : {db_path}")
    print(f"Artifacts  : {result['artifacts']}")
    print(f"Features   : {len(result['features'])} file(s) -> ids {result['features']}")
    if not artifacts_dir:
        print("Note       : no host_web artifact folder found; pass --artifacts <dir> to index files.")
    if not feature_files:
        print("Note       : no *_features.json found; pass --features <file> to store features.")


if __name__ == "__main__":
    main()
