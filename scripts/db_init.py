"""Create or migrate the local case database.

Usage:
    python scripts/db_init.py
    python scripts/db_init.py --db data/cases.db --rebuild-fts
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, init_db, rebuild_fts, resolve_db_path  # noqa: E402
from app.db import store  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize the case database.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument(
        "--rebuild-fts",
        action="store_true",
        help="rebuild the artifact full-text index after init",
    )
    args = parser.parse_args()

    path = init_db(args.db)
    if args.rebuild_fts:
        rebuild_fts(path)

    conn = connect(path)
    try:
        summary = store.stats(conn, db_path=str(path))
    finally:
        conn.close()

    print(f"Database ready: {resolve_db_path(path)}")
    print(
        "Tables: cases={cases}, artifacts={artifacts}, features={features}, "
        "runs={runs}, alerts={alerts}, models={models}".format(**summary)
    )
    if args.rebuild_fts:
        print("Full-text index rebuilt.")


if __name__ == "__main__":
    main()
