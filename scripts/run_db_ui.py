"""Launch the local query-only case database UI.

Usage:
    python scripts/run_db_ui.py
    python scripts/run_db_ui.py --port 9000 --db data/cases.db
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.api.server import run  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the case database UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    args = parser.parse_args()
    run(host=args.host, port=args.port, db_path=args.db)


if __name__ == "__main__":
    main()
