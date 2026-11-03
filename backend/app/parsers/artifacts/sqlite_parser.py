"""Generic SQLite reader for browser DBs, ActivitiesCache, Jump Lists, etc."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_sqlite_readonly


def parse_sqlite_file(db_path: Path | str, query: str) -> list[dict[str, Any]]:
    """Run a query against a SQLite file and return rows as dicts."""
    path = Path(db_path)
    if not path.exists():
        return []
    rows = read_sqlite_readonly(path, query)
    if not rows:
        return []
    # read_sqlite_readonly returns tuples; caller must know column order.
    # For simplicity return raw tuples wrapped as dicts with index keys.
    return [{"col_" + str(i): v for i, v in enumerate(row)} for row in rows]
