"""Shared low-level readers for SQLite databases and Windows registry hives.

All readers are read-only and never modify evidence files.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

try:
    from Registry import Registry
except ImportError:  # pragma: no cover - optional dependency
    Registry = None  # type: ignore


def read_sqlite_readonly(db_path: Path | str, query: str) -> list[tuple[Any, ...]]:
    """Execute a read-only query against a SQLite database.

    Uses URI mode=ro so the file is never locked or modified.
    Returns an empty list if the file is missing or unreadable.
    """
    path = Path(db_path)
    if not path.exists():
        return []
    uri = f"file:{path}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return []
    try:
        cur = conn.execute(query)
        return cur.fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def read_registry_hive(hive_path: Path | str) -> Any | None:
    """Open a Windows registry hive with python-registry.

    Returns the Registry object or None if the file is missing / unreadable /
    python-registry is not installed.
    """
    if Registry is None:
        return None
    path = Path(hive_path)
    if not path.exists():
        return None
    try:
        return Registry.Registry(str(path))
    except Exception:
        return None
