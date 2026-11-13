"""SQLite connection helpers for the case database."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "cases.db"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

DB_ENV_VAR = "CASE_DB"


def resolve_db_path(path: str | Path | None = None) -> Path:
    """Return the DB path, honouring an explicit path or the CASE_DB env var."""
    chosen = path or os.environ.get(DB_ENV_VAR) or DEFAULT_DB_PATH
    return Path(chosen).expanduser().resolve()


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    """Open a tuned SQLite connection (WAL, foreign keys, busy timeout)."""
    db_path = resolve_db_path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db(path: str | Path | None = None) -> Path:
    """Create or migrate the schema. Idempotent."""
    db_path = resolve_db_path(path)
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()
    return db_path


def rebuild_fts(path: str | Path | None = None) -> None:
    """Rebuild the artifact full-text index (use after bulk imports)."""
    conn = connect(path)
    try:
        conn.execute("INSERT INTO artifact_fts(artifact_fts) VALUES ('rebuild')")
        conn.commit()
    finally:
        conn.close()
