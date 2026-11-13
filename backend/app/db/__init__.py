"""Database package: schema, connection and storage helpers."""
from .db import DEFAULT_DB_PATH, PROJECT_ROOT, connect, init_db, rebuild_fts, resolve_db_path
from . import store

__all__ = [
    "DEFAULT_DB_PATH",
    "PROJECT_ROOT",
    "connect",
    "init_db",
    "rebuild_fts",
    "resolve_db_path",
    "store",
]
