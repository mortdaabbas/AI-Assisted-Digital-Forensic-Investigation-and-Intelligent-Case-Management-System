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
        _apply_migrations(conn)
        conn.commit()
    finally:
        conn.close()
    return db_path


# ---------------------------------------------------------------------------
# Migrations
# ---------------------------------------------------------------------------
# SQLite has no "ADD COLUMN IF NOT EXISTS", so migrations inspect PRAGMA
# table_info first. This keeps old databases working without a rebuild.
_SCHEMA_V4 = {
    "models": (
        ("dataset_id", "INTEGER REFERENCES datasets(id) ON DELETE SET NULL"),
        ("dataset_name", "TEXT"),
        ("dataset_sha256", "TEXT"),
        ("feature_schema_version", "TEXT"),
        ("split_json", "TEXT"),
        ("code_commit", "TEXT"),
        ("train_rows", "INTEGER"),
        ("test_rows", "INTEGER"),
        ("manifest_path", "TEXT"),
        ("provenance_source", "TEXT"),
    ),
    "runs": (
        ("dataset_id", "INTEGER REFERENCES datasets(id) ON DELETE SET NULL"),
        ("thresholds_json", "TEXT"),
        ("feature_version", "TEXT"),
        ("model_link", "TEXT"),
    ),
}

_V4_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_models_dataset ON models(dataset_id)",
    "CREATE INDEX IF NOT EXISTS idx_runs_model ON runs(model_id)",
    "CREATE INDEX IF NOT EXISTS idx_runs_dataset ON runs(dataset_id)",
)

# v5: first-class scoring results and deterministic active-model selection.
_SCHEMA_V5 = {
    "cases": (
        ("kind", "TEXT NOT NULL DEFAULT 'case'"),
    ),
    "models": (
        ("provenance_note", "TEXT"),
        ("retired_at", "TEXT"),
    ),
    "runs": (
        ("feature_id", "INTEGER REFERENCES features(id) ON DELETE SET NULL"),
        ("source_document_id", "INTEGER REFERENCES documents(id) ON DELETE SET NULL"),
        ("external_id", "TEXT"),
        ("probability", "REAL"),
        ("ground_truth_label", "INTEGER CHECK (ground_truth_label IN (0, 1))"),
    ),
}

_V5_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS model_registry (
        model_id     INTEGER PRIMARY KEY REFERENCES models(id) ON DELETE CASCADE,
        engine       TEXT NOT NULL,
        role         TEXT NOT NULL DEFAULT 'default',
        activated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(engine, role)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_cases_kind ON cases(kind)",
    "CREATE INDEX IF NOT EXISTS idx_model_registry_engine ON model_registry(engine)",
    "CREATE INDEX IF NOT EXISTS idx_runs_feature ON runs(feature_id)",
    "CREATE INDEX IF NOT EXISTS idx_runs_source_document ON runs(source_document_id)",
    "CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_external "
    "ON runs(engine, external_id) WHERE external_id IS NOT NULL",
)

# v6: evaluation honesty. A run records how its primary score was produced and,
# where available, a separate holdout estimate. Cases record whether they are
# training rows, a same-machine holdout or a genuinely independent holdout.
_SCHEMA_V6 = {
    "cases": (
        ("split_role", "TEXT"),
        ("metadata_json", "TEXT"),
    ),
    "features": (
        ("feature_status", "TEXT"),
    ),
    "models": (
        ("validation_status", "TEXT"),
        ("validation_note", "TEXT"),
    ),
    "runs": (
        ("evaluation_kind", "TEXT"),
        ("score_source", "TEXT"),
        ("holdout_kind", "TEXT"),
        ("holdout_probability", "REAL"),
        ("holdout_risk", "REAL"),
        ("holdout_verdict", "TEXT"),
    ),
}

_V6_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_cases_split_role ON cases(split_role)",
    "CREATE INDEX IF NOT EXISTS idx_runs_evaluation ON runs(evaluation_kind)",
)


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _apply_migrations(conn: sqlite3.Connection) -> None:
    """Apply additive schema migrations that SQL files cannot express."""
    for schema in (_SCHEMA_V4, _SCHEMA_V5, _SCHEMA_V6):
        for table, columns in schema.items():
            existing = _table_columns(conn, table)
            for name, definition in columns:
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    for statement in _V4_INDEXES:
        conn.execute(statement)
    for statement in _V5_STATEMENTS:
        conn.execute(statement)
    for statement in _V6_INDEXES:
        conn.execute(statement)
    conn.execute("INSERT OR IGNORE INTO schema_migrations(version) VALUES (4)")
    conn.execute("INSERT OR IGNORE INTO schema_migrations(version) VALUES (5)")
    conn.execute("INSERT OR IGNORE INTO schema_migrations(version) VALUES (6)")


def rebuild_fts(path: str | Path | None = None) -> None:
    """Rebuild the artifact full-text index (use after bulk imports)."""
    conn = connect(path)
    try:
        conn.execute("INSERT INTO artifact_fts(artifact_fts) VALUES ('rebuild')")
        conn.commit()
    finally:
        conn.close()
