PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Core case registry
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS cases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    label       INTEGER CHECK (label IN (0, 1)),
    kind        TEXT NOT NULL DEFAULT 'case',
    os_version  TEXT,
    source      TEXT,
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------------------
-- Artifact index (metadata only, never file contents)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS artifacts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    family        TEXT,
    type          TEXT,
    name          TEXT NOT NULL,
    path          TEXT NOT NULL,
    ext           TEXT,
    sha256        TEXT,
    size_bytes    INTEGER,
    modified_at   TEXT,
    metadata_json TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_artifacts_case   ON artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_family ON artifacts(family);
CREATE INDEX IF NOT EXISTS idx_artifacts_name   ON artifacts(name);
CREATE INDEX IF NOT EXISTS idx_artifacts_ext    ON artifacts(ext);
CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_case_path ON artifacts(case_id, path);
CREATE INDEX IF NOT EXISTS idx_artifacts_sha    ON artifacts(sha256);

-- ---------------------------------------------------------------------------
-- Feature sets (one row per engine run per case, full JSON payload kept)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS features (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    engine         TEXT NOT NULL,
    schema_version TEXT,
    payload_json   TEXT NOT NULL,
    completeness   REAL,
    missing_json   TEXT,
    created_at     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_features_case   ON features(case_id);
CREATE INDEX IF NOT EXISTS idx_features_engine ON features(engine);

-- Flattened feature values, so any feature is searchable/filterable.
CREATE TABLE IF NOT EXISTS feature_values (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    feature_id INTEGER NOT NULL REFERENCES features(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    value_num  REAL,
    value_text TEXT
);
CREATE INDEX IF NOT EXISTS idx_fv_feature  ON feature_values(feature_id);
CREATE INDEX IF NOT EXISTS idx_fv_name     ON feature_values(name);
CREATE INDEX IF NOT EXISTS idx_fv_name_num ON feature_values(name, value_num);

-- ---------------------------------------------------------------------------
-- Models and training runs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS models (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    engine                 TEXT NOT NULL,
    version                TEXT,
    path                   TEXT,
    sha256                 TEXT,
    params_json            TEXT,
    metrics_json           TEXT,
    trained_at             TEXT,
    dataset_id             INTEGER REFERENCES datasets(id) ON DELETE SET NULL,
    dataset_name           TEXT,
    dataset_sha256         TEXT,
    feature_schema_version TEXT,
    split_json             TEXT,
    code_commit            TEXT,
    train_rows             INTEGER,
    test_rows              INTEGER,
    manifest_path          TEXT,
    provenance_source      TEXT,
    provenance_note        TEXT,
    retired_at             TEXT,
    created_at             TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_models_engine ON models(engine);

-- Active model per engine/role. ``role`` is ``default`` for the normal
-- artifact and ``full`` for the optional full-feature variant (memory,
-- host_web). Historical rows stay in ``models`` but leave the registry.
CREATE TABLE IF NOT EXISTS model_registry (
    model_id     INTEGER PRIMARY KEY REFERENCES models(id) ON DELETE CASCADE,
    engine       TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'default',
    activated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(engine, role)
);

CREATE TABLE IF NOT EXISTS datasets (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    path             TEXT,
    rows             INTEGER,
    label_counts_json TEXT,
    created_at       TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------------------
-- Imported results (metadata + small JSON payloads; never raw evidence)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS documents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    path          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    engine        TEXT,
    case_id       INTEGER REFERENCES cases(id) ON DELETE SET NULL,
    size_bytes    INTEGER,
    sha256        TEXT,
    modified_at   TEXT,
    imported_at   TEXT NOT NULL DEFAULT (datetime('now')),
    payload_json  TEXT,
    metadata_json TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_documents_path   ON documents(path);
CREATE INDEX IF NOT EXISTS idx_documents_kind          ON documents(kind);
CREATE INDEX IF NOT EXISTS idx_documents_engine        ON documents(engine);
CREATE INDEX IF NOT EXISTS idx_documents_case          ON documents(case_id);

-- File-level sync state so watch mode / git hooks skip unchanged files.
CREATE TABLE IF NOT EXISTS sync_state (
    path       TEXT PRIMARY KEY,
    size_bytes INTEGER,
    mtime_ns   INTEGER,
    sha256     TEXT,
    kind       TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------------------
-- Scoring runs, verdicts and rule flags
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS runs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id           INTEGER REFERENCES cases(id) ON DELETE SET NULL,
    engine            TEXT,
    model_id          INTEGER REFERENCES models(id) ON DELETE SET NULL,
    dataset_id        INTEGER REFERENCES datasets(id) ON DELETE SET NULL,
    feature_id        INTEGER REFERENCES features(id) ON DELETE SET NULL,
    source_document_id INTEGER REFERENCES documents(id) ON DELETE SET NULL,
    external_id       TEXT,
    config_json       TEXT,
    thresholds_json   TEXT,
    feature_version   TEXT,
    model_link        TEXT,
    risk              REAL,
    probability       REAL,
    ground_truth_label INTEGER CHECK (ground_truth_label IN (0, 1)),
    verdict           TEXT,
    reasons_json      TEXT,
    created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_runs_case    ON runs(case_id);
CREATE INDEX IF NOT EXISTS idx_runs_verdict ON runs(verdict);
CREATE INDEX IF NOT EXISTS idx_runs_model   ON runs(model_id);

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        INTEGER REFERENCES runs(id) ON DELETE CASCADE,
    severity      TEXT,
    rule          TEXT,
    message       TEXT,
    evidence_json TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_alerts_run      ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

-- ---------------------------------------------------------------------------
-- Full-text search over artifact name + path
-- ---------------------------------------------------------------------------
CREATE VIRTUAL TABLE IF NOT EXISTS artifact_fts USING fts5(
    name,
    path,
    content='artifacts',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS artifacts_ai AFTER INSERT ON artifacts BEGIN
    INSERT INTO artifact_fts(rowid, name, path) VALUES (new.id, new.name, new.path);
END;

CREATE TRIGGER IF NOT EXISTS artifacts_ad AFTER DELETE ON artifacts BEGIN
    INSERT INTO artifact_fts(artifact_fts, rowid, name, path)
    VALUES ('delete', old.id, old.name, old.path);
END;

CREATE TRIGGER IF NOT EXISTS artifacts_au AFTER UPDATE ON artifacts BEGIN
    INSERT INTO artifact_fts(artifact_fts, rowid, name, path)
    VALUES ('delete', old.id, old.name, old.path);
    INSERT INTO artifact_fts(rowid, name, path) VALUES (new.id, new.name, new.path);
END;

INSERT OR IGNORE INTO schema_migrations(version) VALUES (1);
INSERT OR IGNORE INTO schema_migrations(version) VALUES (2);
INSERT OR IGNORE INTO schema_migrations(version) VALUES (3);
-- v4 (training/scoring provenance) is applied by backend/app/db/db.py so that
-- databases created before the columns existed are migrated in place.
