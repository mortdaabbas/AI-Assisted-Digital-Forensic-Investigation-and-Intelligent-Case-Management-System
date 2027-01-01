//! Integrated SQLite database: schema, meta, hash-chained audit log and purge
//! of removed engines. All workstation-owned state lives in `ws_*` tables so a
//! sync from the project database can never overwrite it.
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::util::{now_iso, parse_json_or, sha256_bytes};

/// Engines retired from the project. A single definition is kept here so sync
/// can purge legacy rows and nested references instead of resurfacing them.
const REMOVED_ENGINES: [&str; 2] = ["host", "host_web"];
const REMOVED_DATASET_NAMES: [&str; 2] = ["host_training_data", "host_web_training_data"];
const REMOVED_PATH_TOKENS: [&str; 5] = [
    "host_training_data",
    "host_web_training_data",
    "xgboost_host_model",
    "host_feature_stats",
    "xgboost_host_web_model",
];
const REMOVED_NESTED_TOKENS: [&str; 5] = [
    "xgboost_host",
    "host_feature",
    "host_training",
    "host_web",
    "host_model",
];

pub const WORKSTATION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ws_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS ws_scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL UNIQUE,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    status          TEXT NOT NULL DEFAULT 'running',
    window_minutes  INTEGER,
    channels_json   TEXT,
    verdict         TEXT,
    threat_level    TEXT,
    risk_score      REAL,
    summary         TEXT,
    report_json     TEXT,
    evidence_dir    TEXT,
    label           INTEGER,
    label_note      TEXT,
    labeled_by      TEXT,
    labeled_at      TEXT
);
CREATE TABLE IF NOT EXISTS ws_scan_artifacts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT NOT NULL REFERENCES ws_scans(scan_id) ON DELETE CASCADE,
    engine        TEXT,
    kind          TEXT,
    name          TEXT NOT NULL,
    path          TEXT,
    sha256        TEXT,
    size_bytes    INTEGER,
    metadata_json TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS ws_jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id       TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL,
    title        TEXT,
    status       TEXT NOT NULL DEFAULT 'queued',
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    started_at   TEXT,
    finished_at  TEXT,
    params_json  TEXT,
    result_json  TEXT,
    log_path     TEXT
);
CREATE TABLE IF NOT EXISTS ws_candidates (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id      TEXT NOT NULL UNIQUE,
    engine            TEXT NOT NULL,
    name              TEXT,
    model_path        TEXT,
    manifest_path     TEXT,
    manifest_json     TEXT,
    metrics_json      TEXT,
    warnings_json     TEXT,
    dataset_path      TEXT,
    dataset_sha256    TEXT,
    validation_status TEXT,
    status            TEXT NOT NULL DEFAULT 'candidate',
    created_at        TEXT NOT NULL DEFAULT (datetime('now')),
    activated_at      TEXT
);
CREATE TABLE IF NOT EXISTS ws_trace_analyses (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id    TEXT NOT NULL UNIQUE,
    created_at     TEXT NOT NULL,
    updated_at     TEXT,
    mode           TEXT,
    file_name      TEXT,
    input_path     TEXT,
    sample_sha256  TEXT,
    report_sha256  TEXT,
    label          TEXT,
    label_source   TEXT,
    feature_schema TEXT,
    payload_json   TEXT NOT NULL,
    score_json     TEXT,
    scored_at      TEXT
);
CREATE TABLE IF NOT EXISTS ws_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    subject     TEXT,
    detail_json TEXT,
    prev_hash   TEXT,
    entry_hash  TEXT
);
CREATE INDEX IF NOT EXISTS idx_ws_scan_artifacts_scan ON ws_scan_artifacts(scan_id);
CREATE INDEX IF NOT EXISTS idx_ws_trace_analyses_sample ON ws_trace_analyses(sample_sha256);
CREATE INDEX IF NOT EXISTS idx_ws_audit_kind ON ws_audit_log(kind);
CREATE TRIGGER IF NOT EXISTS ws_audit_log_no_update
BEFORE UPDATE ON ws_audit_log
BEGIN
    SELECT RAISE(ABORT, 'ws_audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ws_audit_log_no_delete
BEFORE DELETE ON ws_audit_log
BEGIN
    SELECT RAISE(ABORT, 'ws_audit_log is append-only');
END;
"#;

pub fn open_db(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| format!("Could not open database {}: {e}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(30))
        .map_err(|e| format!("Could not set database busy timeout: {e}"))?;
    Ok(conn)
}

pub fn open_readonly(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("Could not open database {}: {e}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(30))
        .map_err(|e| format!("Could not set busy timeout: {e}"))?;
    Ok(conn)
}

pub fn ensure_ws_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(WORKSTATION_SCHEMA)
        .map_err(|e| format!("Could not create workstation tables: {e}"))
}

pub fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![name],
        |_| Ok(true),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(false)
}

pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn get_meta(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM ws_meta WHERE key = ?1",
        params![key],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .ok()
    .flatten()
    .flatten()
}

pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO ws_meta(key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| format!("Could not record meta '{key}': {e}"))?;
    Ok(())
}

pub fn count_table(conn: &Connection, table: &str) -> i64 {
    if !table_exists(conn, table) {
        return 0;
    }
    conn.query_row(&format!("SELECT COUNT(*) FROM {}", quote_ident(table)), [], |row| row.get(0))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Hash-chained append-only audit log
// ---------------------------------------------------------------------------
fn audit_hash(prev: Option<&str>, ts: &str, kind: &str, subject: &str, detail_json: &str) -> String {
    let input = format!(
        "{}|{}|{}|{}|{}",
        prev.unwrap_or("GENESIS"),
        ts,
        kind,
        subject,
        detail_json
    );
    sha256_bytes(input.as_bytes())
}

pub fn audit_append(
    conn: &Connection,
    kind: &str,
    subject: Option<&str>,
    detail: &Value,
) -> Result<i64, String> {
    let last: Option<String> = conn
        .query_row(
            "SELECT entry_hash FROM ws_audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|e| format!("Could not read audit chain tip: {e}"))?
        .flatten();
    let prev = last.filter(|value| !value.is_empty());
    let ts = now_iso();
    let detail_json = serde_json::to_string(detail).map_err(|e| format!("Could not encode audit detail: {e}"))?;
    let subject_text = subject.unwrap_or("");
    let entry_hash = audit_hash(prev.as_deref(), &ts, kind, subject_text, &detail_json);
    conn.execute(
        "INSERT INTO ws_audit_log(ts, kind, subject, detail_json, prev_hash, entry_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, kind, subject_text, detail_json, prev, entry_hash],
    )
    .map_err(|e| format!("Could not append audit entry: {e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn verify_audit_chain(conn: &Connection) -> Result<Value, String> {
    if !table_exists(conn, "ws_audit_log") {
        return Ok(json!({
            "ok": true,
            "entries": 0,
            "verified_hashes": true,
            "detail": "Audit log table is not present yet; no entries recorded."
        }));
    }
    let mut stmt = conn
        .prepare(
            "SELECT id, ts, kind, subject, detail_json, prev_hash, entry_hash \
             FROM ws_audit_log ORDER BY id ASC",
        )
        .map_err(|e| format!("Could not read audit log: {e}"))?;
    let rows: Vec<(i64, String, String, Option<String>, Option<String>, Option<String>, Option<String>)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .map_err(|e| format!("Could not query audit log: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Could not read audit rows: {e}"))?;
    drop(stmt);

    let entries = rows.len();
    let mut previous: Option<String> = None;
    for (id, ts, kind, subject, detail_json, prev_hash, entry_hash) in rows {
        let linked = prev_hash.filter(|value| !value.is_empty());
        if linked != previous {
            return Ok(json!({
                "ok": false,
                "entries": entries,
                "verified_hashes": false,
                "broken_at": id,
                "detail": format!("Entry #{id} does not link to the previous entry hash (prev_hash mismatch). The chain is broken at this entry."),
            }));
        }
        let stored_hash = entry_hash.filter(|value| !value.is_empty());
        let Some(stored_hash) = stored_hash else {
            return Ok(json!({
                "ok": false,
                "entries": entries,
                "verified_hashes": false,
                "broken_at": id,
                "detail": format!("Entry #{id} has no recorded entry_hash."),
            }));
        };
        let detail_text = detail_json.unwrap_or_else(|| "null".to_string());
        let expected = audit_hash(previous.as_deref(), &ts, &kind, subject.as_deref().unwrap_or(""), &detail_text);
        if expected != stored_hash {
            return Ok(json!({
                "ok": false,
                "entries": entries,
                "verified_hashes": true,
                "broken_at": id,
                "detail": format!("Entry #{id} content hash mismatch: recorded hash does not match the recomputed SHA-256 of its timestamp, kind, subject and detail."),
            }));
        }
        previous = Some(stored_hash);
    }

    let detail = if entries == 0 {
        "Audit log is empty — no entries recorded yet.".to_string()
    } else {
        format!(
            "{entries} audit entr{} verified: previous-hash links and SHA-256 content hashes recomputed and intact.",
            if entries == 1 { "y" } else { "ies" }
        )
    };
    Ok(json!({
        "ok": true,
        "entries": entries,
        "verified_hashes": true,
        "detail": detail,
    }))
}

// ---------------------------------------------------------------------------
// Purge of removed engines (sync safety net)
// ---------------------------------------------------------------------------
fn removed_path_clause(columns: &[&str]) -> (String, Vec<String>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    for column in columns {
        for token in REMOVED_PATH_TOKENS {
            clauses.push(format!("lower(COALESCE({column}, '')) LIKE ?"));
            params.push(format!("%{token}%"));
        }
    }
    (clauses.join(" OR "), params)
}

fn has_removed_note(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for needle in ["host model", "host-model"] {
        let mut start = 0usize;
        while let Some(found) = lower[start..].find(needle) {
            let idx = start + found;
            let end = idx + needle.len();
            let before_ok = idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let after_ok = end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if before_ok && after_ok {
                return true;
            }
            start = idx + needle.len();
        }
    }
    false
}

fn scrub_text(text: &str) -> String {
    if !has_removed_note(text) {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut sentences: Vec<String> = Vec::new();
    let mut current = String::new();
    for (index, ch) in chars.iter().enumerate() {
        current.push(*ch);
        let is_terminal = matches!(*ch, '.' | '!' | '?');
        let next_is_space = chars.get(index + 1).map(|c| c.is_whitespace()).unwrap_or(true);
        if is_terminal && next_is_space {
            sentences.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        sentences.push(current);
    }
    sentences
        .into_iter()
        .filter(|sentence| !has_removed_note(sentence))
        .map(|sentence| sentence.trim().to_string())
        .filter(|sentence| !sentence.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string()
}

pub fn scrub_removed_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut cleaned = Map::new();
            for (raw_key, raw_value) in map {
                let lower = raw_key.to_ascii_lowercase();
                if REMOVED_ENGINES.contains(&lower.as_str()) {
                    continue;
                }
                if REMOVED_NESTED_TOKENS.iter().any(|token| lower.contains(token)) {
                    continue;
                }
                if (lower == "context_only" || lower == "engine_match") && raw_value.is_object() {
                    if let Some(inner) = raw_value.as_object() {
                        let mut kept = Map::new();
                        for (name, item) in inner {
                            let name_lower = name.to_ascii_lowercase();
                            if !REMOVED_ENGINES.contains(&name_lower.as_str()) {
                                kept.insert(name.clone(), item.clone());
                            }
                        }
                        cleaned.insert(raw_key.clone(), Value::Object(kept));
                        continue;
                    }
                }
                cleaned.insert(raw_key.clone(), scrub_removed_value(raw_value));
            }
            Value::Object(cleaned)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .filter(|item| match item {
                    Value::String(text) => !has_removed_note(text),
                    _ => true,
                })
                .map(scrub_removed_value)
                .collect(),
        ),
        Value::String(text) => Value::String(scrub_text(text)),
        other => other.clone(),
    }
}

fn scrub_json_column(conn: &Connection, table: &str, id: i64, column: &str, raw: &str) -> Result<bool, String> {
    if !raw.to_ascii_lowercase().contains("host") {
        return Ok(false);
    }
    let Ok(decoded) = serde_json::from_str::<Value>(raw) else {
        return Ok(false);
    };
    let scrubbed = scrub_removed_value(&decoded);
    let encoded = serde_json::to_string(&scrubbed).map_err(|e| e.to_string())?;
    if encoded == raw {
        return Ok(false);
    }
    conn.execute(
        &format!("UPDATE {} SET {} = ?1 WHERE id = ?2", quote_ident(table), quote_ident(column)),
        params![encoded, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Delete legacy rows for removed engines and scrub nested references.
/// Returns the number of changed/deleted rows.
pub fn purge_removed_engines(conn: &mut Connection) -> Result<usize, String> {
    let tx = conn.transaction().map_err(|e| format!("Could not start purge transaction: {e}"))?;
    let mut total = 0usize;
    let mut touched_cases: BTreeSet<i64> = BTreeSet::new();

    for table in ["runs", "features"] {
        let sql = format!(
            "SELECT DISTINCT case_id FROM {table} \
             WHERE lower(COALESCE(engine, '')) IN (?1, ?2) AND case_id IS NOT NULL"
        );
        let mut stmt = tx.prepare(&sql).map_err(|e| e.to_string())?;
        let ids: Vec<i64> = stmt
            .query_map(params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]], |row| row.get::<_, i64>(0))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        touched_cases.extend(ids);
    }

    let removed_model_ids: Vec<i64> = {
        let mut stmt = tx
            .prepare("SELECT id FROM models WHERE lower(COALESCE(engine, '')) IN (?1, ?2)")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]], |row| row.get::<_, i64>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };

    total += tx
        .execute(
            "DELETE FROM feature_values WHERE feature_id IN \
             (SELECT id FROM features WHERE lower(COALESCE(engine, '')) IN (?1, ?2))",
            params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
        )
        .map_err(|e| e.to_string())?;
    total += tx
        .execute(
            "DELETE FROM alerts WHERE run_id IN \
             (SELECT id FROM runs WHERE lower(COALESCE(engine, '')) IN (?1, ?2))",
            params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
        )
        .map_err(|e| e.to_string())?;
    total += tx
        .execute(
            "DELETE FROM runs WHERE lower(COALESCE(engine, '')) IN (?1, ?2)",
            params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
        )
        .map_err(|e| e.to_string())?;

    if !removed_model_ids.is_empty() {
        let placeholders = vec!["?"; removed_model_ids.len()].join(",");
        let sql = format!("UPDATE runs SET model_id = NULL WHERE model_id IN ({placeholders})");
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        for id in &removed_model_ids {
            values.push(Box::new(*id));
        }
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| &**v).collect();
        total += tx.execute(&sql, refs.as_slice()).map_err(|e| e.to_string())?;

        let sql = format!(
            "UPDATE models SET dataset_id = NULL WHERE dataset_id IN \
             (SELECT dataset_id FROM models WHERE id IN ({placeholders}) AND dataset_id IS NOT NULL)"
        );
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        for id in &removed_model_ids {
            values.push(Box::new(*id));
        }
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| &**v).collect();
        total += tx.execute(&sql, refs.as_slice()).map_err(|e| e.to_string())?;

        let sql = format!(
            "DELETE FROM model_registry WHERE lower(COALESCE(engine, '')) IN (?1, ?2) \
             OR model_id IN ({placeholders})"
        );
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        values.push(Box::new(REMOVED_ENGINES[0]));
        values.push(Box::new(REMOVED_ENGINES[1]));
        for id in &removed_model_ids {
            values.push(Box::new(*id));
        }
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| &**v).collect();
        total += tx.execute(&sql, refs.as_slice()).map_err(|e| e.to_string())?;
    } else {
        total += tx
            .execute(
                "DELETE FROM model_registry WHERE lower(COALESCE(engine, '')) IN (?1, ?2)",
                params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
            )
            .map_err(|e| e.to_string())?;
    }

    total += tx
        .execute(
            "DELETE FROM features WHERE lower(COALESCE(engine, '')) IN (?1, ?2)",
            params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
        )
        .map_err(|e| e.to_string())?;
    total += tx
        .execute(
            "DELETE FROM models WHERE lower(COALESCE(engine, '')) IN (?1, ?2)",
            params![REMOVED_ENGINES[0], REMOVED_ENGINES[1]],
        )
        .map_err(|e| e.to_string())?;

    let (doc_sql, doc_params) = removed_path_clause(&["path", "name"]);
    total += tx
        .execute(
            &format!(
                "DELETE FROM documents WHERE lower(COALESCE(engine, '')) IN (?1, ?2) OR {doc_sql}"
            ),
            rusqlite::params_from_iter(
                [REMOVED_ENGINES[0].to_string(), REMOVED_ENGINES[1].to_string()]
                    .into_iter()
                    .chain(doc_params),
            ),
        )
        .map_err(|e| e.to_string())?;

    let (dataset_sql, dataset_params) = removed_path_clause(&["path"]);
    total += tx
        .execute(
            &format!(
                "DELETE FROM datasets WHERE lower(COALESCE(name, '')) IN (?1, ?2) OR {dataset_sql}"
            ),
            rusqlite::params_from_iter(
                [
                    REMOVED_DATASET_NAMES[0].to_string(),
                    REMOVED_DATASET_NAMES[1].to_string(),
                ]
                .into_iter()
                .chain(dataset_params),
            ),
        )
        .map_err(|e| e.to_string())?;

    let (artifact_sql, artifact_params) = removed_path_clause(&["path", "name"]);
    total += tx
        .execute(
            &format!(
                "DELETE FROM artifacts WHERE lower(COALESCE(family, '')) IN (?1, ?2) OR {artifact_sql}"
            ),
            rusqlite::params_from_iter(
                [REMOVED_ENGINES[0].to_string(), REMOVED_ENGINES[1].to_string()]
                    .into_iter()
                    .chain(artifact_params),
            ),
        )
        .map_err(|e| e.to_string())?;

    if table_exists(&tx, "sync_state") {
        let (sync_sql, sync_params) = removed_path_clause(&["path"]);
        total += tx
            .execute(
                &format!("DELETE FROM sync_state WHERE {sync_sql}"),
                rusqlite::params_from_iter(sync_params),
            )
            .map_err(|e| e.to_string())?;
    }

    for case_id in touched_cases {
        let still_used: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM runs WHERE case_id = ?1 \
                 UNION ALL SELECT 1 FROM features WHERE case_id = ?1 \
                 UNION ALL SELECT 1 FROM artifacts WHERE case_id = ?1 \
                 UNION ALL SELECT 1 FROM documents WHERE case_id = ?1 LIMIT 1",
                params![case_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if still_used.is_none() {
            total += tx
                .execute("DELETE FROM cases WHERE id = ?1", params![case_id])
                .map_err(|e| e.to_string())?;
        }
    }

    // Scrub nested JSON blocks in surviving rows.
    let run_rows: Vec<(i64, Option<String>, Option<String>)> = {
        let mut stmt = tx
            .prepare("SELECT id, config_json, reasons_json FROM runs ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    for (id, config_json, reasons_json) in run_rows {
        let mut changed = false;
        for (column, raw) in [("config_json", config_json), ("reasons_json", reasons_json)] {
            if let Some(text) = raw {
                if scrub_json_column(&tx, "runs", id, column, &text)? {
                    changed = true;
                }
            }
        }
        if changed {
            total += 1;
        }
    }
    let doc_rows: Vec<(i64, Option<String>, Option<String>)> = {
        let mut stmt = tx
            .prepare("SELECT id, payload_json, metadata_json FROM documents ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    for (id, payload_json, metadata_json) in doc_rows {
        let mut changed = false;
        for (column, raw) in [("payload_json", payload_json), ("metadata_json", metadata_json)] {
            if let Some(text) = raw {
                if scrub_json_column(&tx, "documents", id, column, &text)? {
                    changed = true;
                }
            }
        }
        if changed {
            total += 1;
        }
    }

    tx.commit().map_err(|e| format!("Could not commit purge: {e}"))?;
    Ok(total)
}

/// Parse a JSON text column while tolerating NULL/empty values.
pub fn json_col(raw: Option<&str>, default: Value) -> Value {
    parse_json_or(raw, default)
}
