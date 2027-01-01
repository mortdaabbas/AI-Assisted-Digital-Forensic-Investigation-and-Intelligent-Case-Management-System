//! Workstation data-layer commands: bootstrap, query-only table explorer,
//! scan persistence, analyst labels, candidate registration, report export,
//! audit-chain verification and the dataset-staging Tauri command.
//!
//! Every write goes through SQLite and appends to the hash-chained
//! `ws_audit_log`. Engine predictions are never converted into labels, and
//! candidates only ever enter the database with status `candidate`.
use std::fs;
use std::path::Path;

use rusqlite::OptionalExtension;
use serde_json::{json, Map, Value};
use tauri::{AppHandle, Manager, State};

use crate::bootstrap::{self, value_ref_to_json};
use crate::db;
use crate::staging;
use crate::state::AppState;
use crate::util::{json_f64, now_iso, read_json_file, resolve_against, sha256_bytes, sha256_file};

const ENGINE_ALLOWLIST: [&str; 4] = ["eventlog", "memory", "cmdline", "trace"];

/// Serialize a workstation write against a running sync. Returns an honest
/// error instead of blocking the UI thread when a sync is in progress.
pub(crate) fn sync_write_guard(state: &AppState) -> Result<std::sync::MutexGuard<'_, ()>, String> {
    match state.sync_lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::WouldBlock) => Err(
            "A local sync is running. Wait for it to finish before recording workstation changes."
                .to_string(),
        ),
        Err(std::sync::TryLockError::Poisoned(_)) => {
            Err("The sync state lock was poisoned; restart the application.".to_string())
        }
    }
}

pub(crate) fn optional_string(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|item| item.as_str())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn get_bootstrap(app: AppHandle) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.inner().require_elevated()?;
        bootstrap::build_bootstrap(state.inner())
    })
    .await
    .map_err(|error| format!("The bootstrap task could not be joined: {error}"))?
}

// ---------------------------------------------------------------------------
// Query-only Database Explorer
// ---------------------------------------------------------------------------
fn load_table_rows(
    state: &AppState,
    table: &str,
    limit: Option<i64>,
    offset: Option<i64>,
    search: &str,
) -> Result<Value, String> {
    let table = table.trim();
    if table.is_empty() {
        return Err("No table name was provided.".to_string());
    }
    if table.starts_with("sqlite_") || table.starts_with("artifact_fts") {
        return Err(format!(
            "Table '{table}' is an internal SQLite/FTS table and is not exposed by the explorer."
        ));
    }
    let conn = db::open_readonly(&state.db_path)?;
    if !db::table_exists(&conn, table) {
        return Err(format!("Unknown table: {table}"));
    }

    let mut columns: Vec<Value> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    {
        let pragma = format!("PRAGMA table_info({})", db::quote_ident(table));
        let mut stmt = conn
            .prepare(&pragma)
            .map_err(|e| format!("Could not inspect column metadata for '{table}': {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let name: String = row.get(1)?;
                let col_type: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
                let notnull: i64 = row.get(3)?;
                let pk: i64 = row.get(5)?;
                Ok((name, col_type, notnull != 0, pk != 0))
            })
            .map_err(|e| format!("Could not inspect column metadata for '{table}': {e}"))?;
        for item in rows {
            let (name, col_type, notnull, pk) =
                item.map_err(|e| format!("Could not read column metadata for '{table}': {e}"))?;
            columns.push(json!({
                "name": name,
                "type": col_type,
                "pk": pk,
                "notnull": notnull,
            }));
            names.push(name);
        }
    }

    let needle = search.trim().to_lowercase();
    let searching = !needle.is_empty() && !names.is_empty();
    let quoted = db::quote_ident(table);
    let where_sql = if searching {
        let clause = names
            .iter()
            .map(|name| {
                format!(
                    "instr(lower(COALESCE(CAST({} AS TEXT), '')), ?1) > 0",
                    db::quote_ident(name)
                )
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        format!(" WHERE ({clause})")
    } else {
        String::new()
    };

    let row_count: i64 = if searching {
        conn.query_row(
            &format!("SELECT COUNT(*) FROM {quoted}{where_sql}"),
            rusqlite::params![needle],
            |row| row.get(0),
        )
    } else {
        conn.query_row(&format!("SELECT COUNT(*) FROM {quoted}"), [], |row| {
            row.get(0)
        })
    }
    .map_err(|e| format!("Could not count rows in '{table}': {e}"))?;

    let limit = limit.unwrap_or(250).clamp(1, 1000);
    let offset = offset.unwrap_or(0).max(0);
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();
    let data_sql = if searching {
        bind.push(rusqlite::types::Value::Text(needle));
        bind.push(rusqlite::types::Value::Integer(limit));
        bind.push(rusqlite::types::Value::Integer(offset));
        format!("SELECT * FROM {quoted}{where_sql} LIMIT ?2 OFFSET ?3")
    } else {
        bind.push(rusqlite::types::Value::Integer(limit));
        bind.push(rusqlite::types::Value::Integer(offset));
        format!("SELECT * FROM {quoted} LIMIT ?1 OFFSET ?2")
    };

    let mut stmt = conn
        .prepare(&data_sql)
        .map_err(|e| format!("Could not prepare rows for '{table}': {e}"))?;
    let column_count = stmt.column_count();
    let mut rows_out: Vec<Value> = Vec::new();
    {
        let mut rows = stmt
            .query(rusqlite::params_from_iter(bind.iter()))
            .map_err(|e| format!("Could not read rows from '{table}': {e}"))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("Could not read rows from '{table}': {e}"))?
        {
            let mut cells: Vec<Value> = Vec::with_capacity(column_count);
            for index in 0..column_count {
                let cell = row
                    .get_ref(index)
                    .map(value_ref_to_json)
                    .map_err(|e| format!("Could not read a cell in '{table}': {e}"))?;
                cells.push(cell);
            }
            rows_out.push(Value::Array(cells));
        }
    }

    Ok(json!({
        "name": table,
        "columns": columns,
        "rows": rows_out,
        "row_count": row_count,
        "truncated": row_count > offset + limit,
    }))
}

#[tauri::command]
pub async fn get_table_rows(
    app: AppHandle,
    table: String,
    limit: Option<i64>,
    offset: Option<i64>,
    search: Option<String>,
) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.inner().require_elevated()?;
        load_table_rows(
            state.inner(),
            &table,
            limit,
            offset,
            search.as_deref().unwrap_or(""),
        )
    })
    .await
    .map_err(|error| format!("The table explorer task could not be joined: {error}"))?
}

// ---------------------------------------------------------------------------
// Scan persistence (unlabelled; analyst labels are a separate command)
// ---------------------------------------------------------------------------
struct ArtifactRecord {
    engine: Option<String>,
    kind: Option<String>,
    name: String,
    path: Option<String>,
    sha256: Option<String>,
    size_bytes: Option<i64>,
    metadata_json: String,
}

fn artifact_records(artifacts: &[Value]) -> Result<Vec<ArtifactRecord>, String> {
    let mut records: Vec<ArtifactRecord> = Vec::with_capacity(artifacts.len());
    for (index, item) in artifacts.iter().enumerate() {
        let Some(artifact) = item.as_object() else {
            return Err(format!("Scan artifact #{} is not a JSON object.", index + 1));
        };
        let path = artifact
            .get("path")
            .and_then(|value| value.as_str())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        let name = artifact
            .get("name")
            .and_then(|value| value.as_str())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
            .or_else(|| {
                path.as_deref()
                    .and_then(|value| Path::new(value).file_name())
                    .map(|value| value.to_string_lossy().to_string())
            })
            .ok_or_else(|| format!("Scan artifact #{} has no name or path.", index + 1))?;
        let engine = artifact
            .get("engine")
            .and_then(|value| value.as_str())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        let kind = artifact
            .get("kind")
            .and_then(|value| value.as_str())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        let sha256 = artifact
            .get("sha256")
            .and_then(|value| value.as_str())
            .map(|text| text.trim().to_ascii_lowercase())
            .filter(|text| !text.is_empty());
        let size_bytes = artifact.get("size_bytes").and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_f64().filter(|n| n.is_finite()).map(|n| n as i64))
        });
        let mut extras: Map<String, Value> = Map::new();
        for (key, value) in artifact {
            if matches!(
                key.as_str(),
                "id" | "scan_id"
                    | "engine"
                    | "kind"
                    | "name"
                    | "path"
                    | "sha256"
                    | "size_bytes"
                    | "created_at"
                    | "metadata"
                    | "metadata_json"
            ) {
                continue;
            }
            extras.insert(key.clone(), value.clone());
        }
        if let Some(Value::Object(meta)) = artifact.get("metadata") {
            for (key, value) in meta {
                extras.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
        let metadata_json = serde_json::to_string(&Value::Object(extras))
            .map_err(|e| format!("Could not encode artifact metadata: {e}"))?;
        records.push(ArtifactRecord {
            engine,
            kind,
            name,
            path,
            sha256,
            size_bytes,
            metadata_json,
        });
    }
    Ok(records)
}

#[tauri::command]
pub fn save_scan(state: State<'_, AppState>, scan: Value) -> Result<(), String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(&state)?;
    let Some(object) = scan.as_object() else {
        return Err("The scan payload must be a JSON object.".to_string());
    };
    let scan_id = optional_string(&scan, "scan_id")
        .ok_or_else(|| "The scan payload is missing a scan_id.".to_string())?;
    let started_at = optional_string(&scan, "started_at").unwrap_or_else(now_iso);
    let finished_at = optional_string(&scan, "finished_at");
    let status = optional_string(&scan, "status").unwrap_or_else(|| "completed".to_string());
    let window_minutes = json_f64(&scan, "window_minutes")
        .filter(|value| value.is_finite())
        .map(|value| value.round() as i64);
    let channels = match object.get("channels") {
        Some(Value::Array(items)) => Value::Array(items.clone()),
        _ => json!([]),
    };
    let channels_json = serde_json::to_string(&channels)
        .map_err(|e| format!("Could not encode scan channels: {e}"))?;
    let verdict = optional_string(&scan, "verdict");
    let threat_level = optional_string(&scan, "threat_level");
    let risk_score = json_f64(&scan, "risk_score").filter(|value| value.is_finite());
    let summary = optional_string(&scan, "summary");
    let report_json = match object.get("report") {
        Some(value) if !value.is_null() => Some(
            serde_json::to_string(value)
                .map_err(|e| format!("Could not encode the scan report: {e}"))?,
        ),
        _ => None,
    };
    let evidence_dir = optional_string(&scan, "evidence_dir");
    let artifacts = match object.get("artifacts") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Null) | None => Vec::new(),
        _ => return Err("The scan artifacts field must be an array.".to_string()),
    };
    let records = artifact_records(&artifacts)?;

    let mut conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Could not start the scan transaction: {e}"))?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM ws_scans WHERE scan_id = ?1",
            rusqlite::params![scan_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("Could not inspect existing scans: {e}"))?;
    tx.execute(
        "INSERT INTO ws_scans(scan_id, started_at, finished_at, status, window_minutes, \
         channels_json, verdict, threat_level, risk_score, summary, report_json, evidence_dir) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
         ON CONFLICT(scan_id) DO UPDATE SET \
            started_at = excluded.started_at, finished_at = excluded.finished_at, \
            status = excluded.status, window_minutes = excluded.window_minutes, \
            channels_json = excluded.channels_json, verdict = excluded.verdict, \
            threat_level = excluded.threat_level, risk_score = excluded.risk_score, \
            summary = excluded.summary, report_json = excluded.report_json, \
            evidence_dir = excluded.evidence_dir",
        rusqlite::params![
            scan_id,
            started_at,
            finished_at,
            status,
            window_minutes,
            channels_json,
            verdict,
            threat_level,
            risk_score,
            summary,
            report_json,
            evidence_dir,
        ],
    )
    .map_err(|e| format!("Could not save scan {scan_id}: {e}"))?;
    tx.execute(
        "DELETE FROM ws_scan_artifacts WHERE scan_id = ?1",
        rusqlite::params![scan_id],
    )
    .map_err(|e| format!("Could not replace artifacts for scan {scan_id}: {e}"))?;
    let artifact_created_at = now_iso();
    let mut hashes: Vec<Value> = Vec::with_capacity(records.len());
    for record in &records {
        tx.execute(
            "INSERT INTO ws_scan_artifacts(scan_id, engine, kind, name, path, sha256, size_bytes, \
             metadata_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                scan_id,
                record.engine,
                record.kind,
                record.name,
                record.path,
                record.sha256,
                record.size_bytes,
                record.metadata_json,
                artifact_created_at,
            ],
        )
        .map_err(|e| {
            format!(
                "Could not save artifact '{}' for scan {scan_id}: {e}",
                record.name
            )
        })?;
        hashes.push(json!({
            "name": &record.name,
            "path": &record.path,
            "sha256": &record.sha256,
            "size_bytes": record.size_bytes,
            "kind": &record.kind,
            "engine": &record.engine,
        }));
    }
    let detail = json!({
        "scan_id": &scan_id,
        "updated": existing.is_some(),
        "status": &status,
        "verdict": &verdict,
        "threat_level": &threat_level,
        "risk_score": risk_score,
        "artifact_count": records.len(),
        "artifacts": hashes,
        "note": "Machine Test scan saved with its evidence artefacts. No label was assigned by the engine; labels are recorded only by explicit analyst action.",
    });
    db::audit_append(&tx, "scan_saved", Some(scan_id.as_str()), &detail)?;
    tx.commit()
        .map_err(|e| format!("Could not commit scan {scan_id}: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Human-in-the-loop labels
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn label_scan(
    state: State<'_, AppState>,
    scan_id: String,
    label: i64,
    note: Option<String>,
    analyst: Option<String>,
) -> Result<(), String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(&state)?;
    let scan_id = scan_id.trim().to_string();
    if scan_id.is_empty() {
        return Err("A scan_id is required to record an analyst label.".to_string());
    }
    if label != 0 && label != 1 {
        return Err(format!(
            "Analyst label must be 0 (benign) or 1 (malicious); received {label}."
        ));
    }
    let analyst = analyst.unwrap_or_default().trim().to_string();
    if analyst.is_empty() {
        return Err(
            "An analyst name is required before a scan label can be recorded.".to_string(),
        );
    }
    let note = note.unwrap_or_default().trim().to_string();
    let note_value: Option<&str> = if note.is_empty() {
        None
    } else {
        Some(note.as_str())
    };

    let conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let context: Option<(Option<i64>, Option<String>, Option<String>, Option<f64>)> = conn
        .query_row(
            "SELECT label, verdict, threat_level, risk_score FROM ws_scans WHERE scan_id = ?1",
            rusqlite::params![scan_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|e| format!("Could not read scan {scan_id}: {e}"))?;
    let Some((previous_label, verdict, threat_level, risk_score)) = context else {
        return Err(format!(
            "Scan {scan_id} is not saved in the workstation database. Save the scan before labelling it."
        ));
    };
    let labeled_at = now_iso();
    conn.execute(
        "UPDATE ws_scans SET label = ?1, label_note = ?2, labeled_by = ?3, labeled_at = ?4 \
         WHERE scan_id = ?5",
        rusqlite::params![label, note_value, analyst, labeled_at, scan_id],
    )
    .map_err(|e| format!("Could not record the label for scan {scan_id}: {e}"))?;
    let detail = json!({
        "scan_id": &scan_id,
        "label": label,
        "label_name": if label == 1 { "malicious" } else { "benign" },
        "previous_label": previous_label,
        "analyst_note": note_value,
        "analyst": &analyst,
        "labeled_at": &labeled_at,
        "label_source": "analyst_review",
        "prediction_context": {
            "verdict": &verdict,
            "threat_level": &threat_level,
            "risk_score": risk_score,
        },
        "note": "Analyst label recorded from explicit human review; the engine prediction was not used as a label.",
    });
    db::audit_append(&conn, "scan_labeled", Some(scan_id.as_str()), &detail)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Candidate registration (never promotion)
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn save_candidate(state: State<'_, AppState>, candidate: Value) -> Result<(), String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(&state)?;
    let Some(object) = candidate.as_object() else {
        return Err("The candidate payload must be a JSON object.".to_string());
    };
    let candidate_id = optional_string(&candidate, "candidate_id")
        .ok_or_else(|| "The candidate payload is missing a candidate_id.".to_string())?;
    let engine = optional_string(&candidate, "engine")
        .ok_or_else(|| format!("Candidate {candidate_id} is missing an engine."))?
        .to_ascii_lowercase();
    if !ENGINE_ALLOWLIST.contains(&engine.as_str()) {
        return Err(format!(
            "Candidate engine '{engine}' is not supported. Expected one of: {}.",
            ENGINE_ALLOWLIST.join(", ")
        ));
    }
    let root = state.project_root();
    let model_raw = optional_string(&candidate, "model_path")
        .ok_or_else(|| format!("Candidate {candidate_id} is missing model_path."))?;
    let manifest_raw = optional_string(&candidate, "manifest_path")
        .ok_or_else(|| format!("Candidate {candidate_id} is missing manifest_path."))?;
    let model_path = resolve_against(Some(root.as_path()), &model_raw);
    let manifest_path = resolve_against(Some(root.as_path()), &manifest_raw);
    if !model_path.is_file() {
        return Err(format!(
            "Candidate model file was not found at {}. The candidate was not registered.",
            model_path.display()
        ));
    }
    if !manifest_path.is_file() {
        return Err(format!(
            "Candidate manifest file was not found at {}. The candidate was not registered.",
            manifest_path.display()
        ));
    }
    let model_sha256 = sha256_file(&model_path)
        .map_err(|e| format!("Could not hash the candidate model: {e}"))?;
    let manifest_sha256 = sha256_file(&manifest_path)
        .map_err(|e| format!("Could not hash the candidate manifest: {e}"))?;
    let manifest_file_value = read_json_file(&manifest_path).unwrap_or(Value::Null);
    if let Some(expected) = manifest_file_value
        .get("model")
        .and_then(|item| item.get("sha256"))
        .and_then(|item| item.as_str())
        .map(|text| text.trim().to_ascii_lowercase())
        .filter(|text| !text.is_empty())
    {
        if expected != model_sha256 {
            return Err(format!(
                "Candidate model SHA-256 does not match its manifest ({model_sha256} vs {expected}). The candidate was not registered."
            ));
        }
    }
    let manifest_value = match object.get("manifest") {
        Some(value) if value.is_object() => value.clone(),
        _ => manifest_file_value,
    };
    let manifest_json = if manifest_value.is_null() {
        None
    } else {
        Some(
            serde_json::to_string(&manifest_value)
                .map_err(|e| format!("Could not encode the candidate manifest: {e}"))?,
        )
    };
    let metrics_json = match object.get("metrics") {
        Some(value) if !value.is_null() => Some(
            serde_json::to_string(value)
                .map_err(|e| format!("Could not encode candidate metrics: {e}"))?,
        ),
        _ => None,
    };
    let warnings_value = match object.get("warnings") {
        Some(Value::Array(items)) => Value::Array(items.clone()),
        _ => json!([]),
    };
    let warnings_json = serde_json::to_string(&warnings_value)
        .map_err(|e| format!("Could not encode candidate warnings: {e}"))?;
    let name = optional_string(&candidate, "name").unwrap_or_else(|| format!("{engine} candidate"));
    let dataset_path = optional_string(&candidate, "dataset_path");
    let dataset_sha256 =
        optional_string(&candidate, "dataset_sha256").map(|text| text.to_ascii_lowercase());
    let validation_status = optional_string(&candidate, "validation_status");
    let created_at = optional_string(&candidate, "created_at").unwrap_or_else(now_iso);

    let conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let existing_status: Option<String> = conn
        .query_row(
            "SELECT status FROM ws_candidates WHERE candidate_id = ?1",
            rusqlite::params![candidate_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("Could not inspect existing candidates: {e}"))?;
    let re_registered = existing_status.is_some();
    let prior_status = existing_status.clone();
    conn.execute(
        "INSERT INTO ws_candidates(candidate_id, engine, name, model_path, manifest_path, \
         manifest_json, metrics_json, warnings_json, dataset_path, dataset_sha256, \
         validation_status, status, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'candidate', ?12) \
         ON CONFLICT(candidate_id) DO UPDATE SET \
            engine = excluded.engine, name = excluded.name, model_path = excluded.model_path, \
            manifest_path = excluded.manifest_path, manifest_json = excluded.manifest_json, \
            metrics_json = excluded.metrics_json, warnings_json = excluded.warnings_json, \
            dataset_path = excluded.dataset_path, dataset_sha256 = excluded.dataset_sha256, \
            validation_status = excluded.validation_status",
        rusqlite::params![
            candidate_id,
            engine,
            name,
            model_path.to_string_lossy().to_string(),
            manifest_path.to_string_lossy().to_string(),
            manifest_json,
            metrics_json,
            warnings_json,
            dataset_path,
            dataset_sha256,
            validation_status,
            created_at,
        ],
    )
    .map_err(|e| format!("Could not register candidate {candidate_id}: {e}"))?;
    let detail = json!({
        "candidate_id": &candidate_id,
        "engine": &engine,
        "name": &name,
        "model_path": model_path.to_string_lossy().to_string(),
        "model_sha256": &model_sha256,
        "manifest_path": manifest_path.to_string_lossy().to_string(),
        "manifest_sha256": &manifest_sha256,
        "dataset_sha256": &dataset_sha256,
        "validation_status": &validation_status,
        "status": "candidate",
        "re_registered": re_registered,
        "prior_status": prior_status,
        "note": "Candidate registered as an unverified artefact for Test Bench review. Active models and model_registry were not modified; promotion requires an explicit analyst action.",
    });
    db::audit_append(&conn, "candidate_saved", Some(candidate_id.as_str()), &detail)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Dataset staging command
// ---------------------------------------------------------------------------
#[tauri::command]
pub async fn stage_labeled_scans(app: AppHandle, engine: String) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.inner().require_elevated()?;
        staging::stage_labeled_scans(state.inner(), &engine)
    })
    .await
    .map_err(|error| format!("The dataset staging task could not be joined: {error}"))?
}

// ---------------------------------------------------------------------------
// Report export
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn write_report(
    state: State<'_, AppState>,
    path: String,
    content: String,
) -> Result<String, String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(&state)?;
    let raw = path.trim();
    if raw.is_empty() {
        return Err("No report destination path was provided.".to_string());
    }
    let root = state.project_root();
    let target = resolve_against(Some(root.as_path()), raw);
    if target.file_name().is_none() {
        return Err(format!("The report path is not a file path: {raw}"));
    }
    let parent = target
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.clone());
    fs::create_dir_all(&parent)
        .map_err(|e| format!("Could not create the report directory {}: {e}", parent.display()))?;
    let bytes = content.as_bytes();
    let sha256 = sha256_bytes(bytes);
    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "report".to_string());
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&tmp_path, bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Could not write the report file {}: {e}", target.display())
    })?;
    if let Err(first_error) = fs::rename(&tmp_path, &target) {
        // Windows cannot rename over an existing file: move the previous
        // export aside until the replacement is in place, then delete it.
        let backup_path = parent.join(format!(
            ".{file_name}.{}.bak",
            uuid::Uuid::new_v4().simple()
        ));
        let moved_previous = if target.exists() {
            fs::rename(&target, &backup_path).is_ok()
        } else {
            false
        };
        if let Err(error) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            if moved_previous {
                let _ = fs::rename(&backup_path, &target);
            }
            return Err(format!(
                "Could not write the report file {}: {error} (initial rename error: {first_error})",
                target.display()
            ));
        }
        if moved_previous {
            let _ = fs::remove_file(&backup_path);
        }
    }
    let written_sha = sha256_file(&target)
        .map_err(|e| format!("Could not verify the written report {}: {e}", target.display()))?;
    if written_sha != sha256 {
        return Err(format!(
            "Report hash verification failed for {}; the file may be incomplete.",
            target.display()
        ));
    }
    let target_text = target.to_string_lossy().to_string();
    let conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let detail = json!({
        "path": &target_text,
        "bytes": bytes.len(),
        "sha256": &sha256,
        "note": "Report exported by explicit analyst action to the path chosen in the native save dialog.",
    });
    db::audit_append(&conn, "report_exported", Some(target_text.as_str()), &detail)?;
    Ok(target_text)
}

// ---------------------------------------------------------------------------
// Audit chain verification
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn verify_audit_chain(state: State<'_, AppState>) -> Result<Value, String> {
    state.require_elevated()?;
    let conn = db::open_readonly(&state.db_path)?;
    db::verify_audit_chain(&conn)
}
