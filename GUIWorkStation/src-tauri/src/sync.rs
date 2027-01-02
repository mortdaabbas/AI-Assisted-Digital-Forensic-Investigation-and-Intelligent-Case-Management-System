//! Local sync: snapshot the selected project database, carry the workstation's
//! own `ws_*` state across, purge removed engines, then atomically replace the
//! integrated database.
//!
//! The project database is treated as non-modifying input. The integrated database
//! is replaced only after the snapshot, the workstation-state copy, the purge
//! and the content hash have all succeeded; the previous file is kept as a
//! rollback copy until the new file is in place.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::db;
use crate::state::{AppState, SyncStatus};
use crate::util::{compact_utc, git_commit, now_iso, sha256_file};

/// Provenance recorded when a verified Sync Data Pack is merged through the
/// atomic sync pipeline.
pub struct PackSyncInfo {
    pub pack_version: String,
    pub manifest_sha256: String,
    pub source_commit: Option<String>,
    pub audit_detail: Value,
}

/// Workstation-owned tables copied from the live integrated database into the
/// freshly staged snapshot. Column lists are explicit so a legacy schema can
/// never shift data into the wrong column.
const WS_COPY: [(&str, &str); 7] = [
    ("ws_meta", "key, value"),
    (
        "ws_scans",
        "id, scan_id, started_at, finished_at, status, window_minutes, channels_json, verdict, \
         threat_level, risk_score, summary, report_json, evidence_dir, label, label_note, \
         labeled_by, labeled_at",
    ),
    (
        "ws_scan_artifacts",
        "id, scan_id, engine, kind, name, path, sha256, size_bytes, metadata_json, created_at",
    ),
    (
        "ws_jobs",
        "id, job_id, kind, title, status, created_at, started_at, finished_at, params_json, \
         result_json, log_path",
    ),
    (
        "ws_candidates",
        "id, candidate_id, engine, name, model_path, manifest_path, manifest_json, metrics_json, \
         warnings_json, dataset_path, dataset_sha256, validation_status, status, created_at, \
         activated_at",
    ),
    (
        "ws_trace_analyses",
        "id, analysis_id, created_at, updated_at, mode, file_name, input_path, sample_sha256, \
         report_sha256, label, label_source, feature_schema, payload_json, score_json, scored_at",
    ),
    (
        "ws_audit_log",
        "id, ts, kind, subject, detail_json, prev_hash, entry_hash",
    ),
];

fn sql_string_literal(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "''"))
}

fn remove_sidecars(path: &Path) {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = fs::remove_file(PathBuf::from(name));
    }
}

pub fn emit_status(app: &AppHandle, status: &SyncStatus) {
    let _ = app.emit("sync:status", status);
}

pub fn source_db_path(root: &Path) -> Option<PathBuf> {
    let primary = root.join("data").join("cases.db");
    if primary.is_file() {
        return Some(primary);
    }
    let fallback = root.join("cases.db");
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

/// Accept either a project folder or the project's `data/cases.db` file and
/// return the canonical project root.
pub fn resolve_workspace_root(path: &Path) -> Result<PathBuf, String> {
    if !path.exists() {
        return Err(format!("The selected path does not exist: {}", path.display()));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("Could not resolve {}: {e}", path.display()))?;
    let root = if canonical.is_file() {
        let name = canonical
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        if !name.eq_ignore_ascii_case("cases.db") {
            return Err(
                "Select the project folder that contains data/cases.db (or select data/cases.db itself)."
                    .to_string(),
            );
        }
        let parent = canonical
            .parent()
            .ok_or_else(|| "The selected database has no parent folder.".to_string())?;
        let is_data_dir = parent
            .file_name()
            .map(|value| value.to_string_lossy().eq_ignore_ascii_case("data"))
            .unwrap_or(false);
        if is_data_dir {
            parent
                .parent()
                .map(|value| value.to_path_buf())
                .unwrap_or_else(|| parent.to_path_buf())
        } else {
            parent.to_path_buf()
        }
    } else {
        canonical
    };
    if source_db_path(&root).is_none() {
        return Err(format!(
            "{} does not contain data/cases.db or cases.db. Choose the project folder that holds the synced case database.",
            root.display()
        ));
    }
    Ok(root)
}

fn error_status(base: &SyncStatus, message: String) -> SyncStatus {
    let mut status = base.clone();
    status.state = "error".to_string();
    status.message = message;
    status.changed = 0;
    status
}

fn record_error_message(state: &AppState, message: &str) {
    if let Ok(conn) = db::open_db(&state.db_path) {
        let _ = db::ensure_ws_schema(&conn);
        let _ = db::set_meta(&conn, "sync_message", message);
    }
}

fn reset_ws_tables(staging: &Connection) -> Result<(), String> {
    staging
        .execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(|e| format!("Could not relax staging foreign keys: {e}"))?;
    for table in [
        "ws_scan_artifacts",
        "ws_scans",
        "ws_jobs",
        "ws_candidates",
        "ws_trace_analyses",
        "ws_audit_log",
        "ws_meta",
    ] {
        staging
            .execute(&format!("DROP TABLE IF EXISTS {}", db::quote_ident(table)), [])
            .map_err(|e| format!("Could not reset staging table {table}: {e}"))?;
    }
    db::ensure_ws_schema(staging)?;
    staging
        .execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| format!("Could not restore staging foreign keys: {e}"))?;
    Ok(())
}

fn content_table(name: &str) -> bool {
    !name.starts_with("sqlite_")
        && !name.starts_with("ws_")
        && !name.starts_with("artifact_fts")
}

fn content_counts(conn: &Connection, schema: &str) -> Result<BTreeMap<String, i64>, String> {
    let master = if schema == "live" {
        "live.sqlite_master"
    } else {
        "sqlite_master"
    };
    let sql = format!("SELECT name FROM {master} WHERE type = 'table' ORDER BY name");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("Could not list {schema} tables: {e}"))?;
    let names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("Could not read {schema} table names: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Could not collect {schema} table names: {e}"))?;
    drop(stmt);
    let mut counts = BTreeMap::new();
    for name in names {
        if !content_table(&name) {
            continue;
        }
        let sql = format!(
            "SELECT COUNT(*) FROM {}.{}",
            if schema == "live" { "live" } else { "main" },
            db::quote_ident(&name)
        );
        let count: i64 = conn
            .query_row(&sql, [], |row| row.get(0))
            .map_err(|e| format!("Could not count {schema}.{name}: {e}"))?;
        counts.insert(name, count);
    }
    Ok(counts)
}

/// Attach the live integrated database, carry the workstation-owned tables into
/// the staged snapshot, preserve analyst-staged dataset registrations, and
/// measure the row-count delta of the synced content tables.
fn attach_and_copy(staging: &Connection, live_path: &Path) -> Result<i64, String> {
    if !live_path.is_file() {
        return Err(format!(
            "The integrated workstation database is missing: {}",
            live_path.display()
        ));
    }
    staging
        .execute(
            "ATTACH DATABASE ?1 AS live",
            params![live_path.to_string_lossy().to_string()],
        )
        .map_err(|e| {
            format!(
                "Could not attach the current workstation database for preservation: {e}"
            )
        })?;

    let result = (|| -> Result<i64, String> {
        for (table, columns) in WS_COPY {
            let exists: Option<i64> = staging
                .query_row(
                    "SELECT 1 FROM live.sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("Could not inspect live.{table}: {e}"))?;
            if exists.is_none() {
                continue;
            }
            let sql = format!(
                "INSERT INTO main.{} ({columns}) SELECT {columns} FROM live.{}",
                db::quote_ident(table),
                db::quote_ident(table)
            );
            staging
                .execute(&sql, [])
                .map_err(|e| format!("Could not preserve {table} across sync: {e}"))?;
        }

        // Analyst-staged datasets are registered in the project `datasets`
        // table so Training Studio can find them. They are workstation-created
        // rows, not source content, so preserve them explicitly.
        let staging_datasets: Option<i64> = staging
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'datasets'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Could not inspect staging datasets: {e}"))?;
        let live_datasets: Option<i64> = staging
            .query_row(
                "SELECT 1 FROM live.sqlite_master WHERE type = 'table' AND name = 'datasets'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Could not inspect live datasets: {e}"))?;
        if staging_datasets.is_some() && live_datasets.is_some() {
            let sql = "INSERT INTO main.datasets(name, path, rows, label_counts_json, created_at) \
                       SELECT l.name, l.path, l.rows, l.label_counts_json, l.created_at \
                       FROM live.datasets l \
                       WHERE COALESCE(l.label_counts_json, '') LIKE '%workstation_labeled_scans%' \
                         AND NOT EXISTS (\
                           SELECT 1 FROM main.datasets m \
                           WHERE m.name = l.name \
                             AND COALESCE(m.path, '') = COALESCE(l.path, '')\
                         )";
            staging
                .execute(sql, [])
                .map_err(|e| format!("Could not preserve analyst-staged datasets: {e}"))?;
        }

        let live_counts = content_counts(staging, "live")?;
        let staged_counts = content_counts(staging, "main")?;
        let mut changed = 0i64;
        let mut names: BTreeMap<String, ()> = BTreeMap::new();
        for name in live_counts.keys().chain(staged_counts.keys()) {
            names.insert(name.clone(), ());
        }
        for name in names.keys() {
            let before = live_counts.get(name).copied().unwrap_or(0);
            let after = staged_counts.get(name).copied().unwrap_or(0);
            changed += (after - before).abs();
        }
        Ok(changed)
    })();

    let detach = staging
        .execute_batch("DETACH DATABASE live;")
        .map_err(|e| format!("Could not detach the live database: {e}"));
    match (result, detach) {
        (Ok(changed), Ok(())) => Ok(changed),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

/// Swap the staged snapshot into place. Returns the retained rollback backup
/// (if a previous database existed). The caller deletes the backup only after
/// metadata and audit entries commit successfully, and restores it on failure.
fn replace_database(state: &AppState, staging_path: &Path) -> Result<Option<PathBuf>, String> {
    remove_sidecars(&state.db_path);
    remove_sidecars(staging_path);
    let backup = state.db_path.with_extension("db.prev");
    let _ = fs::remove_file(&backup);
    let had_existing = state.db_path.is_file();
    if had_existing {
        fs::rename(&state.db_path, &backup).map_err(|e| {
            format!(
                "Could not move the current integrated database aside for replacement: {e}"
            )
        })?;
    }
    match fs::rename(staging_path, &state.db_path) {
        Ok(()) => Ok(if had_existing { Some(backup) } else { None }),
        Err(error) => {
            if had_existing {
                let _ = fs::rename(&backup, &state.db_path);
            }
            Err(format!(
                "Could not install the synced snapshot; the previous database was restored: {error}"
            ))
        }
    }
}

/// Restore the previous integrated database if committing metadata/audit
/// entries fails after the atomic swap. Leaves the failed snapshot removed so
/// the workstation returns to its last consistent state.
fn rollback_replacement(state: &AppState, backup: Option<&Path>) -> Result<(), String> {
    remove_sidecars(&state.db_path);
    let failed = state.db_path.with_extension("db.failed");
    let _ = fs::remove_file(&failed);
    let moved_new = if state.db_path.is_file() {
        fs::rename(&state.db_path, &failed).map_err(|error| {
            format!("Could not move the failed snapshot aside during rollback: {error}")
        })?;
        true
    } else {
        false
    };
    if let Some(backup_path) = backup {
        if let Err(error) = fs::rename(backup_path, &state.db_path) {
            if moved_new {
                let _ = fs::rename(&failed, &state.db_path);
            }
            return Err(format!(
                "Could not restore the previous integrated database: {error}"
            ));
        }
    }
    if moved_new {
        let _ = fs::remove_file(&failed);
    }
    Ok(())
}

fn commit_synced_database(
    state: &AppState,
    root: &Path,
    source: &Path,
    source_sha256: &str,
    staged_sha256: &str,
    changed: i64,
    purged_rows: usize,
    base: &SyncStatus,
    pack: Option<&PackSyncInfo>,
) -> Result<SyncStatus, String> {
    let conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let synced_at = now_iso();
    let data_version: String = staged_sha256.chars().take(16).collect();
    let source_commit = if let Some(info) = pack {
        info.source_commit.clone().unwrap_or_default()
    } else {
        git_commit(root).unwrap_or_default()
    };
    let cases = db::count_table(&conn, "cases");
    let runs = db::count_table(&conn, "runs");
    let models = db::count_table(&conn, "models");
    let datasets = db::count_table(&conn, "datasets");
    let documents = db::count_table(&conn, "documents");
    let scans = db::count_table(&conn, "ws_scans");
    let candidates = db::count_table(&conn, "ws_candidates");
    let trace_analyses = db::count_table(&conn, "ws_trace_analyses");
    let root_name = root
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "workspace".to_string());
    let source_name = source
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| "cases.db".to_string());
    let message = match pack {
        Some(info) => format!(
            "Installed signed Sync Data Pack {} and synced {root_name} from {source_name}: {cases} cases, \
             {runs} runs, {models} models, {datasets} datasets, {documents} documents. {scans} \
             workstation scan(s), {candidates} candidate(s), {trace_analyses} trace analysis/analyses \
             and the audit chain were preserved.",
            info.pack_version
        ),
        None => format!(
            "Synced {root_name} from {source_name}: {cases} cases, {runs} runs, {models} models, \
             {datasets} datasets, {documents} documents. {scans} workstation scan(s), {candidates} \
             candidate(s), {trace_analyses} trace analysis/analyses and the audit chain were preserved."
        ),
    };

    db::set_meta(&conn, "workspace_root", &root.to_string_lossy())?;
    db::set_meta(&conn, "last_synced_at", &synced_at)?;
    db::set_meta(&conn, "data_version", &data_version)?;
    db::set_meta(&conn, "data_sha256", staged_sha256)?;
    db::set_meta(&conn, "source_db_sha256", source_sha256)?;
    db::set_meta(&conn, "source_db_path", &source.to_string_lossy())?;
    db::set_meta(&conn, "source_commit", &source_commit)?;
    db::set_meta(&conn, "sync_message", &message)?;
    db::set_meta(&conn, "app_version", env!("CARGO_PKG_VERSION"))?;
    db::set_meta(&conn, "display_version", "1.2.0beta.2")?;
    db::set_meta(&conn, "brand", "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System")?;

    db::audit_append(
        &conn,
        "sync_completed",
        Some(&root_name),
        &json!({
            "source_db": source.to_string_lossy(),
            "source_sha256": source_sha256,
            "data_sha256": staged_sha256,
            "data_version": data_version,
            "workspace_root": root.to_string_lossy(),
            "source_commit": if source_commit.is_empty() { Value::Null } else { Value::String(source_commit.clone()) },
            "row_count_delta": changed,
            "purged_removed_engine_rows": purged_rows,
            "counts": {
                "cases": cases,
                "runs": runs,
                "models": models,
                "datasets": datasets,
                "documents": documents,
                "scans": scans,
                "candidates": candidates,
                "trace_analyses": trace_analyses,
            },
            "note": "Synced from the selected project database. Workstation scans, labels, candidates, trace analyses and the hash-chained audit log were preserved; removed engines were purged.",
        }),
    )?;
    if let Some(info) = pack {
        let mut detail = info.audit_detail.clone();
        if let Some(object) = detail.as_object_mut() {
            object.insert(
                "pack_version".to_string(),
                Value::String(info.pack_version.clone()),
            );
            object.insert(
                "manifest_sha256".to_string(),
                Value::String(info.manifest_sha256.clone()),
            );
            object.insert(
                "data_sha256".to_string(),
                Value::String(staged_sha256.to_string()),
            );
            object.insert("synced_at".to_string(), Value::String(synced_at.clone()));
            object.insert(
                "workspace_root".to_string(),
                Value::String(root.to_string_lossy().to_string()),
            );
        }
        db::audit_append(
            &conn,
            "data_pack_installed",
            Some(&info.pack_version),
            &detail,
        )?;
    }
    drop(conn);

    Ok(SyncStatus {
        state: "synced".to_string(),
        last_synced_at: Some(synced_at),
        data_version: Some(data_version),
        source_commit: if source_commit.is_empty() {
            None
        } else {
            Some(source_commit)
        },
        message,
        changed,
        update_available: base.update_available,
        latest_app_version: base.latest_app_version.clone(),
        release_notes: base.release_notes.clone(),
    })
}

/// Run the full sync for a validated project root.
pub fn sync_workspace(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
) -> Result<SyncStatus, String> {
    // Hold the sync lock across the whole state transition, snapshot, purge,
    // atomic database replacement and commit. Job starts and workstation
    // writes use try_lock and fail fast; dataset staging waits for the lock.
    let _sync_guard = state.sync_lock.lock().map_err(|_| {
        "The sync state lock was poisoned; restart the application.".to_string()
    })?;
    sync_workspace_locked(app, state, root, None)
}

/// Install a verified Sync Data Pack workspace through the same locked atomic
/// pipeline, recording extra pack provenance in the audit chain.
pub fn sync_workspace_pack(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
    pack: &PackSyncInfo,
) -> Result<SyncStatus, String> {
    let _sync_guard = state.sync_lock.lock().map_err(|_| {
        "The sync state lock was poisoned; restart the application.".to_string()
    })?;
    sync_workspace_locked(app, state, root, Some(pack))
}

fn sync_workspace_locked(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
    pack: Option<&PackSyncInfo>,
) -> Result<SyncStatus, String> {
    let base = state.sync_status();
    if state.has_running_jobs() {
        let message = "A Python engine job is still running. Wait for it to finish or cancel it before syncing the project database.".to_string();
        let status = error_status(&base, message.clone());
        state.set_sync_status(status.clone());
        emit_status(app, &status);
        record_error_message(state, &message);
        return Err(message);
    }
    let Some(source) = source_db_path(root) else {
        let message = format!(
            "{} does not contain data/cases.db or cases.db. Choose the project folder in Settings.",
            root.display()
        );
        let status = error_status(&base, message.clone());
        state.set_sync_status(status.clone());
        emit_status(app, &status);
        record_error_message(state, &message);
        return Err(message);
    };

    let mut syncing = base.clone();
    syncing.state = "syncing".to_string();
    syncing.changed = 0;
    syncing.message = format!(
        "Syncing {} from {}…",
        root.file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| "workspace".to_string()),
        source
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| "cases.db".to_string())
    );
    state.set_sync_status(syncing.clone());
    emit_status(app, &syncing);

    let staging_dir = state.data_dir.join("sync");
    let staging_path = staging_dir.join(format!(
        "workstation-{}-{}.db",
        compact_utc(),
        uuid::Uuid::new_v4().simple()
    ));
    let outcome = (|| -> Result<SyncStatus, String> {
        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Could not create the sync staging directory: {e}"))?;
        let _ = fs::remove_file(&staging_path);
        remove_sidecars(&staging_path);

        let source_sha256 = sha256_file(&source)
            .map_err(|e| format!("Could not hash the source database: {e}"))?;
        {
            let source_conn = db::open_readonly(&source)
                .map_err(|e| format!("Could not open the source database without modifying it: {e}"))?;
            source_conn
                .execute(
                    &format!("VACUUM INTO {}", sql_string_literal(&staging_path)),
                    [],
                )
                .map_err(|e| format!("Could not create the sync snapshot: {e}"))?;
        }
        if !staging_path.is_file() {
            return Err("The sync snapshot was not created.".to_string());
        }

        let mut staging = db::open_db(&staging_path)?;
        staging
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .map_err(|e| format!("Could not normalize the snapshot journal mode: {e}"))?;
        reset_ws_tables(&staging)?;
        let purged_rows = db::purge_removed_engines(&mut staging)?;
        let changed = attach_and_copy(&staging, &state.db_path)?;
        drop(staging);
        remove_sidecars(&staging_path);

        let staged_sha256 = sha256_file(&staging_path)
            .map_err(|e| format!("Could not hash the synced snapshot: {e}"))?;
        let backup = replace_database(state, &staging_path)?;
        let commit_result = commit_synced_database(
            state,
            root,
            &source,
            &source_sha256,
            &staged_sha256,
            changed,
            purged_rows,
            &base,
            pack,
        );
        match commit_result {
            Ok(status) => {
                if let Some(backup_path) = backup.as_ref() {
                    let _ = fs::remove_file(backup_path);
                }
                Ok(status)
            }
            Err(error) => match rollback_replacement(state, backup.as_deref()) {
                Ok(()) => Err(format!(
                    "{error} The previous integrated database was restored."
                )),
                Err(rollback_error) => Err(format!(
                    "{error} Rolling back the database replacement also failed: {rollback_error}"
                )),
            },
        }
    })();

    match outcome {
        Ok(status) => {
            state.set_workspace_root(root);
            state.set_sync_status(status.clone());
            emit_status(app, &status);
            Ok(status)
        }
        Err(message) => {
            let _ = fs::remove_file(&staging_path);
            remove_sidecars(&staging_path);
            let status = error_status(&base, message.clone());
            state.set_sync_status(status.clone());
            emit_status(app, &status);
            record_error_message(state, &message);
            Err(message)
        }
    }
}

pub fn sync_current(app: &AppHandle, state: &AppState) -> Result<SyncStatus, String> {
    let root = state.project_root();
    if source_db_path(&root).is_none() {
        let base = state.sync_status();
        let message = format!(
            "No project database is available at {}. Choose the project folder in Settings, then sync again.",
            root.display()
        );
        let status = error_status(&base, message.clone());
        state.set_sync_status(status.clone());
        emit_status(app, &status);
        record_error_message(state, &message);
        return Err(message);
    }
    sync_workspace(app, state, &root)
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn get_sync_status(state: State<'_, AppState>) -> SyncStatus {
    state.sync_status()
}

#[tauri::command]
pub async fn sync_now(app: AppHandle) -> Result<SyncStatus, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.inner().require_elevated()?;
        sync_current(&task_app, state.inner())
    })
    .await
    .map_err(|e| format!("The sync task could not be joined: {e}"))?
}

#[tauri::command]
pub async fn set_workspace(app: AppHandle, path: String) -> Result<SyncStatus, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.inner().require_elevated()?;
        let root = resolve_workspace_root(Path::new(&path))?;
        sync_workspace(&task_app, state.inner(), &root)
    })
    .await
    .map_err(|e| format!("The workspace task could not be joined: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn ws_copy_preserves_trace_analyses_and_resets_staging_schema() {
        let root = std::env::temp_dir().join(format!(
            "forensic-workstation-sync-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        let live_path = root.join("live.db");
        let staging_path = root.join("staging.db");

        // Live database with the current workstation schema and a saved trace analysis.
        {
            let live = db::open_db(&live_path).expect("open live db");
            db::ensure_ws_schema(&live).expect("live schema");
            live.execute(
                "INSERT INTO ws_trace_analyses(analysis_id, created_at, updated_at, mode, file_name, \
                 input_path, sample_sha256, report_sha256, label, label_source, feature_schema, \
                 payload_json, score_json, scored_at) VALUES \
                 ('trace-1', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'single', 'report.json', \
                  'C:/trace/report.json', ?1, ?2, 'emotet', 'embedded_avclass', 'trace-behavior-v1', \
                  '{\"kind\":\"trace_analysis\",\"family_only\":true}', \
                  '{\"family_only\":true,\"predicted_family\":\"emotet\"}', '2027-01-01T00:05:00Z')",
                params!["a".repeat(64), "b".repeat(64)],
            )
            .expect("insert trace analysis");
        }

        // The staged snapshot starts from a legacy schema that predates ws_trace_analyses.
        {
            let staging = db::open_db(&staging_path).expect("open staging db");
            staging
                .execute_batch(
                    "CREATE TABLE ws_meta (key TEXT PRIMARY KEY, value TEXT);\
                     CREATE TABLE ws_audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, \
                        kind TEXT NOT NULL, subject TEXT, detail_json TEXT, prev_hash TEXT, entry_hash TEXT);\
                     INSERT INTO ws_meta(key, value) VALUES ('stale', '1');\
                     INSERT INTO ws_audit_log(ts, kind, subject, detail_json, prev_hash, entry_hash) \
                        VALUES ('2027-01-01T00:00:00Z', 'stale', '', '{}', NULL, NULL);",
                )
                .expect("legacy staging schema");
            reset_ws_tables(&staging).expect("reset staging tables");
            assert!(db::table_exists(&staging, "ws_trace_analyses"));
            let stale_meta: i64 = staging
                .query_row("SELECT COUNT(*) FROM ws_meta", [], |row| row.get(0))
                .unwrap();
            let stale_audit: i64 = staging
                .query_row("SELECT COUNT(*) FROM ws_audit_log", [], |row| row.get(0))
                .unwrap();
            assert_eq!(stale_meta, 0);
            assert_eq!(stale_audit, 0);

            let changed = attach_and_copy(&staging, &live_path).expect("copy workstation state");
            // Workstation-owned rows never count as synced content deltas.
            assert_eq!(changed, 0);
            assert_eq!(db::count_table(&staging, "ws_trace_analyses"), 1);
            let (analysis_id, mode, label, score_json): (String, String, String, Option<String>) =
                staging
                    .query_row(
                        "SELECT analysis_id, mode, label, score_json FROM ws_trace_analyses",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .expect("preserved trace analysis");
            assert_eq!(analysis_id, "trace-1");
            assert_eq!(mode, "single");
            assert_eq!(label, "emotet");
            assert!(score_json
                .as_deref()
                .is_some_and(|text| text.contains("predicted_family")));
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn ws_copy_lists_every_workstation_table_with_valid_columns() {
        let root = std::env::temp_dir().join(format!(
            "forensic-workstation-sync-schema-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        let conn = db::open_db(&root.join("workstation.db")).expect("open db");
        db::ensure_ws_schema(&conn).expect("schema");
        let mut tables: Vec<&str> = WS_COPY.iter().map(|(table, _)| *table).collect();
        assert!(tables.contains(&"ws_trace_analyses"));
        tables.sort_unstable();
        assert_eq!(
            tables,
            vec![
                "ws_audit_log",
                "ws_candidates",
                "ws_jobs",
                "ws_meta",
                "ws_scan_artifacts",
                "ws_scans",
                "ws_trace_analyses",
            ]
        );
        for (table, columns) in WS_COPY {
            let stmt = conn
                .prepare(&format!(
                    "SELECT {} FROM {} LIMIT 0",
                    columns,
                    db::quote_ident(table)
                ))
                .unwrap_or_else(|error| panic!("WS_COPY columns for {table} are invalid: {error}"));
            let actual: Vec<String> = stmt
                .column_names()
                .into_iter()
                .map(str::to_string)
                .collect();
            let listed: Vec<String> = columns
                .split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect();
            assert_eq!(actual, listed, "column list mismatch for {table}");
        }
        drop(conn);
        let _ = fs::remove_dir_all(root);
    }
}
