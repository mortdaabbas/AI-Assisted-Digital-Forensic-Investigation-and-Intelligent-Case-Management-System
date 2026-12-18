//! Immutable dataset staging from analyst-labelled machine scans.
//!
//! Every staging run writes a brand-new versioned CSV plus a provenance
//! manifest under `<workspace>/datasets/` using `create_new` (never
//! overwriting an existing file) and registers the dataset in the integrated
//! database. Rows come only from scans an analyst explicitly labelled; engine
//! predictions are never used as labels.
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

use crate::bootstrap::eventlog_model_features;
use crate::db;
use crate::state::AppState;
use crate::util::{git_commit, now_iso, sha256_bytes, sha256_file};

const STAGE_ENGINES: [&str; 3] = ["eventlog", "memory", "cmdline"];
const MEMORY_PARTIAL_FEATURES: [&str; 10] = [
    "pslist.nproc",
    "pslist.nppid",
    "pslist.avg_threads",
    "pslist.avg_handlers",
    "handles.nhandles",
    "handles.avg_handles_per_proc",
    "malfind.ninjections",
    "malfind.commitCharge",
    "malfind.protection",
    "malfind.uniqueInjections",
];

fn create_new_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn number_value(item: &Value) -> Option<f64> {
    match item {
        Value::Number(number) => number.as_f64().filter(|value| value.is_finite()),
        _ => None,
    }
}

fn format_number(value: f64) -> String {
    format!("{value}")
}

fn find_engine_block<'a>(report: &'a Value, engine: &str) -> Option<&'a Value> {
    if let Some(block) = report.get(engine) {
        if block.is_object() {
            return Some(block);
        }
    }
    if let Some(inner) = report.get("report") {
        if let Some(block) = inner.get(engine) {
            if block.is_object() {
                return Some(block);
            }
        }
    }
    None
}

fn extract_feature_vector(
    block: &Value,
    value_keys: &[&str],
    names: &[String],
) -> Result<Vec<f64>, String> {
    let Some(object) = value_keys
        .iter()
        .find_map(|key| block.get(*key).and_then(|value| value.as_object()))
    else {
        return Err(format!(
            "the saved result has no {} feature object",
            value_keys.join("/")
        ));
    };
    let mut values: Vec<f64> = Vec::with_capacity(names.len());
    let mut missing: Vec<&str> = Vec::new();
    for name in names {
        match object.get(name.as_str()).and_then(number_value) {
            Some(number) => values.push(number),
            None => missing.push(name.as_str()),
        }
    }
    if !missing.is_empty() {
        let shown = missing
            .iter()
            .take(6)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if missing.len() > 6 {
            format!(" (+{} more)", missing.len() - 6)
        } else {
            String::new()
        };
        return Err(format!(
            "missing or non-numeric features: {shown}{suffix}"
        ));
    }
    Ok(values)
}

fn eventlog_rows(
    block: &Value,
    scan_id: &str,
    label: i64,
    names: &[String],
) -> Result<Vec<Vec<String>>, String> {
    let values = extract_feature_vector(block, &["derived_features", "features"], names)?;
    let mut row: Vec<String> = Vec::with_capacity(values.len() + 2);
    row.push(scan_id.to_string());
    row.extend(values.into_iter().map(format_number));
    row.push(label.to_string());
    Ok(vec![row])
}

fn memory_rows(
    block: &Value,
    scan_id: &str,
    label: i64,
    names: &[String],
) -> Result<Vec<Vec<String>>, String> {
    let values = extract_feature_vector(block, &["features", "derived_features"], names)?;
    let mut row: Vec<String> = Vec::with_capacity(values.len() + 2);
    row.push(scan_id.to_string());
    row.extend(values.into_iter().map(format_number));
    row.push(label.to_string());
    Ok(vec![row])
}

fn cmdline_rows(
    block: &Value,
    scan_id: &str,
    label: i64,
) -> Result<(Vec<Vec<String>>, Vec<String>), String> {
    let Some(processes) = block.get("processes").and_then(|value| value.as_array()) else {
        return Err("the saved command-line result has no process list".to_string());
    };
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut empty = 0usize;
    let mut unscored = 0usize;
    for process in processes {
        let command = process
            .get("command")
            .and_then(|value| value.as_str())
            .map(|text| text.trim())
            .unwrap_or("");
        if command.is_empty() {
            empty += 1;
            continue;
        }
        // The Command Line trainer derives its model vector from the raw
        // command text, so every non-empty command is a usable training row
        // even when no Command Line model was active during the scan.
        let scored = process
            .get("verdict")
            .map(|value| !value.is_null())
            .unwrap_or(false)
            || process
                .get("probability")
                .map(|value| !value.is_null())
                .unwrap_or(false)
            || process
                .get("risk")
                .map(|value| !value.is_null())
                .unwrap_or(false);
        if !scored {
            unscored += 1;
        }
        rows.push(vec![
            scan_id.to_string(),
            scan_id.to_string(),
            command.to_string(),
            label.to_string(),
        ]);
    }
    let mut warnings: Vec<String> = Vec::new();
    if empty > 0 {
        warnings.push(format!(
            "Scan {scan_id}: {empty} command-line process(es) had no command line and were skipped."
        ));
    }
    if unscored > 0 {
        warnings.push(format!(
            "Scan {scan_id}: {unscored} command-line process(es) were not scored by an active Command Line model during the scan; their raw command lines were still staged for training."
        ));
    }
    if rows.is_empty() {
        return Err(
            "no command-line process with a non-empty command was captured".to_string(),
        );
    }
    Ok((rows, warnings))
}

#[allow(clippy::too_many_arguments)]
fn register_dataset(
    conn: &mut Connection,
    dataset_name: &str,
    dataset_path: &str,
    rows_count: usize,
    summary_json: &str,
    created_at: &str,
    manifest_path: &str,
    dataset_sha256: &str,
    engine: &str,
    version: u32,
    label_counts: &Map<String, Value>,
    feature_schema: &str,
    contributing_scans: &[String],
    warnings: &[String],
) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("Could not start the staging transaction: {e}"))?;
    tx.execute(
        "INSERT INTO datasets(name, path, rows, label_counts_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            dataset_name,
            dataset_path,
            rows_count as i64,
            summary_json,
            created_at
        ],
    )
    .map_err(|e| format!("Could not register the staged dataset: {e}"))?;
    let detail = json!({
        "dataset_name": dataset_name,
        "dataset_path": dataset_path,
        "manifest_path": manifest_path,
        "dataset_sha256": dataset_sha256,
        "engine": engine,
        "version": version,
        "rows": rows_count,
        "label_counts": label_counts,
        "feature_schema": feature_schema,
        "scan_ids": contributing_scans,
        "warnings": warnings,
        "label_source": "analyst_labeled_scans",
        "note": "New immutable dataset version staged from analyst-labelled scans. Existing datasets and active models were not modified.",
    });
    db::audit_append(&tx, "dataset_staged", Some(dataset_name), &detail)?;
    tx.commit()
        .map_err(|e| format!("Could not commit the staged dataset registration: {e}"))
}

pub fn stage_labeled_scans(state: &AppState, engine_input: &str) -> Result<Value, String> {
    let engine = engine_input.trim().to_ascii_lowercase();
    if !STAGE_ENGINES.contains(&engine.as_str()) {
        return Err(format!(
            "Unsupported staging engine '{engine_input}'. Expected one of: {}.",
            STAGE_ENGINES.join(", ")
        ));
    }

    // Serialize against sync (so a sync can never drop the new dataset
    // registration) and against another staging run (so versions never
    // collide). Both locks are held for the whole immutable write.
    let _sync_guard = state
        .sync_lock
        .lock()
        .map_err(|_| "The sync state lock was poisoned; restart the application.".to_string())?;
    let _stage_guard = state
        .stage_lock
        .lock()
        .map_err(|_| "The staging lock was poisoned; restart the application.".to_string())?;

    let mut conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;

    let labelled: Vec<(String, i64, Option<String>)> = {
        let mut stmt = conn
            .prepare(
                "SELECT scan_id, label, report_json FROM ws_scans \
                 WHERE label IN (0, 1) ORDER BY id ASC",
            )
            .map_err(|e| format!("Could not read analyst-labelled scans: {e}"))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| format!("Could not read analyst-labelled scans: {e}"))?
            .collect::<Result<Vec<(String, i64, Option<String>)>, _>>()
            .map_err(|e| format!("Could not read analyst-labelled scans: {e}"))?;
        rows
    };
    if labelled.is_empty() {
        return Err(
            "No analyst-labelled scans are available yet. Label at least one saved scan in Scan History before staging a dataset."
                .to_string(),
        );
    }
    let labelled_total = labelled.len();

    let feature_names: Vec<String> = match engine.as_str() {
        "eventlog" => eventlog_model_features(),
        "memory" => MEMORY_PARTIAL_FEATURES
            .iter()
            .map(|name| name.to_string())
            .collect(),
        _ => Vec::new(),
    };
    let headers: Vec<String> = match engine.as_str() {
        "cmdline" => vec![
            "case_id".to_string(),
            "source".to_string(),
            "command".to_string(),
            "label".to_string(),
        ],
        _ => {
            let mut columns: Vec<String> = Vec::with_capacity(feature_names.len() + 2);
            columns.push("case_id".to_string());
            columns.extend(feature_names.iter().cloned());
            columns.push("label".to_string());
            columns
        }
    };
    let feature_schema = match engine.as_str() {
        "eventlog" => "eventlog-derived-v2",
        "memory" => "memory-partial-v1",
        _ => "cmdline-behaviour-v1",
    };
    let group_column = match engine.as_str() {
        "cmdline" => "source",
        _ => "case_id",
    };

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut contributing_scans: Vec<String> = Vec::new();
    let mut skipped_scans = 0usize;

    for (scan_id, label, report_json) in &labelled {
        let report = db::json_col(report_json.as_deref(), Value::Null);
        let Some(block) = find_engine_block(&report, &engine) else {
            skipped_scans += 1;
            warnings.push(format!(
                "Scan {scan_id}: no saved {engine} result block was found; skipped."
            ));
            continue;
        };
        if let Some(false) = block.get("available").and_then(|value| value.as_bool()) {
            skipped_scans += 1;
            let reason = block
                .get("reason")
                .and_then(|value| value.as_str())
                .unwrap_or("source unavailable during the scan");
            warnings.push(format!(
                "Scan {scan_id}: {engine} was unavailable during the scan ({reason}); skipped."
            ));
            continue;
        }
        let outcome: Result<(Vec<Vec<String>>, Vec<String>), String> = match engine.as_str() {
            "eventlog" => eventlog_rows(block, scan_id, *label, &feature_names)
                .map(|scan_rows| (scan_rows, Vec::new())),
            "memory" => memory_rows(block, scan_id, *label, &feature_names)
                .map(|scan_rows| (scan_rows, Vec::new())),
            _ => cmdline_rows(block, scan_id, *label),
        };
        match outcome {
            Ok((scan_rows, mut scan_warnings)) => {
                rows.extend(scan_rows);
                contributing_scans.push(scan_id.clone());
                warnings.append(&mut scan_warnings);
            }
            Err(reason) => {
                skipped_scans += 1;
                warnings.push(format!("Scan {scan_id}: {reason}; skipped."));
            }
        }
    }

    if rows.is_empty() {
        let sample = warnings
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let suffix = if sample.is_empty() {
            String::new()
        } else {
            format!(" Details: {sample}")
        };
        return Err(format!(
            "No usable {engine} rows could be staged from the {labelled_total} analyst-labelled scan(s). Label scans that contain an available, scored {engine} capture and try again.{suffix}"
        ));
    }

    let malicious = rows
        .iter()
        .filter(|row| row.last().map(|value| value == "1").unwrap_or(false))
        .count();
    let benign = rows.len().saturating_sub(malicious);
    let mut label_counts: Map<String, Value> = Map::new();
    label_counts.insert("0".to_string(), json!(benign));
    label_counts.insert("1".to_string(), json!(malicious));

    let mut csv_writer = csv::WriterBuilder::new().from_writer(Vec::<u8>::new());
    csv_writer
        .write_record(&headers)
        .map_err(|e| format!("Could not encode the staged dataset header: {e}"))?;
    for row in &rows {
        csv_writer
            .write_record(row)
            .map_err(|e| format!("Could not encode a staged dataset row: {e}"))?;
    }
    csv_writer
        .flush()
        .map_err(|e| format!("Could not flush the staged dataset CSV: {e}"))?;
    let csv_bytes = csv_writer
        .into_inner()
        .map_err(|_| "Could not finalize the staged dataset CSV.".to_string())?;
    let csv_sha256 = sha256_bytes(&csv_bytes);

    let root = state.project_root();
    let datasets_dir = root.join("datasets");
    fs::create_dir_all(&datasets_dir).map_err(|e| {
        format!(
            "Could not create the datasets directory {}: {e}",
            datasets_dir.display()
        )
    })?;

    let existing_dataset_names: BTreeSet<String> = if db::table_exists(&conn, "datasets") {
        let mut stmt = conn
            .prepare("SELECT COALESCE(name, '') FROM datasets")
            .map_err(|e| format!("Could not inspect existing datasets: {e}"))?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("Could not inspect existing datasets: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Could not inspect existing datasets: {e}"))?;
        names.into_iter().collect()
    } else {
        BTreeSet::new()
    };

    let mut chosen: Option<(u32, PathBuf, PathBuf, String)> = None;
    for version in 1u32..10_000 {
        let dataset_name = format!("{engine}_analyst_labeled_v{version}");
        if existing_dataset_names.contains(&dataset_name) {
            continue;
        }
        let csv_path = datasets_dir.join(format!("{engine}_staged_v{version}.csv"));
        let manifest_path = datasets_dir.join(format!("{engine}_staged_v{version}.manifest.json"));
        if csv_path.exists() || manifest_path.exists() {
            continue;
        }
        match create_new_file(&csv_path, &csv_bytes) {
            Ok(()) => {
                chosen = Some((version, csv_path, manifest_path, dataset_name));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("Could not create {}: {error}", csv_path.display()));
            }
        }
    }
    let Some((version, csv_path, manifest_path, dataset_name)) = chosen else {
        return Err(
            "Could not allocate a fresh dataset version after 9999 attempts; clean old staging files first."
                .to_string(),
        );
    };

    let cleanup_csv = |path: &Path| {
        let _ = fs::remove_file(path);
    };
    let staged_sha = match sha256_file(&csv_path) {
        Ok(value) => value,
        Err(error) => {
            cleanup_csv(&csv_path);
            return Err(format!("Could not hash the staged dataset: {error}"));
        }
    };
    if staged_sha != csv_sha256 {
        cleanup_csv(&csv_path);
        return Err(
            "Staged dataset hash verification failed; the new file was removed and no version was registered."
                .to_string(),
        );
    }

    let created_at = now_iso();
    let csv_path_text = csv_path.to_string_lossy().to_string();
    let manifest_path_text = manifest_path.to_string_lossy().to_string();
    let commit = git_commit(&root);
    let manifest = json!({
        "schema_version": 1,
        "kind": "workstation_staged_dataset",
        "engine": &engine,
        "version": version,
        "dataset_name": &dataset_name,
        "dataset_path": &csv_path_text,
        "dataset_sha256": &csv_sha256,
        "rows": rows.len(),
        "label_counts": &label_counts,
        "feature_schema": feature_schema,
        "feature_names": &feature_names,
        "group_column": group_column,
        "label_source": "analyst_labeled_scans",
        "columns": &headers,
        "immutable": true,
        "provenance": {
            "source": "workstation_labeled_scans",
            "labelled_scans_considered": labelled_total,
            "scans_with_staged_rows": &contributing_scans,
            "scans_skipped": skipped_scans,
            "created_at": &created_at,
            "code_commit": commit,
            "note": "Rows were staged from explicit analyst-labelled workstation scans only. Engine predictions were never used as labels; models trained on this dataset remain unvalidated candidates until reviewed.",
        },
        "warnings": &warnings,
    });
    let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
        Ok(bytes) => bytes,
        Err(error) => {
            cleanup_csv(&csv_path);
            return Err(format!("Could not encode the staging manifest: {error}"));
        }
    };
    if let Err(error) = create_new_file(&manifest_path, &manifest_bytes) {
        cleanup_csv(&csv_path);
        return Err(format!(
            "Could not write the staging manifest {}: {error}",
            manifest_path.display()
        ));
    }

    let summary = json!({
        "status": "present",
        "source": "workstation_labeled_scans",
        "origin": "workstation_labeled_scans",
        "rows": rows.len(),
        "0": benign,
        "1": malicious,
        "engine": &engine,
        "version_label": format!("v{version}"),
        "dataset_sha256": &csv_sha256,
        "manifest_path": &manifest_path_text,
        "workstation_labeled_scans": true,
    });
    let summary_json = match serde_json::to_string(&summary) {
        Ok(text) => text,
        Err(error) => {
            let _ = fs::remove_file(&manifest_path);
            cleanup_csv(&csv_path);
            return Err(format!("Could not encode the dataset summary: {error}"));
        }
    };

    if let Err(error) = register_dataset(
        &mut conn,
        &dataset_name,
        &csv_path_text,
        rows.len(),
        &summary_json,
        &created_at,
        &manifest_path_text,
        &csv_sha256,
        &engine,
        version,
        &label_counts,
        feature_schema,
        &contributing_scans,
        &warnings,
    ) {
        let _ = fs::remove_file(&manifest_path);
        cleanup_csv(&csv_path);
        return Err(error);
    }

    Ok(json!({
        "dataset_path": &csv_path_text,
        "manifest_path": &manifest_path_text,
        "dataset_sha256": &csv_sha256,
        "rows": rows.len(),
        "label_counts": &label_counts,
        "engine": &engine,
        "version": version,
        "created_at": &created_at,
        "warnings": &warnings,
    }))
}
