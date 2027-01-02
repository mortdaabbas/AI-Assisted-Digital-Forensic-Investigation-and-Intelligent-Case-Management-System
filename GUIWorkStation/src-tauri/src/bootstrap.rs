//! Bootstrap payload for the desktop workstation.
//!
//! Mirrors `scripts/build_seed_db.py::build_preview` over the integrated
//! workstation database, so the React app receives exactly the same contract
//! in the desktop runtime as it does from the static browser preview.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

use crate::db;
use crate::state::AppState;
use crate::util::{
    model_resource_dirs, now_iso, read_json_file, resolve_model_file, sha256_file,
};

const EXCLUDED_TABLES: [&str; 7] = [
    "sqlite_sequence",
    "artifact_fts",
    "artifact_fts_data",
    "artifact_fts_idx",
    "artifact_fts_content",
    "artifact_fts_docsize",
    "artifact_fts_config",
];

const FAMILIES: [&str; 7] = [
    "auth",
    "process",
    "account",
    "persistence",
    "scripting",
    "lateral",
    "antiforensics",
];
const SIGNALS: [&str; 9] = [
    "injection",
    "process_access",
    "script_block",
    "service_install",
    "task_register",
    "defender",
    "defender_config",
    "wmi",
    "log_clear",
];
const DELTA_FAMILIES: [&str; 4] = ["auth", "process", "scripting", "antiforensics"];

/// The 26-feature Event Log derived-v2 model vector, in audited order.
pub(crate) fn eventlog_model_features() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for family in FAMILIES {
        names.push(format!("{family}_share"));
    }
    names.push("log_events_per_minute".to_string());
    for signal in SIGNALS {
        names.push(format!("{signal}_share"));
    }
    names.push("log_signal_per_minute".to_string());
    names.push("baseline_available".to_string());
    names.push("log_baseline_events_per_minute".to_string());
    names.push("rate_log_ratio".to_string());
    for family in DELTA_FAMILIES {
        names.push(format!("{family}_delta"));
    }
    names.push("signal_rate_log_ratio".to_string());
    names
}

fn excluded_table(name: &str) -> bool {
    name.starts_with("sqlite_") || EXCLUDED_TABLES.contains(&name)
}

pub(crate) fn value_ref_to_json(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(number) => Value::from(number),
        ValueRef::Real(number) => {
            if number.is_finite() {
                serde_json::Number::from_f64(number)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Value::String(format!("<blob:{} bytes>", bytes.len())),
    }
}

fn query_maps(conn: &Connection, sql: &str) -> Result<Vec<Map<String, Value>>, String> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("Query failed: {e}; SQL: {sql}"))?;
    let names: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|name| name.to_string())
        .collect();
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("Query failed: {e}; SQL: {sql}"))?;
    let mut out: Vec<Map<String, Value>> = Vec::new();
    while let Some(row) = rows.next().map_err(|e| format!("Row read failed: {e}"))? {
        let mut map = Map::new();
        for (index, name) in names.iter().enumerate() {
            let value = row
                .get_ref(index)
                .map(value_ref_to_json)
                .map_err(|e| format!("Column {name} read failed: {e}"))?;
            map.insert(name.clone(), value);
        }
        out.push(map);
    }
    Ok(out)
}

fn query_maps_param(
    conn: &Connection,
    sql: &str,
    param: &str,
) -> Result<Vec<Map<String, Value>>, String> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| format!("Query failed: {e}; SQL: {sql}"))?;
    let names: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|name| name.to_string())
        .collect();
    let mut rows = stmt
        .query(params![param])
        .map_err(|e| format!("Query failed: {e}; SQL: {sql}"))?;
    let mut out: Vec<Map<String, Value>> = Vec::new();
    while let Some(row) = rows.next().map_err(|e| format!("Row read failed: {e}"))? {
        let mut map = Map::new();
        for (index, name) in names.iter().enumerate() {
            let value = row
                .get_ref(index)
                .map(value_ref_to_json)
                .map_err(|e| format!("Column {name} read failed: {e}"))?;
            map.insert(name.clone(), value);
        }
        out.push(map);
    }
    Ok(out)
}

fn query_scalar_i64(conn: &Connection, sql: &str) -> Option<i64> {
    conn.query_row(sql, [], |row| row.get::<_, Option<i64>>(0))
        .ok()
        .flatten()
}

fn take_json(map: &mut Map<String, Value>, key: &str, default: Value) -> Value {
    match map.remove(key) {
        Some(Value::String(text)) if !text.trim().is_empty() => {
            serde_json::from_str::<Value>(&text).unwrap_or(default)
        }
        Some(Value::Null) | None => default,
        Some(other) => other,
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().map(|n| n != 0.0).unwrap_or(true),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(items)) => !items.is_empty(),
    }
}

fn table_counts(conn: &Connection) -> Result<BTreeMap<String, i64>, String> {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let names = query_maps(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    )?;
    for row in names {
        let name = row
            .get("name")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() || excluded_table(&name) {
            continue;
        }
        let count = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {}", db::quote_ident(&name)),
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0);
        counts.insert(name, count);
    }
    Ok(counts)
}

fn py_repr_opt(value: &Option<String>) -> String {
    match value {
        Some(text) => format!("'{text}'"),
        None => "None".to_string(),
    }
}

fn training_hosts(conn: &Connection, root: &Path) -> BTreeSet<String> {
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let rows = match query_maps(
        conn,
        "SELECT DISTINCT d.path FROM datasets d \
         JOIN models m ON m.dataset_id = d.id \
         WHERE m.retired_at IS NULL AND m.engine = 'eventlog'",
    ) {
        Ok(rows) => rows,
        Err(_) => return hosts,
    };
    for row in rows {
        let raw = row
            .get("path")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let rel = Path::new(&raw);
        if rel.file_name().is_none() || rel.is_absolute() {
            continue;
        }
        let target = root.join(rel);
        if !target.is_file() {
            continue;
        }
        let file = match File::open(&target) {
            Ok(file) => file,
            Err(_) => continue,
        };
        let is_gzip = target
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("gz"))
            .unwrap_or(false);
        let mut csv_reader = if is_gzip {
            csv::ReaderBuilder::new()
                .has_headers(true)
                .from_reader(Box::new(GzDecoder::new(BufReader::new(file))) as Box<dyn Read>)
        } else {
            csv::ReaderBuilder::new()
                .has_headers(true)
                .from_reader(Box::new(BufReader::new(file)) as Box<dyn Read>)
        };
        let host_index = match csv_reader.headers() {
            Ok(headers) => headers
                .iter()
                .position(|name| name.trim_start_matches('\u{feff}') == "host"),
            Err(_) => continue,
        };
        let Some(host_index) = host_index else {
            continue;
        };
        for record in csv_reader.records() {
            let Ok(record) = record else { continue };
            if let Some(host) = record.get(host_index) {
                let trimmed = host.trim();
                if !trimmed.is_empty() {
                    hosts.insert(trimmed.to_lowercase());
                }
            }
        }
    }
    hosts
}

fn payload_features(payload: &Value) -> Option<&Map<String, Value>> {
    if let Some(features) = payload.get("features").and_then(|item| item.as_object()) {
        return Some(features);
    }
    payload
        .get("family_totals")
        .and_then(|item| item.as_object())
}

/// Concrete provenance violations that make a run irreproducible.
pub fn audit_provenance(conn: &Connection, root: &Path) -> Vec<Value> {
    let mut issues: Vec<Value> = Vec::new();
    let expected_eventlog = eventlog_model_features();

    let runs = query_maps(
        conn,
        "SELECT r.id, r.engine, r.case_id, r.feature_id, r.feature_version, \
                r.evaluation_kind, r.holdout_kind, r.holdout_probability, \
                f.schema_version AS feature_schema, f.case_id AS feature_case, \
                f.engine AS feature_engine, f.feature_status, f.payload_json \
         FROM runs r LEFT JOIN features f ON f.id = r.feature_id \
         ORDER BY r.id",
    )
    .unwrap_or_default();

    for row in runs {
        let run_id = row.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        if !truthy(row.get("evaluation_kind")) {
            issues.push(json!({
                "kind": "missing_evaluation_kind",
                "run_id": run_id,
                "detail": "run does not say whether its score is in-sample or holdout",
            }));
        }
        let holdout_probability_missing = matches!(
            row.get("holdout_probability"),
            None | Some(Value::Null)
        );
        if truthy(row.get("holdout_kind")) && holdout_probability_missing {
            let kind = row
                .get("holdout_kind")
                .and_then(|value| value.as_str())
                .unwrap_or("holdout")
                .to_string();
            issues.push(json!({
                "kind": "missing_holdout_score",
                "run_id": run_id,
                "detail": format!("{kind} declared without a probability"),
            }));
        }
        if !truthy(row.get("feature_id")) {
            continue;
        }
        let feature_version = row
            .get("feature_version")
            .and_then(|value| value.as_str())
            .map(|text| text.to_string());
        let feature_schema = row
            .get("feature_schema")
            .and_then(|value| value.as_str())
            .map(|text| text.to_string());
        if feature_version != feature_schema {
            issues.push(json!({
                "kind": "feature_version_mismatch",
                "run_id": run_id,
                "detail": format!(
                    "run says {}, feature row says {}",
                    py_repr_opt(&feature_version),
                    py_repr_opt(&feature_schema)
                ),
            }));
        }
        let feature_case = row.get("feature_case").and_then(|value| value.as_i64());
        let case_id = row.get("case_id").and_then(|value| value.as_i64());
        let feature_engine = row
            .get("feature_engine")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let engine = row
            .get("engine")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        if feature_case != case_id || feature_engine != engine {
            issues.push(json!({
                "kind": "feature_link_mismatch",
                "run_id": run_id,
                "detail": "feature row belongs to a different case or engine",
            }));
        }
        if row.get("feature_status").and_then(|value| value.as_str()) == Some("model_vector") {
            let payload: Value = match row.get("payload_json").and_then(|value| value.as_str()) {
                Some(text) => serde_json::from_str(text).unwrap_or_else(|_| json!({})),
                None => json!({}),
            };
            let features = payload_features(&payload);
            let expected: &[String] = if engine == "eventlog" {
                &expected_eventlog
            } else {
                &[]
            };
            let missing: Vec<String> = expected
                .iter()
                .filter(|name| {
                    features
                        .map(|map| !map.contains_key(name.as_str()))
                        .unwrap_or(true)
                })
                .cloned()
                .collect();
            if !missing.is_empty() {
                issues.push(json!({
                    "kind": "incomplete_model_vector",
                    "run_id": run_id,
                    "detail": format!(
                        "missing model features: {}",
                        missing.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                    ),
                }));
            }
        }
    }

    if let Ok(rows) = query_maps(
        conn,
        "SELECT m.id, m.engine FROM model_registry r JOIN models m ON m.id = r.model_id \
         WHERE m.validation_status IS NULL",
    ) {
        for row in rows {
            let model_id = row.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
            let engine = row
                .get("engine")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            issues.push(json!({
                "kind": "missing_model_validation",
                "model_id": model_id,
                "detail": format!("active {engine} model has no validation status"),
            }));
        }
    }

    if let Ok(rows) = query_maps(
        conn,
        "SELECT id, name FROM cases WHERE source LIKE '%test_samples_results.json' \
         AND split_role IS NULL",
    ) {
        for row in rows {
            let case_id = row.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
            let name = row
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            issues.push(json!({
                "kind": "missing_split_role",
                "case_id": case_id,
                "detail": format!("test case {name} has no split role"),
            }));
        }
    }

    let hosts = training_hosts(conn, root);
    if !hosts.is_empty() {
        if let Ok(rows) = query_maps(
            conn,
            "SELECT id, name, metadata_json FROM cases WHERE split_role LIKE 'holdout%'",
        ) {
            for row in rows {
                let case_id = row.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
                let name = row
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                let metadata: Value = match row.get("metadata_json").and_then(|value| value.as_str()) {
                    Some(text) => serde_json::from_str(text).unwrap_or_else(|_| json!({})),
                    None => json!({}),
                };
                let host_value = if truthy(metadata.get("hostname")) {
                    metadata.get("hostname").cloned()
                } else {
                    metadata.get("host").cloned()
                };
                if let Some(Value::String(host)) = host_value {
                    if !host.is_empty() && hosts.contains(&host.to_lowercase()) {
                        issues.push(json!({
                            "kind": "holdout_host_in_training",
                            "case_id": case_id,
                            "detail": format!(
                                "{name} holdout host '{host}' also appears in a training dataset"
                            ),
                        }));
                    }
                }
            }
        }
    }
    issues
}

fn build_models(
    conn: &Connection,
    root: &Path,
    resource_dirs: &[std::path::PathBuf],
    registry_map: &BTreeMap<i64, Value>,
) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM models ORDER BY id")?;
    let mut models: Vec<Value> = Vec::new();
    for mut item in rows {
        let model_id = item.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let mut params = take_json(&mut item, "params_json", json!({}));
        let mut metrics = take_json(&mut item, "metrics_json", json!({}));
        let mut split = take_json(&mut item, "split_json", json!({}));
        item.insert(
            "registry".to_string(),
            registry_map.get(&model_id).cloned().unwrap_or(Value::Null),
        );
        let retired_empty = match item.get("retired_at") {
            None | Some(Value::Null) => true,
            Some(Value::String(text)) => text.is_empty(),
            Some(Value::Bool(flag)) => !*flag,
            Some(Value::Number(number)) => number.as_f64().map(|n| n == 0.0).unwrap_or(false),
            _ => false,
        };
        item.insert(
            "active".to_string(),
            Value::Bool(registry_map.contains_key(&model_id) && retired_empty),
        );

        let manifest_path = item
            .get("manifest_path")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let manifest: Option<Value> = if manifest_path.is_empty() {
            None
        } else {
            let candidate = resolve_model_file(root, resource_dirs, &manifest_path);
            if candidate.is_file() {
                read_json_file(&candidate)
            } else {
                None
            }
        };
        if let Some(manifest_obj) = manifest.as_ref().and_then(|value| value.as_object()) {
            let metrics_empty = metrics
                .as_object()
                .map(|obj| obj.is_empty())
                .unwrap_or(true);
            if metrics_empty {
                if let Some(value) = manifest_obj.get("metrics") {
                    if truthy(Some(value)) {
                        metrics = value.clone();
                    }
                }
            }
            let params_empty = params.as_object().map(|obj| obj.is_empty()).unwrap_or(true);
            if params_empty {
                if let Some(value) = manifest_obj.get("params") {
                    if truthy(Some(value)) {
                        params = value.clone();
                    }
                }
            }
            let split_empty = split.as_object().map(|obj| obj.is_empty()).unwrap_or(true);
            if split_empty {
                if let Some(value) = manifest_obj.get("split") {
                    if truthy(Some(value)) {
                        split = value.clone();
                    }
                }
            }
        }
        item.insert("params".to_string(), params);
        item.insert("metrics".to_string(), metrics);
        item.insert("split".to_string(), split);
        item.insert(
            "manifest".to_string(),
            manifest.clone().unwrap_or(Value::Null),
        );

        let artifact_rel = item
            .get("path")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let artifact = resolve_model_file(root, resource_dirs, &artifact_rel);
        let exists = artifact.is_file();
        item.insert("artifact_exists".to_string(), Value::Bool(exists));
        item.insert(
            "artifact_sha256_actual".to_string(),
            if exists {
                sha256_file(&artifact)
                    .map(Value::String)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            },
        );
        models.push(Value::Object(item));
    }
    Ok(models)
}

fn build_datasets(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM datasets ORDER BY id")?;
    let mut datasets: Vec<Value> = Vec::new();
    let skip_keys = [
        "status",
        "source",
        "imported_from",
        "local_path",
        "rows",
        "origin",
        "note",
    ];
    for mut item in rows {
        let summary = take_json(&mut item, "label_counts_json", json!({}));
        let status_value = summary
            .get("status")
            .and_then(|value| value.as_str())
            .filter(|text| !text.is_empty())
            .map(|text| text.to_string())
            .unwrap_or_else(|| {
                if truthy(item.get("path")) {
                    "present".to_string()
                } else {
                    "unknown".to_string()
                }
            });
        let mut label_counts = Map::new();
        if let Some(summary_obj) = summary.as_object() {
            for (key, value) in summary_obj {
                if skip_keys.contains(&key.as_str()) {
                    continue;
                }
                if value.is_number() {
                    label_counts.insert(key.clone(), value.clone());
                }
            }
        }
        item.insert("summary".to_string(), summary);
        item.insert("status".to_string(), Value::String(status_value));
        item.insert("label_counts".to_string(), Value::Object(label_counts));
        datasets.push(Value::Object(item));
    }
    Ok(datasets)
}

fn build_documents(conn: &Connection, root: &Path) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM documents ORDER BY id")?;
    let mut documents: Vec<Value> = Vec::new();
    for mut item in rows {
        let payload = take_json(&mut item, "payload_json", Value::Null);
        let metadata = take_json(&mut item, "metadata_json", Value::Null);
        let rel = item
            .get("path")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        item.insert("payload".to_string(), payload);
        item.insert("metadata".to_string(), metadata);
        item.insert(
            "exists".to_string(),
            Value::Bool(root.join(&rel).is_file()),
        );
        documents.push(Value::Object(item));
    }
    Ok(documents)
}

fn build_alerts(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(
        conn,
        "SELECT a.*, r.engine, r.case_id, c.name AS case_name, r.verdict, r.risk \
         FROM alerts a LEFT JOIN runs r ON r.id = a.run_id \
         LEFT JOIN cases c ON c.id = r.case_id ORDER BY a.id",
    )?;
    let mut alerts: Vec<Value> = Vec::new();
    for mut item in rows {
        let evidence = take_json(&mut item, "evidence_json", json!({}));
        item.insert("evidence".to_string(), evidence);
        alerts.push(Value::Object(item));
    }
    Ok(alerts)
}

fn build_artifacts(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(
        conn,
        "SELECT a.*, c.name AS case_name FROM artifacts a \
         LEFT JOIN cases c ON c.id = a.case_id ORDER BY a.id LIMIT 500",
    )?;
    let mut artifacts: Vec<Value> = Vec::new();
    for mut item in rows {
        let metadata = take_json(&mut item, "metadata_json", json!({}));
        item.insert("metadata".to_string(), metadata);
        artifacts.push(Value::Object(item));
    }
    Ok(artifacts)
}

fn build_runs(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(
        conn,
        "SELECT r.*, m.version AS model_version, m.validation_status, \
                m.retired_at AS model_retired_at, d.name AS dataset_name \
         FROM runs r LEFT JOIN models m ON m.id = r.model_id \
         LEFT JOIN datasets d ON d.id = r.dataset_id ORDER BY r.id",
    )?;
    let mut runs: Vec<Value> = Vec::new();
    for mut item in rows {
        let config = take_json(&mut item, "config_json", json!({}));
        let reasons = take_json(&mut item, "reasons_json", json!({}));
        let thresholds = take_json(&mut item, "thresholds_json", json!({}));
        item.insert("config".to_string(), config);
        item.insert("reasons".to_string(), reasons);
        item.insert("thresholds".to_string(), thresholds);
        runs.push(Value::Object(item));
    }
    Ok(runs)
}

fn build_feature_cases(conn: &Connection) -> Result<BTreeMap<i64, Vec<Value>>, String> {
    let rows = query_maps(conn, "SELECT * FROM features ORDER BY id")?;
    let mut by_case: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    for mut item in rows {
        let payload = take_json(&mut item, "payload_json", json!({}));
        let missing = take_json(&mut item, "missing_json", json!([]));
        let case_id = item
            .get("case_id")
            .and_then(|value| value.as_i64())
            .unwrap_or(0);
        item.insert("payload".to_string(), payload);
        item.insert("missing".to_string(), missing);
        by_case
            .entry(case_id)
            .or_default()
            .push(Value::Object(item));
    }
    Ok(by_case)
}

fn build_cases(
    conn: &Connection,
    runs: &[Value],
    mut features_by_case: BTreeMap<i64, Vec<Value>>,
) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM cases ORDER BY id")?;
    let mut runs_by_case: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    for run in runs {
        if let Some(case_id) = run.get("case_id").and_then(|value| value.as_i64()) {
            runs_by_case.entry(case_id).or_default().push(run.clone());
        }
    }
    let rank = |verdict: &str| match verdict {
        "BENIGN" => 0,
        "SUSPICIOUS" => 1,
        "MALICIOUS" => 2,
        _ => -1,
    };
    let mut cases: Vec<Value> = Vec::new();
    for mut item in rows {
        let case_id = item.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let metadata = take_json(&mut item, "metadata_json", json!({}));
        let case_runs = runs_by_case.remove(&case_id).unwrap_or_default();
        let case_features = features_by_case.remove(&case_id).unwrap_or_default();
        let mut verdict_value = Value::Null;
        if !case_runs.is_empty() {
            let mut best = String::new();
            let mut best_rank = -2i64;
            for run in &case_runs {
                let candidate = run
                    .get("verdict")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string();
                let r = rank(&candidate);
                if r > best_rank {
                    best_rank = r;
                    best = candidate;
                }
            }
            verdict_value = Value::String(best);
        }
        item.insert("metadata".to_string(), metadata);
        item.insert("runs".to_string(), Value::Array(case_runs));
        item.insert("features".to_string(), Value::Array(case_features));
        item.insert("verdict".to_string(), verdict_value);
        cases.push(Value::Object(item));
    }
    Ok(cases)
}

fn graph_timestamp(value: Option<&Value>) -> Option<String> {
    let raw = value?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let normalized = raw.replace('T', " ");
    let trimmed = normalized.trim_end_matches('Z').trim();
    let truncated: String = trimmed.chars().take(19).collect();
    if truncated.is_empty() {
        None
    } else {
        Some(truncated)
    }
}

fn graph_run_model_provenance(
    run: &Value,
    model: Option<&Value>,
    model_id: i64,
) -> (String, Option<String>) {
    let Some(model) = model else {
        return (
            "missing_model".to_string(),
            Some(format!(
                "Run records model #{model_id}, but that model is not present in the model registry; no model link was drawn."
            )),
        );
    };
    let run_ts = graph_timestamp(run.get("created_at"));
    let created = graph_timestamp(model.get("created_at"));
    let retired = graph_timestamp(model.get("retired_at"));
    if let (Some(run_ts), Some(created)) = (run_ts.as_deref(), created.as_deref()) {
        if run_ts < created {
            return (
                "historical_unverified".to_string(),
                Some(format!(
                    "Historical timing mismatch: this run is dated {run_ts}, before linked model #{model_id} was registered ({created}). The database records this model link, but it does not prove that this registry row scored the run at capture time."
                )),
            );
        }
    }
    if let (Some(run_ts), Some(retired)) = (run_ts.as_deref(), retired.as_deref()) {
        if run_ts > retired {
            return (
                "historical_unverified".to_string(),
                Some(format!(
                    "Historical timing mismatch: this run is dated {run_ts}, after linked model #{model_id} was retired ({retired}). The recorded link is shown as historical attribution, not confirmed live scoring."
                )),
            );
        }
    }
    ("recorded".to_string(), None)
}

fn build_graph(cases: &[Value], models: &[Value], datasets: &[Value], runs: &[Value]) -> Value {
    let mut nodes: Vec<Value> = Vec::new();
    let mut links: Vec<Value> = Vec::new();
    let model_by_id: BTreeMap<i64, &Value> = models
        .iter()
        .filter_map(|model| {
            model
                .get("id")
                .and_then(|value| value.as_i64())
                .map(|id| (id, model))
        })
        .collect();
    let dataset_ids: std::collections::BTreeSet<i64> = datasets
        .iter()
        .filter_map(|dataset| dataset.get("id").and_then(|value| value.as_i64()))
        .collect();

    for case in cases {
        let id = case.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        nodes.push(json!({
            "id": format!("case:{id}"),
            "kind": "case",
            "case_id": id,
            "label": case.get("name").cloned().unwrap_or(Value::Null),
            "verdict": case.get("verdict").cloned().unwrap_or(Value::Null),
            "label_value": case.get("label").cloned().unwrap_or(Value::Null),
            "split_role": case.get("split_role").cloned().unwrap_or(Value::Null),
        }));
    }
    for model in models {
        let id = model.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let active = model.get("active").and_then(|value| value.as_bool()) == Some(true);
        let label = model
            .get("version")
            .and_then(|value| value.as_str())
            .map(|text| text.to_string())
            .unwrap_or_else(|| format!("model {id}"));
        nodes.push(json!({
            "id": format!("model:{id}"),
            "kind": "model",
            "model_id": id,
            "label": label,
            "engine": model.get("engine").cloned().unwrap_or(Value::Null),
            "validation": model.get("validation_status").cloned().unwrap_or(Value::Null),
            "active": active,
            "retired": !active,
            "created_at": model.get("created_at").cloned().unwrap_or(Value::Null),
            "trained_at": model.get("trained_at").cloned().unwrap_or(Value::Null),
            "retired_at": model.get("retired_at").cloned().unwrap_or(Value::Null),
            "sha256": model.get("sha256").cloned().unwrap_or(Value::Null),
            "dataset_id": model.get("dataset_id").cloned().unwrap_or(Value::Null),
        }));
    }
    for dataset in datasets {
        let id = dataset.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        nodes.push(json!({
            "id": format!("dataset:{id}"),
            "kind": "dataset",
            "dataset_id": id,
            "label": dataset.get("name").cloned().unwrap_or(Value::Null),
            "status": dataset.get("status").cloned().unwrap_or(Value::Null),
            "rows": dataset.get("rows").cloned().unwrap_or(Value::Null),
        }));
    }
    for run in runs {
        let Some(case_id) = run.get("case_id").and_then(|value| value.as_i64()) else {
            continue;
        };
        let run_id = run.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let engine = run
            .get("engine")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let model_id = run.get("model_id").and_then(|value| value.as_i64());
        let dataset_id = run.get("dataset_id").and_then(|value| value.as_i64());
        let (model_attribution, provenance_warning) = match model_id {
            Some(model_id) => graph_run_model_provenance(
                run,
                model_by_id.get(&model_id).copied(),
                model_id,
            ),
            None => ("none".to_string(), None),
        };
        let empty_config = json!({});
        let config = run.get("config").unwrap_or(&empty_config);
        let raw_verdict = config.get("raw_verdict").cloned().unwrap_or(Value::Null);
        let policy_adjustment = config
            .get("policy_adjustment")
            .and_then(|value| value.as_str())
            .filter(|text| !text.trim().is_empty())
            .map(|text| Value::String(text.to_string()))
            .unwrap_or(Value::Null);
        nodes.push(json!({
            "id": format!("run:{run_id}"),
            "kind": "run",
            "run_id": run_id,
            "case_id": case_id,
            "engine": run.get("engine").cloned().unwrap_or(Value::Null),
            "verdict": run.get("verdict").cloned().unwrap_or(Value::Null),
            "risk": run.get("risk").cloned().unwrap_or(Value::Null),
            "probability": run.get("probability").cloned().unwrap_or(Value::Null),
            "label": format!("{engine} #{run_id}"),
            "created_at": run.get("created_at").cloned().unwrap_or(Value::Null),
            "evaluation_kind": run.get("evaluation_kind").cloned().unwrap_or(Value::Null),
            "model_id": model_id.map(Value::from).unwrap_or(Value::Null),
            "model_attribution": model_attribution,
            "provenance_warning": provenance_warning.clone().map(Value::String).unwrap_or(Value::Null),
            "dataset_id": dataset_id.map(Value::from).unwrap_or(Value::Null),
            "raw_verdict": raw_verdict,
            "policy_adjustment": policy_adjustment,
        }));
        links.push(json!({
            "source": format!("case:{case_id}"),
            "target": format!("run:{run_id}"),
            "kind": "has_run",
        }));
        if let Some(model_id) = model_id {
            if model_by_id.contains_key(&model_id) {
                let (kind, provenance) = if model_attribution == "historical_unverified" {
                    ("recorded_model_link", "historical_unverified")
                } else {
                    ("scored_by", "recorded")
                };
                links.push(json!({
                    "source": format!("run:{run_id}"),
                    "target": format!("model:{model_id}"),
                    "kind": kind,
                    "provenance": provenance,
                }));
            }
        }
        if let Some(dataset_id) = dataset_id {
            if dataset_ids.contains(&dataset_id) {
                links.push(json!({
                    "source": format!("run:{run_id}"),
                    "target": format!("dataset:{dataset_id}"),
                    "kind": "uses_dataset",
                    "note": "training dataset of the run's scoring model; not a claim that the run trained a model",
                }));
            }
        }
    }
    for model in models {
        let Some(model_id) = model.get("id").and_then(|value| value.as_i64()) else {
            continue;
        };
        let active = model.get("active").and_then(|value| value.as_bool()) == Some(true);
        let Some(dataset_id) = model.get("dataset_id").and_then(|value| value.as_i64()) else {
            continue;
        };
        if !dataset_ids.contains(&dataset_id) {
            continue;
        }
        links.push(json!({
            "source": format!("model:{model_id}"),
            "target": format!("dataset:{dataset_id}"),
            "kind": "trained_on",
            "active": active,
            "retired": !active,
        }));
    }
    json!({ "nodes": nodes, "links": links })
}

fn build_timeline(cases: &[Value], runs: &[Value]) -> Vec<Value> {
    let mut timeline: Vec<Value> = Vec::new();
    for case in cases {
        let case_id = case.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let metadata = case.get("metadata").cloned().unwrap_or_else(|| json!({}));
        let start_utc = metadata.get("start_utc").cloned().unwrap_or(Value::Null);
        let window_start = metadata.get("window_start").cloned().unwrap_or(Value::Null);
        let w0 = if truthy(Some(&start_utc)) {
            start_utc
        } else {
            window_start
        };
        let w1 = metadata.get("end_utc").cloned().unwrap_or(Value::Null);
        if truthy(Some(&w0)) || truthy(Some(&w1)) {
            timeline.push(json!({
                "id": format!("case:{case_id}:window"),
                "kind": "capture",
                "case_id": case_id,
                "case_name": case.get("name").cloned().unwrap_or(Value::Null),
                "start": w0,
                "end": w1,
                "verdict": case.get("verdict").cloned().unwrap_or(Value::Null),
                "label": case.get("label").cloned().unwrap_or(Value::Null),
                "split_role": case.get("split_role").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    for run in runs {
        let run_id = run.get("id").and_then(|value| value.as_i64()).unwrap_or(0);
        let case_id = run.get("case_id").and_then(|value| value.as_i64());
        let case_name = case_id
            .and_then(|id| {
                cases
                    .iter()
                    .find(|case| case.get("id").and_then(|value| value.as_i64()) == Some(id))
                    .and_then(|case| case.get("name").cloned())
            })
            .unwrap_or(Value::Null);
        timeline.push(json!({
            "id": format!("run:{run_id}"),
            "kind": "run",
            "case_id": run.get("case_id").cloned().unwrap_or(Value::Null),
            "case_name": case_name,
            "timestamp": run.get("created_at").cloned().unwrap_or(Value::Null),
            "engine": run.get("engine").cloned().unwrap_or(Value::Null),
            "verdict": run.get("verdict").cloned().unwrap_or(Value::Null),
            "risk": run.get("risk").cloned().unwrap_or(Value::Null),
            "run_id": run_id,
        }));
    }
    timeline.sort_by(|left, right| {
        let key = |item: &Value| -> String {
            let start = item.get("start").cloned().unwrap_or(Value::Null);
            if truthy(Some(&start)) {
                return start.as_str().map(|s| s.to_string()).unwrap_or_default();
            }
            let timestamp = item.get("timestamp").cloned().unwrap_or(Value::Null);
            if truthy(Some(&timestamp)) {
                return timestamp.as_str().map(|s| s.to_string()).unwrap_or_default();
            }
            String::new()
        };
        key(left).cmp(&key(right))
    });
    timeline
}

fn build_tables(conn: &Connection, counts: &BTreeMap<String, i64>) -> Result<Vec<Value>, String> {
    let names = query_maps(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    )?;
    let mut tables: Vec<Value> = Vec::new();
    for row in names {
        let name = row
            .get("name")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() || excluded_table(&name) {
            continue;
        }
        let quoted = db::quote_ident(&name);
        let pragma = query_maps(conn, &format!("PRAGMA table_info({quoted})"))?;
        let mut columns: Vec<Value> = Vec::new();
        for col in &pragma {
            let col_name = col
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string();
            let col_type = col
                .get("type")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string();
            let pk = col.get("pk").and_then(|value| value.as_i64()).unwrap_or(0) != 0;
            let notnull = col.get("notnull").and_then(|value| value.as_i64()).unwrap_or(0) != 0;
            columns.push(json!({
                "name": col_name,
                "type": col_type,
                "pk": pk,
                "notnull": notnull,
            }));
        }
        let col_count = columns.len();
        let mut rows_out: Vec<Value> = Vec::new();
        {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {quoted} LIMIT 250"))
                .map_err(|e| format!("Could not read table {name}: {e}"))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| format!("Could not read table {name}: {e}"))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| format!("Could not read table {name}: {e}"))?
            {
                let mut cells: Vec<Value> = Vec::new();
                for index in 0..col_count {
                    let value = row
                        .get_ref(index)
                        .map(value_ref_to_json)
                        .map_err(|e| format!("Could not read cell in {name}: {e}"))?;
                    cells.push(value);
                }
                rows_out.push(Value::Array(cells));
            }
        }
        let count = counts.get(&name).copied().unwrap_or(rows_out.len() as i64);
        tables.push(json!({
            "name": name,
            "columns": columns,
            "rows": rows_out,
            "row_count": count,
            "truncated": count > rows_out.len() as i64,
        }));
    }
    Ok(tables)
}

fn build_scans(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM ws_scans ORDER BY id DESC")?;
    let mut scans: Vec<Value> = Vec::new();
    for mut scan in rows {
        let channels = take_json(&mut scan, "channels_json", json!([]));
        let report = take_json(&mut scan, "report_json", Value::Null);
        let scan_id = scan
            .get("scan_id")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let artifact_rows = query_maps_param(
            conn,
            "SELECT * FROM ws_scan_artifacts WHERE scan_id = ?1 ORDER BY id",
            &scan_id,
        )?;
        let mut artifacts: Vec<Value> = Vec::new();
        for mut artifact in artifact_rows {
            let metadata = take_json(&mut artifact, "metadata_json", json!({}));
            artifact.insert("metadata".to_string(), metadata);
            artifacts.push(Value::Object(artifact));
        }
        scan.insert("channels".to_string(), channels);
        scan.insert("report".to_string(), report);
        scan.insert("artifacts".to_string(), Value::Array(artifacts));
        scans.push(Value::Object(scan));
    }
    Ok(scans)
}

fn build_candidates(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM ws_candidates ORDER BY id DESC")?;
    let mut candidates: Vec<Value> = Vec::new();
    for mut item in rows {
        let manifest = take_json(&mut item, "manifest_json", Value::Null);
        let metrics = take_json(&mut item, "metrics_json", Value::Null);
        let warnings = take_json(&mut item, "warnings_json", json!([]));
        item.insert("manifest".to_string(), manifest);
        item.insert("metrics".to_string(), metrics);
        item.insert("warnings".to_string(), warnings);
        candidates.push(Value::Object(item));
    }
    Ok(candidates)
}

fn build_trace_analyses(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM ws_trace_analyses ORDER BY id DESC")?;
    let mut analyses: Vec<Value> = Vec::new();
    for mut item in rows {
        let payload = take_json(&mut item, "payload_json", Value::Null);
        let score = take_json(&mut item, "score_json", Value::Null);
        item.insert("payload".to_string(), payload);
        item.insert("score".to_string(), score);
        analyses.push(Value::Object(item));
    }
    Ok(analyses)
}

fn build_jobs(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(conn, "SELECT * FROM ws_jobs ORDER BY id DESC LIMIT 50")?;
    let mut jobs: Vec<Value> = Vec::new();
    for mut item in rows {
        let params = take_json(&mut item, "params_json", json!({}));
        let result = take_json(&mut item, "result_json", Value::Null);
        item.insert("params".to_string(), params);
        item.insert("result".to_string(), result);
        jobs.push(Value::Object(item));
    }
    Ok(jobs)
}

fn build_audit_log(conn: &Connection) -> Result<Vec<Value>, String> {
    let rows = query_maps(
        conn,
        "SELECT * FROM ws_audit_log ORDER BY id DESC LIMIT 250",
    )?;
    let mut log: Vec<Value> = Vec::new();
    for mut item in rows {
        let detail = take_json(&mut item, "detail_json", json!({}));
        item.insert("detail".to_string(), detail);
        log.push(Value::Object(item));
    }
    Ok(log)
}

fn build_meta(conn: &Connection) -> Map<String, Value> {
    let mut meta = Map::new();
    if let Ok(rows) = query_maps(conn, "SELECT key, value FROM ws_meta") {
        for row in rows {
            if let Some(key) = row.get("key").and_then(|value| value.as_str()) {
                let value = row
                    .get("value")
                    .and_then(|item| item.as_str())
                    .unwrap_or("")
                    .to_string();
                meta.insert(key.to_string(), Value::String(value));
            }
        }
    }
    meta
}

pub fn build_bootstrap(state: &AppState) -> Result<Value, String> {
    let root = state.project_root();
    let conn = db::open_readonly(&state.db_path)
        .map_err(|e| format!("Could not open the workstation database: {e}"))?;

    let counts = table_counts(&conn)?;
    let roots = query_maps(
        &conn,
        "SELECT r.model_id, r.engine AS registry_engine, r.role, r.activated_at \
         FROM model_registry r",
    )?;
    let mut registry_map: BTreeMap<i64, Value> = BTreeMap::new();
    for row in roots {
        let model_id = row
            .get("model_id")
            .and_then(|value| value.as_i64())
            .unwrap_or(0);
        registry_map.insert(
            model_id,
            json!({
                "engine": row.get("registry_engine").cloned().unwrap_or(Value::Null),
                "role": row.get("role").cloned().unwrap_or(Value::Null),
                "activated_at": row.get("activated_at").cloned().unwrap_or(Value::Null),
            }),
        );
    }
    let registry: Vec<Value> = registry_map
        .iter()
        .map(|(model_id, info)| {
            let mut item = Map::new();
            item.insert("model_id".to_string(), json!(model_id));
            if let Some(obj) = info.as_object() {
                for (key, value) in obj {
                    item.insert(key.clone(), value.clone());
                }
            }
            Value::Object(item)
        })
        .collect();

    let resource_dirs = model_resource_dirs(state.resource_dir.as_deref());
    let models = build_models(&conn, &root, &resource_dirs, &registry_map)?;
    let datasets = build_datasets(&conn)?;
    let documents = build_documents(&conn, &root)?;
    let alerts = build_alerts(&conn)?;
    let artifacts = build_artifacts(&conn)?;
    let runs = build_runs(&conn)?;
    let features_by_case = build_feature_cases(&conn)?;
    let cases = build_cases(&conn, &runs, features_by_case)?;
    let graph = build_graph(&cases, &models, &datasets, &runs);
    let timeline = build_timeline(&cases, &runs);
    let tables = build_tables(&conn, &counts)?;
    let scans = build_scans(&conn)?;
    let candidates = build_candidates(&conn)?;
    let trace_analyses = build_trace_analyses(&conn)?;
    let jobs = build_jobs(&conn)?;
    let audit_log = build_audit_log(&conn)?;
    let meta = build_meta(&conn);

    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap_or_else(|_| "unknown".to_string());
    let foreign_key_issues = query_maps(&conn, "PRAGMA foreign_key_check")
        .map(|rows| rows.len() as i64)
        .unwrap_or(0);
    let schema_version = query_scalar_i64(&conn, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        .unwrap_or(0);
    let audit = audit_provenance(&conn, &root);
    let audit_ok = audit.is_empty();
    let active_models = models
        .iter()
        .filter(|model| model.get("active").and_then(|value| value.as_bool()) == Some(true))
        .count() as i64;

    let count_of = |table: &str| counts.get(table).copied().unwrap_or(0);
    let stats = json!({
        "cases": count_of("cases"),
        "runs": count_of("runs"),
        "models": count_of("models"),
        "active_models": active_models,
        "registry": registry_map.len() as i64,
        "datasets": count_of("datasets"),
        "documents": count_of("documents"),
        "features": count_of("features"),
        "alerts": count_of("alerts"),
        "artifacts": count_of("artifacts"),
        "feature_values": count_of("feature_values"),
        "scans": count_of("ws_scans"),
        "candidates": count_of("ws_candidates"),
        "trace_analyses": count_of("ws_trace_analyses"),
    });

    let workspace_name = root
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .unwrap_or_else(|| "workspace".to_string());
    let sync_value = serde_json::to_value(state.sync_status()).unwrap_or_else(|_| json!({}));

    Ok(json!({
        "schema_version": 1,
        "generated_at": now_iso(),
        "preview": false,
        "workspace": {
            "name": workspace_name,
            "path": root.to_string_lossy(),
            "db_path": state.db_path.to_string_lossy(),
            "mode": "desktop",
        },
        "app": {
            "version": env!("CARGO_PKG_VERSION"),
            "display_version": "1.2.0beta.2",
            "brand": "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System",
            "name": "Forensic Workstation",
            "meta": meta,
        },
        "sync": sync_value,
        "health": {
            "integrity": integrity,
            "foreign_key_issues": foreign_key_issues,
            "schema_version": schema_version,
            "audit": audit,
            "audit_ok": audit_ok,
            "seed_sha256": state.seed_sha256.clone(),
        },
        "stats": stats,
        "models": models,
        "registry": registry,
        "datasets": datasets,
        "cases": cases,
        "runs": runs,
        "alerts": alerts,
        "artifacts": artifacts,
        "documents": documents,
        "timeline": timeline,
        "graph": graph,
        "tables": tables,
        "scans": scans,
        "candidates": candidates,
        "trace_analyses": trace_analyses,
        "jobs": jobs,
        "audit_log": audit_log,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_bytes;
    use std::fs;
    use std::path::PathBuf;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forensic-workstation-bootstrap-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn build_models_resolves_bundled_resources_for_appdata_workspace() {
        let root = temp_root("models");
        let workspace = root.join("appdata-workspace");
        let bundled = root.join("resources").join("models");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&bundled).expect("create bundled models");
        let model_bytes = b"{\"model\":\"stub\"}";
        fs::write(bundled.join("xgboost_eventlog_model.json"), model_bytes).expect("write model");
        fs::write(
            bundled.join("xgboost_eventlog_model.manifest.json"),
            br#"{"metrics":{"accuracy":0.9},"params":{"max_depth":4}}"#,
        )
        .expect("write manifest");
        let conn = Connection::open_in_memory().expect("open memory db");
        conn.execute_batch(
            "CREATE TABLE models (
                id INTEGER PRIMARY KEY,
                engine TEXT,
                version TEXT,
                path TEXT,
                manifest_path TEXT,
                sha256 TEXT,
                params_json TEXT,
                metrics_json TEXT,
                split_json TEXT,
                retired_at TEXT
            );",
        )
        .expect("create models table");
        conn.execute(
            "INSERT INTO models(id, engine, version, path, manifest_path, sha256, params_json, metrics_json) \
             VALUES (10, 'eventlog', 'v10', 'backend/app/models/xgboost_eventlog_model.json', \
             'backend/app/models/xgboost_eventlog_model.manifest.json', ?1, '{}', '{}')",
            params![sha256_bytes(model_bytes)],
        )
        .expect("insert model");
        let mut registry = BTreeMap::new();
        registry.insert(
            10,
            json!({"engine": "eventlog", "role": "default", "activated_at": "2026-12-24"}),
        );
        let models = build_models(&conn, &workspace, &[bundled], &registry).expect("build models");
        assert_eq!(models.len(), 1);
        let model = &models[0];
        assert_eq!(model["artifact_exists"], json!(true));
        assert_eq!(
            model["artifact_sha256_actual"],
            json!(sha256_bytes(model_bytes))
        );
        assert_eq!(model["manifest"]["metrics"]["accuracy"], json!(0.9));
        assert_eq!(model["metrics"]["accuracy"], json!(0.9));
        assert_eq!(model["params"]["max_depth"], json!(4));
        assert_eq!(model["active"], json!(true));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn build_graph_marks_historical_attribution_and_explains_policy_context() {
        let cases = vec![json!({
            "id": 68,
            "name": "Part1",
            "verdict": "MALICIOUS",
            "label": 1,
            "split_role": "train",
        })];
        let models = vec![
            json!({
                "id": 9,
                "engine": "eventlog",
                "version": "xgboost_eventlog_model",
                "created_at": "2026-11-26 13:25:50",
                "retired_at": "2026-12-18 12:22:34",
                "trained_at": "2026-11-26T16:16:37",
                "sha256": "61561b0d",
                "validation_status": "validated_oof",
                "dataset_id": 1,
                "active": false,
            }),
            json!({
                "id": 10,
                "engine": "eventlog",
                "version": "xgboost_eventlog_model",
                "created_at": "2026-12-18 12:22:34",
                "retired_at": null,
                "trained_at": "2026-12-18T15:20:06",
                "sha256": "fb6becc1",
                "validation_status": "validated_oof",
                "dataset_id": 1,
                "active": true,
            }),
        ];
        let datasets = vec![json!({
            "id": 1,
            "name": "eventlog_training_data",
            "rows": 2822,
            "status": "present",
        })];
        let runs = vec![
            json!({
                "id": 4,
                "case_id": 68,
                "engine": "eventlog",
                "model_id": 10,
                "dataset_id": 1,
                "created_at": "2026-11-22 12:07:15",
                "verdict": "MALICIOUS",
                "risk": 86.23,
                "probability": 0.8623,
                "config": {"raw_verdict": "MALICIOUS"},
            }),
            json!({
                "id": 30,
                "case_id": 68,
                "engine": "eventlog",
                "model_id": 10,
                "dataset_id": 1,
                "created_at": "2026-11-26 13:25:50",
                "verdict": "SUSPICIOUS",
                "risk": 92.4,
                "probability": 0.924,
                "config": {
                    "raw_verdict": "MALICIOUS",
                    "policy_adjustment": "downgraded from MALICIOUS/CRITICAL: no concrete artefact",
                },
            }),
            json!({
                "id": 50,
                "case_id": 68,
                "engine": "eventlog",
                "model_id": 10,
                "dataset_id": 1,
                "created_at": "2026-12-19 09:00:00",
                "verdict": "BENIGN",
                "risk": 10.0,
                "probability": 0.10,
                "config": {},
            }),
            json!({
                "id": 77,
                "case_id": 68,
                "engine": "eventlog",
                "model_id": 999,
                "dataset_id": null,
                "created_at": "2026-12-19 09:05:00",
                "verdict": "BENIGN",
                "risk": 5.0,
                "probability": 0.05,
                "config": {},
            }),
        ];

        let graph = build_graph(&cases, &models, &datasets, &runs);
        let node_ids: std::collections::BTreeSet<String> = graph["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .filter_map(|node| node.get("id").and_then(|value| value.as_str()).map(str::to_string))
            .collect();
        for link in graph["links"].as_array().expect("links") {
            assert!(node_ids.contains(link["source"].as_str().unwrap()), "dangling source: {link}");
            assert!(node_ids.contains(link["target"].as_str().unwrap()), "dangling target: {link}");
        }

        let model_nodes: Vec<&Value> = graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| node["kind"] == "model")
            .collect();
        assert_eq!(model_nodes.len(), 2);
        let retired = model_nodes
            .iter()
            .find(|node| node["model_id"] == 9)
            .expect("retired model node");
        assert_eq!(retired["retired"], json!(true));
        assert_eq!(retired["active"], json!(false));
        let active = model_nodes
            .iter()
            .find(|node| node["model_id"] == 10)
            .expect("active model node");
        assert_eq!(active["retired"], json!(false));

        let historical_link = graph["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|link| link["source"] == "run:4" && link["target"] == "model:10")
            .expect("historical model link");
        assert_eq!(historical_link["kind"], json!("recorded_model_link"));
        assert_eq!(historical_link["provenance"], json!("historical_unverified"));

        let recorded_link = graph["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|link| link["source"] == "run:50" && link["target"] == "model:10")
            .expect("recorded model link");
        assert_eq!(recorded_link["kind"], json!("scored_by"));

        assert!(graph["links"]
            .as_array()
            .unwrap()
            .iter()
            .all(|link| link["kind"] != "trained_on" || link["source"].as_str().unwrap().starts_with("model:")));
        let uses_dataset = graph["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|link| link["source"] == "run:50" && link["target"] == "dataset:1")
            .expect("run uses dataset link");
        assert_eq!(uses_dataset["kind"], json!("uses_dataset"));

        let run30 = graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["id"] == "run:30")
            .expect("run 30");
        assert_eq!(run30["policy_adjustment"], json!("downgraded from MALICIOUS/CRITICAL: no concrete artefact"));
        assert_eq!(run30["raw_verdict"], json!("MALICIOUS"));
        assert_eq!(run30["model_attribution"], json!("historical_unverified"));
        assert!(run30["provenance_warning"].as_str().unwrap().contains("before linked model #10"));

        let run77 = graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["id"] == "run:77")
            .expect("run 77");
        assert_eq!(run77["model_attribution"], json!("missing_model"));
        assert!(graph["links"]
            .as_array()
            .unwrap()
            .iter()
            .all(|link| link["source"] != "run:77" || link["kind"] == "has_run"));
    }

    #[test]
    fn build_trace_analyses_decodes_payload_score_and_flattened_columns() {
        let conn = Connection::open_in_memory().expect("open memory db");
        db::ensure_ws_schema(&conn).expect("create workstation schema");
        conn.execute(
            "INSERT INTO ws_trace_analyses(analysis_id, created_at, updated_at, mode, file_name, \
             input_path, sample_sha256, report_sha256, label, label_source, feature_schema, \
             payload_json, score_json, scored_at) VALUES \
             ('trace-old', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'single', 'old.json', \
              'C:/trace/old.json', ?1, ?2, 'emotet', 'consensus_avclass', 'trace-behavior-v1', \
              '{\"kind\":\"trace_analysis\",\"family_only\":true}', NULL, NULL), \
             ('trace-new', '2027-01-01T00:05:00Z', '2027-01-01T00:06:00Z', 'folder', 'new.json', \
              'C:/trace/batch', ?1, ?2, 'qakbot', 'embedded_cape', 'trace-behavior-v1', \
              '{\"kind\":\"trace_analysis\",\"family_only\":true}', \
              '{\"family_only\":true,\"predicted_family\":\"qakbot\"}', '2027-01-01T00:06:00Z')",
            params!["a".repeat(64), "b".repeat(64)],
        )
        .expect("insert trace analyses");
        let analyses = build_trace_analyses(&conn).expect("build trace analyses");
        assert_eq!(analyses.len(), 2);
        // Newest saved row first.
        assert_eq!(analyses[0]["analysis_id"], json!("trace-new"));
        assert_eq!(analyses[0]["mode"], json!("folder"));
        assert_eq!(analyses[0]["payload"]["kind"], json!("trace_analysis"));
        assert_eq!(analyses[0]["score"]["predicted_family"], json!("qakbot"));
        assert_eq!(analyses[0]["scored_at"], json!("2027-01-01T00:06:00Z"));
        assert!(analyses[0].get("payload_json").is_none());
        assert!(analyses[0].get("score_json").is_none());
        assert_eq!(analyses[1]["analysis_id"], json!("trace-old"));
        assert_eq!(analyses[1]["score"], Value::Null);
        assert_eq!(analyses[1]["sample_sha256"], json!("a".repeat(64)));
        assert_eq!(analyses[1]["label_source"], json!("consensus_avclass"));
        let counts = table_counts(&conn).expect("counts");
        assert_eq!(counts.get("ws_trace_analyses"), Some(&2));
        let tables = build_tables(&conn, &counts).expect("tables");
        assert!(tables
            .iter()
            .any(|table| table["name"] == json!("ws_trace_analyses")));
    }
}
