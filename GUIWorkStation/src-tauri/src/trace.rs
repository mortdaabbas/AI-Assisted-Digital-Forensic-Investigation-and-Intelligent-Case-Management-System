//! Trace Lab persistence commands.
//!
//! Trace Lab analyses are local workstation records stored in
//! `ws_trace_analyses`. They are preserved across local sync like the other
//! `ws_*` tables, never enter the synced project database and are never
//! imported into case data or model training automatically.
//!
//! The records are family-only: the Rust host rejects payloads or score
//! results that carry a verdict, threat level or risk score so a trace
//! analysis can never masquerade as a benign/malicious decision.
use std::collections::BTreeSet;

use rusqlite::OptionalExtension;
use serde_json::{json, Map, Value};
use tauri::State;

use crate::db;
use crate::state::AppState;
use crate::util::now_iso;
use crate::workstation::{optional_string, sync_write_guard};

pub(crate) const FEATURE_SCHEMA: &str = "trace-behavior-v1";
pub(crate) const FEATURE_COUNT: usize = 84;
const ANALYSIS_MODES: [&str; 2] = ["single", "folder"];
const MAX_ANALYSIS_ID_CHARS: usize = 128;
const FORBIDDEN_DECISION_KEYS: [&str; 3] = ["verdict", "threat_level", "risk_score"];

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_analysis_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("The trace analysis payload is missing an analysis_id.".to_string());
    }
    if trimmed.chars().count() > MAX_ANALYSIS_ID_CHARS {
        return Err(format!(
            "The trace analysis analysis_id must be at most {MAX_ANALYSIS_ID_CHARS} characters."
        ));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(
            "The trace analysis analysis_id may contain only letters, digits, '-', '_', '.' and ':'."
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn map_text(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn wrapper_or_payload_text(
    wrapper: &Map<String, Value>,
    payload: &Map<String, Value>,
    key: &str,
) -> Option<String> {
    map_text(wrapper, key).or_else(|| map_text(payload, key))
}

fn reject_decision_keys(value: &Map<String, Value>, label: &str) -> Result<(), String> {
    for key in FORBIDDEN_DECISION_KEYS {
        if value.get(key).is_some_and(|item| !item.is_null()) {
            return Err(format!(
                "{label} must be family-only: the '{key}' field is not accepted. Trace Lab never stores a benign/malicious verdict, threat level or risk score."
            ));
        }
    }
    Ok(())
}

fn validate_score(score: &Map<String, Value>) -> Result<(), String> {
    reject_decision_keys(score, "The trace score")?;
    if score.get("family_only").and_then(Value::as_bool) != Some(true) {
        return Err("The trace score must be marked family_only: true.".to_string());
    }
    let predicted = score
        .get("predicted_family")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "The trace score is missing predicted_family.".to_string())?;
    let Some(probabilities) = score.get("probabilities").and_then(Value::as_array) else {
        return Err("The trace score must include a probabilities array.".to_string());
    };
    if probabilities.is_empty() {
        return Err("The trace score probabilities array must not be empty.".to_string());
    }
    let mut families: BTreeSet<String> = BTreeSet::new();
    for (index, item) in probabilities.iter().enumerate() {
        let Some(entry) = item.as_object() else {
            return Err(format!(
                "Trace score probability entry #{} must be an object.",
                index + 1
            ));
        };
        let family = entry
            .get("family")
            .and_then(Value::as_str)
            .map(|text| text.trim().to_ascii_lowercase())
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                format!(
                    "Trace score probability entry #{} is missing a family name.",
                    index + 1
                )
            })?;
        if !families.insert(family.clone()) {
            return Err(format!("Trace score lists family '{family}' more than once."));
        }
        let probability = entry
            .get("probability")
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite());
        match probability {
            Some(value) if (0.0..=1.0).contains(&value) => {}
            _ => {
                return Err(format!(
                    "Trace score probability for family '{family}' must be a number between 0 and 1."
                ));
            }
        }
    }
    let predicted_key = predicted.to_ascii_lowercase();
    if !families.contains(&predicted_key) {
        return Err(format!(
            "The trace score predicted_family '{predicted}' is not listed in probabilities."
        ));
    }
    Ok(())
}

struct PreparedAnalysis {
    analysis_id: String,
    mode: String,
    file_name: Option<String>,
    input_path: Option<String>,
    sample_sha256: String,
    report_sha256: Option<String>,
    label: Option<String>,
    label_source: Option<String>,
    payload_json: String,
    score_json: Option<String>,
    scored_at: Option<String>,
}

fn prepare_analysis(analysis: &Value) -> Result<PreparedAnalysis, String> {
    let Some(wrapper) = analysis.as_object() else {
        return Err("The trace analysis payload must be a JSON object.".to_string());
    };
    let analysis_id = validate_analysis_id(
        optional_string(analysis, "analysis_id")
            .unwrap_or_default()
            .as_str(),
    )?;
    let Some(payload_value) = wrapper.get("payload") else {
        return Err(
            "The trace analysis payload must include a payload object from trace_extract."
                .to_string(),
        );
    };
    let Some(payload) = payload_value.as_object() else {
        return Err(
            "The trace analysis payload field must be a JSON object from trace_extract."
                .to_string(),
        );
    };
    reject_decision_keys(payload, "The trace analysis payload")?;

    if payload.get("feature_schema").and_then(Value::as_str) != Some(FEATURE_SCHEMA) {
        return Err(format!(
            "The trace analysis payload must declare feature_schema '{FEATURE_SCHEMA}'."
        ));
    }
    if payload.get("family_only").and_then(Value::as_bool) != Some(true) {
        return Err(
            "The trace analysis payload must be marked family_only: true; Trace Lab stores family-only outputs only."
                .to_string(),
        );
    }
    let sample_sha256 = payload
        .get("sample_sha256")
        .and_then(Value::as_str)
        .map(|text| text.trim().to_ascii_lowercase())
        .filter(|text| is_hex64(text))
        .ok_or_else(|| {
            "The trace analysis payload must include a 64-character hex sample_sha256.".to_string()
        })?;
    let report_sha256 = payload
        .get("report_sha256")
        .and_then(Value::as_str)
        .map(|text| text.trim().to_ascii_lowercase())
        .filter(|text| is_hex64(text));
    let Some(features) = payload.get("features").and_then(Value::as_object) else {
        return Err(
            "The trace analysis payload is missing the trace-behavior-v1 features object."
                .to_string(),
        );
    };
    if features.len() != FEATURE_COUNT {
        return Err(format!(
            "The trace analysis features must contain exactly {FEATURE_COUNT} trace-behavior-v1 values; received {}.",
            features.len()
        ));
    }
    for (name, value) in features {
        if value.as_f64().filter(|number| number.is_finite()).is_none() {
            return Err(format!(
                "The trace analysis feature '{name}' must be a finite number."
            ));
        }
    }

    let mode = wrapper_or_payload_text(wrapper, payload, "mode")
        .unwrap_or_else(|| "single".to_string())
        .to_ascii_lowercase();
    if !ANALYSIS_MODES.contains(&mode.as_str()) {
        return Err(format!(
            "The trace analysis mode must be one of: {}.",
            ANALYSIS_MODES.join(", ")
        ));
    }
    let file_name = wrapper_or_payload_text(wrapper, payload, "file_name");
    let input_path = wrapper_or_payload_text(wrapper, payload, "input_path");
    let label = payload
        .get("label")
        .and_then(Value::as_str)
        .map(|text| text.trim().to_ascii_lowercase())
        .filter(|text| !text.is_empty());
    let label_source = map_text(payload, "label_source");

    let (score_json, scored_at) = match wrapper.get("score") {
        None | Some(Value::Null) => (None, None),
        Some(score_value) => {
            let Some(score) = score_value.as_object() else {
                return Err(
                    "The trace analysis score field must be a JSON object or null.".to_string(),
                );
            };
            validate_score(score)?;
            let scored_at = optional_string(analysis, "scored_at")
                .or_else(|| map_text(score, "generated_at"))
                .unwrap_or_else(now_iso);
            let encoded = serde_json::to_string(score_value)
                .map_err(|e| format!("Could not encode the trace score: {e}"))?;
            (Some(encoded), Some(scored_at))
        }
    };
    let payload_json = serde_json::to_string(payload_value)
        .map_err(|e| format!("Could not encode the trace analysis payload: {e}"))?;
    Ok(PreparedAnalysis {
        analysis_id,
        mode,
        file_name,
        input_path,
        sample_sha256,
        report_sha256,
        label,
        label_source,
        payload_json,
        score_json,
        scored_at,
    })
}

fn save_trace_analysis_impl(state: &AppState, analysis: &Value) -> Result<Value, String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(state)?;
    let prepared = prepare_analysis(analysis)?;

    let mut conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Could not start the trace analysis transaction: {e}"))?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT created_at FROM ws_trace_analyses WHERE analysis_id = ?1",
            rusqlite::params![prepared.analysis_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("Could not inspect existing trace analyses: {e}"))?;
    let updated = existing.is_some();
    let created_at = existing
        .filter(|text| !text.trim().is_empty())
        .or_else(|| optional_string(analysis, "created_at"))
        .unwrap_or_else(now_iso);
    let updated_at = now_iso();
    tx.execute(
        "INSERT INTO ws_trace_analyses(analysis_id, created_at, updated_at, mode, file_name, \
         input_path, sample_sha256, report_sha256, label, label_source, feature_schema, \
         payload_json, score_json, scored_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
         ON CONFLICT(analysis_id) DO UPDATE SET \
            updated_at = excluded.updated_at, mode = excluded.mode, file_name = excluded.file_name, \
            input_path = excluded.input_path, sample_sha256 = excluded.sample_sha256, \
            report_sha256 = excluded.report_sha256, label = excluded.label, \
            label_source = excluded.label_source, feature_schema = excluded.feature_schema, \
            payload_json = excluded.payload_json, score_json = excluded.score_json, \
            scored_at = excluded.scored_at",
        rusqlite::params![
            prepared.analysis_id,
            created_at,
            updated_at,
            prepared.mode,
            prepared.file_name,
            prepared.input_path,
            prepared.sample_sha256,
            prepared.report_sha256,
            prepared.label,
            prepared.label_source,
            FEATURE_SCHEMA,
            prepared.payload_json,
            prepared.score_json,
            prepared.scored_at,
        ],
    )
    .map_err(|e| format!("Could not save trace analysis {}: {e}", prepared.analysis_id))?;
    let has_score = prepared.score_json.is_some();
    let detail = json!({
        "analysis_id": &prepared.analysis_id,
        "updated": updated,
        "mode": &prepared.mode,
        "file_name": &prepared.file_name,
        "input_path": &prepared.input_path,
        "sample_sha256": &prepared.sample_sha256,
        "report_sha256": &prepared.report_sha256,
        "label": &prepared.label,
        "label_source": &prepared.label_source,
        "feature_schema": FEATURE_SCHEMA,
        "feature_count": FEATURE_COUNT,
        "has_score": has_score,
        "scored_at": &prepared.scored_at,
        "family_only": true,
        "note": "Local Trace Lab analysis saved in the workstation database. Family-only output: no benign/malicious verdict, threat level or risk score is stored; nothing is synced into project case data or used as a training label.",
    });
    db::audit_append(
        &tx,
        "trace_analysis_saved",
        Some(prepared.analysis_id.as_str()),
        &detail,
    )?;
    tx.commit()
        .map_err(|e| format!("Could not commit trace analysis {}: {e}", prepared.analysis_id))?;
    Ok(json!({
        "analysis_id": prepared.analysis_id,
        "updated": updated,
        "created_at": created_at,
        "updated_at": updated_at,
        "has_score": has_score,
        "scored_at": prepared.scored_at,
    }))
}

fn delete_trace_analysis_impl(state: &AppState, raw_id: &str) -> Result<(), String> {
    state.require_elevated()?;
    let _sync_guard = sync_write_guard(state)?;
    let analysis_id = raw_id.trim();
    if analysis_id.is_empty() {
        return Err("An analysis_id is required to delete a trace analysis.".to_string());
    }
    let mut conn = db::open_db(&state.db_path)?;
    db::ensure_ws_schema(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Could not start the trace analysis transaction: {e}"))?;
    let existing: Option<(
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = tx
        .query_row(
            "SELECT sample_sha256, file_name, label, label_source, score_json \
             FROM ws_trace_analyses WHERE analysis_id = ?1",
            rusqlite::params![analysis_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| format!("Could not inspect trace analysis {analysis_id}: {e}"))?;
    let Some((sample_sha256, file_name, label, label_source, score_json)) = existing else {
        return Err(format!(
            "Trace analysis {analysis_id} was not found in the workstation database."
        ));
    };
    let had_score = score_json.is_some();
    tx.execute(
        "DELETE FROM ws_trace_analyses WHERE analysis_id = ?1",
        rusqlite::params![analysis_id],
    )
    .map_err(|e| format!("Could not delete trace analysis {analysis_id}: {e}"))?;
    let detail = json!({
        "analysis_id": analysis_id,
        "sample_sha256": sample_sha256,
        "file_name": file_name,
        "label": label,
        "label_source": label_source,
        "had_score": had_score,
        "note": "Local Trace Lab analysis deleted by explicit analyst action. Case data, models and synced records were not modified.",
    });
    db::audit_append(&tx, "trace_analysis_deleted", Some(analysis_id), &detail)?;
    tx.commit()
        .map_err(|e| format!("Could not commit deletion of trace analysis {analysis_id}: {e}"))?;
    Ok(())
}

#[tauri::command]
pub fn save_trace_analysis(state: State<'_, AppState>, analysis: Value) -> Result<Value, String> {
    save_trace_analysis_impl(state.inner(), &analysis)
}

#[tauri::command]
pub fn delete_trace_analysis(
    state: State<'_, AppState>,
    analysis_id: String,
) -> Result<(), String> {
    delete_trace_analysis_impl(state.inner(), &analysis_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{CapabilityCache, Inner, SyncStatus};
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forensic-workstation-trace-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn test_state(root: &Path, elevated: bool) -> AppState {
        let db_path = root.join("workstation.db");
        let conn = db::open_db(&db_path).expect("open db");
        db::ensure_ws_schema(&conn).expect("schema");
        drop(conn);
        AppState {
            data_dir: root.to_path_buf(),
            resource_dir: None,
            db_path,
            seed_path: None,
            seed_sha256: String::new(),
            elevated,
            inner: Arc::new(Mutex::new(Inner {
                workspace_root: root.to_path_buf(),
                sync: SyncStatus {
                    state: "synced".to_string(),
                    last_synced_at: None,
                    data_version: None,
                    source_commit: None,
                    message: "test".to_string(),
                    changed: 0,
                    update_available: None,
                    latest_app_version: None,
                    release_notes: None,
                },
            })),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            stage_lock: Mutex::new(()),
            sync_lock: Mutex::new(()),
            capability_cache: Arc::new(CapabilityCache::default()),
        }
    }

    fn feature_map() -> Map<String, Value> {
        let mut features = Map::new();
        for index in 0..FEATURE_COUNT {
            features.insert(format!("f_{index:02}"), json!(index as f64 * 0.5));
        }
        features
    }

    fn sample_payload() -> Value {
        json!({
            "kind": "trace_analysis",
            "generated_at": "2027-01-01T00:00:00Z",
            "sample_sha256": "A".repeat(64),
            "report_sha256": "b".repeat(64),
            "file_name": "report.json",
            "file_size": 2048,
            "label": "Emotet",
            "label_display": "Emotet",
            "label_source": "consensus_avclass",
            "feature_schema": FEATURE_SCHEMA,
            "features": feature_map(),
            "summary": {"calls": {"total": 12}},
            "view": {"processes": []},
            "warnings": [],
            "family_only": true,
            "mode": "single",
            "input_path": "C:/trace/report.json",
        })
    }

    fn sample_score() -> Value {
        json!({
            "engine": "trace",
            "mode": "trace_test",
            "family_only": true,
            "semantics": "Malware-family classification only.",
            "generated_at": "2027-01-01T00:05:00Z",
            "predicted_family": "emotet",
            "top_probability": 0.8,
            "top_families": [{"rank": 1, "family": "emotet", "probability": 0.8}],
            "probabilities": [
                {"rank": 1, "family": "emotet", "probability": 0.8},
                {"rank": 2, "family": "qakbot", "probability": 0.2},
            ],
            "feature_contributions": {"emotet": {"bias": 0.1, "features": []}},
            "warnings": [],
        })
    }

    fn sample_analysis(analysis_id: &str, score: Option<Value>) -> Value {
        json!({
            "analysis_id": analysis_id,
            "payload": sample_payload(),
            "score": score,
        })
    }

    #[test]
    fn save_rescore_and_delete_trace_analysis_roundtrip() {
        let root = temp_root("roundtrip");
        let state = test_state(&root, true);

        let saved = save_trace_analysis_impl(&state, &sample_analysis("trace-1", None))
            .expect("save analysis without score");
        assert_eq!(saved["analysis_id"], json!("trace-1"));
        assert_eq!(saved["updated"], json!(false));
        assert_eq!(saved["has_score"], json!(false));

        {
            let conn = db::open_db(&state.db_path).unwrap();
            let row: (String, String, String, Option<String>, String, String, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT mode, sample_sha256, feature_schema, score_json, payload_json, label, label_source, scored_at \
                     FROM ws_trace_analyses WHERE analysis_id = 'trace-1'",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                        ))
                    },
                )
                .expect("saved row");
            assert_eq!(row.0, "single");
            assert_eq!(row.1, "a".repeat(64));
            assert_eq!(row.2, FEATURE_SCHEMA);
            assert!(row.3.is_none());
            assert!(row.7.is_none());
            assert_eq!(row.5, "emotet");
            assert_eq!(row.6.as_deref(), Some("consensus_avclass"));
            let payload: Value = serde_json::from_str(&row.4).unwrap();
            assert_eq!(payload["kind"], json!("trace_analysis"));
            assert_eq!(payload["features"].as_object().unwrap().len(), FEATURE_COUNT);
        }

        // Re-save the same analysis with a family score from a folder-origin run.
        let mut rescored = sample_analysis("trace-1", Some(sample_score()));
        rescored["mode"] = json!("folder");
        rescored["input_path"] = json!("D:/traces/batch");
        rescored["created_at"] = json!("2099-01-01T00:00:00Z");
        let updated = save_trace_analysis_impl(&state, &rescored).expect("rescore analysis");
        assert_eq!(updated["updated"], json!(true));
        assert_eq!(updated["has_score"], json!(true));
        assert_eq!(updated["scored_at"], json!("2027-01-01T00:05:00Z"));
        assert_ne!(updated["created_at"], json!("2099-01-01T00:00:00Z"));

        {
            let conn = db::open_db(&state.db_path).unwrap();
            let (mode, input_path, score_json, scored_at): (String, Option<String>, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT mode, input_path, score_json, scored_at FROM ws_trace_analyses WHERE analysis_id = 'trace-1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap();
            assert_eq!(mode, "folder");
            assert_eq!(input_path.as_deref(), Some("D:/traces/batch"));
            assert_eq!(scored_at.as_deref(), Some("2027-01-01T00:05:00Z"));
            let score: Value = serde_json::from_str(&score_json.unwrap()).unwrap();
            assert_eq!(score["predicted_family"], json!("emotet"));
            assert_eq!(score["family_only"], json!(true));
        }

        // Audit trail records both saves and the deletion, and the chain verifies.
        {
            let conn = db::open_db(&state.db_path).unwrap();
            let kinds: Vec<String> = conn
                .prepare("SELECT kind FROM ws_audit_log ORDER BY id")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(
                kinds,
                vec![
                    "trace_analysis_saved".to_string(),
                    "trace_analysis_saved".to_string()
                ]
            );
            let (subject, detail_json): (String, String) = conn
                .query_row(
                    "SELECT subject, detail_json FROM ws_audit_log ORDER BY id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(subject, "trace-1");
            let detail: Value = serde_json::from_str(&detail_json).unwrap();
            assert_eq!(detail["updated"], json!(true));
            assert_eq!(detail["has_score"], json!(true));
            assert_eq!(detail["family_only"], json!(true));
            assert_eq!(detail["feature_count"], json!(FEATURE_COUNT));
        }

        delete_trace_analysis_impl(&state, " trace-1 ").expect("delete analysis");
        {
            let conn = db::open_db(&state.db_path).unwrap();
            assert_eq!(db::count_table(&conn, "ws_trace_analyses"), 0);
            let (kind, subject, detail_json): (String, String, String) = conn
                .query_row(
                    "SELECT kind, subject, detail_json FROM ws_audit_log ORDER BY id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(kind, "trace_analysis_deleted");
            assert_eq!(subject, "trace-1");
            let detail: Value = serde_json::from_str(&detail_json).unwrap();
            assert_eq!(detail["had_score"], json!(true));
            assert_eq!(detail["sample_sha256"], json!("a".repeat(64)));
            let audit = db::verify_audit_chain(&conn).unwrap();
            assert_eq!(audit["ok"], json!(true));
            assert_eq!(audit["entries"], json!(3));
        }

        let missing = delete_trace_analysis_impl(&state, "trace-1").expect_err("missing analysis");
        assert!(missing.contains("not found"));
        let empty = delete_trace_analysis_impl(&state, "   ").expect_err("empty id");
        assert!(empty.contains("analysis_id"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn save_trace_analysis_rejects_verdicts_risk_and_invalid_features() {
        let root = temp_root("validation");
        let state = test_state(&root, true);

        let baseline = sample_analysis("trace-invalid", Some(sample_score()));
        let expected_no_rows = |state: &AppState| {
            let conn = db::open_db(&state.db_path).unwrap();
            assert_eq!(db::count_table(&conn, "ws_trace_analyses"), 0);
            assert_eq!(db::count_table(&conn, "ws_audit_log"), 0);
        };

        let mut cases: Vec<(Value, &str)> = Vec::new();
        cases.push((json!("not an object"), "JSON object"));
        cases.push((json!({"payload": sample_payload()}), "analysis_id"));
        cases.push((
            json!({"analysis_id": "bad id/with spaces", "payload": sample_payload()}),
            "analysis_id",
        ));
        cases.push((
            sample_analysis(&"x".repeat(MAX_ANALYSIS_ID_CHARS + 1), None),
            "at most",
        ));
        cases.push((json!({"analysis_id": "trace-invalid"}), "payload object"));
        cases.push((
            json!({"analysis_id": "trace-invalid", "payload": "nope"}),
            "JSON object",
        ));

        let mut with_verdict = baseline.clone();
        with_verdict["payload"]["verdict"] = json!("MALICIOUS");
        cases.push((with_verdict, "family-only"));

        let mut with_risk = baseline.clone();
        with_risk["payload"]["risk_score"] = json!(91.5);
        cases.push((with_risk, "family-only"));

        let mut with_threat = baseline.clone();
        with_threat["payload"]["threat_level"] = json!("HIGH");
        cases.push((with_threat, "family-only"));

        let mut not_family_only = baseline.clone();
        not_family_only["payload"]["family_only"] = json!(false);
        cases.push((not_family_only, "family_only"));

        let mut wrong_schema = baseline.clone();
        wrong_schema["payload"]["feature_schema"] = json!("trace-behavior-v2");
        cases.push((wrong_schema, FEATURE_SCHEMA));

        let mut bad_sample = baseline.clone();
        bad_sample["payload"]["sample_sha256"] = json!("not-a-hash");
        cases.push((bad_sample, "sample_sha256"));

        let mut short_features = baseline.clone();
        short_features["payload"]["features"].as_object_mut().unwrap().remove("f_00");
        cases.push((short_features, "exactly 84"));

        let mut non_numeric = baseline.clone();
        non_numeric["payload"]["features"]["f_00"] = json!("NaN");
        cases.push((non_numeric, "finite number"));

        let mut boolean_feature = baseline.clone();
        boolean_feature["payload"]["features"]["f_00"] = json!(true);
        cases.push((boolean_feature, "finite number"));

        let mut bad_mode = baseline.clone();
        bad_mode["mode"] = json!("trace_test");
        cases.push((bad_mode, "mode"));

        let mut score_not_object = baseline.clone();
        score_not_object["score"] = json!("nope");
        cases.push((score_not_object, "score"));

        let mut score_verdict = baseline.clone();
        score_verdict["score"]["verdict"] = json!("BENIGN");
        cases.push((score_verdict, "family-only"));

        let mut score_risk = baseline.clone();
        score_risk["score"]["risk_score"] = json!(0.1);
        cases.push((score_risk, "family-only"));

        let mut score_not_family_only = baseline.clone();
        score_not_family_only["score"]["family_only"] = json!(false);
        cases.push((score_not_family_only, "family_only"));

        let mut score_no_predicted = baseline.clone();
        score_no_predicted["score"]["predicted_family"] = json!("");
        cases.push((score_no_predicted, "predicted_family"));

        let mut score_empty_probabilities = baseline.clone();
        score_empty_probabilities["score"]["probabilities"] = json!([]);
        cases.push((score_empty_probabilities, "must not be empty"));

        let mut score_unknown_predicted = baseline.clone();
        score_unknown_predicted["score"]["predicted_family"] = json!("trickbot");
        cases.push((score_unknown_predicted, "not listed in probabilities"));

        let mut score_duplicate_family = baseline.clone();
        score_duplicate_family["score"]["probabilities"] = json!([
            {"rank": 1, "family": "emotet", "probability": 0.7},
            {"rank": 2, "family": "Emotet", "probability": 0.3},
        ]);
        cases.push((score_duplicate_family, "more than once"));

        let mut score_bad_probability = baseline.clone();
        score_bad_probability["score"]["probabilities"][1]["probability"] = json!(1.4);
        cases.push((score_bad_probability, "between 0 and 1"));

        let mut score_string_probability = baseline.clone();
        score_string_probability["score"]["probabilities"][1]["probability"] = json!("0.2");
        cases.push((score_string_probability, "between 0 and 1"));

        let mut score_missing_family = baseline.clone();
        score_missing_family["score"]["probabilities"][1] = json!({"rank": 2, "probability": 0.2});
        cases.push((score_missing_family, "missing a family name"));

        for (index, (candidate, needle)) in cases.iter().enumerate() {
            let error = save_trace_analysis_impl(&state, candidate)
                .expect_err(&format!("validation case #{index} should fail"));
            assert!(
                error.contains(needle),
                "validation case #{index} error {error:?} should mention {needle:?}"
            );
        }
        expected_no_rows(&state);

        // A null score is accepted and an existing analysis can be saved without one.
        let mut null_score = baseline;
        null_score["score"] = Value::Null;
        let saved = save_trace_analysis_impl(&state, &null_score).expect("null score accepted");
        assert_eq!(saved["has_score"], json!(false));
        // Explicitly removed score fields are fine too (payload has no verdict keys).
        let mut no_score = sample_analysis("trace-2", None);
        no_score.as_object_mut().unwrap().remove("score");
        let saved = save_trace_analysis_impl(&state, &no_score).expect("missing score accepted");
        assert_eq!(saved["analysis_id"], json!("trace-2"));
        assert_eq!(saved["has_score"], json!(false));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn trace_analysis_writes_require_elevation_and_sync_lock() {
        let root = temp_root("guards");
        let unelevated = test_state(&root, false);
        let error = save_trace_analysis_impl(&unelevated, &sample_analysis("trace-1", None))
            .expect_err("non-elevated save must be rejected");
        assert!(error.contains("Access Denied"));
        let error = delete_trace_analysis_impl(&unelevated, "trace-1")
            .expect_err("non-elevated delete must be rejected");
        assert!(error.contains("Access Denied"));

        let elevated = test_state(&root, true);
        let saved = save_trace_analysis_impl(&elevated, &sample_analysis("trace-1", None))
            .expect("elevated save works");
        assert_eq!(saved["updated"], json!(false));

        {
            let _guard = elevated.sync_lock.lock().expect("hold sync lock");
            let blocked = save_trace_analysis_impl(&elevated, &sample_analysis("trace-2", None))
                .expect_err("save during sync must fail fast");
            assert!(blocked.contains("sync is running"));
            let blocked = delete_trace_analysis_impl(&elevated, "trace-1")
                .expect_err("delete during sync must fail fast");
            assert!(blocked.contains("sync is running"));
        }
        let conn = db::open_db(&elevated.db_path).unwrap();
        assert_eq!(db::count_table(&conn, "ws_trace_analyses"), 1);
        let _ = fs::remove_dir_all(root);
    }
}
