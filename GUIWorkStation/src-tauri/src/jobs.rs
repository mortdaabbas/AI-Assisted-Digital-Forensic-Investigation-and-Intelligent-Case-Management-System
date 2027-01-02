//! Python engine sidecar supervision.
//!
//! The Rust host owns process lifetime, event forwarding, cancellation, log
//! files, job persistence and capability probing. The sidecar only performs
//! ML/parser work and never writes to the integrated database.
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::db;
use crate::state::{AppState, BackgroundProbe, CapabilityCache, CapabilityClaim, RunningJob};
use crate::util::{find_in_path, git_commit, hidden_command, model_resource_dirs, now_iso};

const ALLOWED_KINDS: [&str; 9] = [
    "train",
    "test_single",
    "test_batch",
    "machine_scan",
    "trace_extract",
    "trace_train",
    "trace_test",
    "ioc_import",
    "ioc_scan",
];

/// One-shot read-only actions handled outside the persisted job system.
const IOC_STATUS_KIND: &str = "ioc_status";
const IOC_QUERY_KIND: &str = "ioc_query";

pub enum EngineRuntime {
    Binary(PathBuf),
    Python { program: PathBuf, script: PathBuf },
}

impl EngineRuntime {
    pub fn command(&self) -> Command {
        let mut command = match self {
            EngineRuntime::Binary(path) => hidden_command(path),
            EngineRuntime::Python { program, script } => {
                let mut command = hidden_command(program);
                command.arg("-u").arg(script);
                command
            }
        };
        // Applies to both frozen and development runtimes so non-ASCII paths,
        // evidence text and protocol messages survive the pipe intact.
        command
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUTF8", "1")
            .env("PYTHONUNBUFFERED", "1");
        command
    }
}

fn python_interpreter(project_root: &Path, data_dir: &Path) -> Option<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest.parent().and_then(|path| path.parent());
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(raw) = std::env::var_os("FORENSIC_PYTHON") {
        if !raw.is_empty() {
            candidates.push(PathBuf::from(raw));
        }
    }
    candidates.push(project_root.join(".venv").join("Scripts").join("python.exe"));
    candidates.push(project_root.join(".venv").join("bin").join("python3"));
    if let Some(root) = repo_root {
        candidates.push(root.join(".venv").join("Scripts").join("python.exe"));
        candidates.push(root.join(".venv").join("bin").join("python3"));
    }
    candidates.push(data_dir.join(".venv").join("Scripts").join("python.exe"));
    if let Some(found) = find_in_path("python") {
        candidates.push(found);
    }
    if let Some(found) = find_in_path("python3") {
        candidates.push(found);
    }
    candidates.into_iter().find(|path| path.is_file())
}

/// Locate a frozen PyInstaller sidecar first, then fall back to a development
/// Python interpreter running `engine/__main__.py`.
pub fn resolve_engine_runtime(
    resource_dir: Option<&Path>,
    project_root: &Path,
    data_dir: &Path,
) -> Result<EngineRuntime, String> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut directories: Vec<PathBuf> = Vec::new();

    if let Some(raw) = std::env::var_os("FORENSIC_ENGINE_BIN") {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Ok(EngineRuntime::Binary(candidate));
        }
    }
    if let Some(resource) = resource_dir {
        directories.push(resource.to_path_buf());
        directories.push(resource.join("engine"));
        directories.push(resource.join("resources").join("engine"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            directories.push(parent.to_path_buf());
            directories.push(parent.join("engine"));
            directories.push(parent.join("resources").join("engine"));
        }
    }
    directories.push(manifest.join("resources").join("engine"));
    directories.push(manifest.join("resources"));
    directories.push(manifest.join("..").join("engine"));
    directories.push(project_root.join("engine"));
    directories.push(project_root.join("GUIWorkStation").join("engine"));
    directories.push(data_dir.join("engine"));

    for directory in &directories {
        for name in ["forensic-engine.exe", "forensic-engine", "engine-sidecar.exe"] {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Ok(EngineRuntime::Binary(candidate));
            }
        }
    }
    for directory in &directories {
        if !directory.join("__main__.py").is_file() {
            continue;
        }
        if let Some(program) = python_interpreter(project_root, data_dir) {
            return Ok(EngineRuntime::Python {
                program,
                script: directory.join("__main__.py"),
            });
        }
    }
    Err(
        "Python engine runtime was not found. Build the PyInstaller one-folder sidecar into \
         src-tauri/resources/engine/ (forensic-engine.exe plus _internal/), or install the project \
         virtual environment (.venv) with Python 3.12+ so the development sidecar can run."
            .to_string(),
    )
}

fn title_for_kind(kind: &str) -> String {
    match kind {
        "train" => "Training candidate",
        "test_single" => "Test single capture",
        "test_batch" => "Test batch",
        "machine_scan" => "Machine Test - live capture",
        "trace_extract" => "Trace Lab - extract trace features",
        "trace_train" => "Trace Lab - training candidate",
        "trace_test" => "Trace Lab - family scoring",
        "ioc_import" => "IOC layer - import local feed",
        "ioc_scan" => "IOC layer - match evidence hashes",
        other => other,
    }
    .to_string()
}

fn engine_job_request(
    job_id: &str,
    kind: &str,
    payload: Value,
    project_root: &Path,
    db_path: &Path,
    model_roots: Vec<String>,
    code_commit: &str,
) -> Value {
    json!({
        "job_id": job_id,
        "kind": kind,
        "payload": payload,
        "workspace": project_root.to_string_lossy(),
        "project_root": project_root.to_string_lossy(),
        "db_path": db_path.to_string_lossy(),
        "model_roots": model_roots,
        "code_commit": if code_commit.is_empty() { Value::Null } else { Value::String(code_commit.to_string()) },
    })
}

fn persist_job_start(
    db_path: &Path,
    job_id: &str,
    kind: &str,
    title: &str,
    payload: &Value,
    log_path: &Path,
) -> Result<(), String> {
    let conn = db::open_db(db_path)?;
    db::ensure_ws_schema(&conn)?;
    let params_json = serde_json::to_string(payload)
        .map_err(|e| format!("Could not encode job parameters: {e}"))?;
    let started = now_iso();
    conn.execute(
        "INSERT INTO ws_jobs(job_id, kind, title, status, created_at, started_at, params_json, log_path) \
         VALUES (?1, ?2, ?3, 'running', ?4, ?4, ?5, ?6)",
        params![
            job_id,
            kind,
            title,
            started,
            params_json,
            log_path.to_string_lossy().to_string()
        ],
    )
    .map_err(|e| format!("Could not record the job in the workstation database: {e}"))?;
    Ok(())
}

fn persist_job_result(db_path: &Path, job_id: &str, data: &Value) {
    if let Ok(conn) = db::open_db(db_path) {
        if let Ok(encoded) = serde_json::to_string(data) {
            let _ = conn.execute(
                "UPDATE ws_jobs SET result_json = ?1 WHERE job_id = ?2",
                params![encoded, job_id],
            );
        }
    }
}

fn finish_job(db_path: &Path, job_id: &str, status: &str) {
    if let Ok(conn) = db::open_db(db_path) {
        let _ = db::ensure_ws_schema(&conn);
        let _ = conn.execute(
            "UPDATE ws_jobs SET status = ?1, finished_at = ?2 WHERE job_id = ?3",
            params![status, now_iso(), job_id],
        );
    }
}

fn audit_job(db_path: &Path, kind: &str, subject: &str, detail: &Value) {
    if let Ok(conn) = db::open_db(db_path) {
        let _ = db::ensure_ws_schema(&conn);
        let _ = db::audit_append(&conn, kind, Some(subject), detail);
    }
}

fn append_log(log_file: &Arc<Mutex<Option<File>>>, line: &str) {
    if let Ok(mut guard) = log_file.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

fn emit_error(app: &AppHandle, log_file: &Arc<Mutex<Option<File>>>, job_id: &str, message: &str) {
    let event = json!({
        "type": "error",
        "job_id": job_id,
        "message": message,
    });
    append_log(log_file, &event.to_string());
    let _ = app.emit("job:event", &event);
}

fn describe_exit(status: Option<&std::process::ExitStatus>) -> String {
    match status {
        Some(status) => match status.code() {
            Some(code) => format!("exit code {code}"),
            None => "terminated before reporting an exit code".to_string(),
        },
        None => "unknown exit status".to_string(),
    }
}

/// Read one newline-terminated line, replacing invalid UTF-8 instead of
/// aborting the stream (a stray non-UTF-8 byte from a child tool must never
/// kill the sidecar protocol or close the pipe while the engine is writing).
fn read_line_lossy<R: BufRead>(reader: &mut R, buffer: &mut Vec<u8>) -> std::io::Result<Option<String>> {
    buffer.clear();
    let read = reader.read_until(b'\n', buffer)?;
    if read == 0 {
        return Ok(None);
    }
    if buffer.ends_with(b"\n") {
        buffer.pop();
        if buffer.ends_with(b"\r") {
            buffer.pop();
        }
    }
    Ok(Some(String::from_utf8_lossy(buffer).into_owned()))
}

fn stderr_suffix(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let tail: Vec<String> = lines
        .iter()
        .rev()
        .take(8)
        .rev()
        .cloned()
        .collect();
    let joined = tail.join(" | ");
    let clipped: String = joined.chars().take(2000).collect();
    format!(" Engine stderr: {clipped}")
}

fn monitor_job(
    app: AppHandle,
    job_id: String,
    kind: String,
    db_path: PathBuf,
    log_path: PathBuf,
    child: Arc<Mutex<Child>>,
    cancelled: Arc<AtomicBool>,
    jobs: Arc<Mutex<HashMap<String, RunningJob>>>,
    stdout: ChildStdout,
    stderr: ChildStderr,
) {
    let log_file: Arc<Mutex<Option<File>>> = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok(),
    ));
    let stderr_log = log_file.clone();
    let stderr_handle = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut buffer = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        loop {
            match read_line_lossy(&mut reader, &mut buffer) {
                Ok(Some(text)) => {
                    if lines.len() < 200 {
                        lines.push(text.clone());
                    }
                    append_log(&stderr_log, &format!("[stderr] {text}"));
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        lines
    });

    let mut pending_done: Option<bool> = None;
    let mut saw_done = false;
    let mut saw_error = false;
    let mut result_json: Option<String> = None;

    let mut reader = BufReader::new(stdout);
    let mut line_buffer = Vec::new();
    loop {
        let line = match read_line_lossy(&mut reader, &mut line_buffer) {
            Ok(Some(value)) => value,
            Ok(None) => break,
            Err(error) => {
                emit_error(
                    &app,
                    &log_file,
                    &job_id,
                    &format!("Could not read the Python engine output stream: {error}"),
                );
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        append_log(&log_file, trimmed);

        let mut event = match serde_json::from_str::<Value>(trimmed) {
            Ok(value) if value.is_object() => value,
            _ => json!({
                "type": "log",
                "job_id": job_id,
                "level": "warn",
                "message": format!("[engine] {trimmed}"),
            }),
        };
        if let Some(object) = event.as_object_mut() {
            if !object.contains_key("job_id") {
                object.insert("job_id".to_string(), Value::String(job_id.clone()));
            }
        }
        let event_type = event
            .get("type")
            .and_then(|value| value.as_str())
            .unwrap_or("log")
            .to_string();
        match event_type.as_str() {
            "done" => {
                pending_done = Some(
                    event
                        .get("ok")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                );
                saw_done = true;
                // The completion event is forwarded only after the process has
                // actually exited successfully, so a crash cannot look like a
                // successful job.
            }
            "result" => {
                if let Some(data) = event.get("data") {
                    result_json = serde_json::to_string(data).ok();
                    persist_job_result(&db_path, &job_id, data);
                }
                let _ = app.emit("job:event", &event);
            }
            "error" => {
                saw_error = true;
                let _ = app.emit("job:event", &event);
            }
            _ => {
                let _ = app.emit("job:event", &event);
            }
        }
    }

    let exit_status = loop {
        let mut finished = None;
        match child.lock() {
            Ok(mut guard) => match guard.try_wait() {
                Ok(Some(status)) => finished = Some(status),
                Ok(None) => {}
                Err(_) => break None,
            },
            Err(_) => break None,
        }
        if let Some(status) = finished {
            break Some(status);
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stderr_lines = stderr_handle.join().unwrap_or_default();

    if cancelled.load(Ordering::SeqCst) {
        if let Ok(mut guard) = child.lock() {
            let _ = guard.kill();
        }
        let _ = finish_job(&db_path, &job_id, "cancelled");
        append_log(&log_file, "[workstation] job cancelled by the analyst");
        audit_job(
            &db_path,
            "job_cancelled",
            &job_id,
            &json!({
                "kind": kind,
                "reason": "Analyst cancelled the job from the workstation.",
                "engine_stderr_lines": stderr_lines.len(),
            }),
        );
        if let Ok(mut map) = jobs.lock() {
            map.remove(&job_id);
        }
        return;
    }

    let exit_ok = exit_status
        .as_ref()
        .map(|status| status.success())
        .unwrap_or(false);
    let mut ok = pending_done.unwrap_or(false);
    if !saw_done {
        emit_error(
            &app,
            &log_file,
            &job_id,
            &format!(
                "The Python engine exited without a completion event ({}).{}",
                describe_exit(exit_status.as_ref()),
                stderr_suffix(&stderr_lines)
            ),
        );
        ok = false;
    } else if ok && !exit_ok {
        emit_error(
            &app,
            &log_file,
            &job_id,
            &format!(
                "The Python engine reported success but exited with {}; the job is treated as failed.{}",
                describe_exit(exit_status.as_ref()),
                stderr_suffix(&stderr_lines)
            ),
        );
        ok = false;
    } else if !ok && !saw_error {
        emit_error(
            &app,
            &log_file,
            &job_id,
            &format!(
                "The Python engine reported that the job failed ({}).{}",
                describe_exit(exit_status.as_ref()),
                stderr_suffix(&stderr_lines)
            ),
        );
    }
    if ok && result_json.is_none() {
        emit_error(
            &app,
            &log_file,
            &job_id,
            "The Python engine completed without a result payload; the job is treated as failed.",
        );
        ok = false;
    }

    let done_event = json!({
        "type": "done",
        "job_id": job_id,
        "ok": ok,
    });
    append_log(&log_file, &done_event.to_string());
    let _ = app.emit("job:event", &done_event);
    let status = if ok { "succeeded" } else { "failed" };
    let _ = finish_job(&db_path, &job_id, status);
    audit_job(
        &db_path,
        "job_completed",
        &job_id,
        &json!({
            "kind": kind,
            "ok": ok,
            "exit_code": exit_status.as_ref().and_then(|status| status.code()),
            "result_recorded": result_json.is_some(),
            "engine_stderr_lines": stderr_lines.len(),
        }),
    );
    if let Ok(mut map) = jobs.lock() {
        map.remove(&job_id);
    }
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn start_job(
    app: AppHandle,
    state: State<'_, AppState>,
    kind: String,
    payload: Value,
) -> Result<Value, String> {
    state.require_elevated()?;
    // Reserve the job start under the sync lock (try_lock so a running sync
    // fails fast) and hold it through process spawn, persistence and job-map
    // insertion. A sync can therefore never start between this check and the
    // job becoming visible to the sync code.
    let _sync_guard = match state.sync_lock.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::WouldBlock) => {
            return Err(
                "A local sync is running. Wait for it to finish before starting an engine job."
                    .to_string(),
            );
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return Err("The sync state lock was poisoned; restart the application.".to_string());
        }
    };
    let kind = kind.trim().to_ascii_lowercase();
    if !ALLOWED_KINDS.contains(&kind.as_str()) {
        return Err(format!(
            "Unsupported job kind '{kind}'. Expected one of: {}.",
            ALLOWED_KINDS.join(", ")
        ));
    }
    if state.sync_status().state == "syncing" {
        return Err("A local sync is running. Wait for it to finish before starting an engine job.".to_string());
    }
    let payload = if payload.is_null() {
        json!({})
    } else if payload.is_object() {
        payload
    } else {
        return Err("Job payload must be a JSON object.".to_string());
    };
    let project_root = state.project_root();
    let data_dir = state.data_dir.clone();
    let runtime = resolve_engine_runtime(
        state.resource_dir.as_deref(),
        &project_root,
        &data_dir,
    )?;
    let job_id = format!("job-{}", uuid::Uuid::new_v4().simple());
    let code_commit = git_commit(&project_root).unwrap_or_default();
    let model_roots: Vec<String> = model_resource_dirs(state.resource_dir.as_deref())
        .into_iter()
        .map(|path| path.to_string_lossy().to_string())
        .collect();
    let request = engine_job_request(
        &job_id,
        &kind,
        payload,
        &project_root,
        &state.db_path,
        model_roots,
        &code_commit,
    );
    let request_line = serde_json::to_string(&request)
        .map_err(|e| format!("Could not encode the engine request: {e}"))?;

    let log_path = data_dir
        .join("logs")
        .join("jobs")
        .join(format!("{job_id}.log"));
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create the job log directory: {e}"))?;
    }

    let mut command = runtime.command();
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if project_root.is_dir() {
        command.current_dir(&project_root);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Could not start the Python engine sidecar: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_result = stdin
            .write_all(format!("{request_line}\n").as_bytes())
            .and_then(|_| stdin.flush());
        if let Err(error) = write_result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Could not send the request to the Python engine: {error}"));
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The Python engine did not expose a stdin pipe.".to_string());
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The Python engine did not expose a stdout pipe.".to_string());
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The Python engine did not expose a stderr pipe.".to_string());
    };

    let title = title_for_kind(&kind);
    if let Err(error) = persist_job_start(
        &state.db_path,
        &job_id,
        &kind,
        &title,
        &request["payload"],
        &log_path,
    ) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let child = Arc::new(Mutex::new(child));
    let cancelled = Arc::new(AtomicBool::new(false));
    {
        let mut map = state
            .jobs
            .lock()
            .map_err(|_| "The job registry lock was poisoned; restart the application.".to_string())?;
        map.insert(
            job_id.clone(),
            RunningJob {
                child: child.clone(),
                cancelled: cancelled.clone(),
            },
        );
    }

    let jobs = state.jobs.clone();
    let db_path = state.db_path.clone();
    let thread_job_id = job_id.clone();
    let thread_kind = kind.clone();
    std::thread::spawn(move || {
        monitor_job(
            app,
            thread_job_id,
            thread_kind,
            db_path,
            log_path,
            child,
            cancelled,
            jobs,
            stdout,
            stderr,
        );
    });

    Ok(json!({ "job_id": job_id }))
}

#[tauri::command]
pub fn cancel_job(state: State<'_, AppState>, job_id: String) -> Result<(), String> {
    let map = state
        .jobs
        .lock()
        .map_err(|_| "The job registry lock was poisoned; restart the application.".to_string())?;
    if let Some(job) = map.get(&job_id) {
        job.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut child) = job.child.lock() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
pub fn get_job(state: State<'_, AppState>, job_id: String) -> Result<Option<Value>, String> {
    let conn = db::open_readonly(&state.db_path)?;
    let row = conn
        .query_row(
            "SELECT job_id, kind, title, status, created_at, started_at, finished_at, \
             params_json, result_json, log_path FROM ws_jobs WHERE job_id = ?1",
            params![job_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|e| format!("Could not read job {job_id}: {e}"))?;
    let Some((
        job_id,
        kind,
        title,
        status,
        created_at,
        started_at,
        finished_at,
        params_json,
        result_json,
        log_path,
    )) = row
    else {
        return Ok(None);
    };
    Ok(Some(json!({
        "job_id": job_id,
        "kind": kind,
        "title": title,
        "status": status,
        "created_at": created_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "params": db::json_col(params_json.as_deref(), json!({})),
        "result": db::json_col(result_json.as_deref(), Value::Null),
        "log_path": log_path,
    })))
}

pub fn terminate_all(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(map) = state.jobs.lock() {
            for job in map.values() {
                job.cancelled.store(true, Ordering::SeqCst);
                if let Ok(mut child) = job.child.lock() {
                    let _ = child.kill();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Capability probe
// ---------------------------------------------------------------------------
fn fallback_capabilities(reason: &str) -> Value {
    let tools = json!({
        "wevtutil": find_in_path("wevtutil").map(|path| path.to_string_lossy().to_string()),
        "powershell": find_in_path("powershell")
            .or_else(|| find_in_path("pwsh"))
            .map(|path| path.to_string_lossy().to_string()),
        "volatility": Value::Null,
        "volatility_prefix": [],
    });
    json!({
        "platform": format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
        "python_version": Value::Null,
        "backend_available": false,
        "xgboost_available": false,
        "evtx_available": false,
        "volatility_available": false,
        "volatility_version": Value::Null,
        "memory_plugins": {
            "discovered": false,
            "catalog_parsed": false,
            "discovered_count": 0,
            "profiles": {},
            "optional_plugins": [],
            "gated_plugins": [],
            "error": reason,
        },
        "xgboost_version": Value::Null,
        "wevtutil_available": find_in_path("wevtutil").is_some(),
        "powershell_available": find_in_path("powershell").is_some() || find_in_path("pwsh").is_some(),
        "memory_requires_volatility": true,
        "read_only": true,
        "reasons": [reason],
        "tools": tools,
    })
}

fn terminate_process(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return false;
            }
            let terminated = TerminateProcess(handle, 1) != 0;
            CloseHandle(handle);
            terminated
        }
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .arg("-9")
            .arg(pid.to_string())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
}

fn run_capability_probe(
    runtime: &EngineRuntime,
    project_root: &Path,
    volatility_path: Option<&str>,
    background: Option<&BackgroundProbe>,
) -> Result<Value, String> {
    let mut command = runtime.command();
    command
        .arg("--capabilities")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = volatility_path.map(str::trim).filter(|value| !value.is_empty()) {
        command.env("FORENSIC_VOLATILITY_BIN", path);
    }
    if project_root.is_dir() {
        command.current_dir(project_root);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Could not start the Python engine sidecar: {e}"))?;
    if let Some(background) = background {
        background.set_pid(child.id());
        if background.is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            background.clear_pid();
            return Err("Capability probe was cancelled.".to_string());
        }
    }
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(error) => {
            if let Some(background) = background {
                background.clear_pid();
            }
            return Err(format!(
                "Could not wait for the Python engine sidecar: {error}"
            ));
        }
    };
    if let Some(background) = background {
        background.clear_pid();
        if background.is_cancelled() {
            return Err("Capability probe was cancelled.".to_string());
        }
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut reported_error: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        match value.get("type").and_then(|item| item.as_str()) {
            Some("result") => {
                if let Some(data) = value.get("data") {
                    return Ok(data.clone());
                }
            }
            Some("error") => {
                reported_error = value
                    .get("message")
                    .and_then(|item| item.as_str())
                    .map(|item| item.to_string());
            }
            _ => {}
        }
    }
    let detail = reported_error.unwrap_or_else(|| {
        let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
        let tail = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        if tail.is_empty() {
            describe_exit(Some(&output.status))
        } else {
            format!("{}; stderr: {tail}", describe_exit(Some(&output.status)))
        }
    });
    Err(format!("Capability probe returned no result: {detail}"))
}

fn capability_cache_key(volatility_path: Option<&str>) -> String {
    volatility_path
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("")
        .to_string()
}

fn compute_capabilities(
    resource_dir: Option<&Path>,
    project_root: &Path,
    data_dir: &Path,
    volatility_path: Option<&str>,
    background: Option<&BackgroundProbe>,
) -> Value {
    match resolve_engine_runtime(resource_dir, project_root, data_dir) {
        Ok(runtime) => {
            match run_capability_probe(&runtime, project_root, volatility_path, background) {
                Ok(value) => value,
                Err(reason) => fallback_capabilities(&reason),
            }
        }
        Err(reason) => fallback_capabilities(&reason),
    }
}

/// Start the default capability probe in the background while the window
/// loads. The first `machine_capabilities` call consumes the result instead of
/// launching a second sidecar process.
pub fn spawn_capability_prewarm(state: &AppState) {
    let key = capability_cache_key(None);
    let Some(background) = state.capability_cache.start_background(&key) else {
        return;
    };
    let cache: Arc<CapabilityCache> = state.capability_cache.clone();
    let resource_dir = state.resource_dir.clone();
    let project_root = state.project_root();
    let data_dir = state.data_dir.clone();
    std::thread::spawn(move || {
        let value = compute_capabilities(
            resource_dir.as_deref(),
            &project_root,
            &data_dir,
            None,
            Some(&background),
        );
        if background.is_cancelled() {
            cache.publish(&key, None);
        } else {
            cache.publish(&key, Some(value));
        }
    });
}

pub fn probe_machine_capabilities(state: &AppState, volatility_path: Option<&str>) -> Value {
    let key = capability_cache_key(volatility_path);
    // A saved Volatility path needs its own probe key. Stop the unused default
    // warm-up process so two sidecars never compete during startup.
    if let Some(pid) = state.capability_cache.cancel_background_except(&key) {
        let _ = terminate_process(pid);
    }
    match state.capability_cache.claim(&key) {
        CapabilityClaim::Ready(value) => value,
        CapabilityClaim::Run => {
            let value = compute_capabilities(
                state.resource_dir.as_deref(),
                &state.project_root(),
                &state.data_dir,
                volatility_path,
                None,
            );
            state.capability_cache.publish(&key, Some(value.clone()));
            value
        }
    }
}

#[tauri::command]
pub async fn machine_capabilities(
    app: AppHandle,
    volatility_path: Option<String>,
) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.require_elevated()?;
        Ok(probe_machine_capabilities(
            state.inner(),
            volatility_path.as_deref(),
        ))
    })
    .await
    .map_err(|e| format!("The capability probe could not be joined: {e}"))?
}

// ---------------------------------------------------------------------------
// Read-only one-shot engine requests (IOC status and query)
// ---------------------------------------------------------------------------
fn engine_stderr_summary(stderr: &str, exit_ok: bool) -> String {
    let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
    let tail = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
    match (tail.is_empty(), exit_ok) {
        (true, true) => "engine exited cleanly".to_string(),
        (true, false) => "engine exited with an error status".to_string(),
        (false, true) => tail,
        (false, false) => format!("engine exited with an error status; stderr: {tail}"),
    }
}

/// Parse the sidecar JSON-lines stream for a one-shot request. Returns the
/// `result` payload only when the stream reported no error and completed ok.
fn parse_oneshot_engine_output(
    stdout: &str,
    stderr: &str,
    exit_ok: bool,
    label: &str,
) -> Result<Value, String> {
    let mut result: Option<Value> = None;
    let mut reported_error: Option<String> = None;
    let mut done_ok: Option<bool> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        match value.get("type").and_then(Value::as_str) {
            Some("result") => {
                result = value.get("data").cloned();
            }
            Some("error") => {
                reported_error = Some(
                    value
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown engine error")
                        .to_string(),
                );
            }
            Some("done") => {
                done_ok = value.get("ok").and_then(Value::as_bool);
            }
            _ => {}
        }
    }
    if let Some(message) = reported_error {
        return Err(format!("{label} failed: {message}"));
    }
    match result {
        Some(data) if exit_ok && done_ok != Some(false) => Ok(data),
        Some(_) => Err(format!(
            "{label} did not complete cleanly: {}",
            engine_stderr_summary(stderr, exit_ok)
        )),
        None => Err(format!(
            "{label} returned no result: {}",
            engine_stderr_summary(stderr, exit_ok)
        )),
    }
}

fn run_oneshot_engine_request(
    state: &AppState,
    kind: &str,
    payload: Value,
) -> Result<Value, String> {
    let project_root = state.project_root();
    let runtime = resolve_engine_runtime(
        state.resource_dir.as_deref(),
        &project_root,
        &state.data_dir,
    )?;
    let job_id = format!("oneshot-{}", uuid::Uuid::new_v4().simple());
    let code_commit = git_commit(&project_root).unwrap_or_default();
    let model_roots: Vec<String> = model_resource_dirs(state.resource_dir.as_deref())
        .into_iter()
        .map(|path| path.to_string_lossy().to_string())
        .collect();
    let request = engine_job_request(
        &job_id,
        kind,
        payload,
        &project_root,
        &state.db_path,
        model_roots,
        &code_commit,
    );
    let request_line = serde_json::to_string(&request)
        .map_err(|e| format!("Could not encode the engine request: {e}"))?;
    let mut command = runtime.command();
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if project_root.is_dir() {
        command.current_dir(&project_root);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("Could not start the Python engine sidecar: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_result = stdin
            .write_all(format!("{request_line}\n").as_bytes())
            .and_then(|_| stdin.flush());
        if let Err(error) = write_result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Could not send the request to the Python engine: {error}"));
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The Python engine did not expose a stdin pipe.".to_string());
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("Could not wait for the Python engine sidecar: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let label = match kind {
        IOC_QUERY_KIND => "IOC query",
        IOC_STATUS_KIND => "IOC store status",
        _ => "Engine request",
    };
    parse_oneshot_engine_output(&stdout, &stderr, output.status.success(), label)
}

#[tauri::command]
pub async fn ioc_store_status(app: AppHandle) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.require_elevated()?;
        run_oneshot_engine_request(state.inner(), IOC_STATUS_KIND, json!({}))
    })
    .await
    .map_err(|e| format!("The IOC store status request could not be joined: {e}"))?
}

#[tauri::command]
pub async fn ioc_query_store(app: AppHandle, query: Value) -> Result<Value, String> {
    if !query.is_object() {
        return Err("IOC query payload must be a JSON object.".to_string());
    }
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.require_elevated()?;
        run_oneshot_engine_request(state.inner(), IOC_QUERY_KIND, query)
    })
    .await
    .map_err(|e| format!("The IOC query request could not be joined: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lossy_line_reader_decodes_invalid_utf8_without_failing() {
        let mut reader = Cursor::new(b"{\"label\":\"caf\xe9 \xb7\"}\n".to_vec());
        let mut buffer = Vec::new();
        let line = read_line_lossy(&mut reader, &mut buffer)
            .expect("invalid UTF-8 must not abort the stream")
            .expect("one line");
        assert!(line.starts_with("{\"label\":\"caf"));
        assert!(line.contains('\u{fffd}'));
        assert!(read_line_lossy(&mut reader, &mut buffer).unwrap().is_none());
    }

    #[test]
    fn lossy_line_reader_handles_crlf_and_final_unterminated_line() {
        let mut reader = Cursor::new(b"one\r\ntwo\nthree".to_vec());
        let mut buffer = Vec::new();
        for expected in ["one", "two", "three"] {
            let line = read_line_lossy(&mut reader, &mut buffer).unwrap().unwrap();
            assert_eq!(line, expected);
        }
        assert!(read_line_lossy(&mut reader, &mut buffer).unwrap().is_none());
    }

    #[test]
    fn engine_runtime_commands_force_utf8_stdio_for_binary_and_python() {
        let script = PathBuf::from("engine").join("__main__.py");
        let runtimes = [
            EngineRuntime::Binary(PathBuf::from("forensic-engine.exe")),
            EngineRuntime::Python {
                program: PathBuf::from("python.exe"),
                script: script.clone(),
            },
        ];
        for runtime in runtimes {
            let command = runtime.command();
            let envs: HashMap<String, String> = command
                .get_envs()
                .filter_map(|(key, value)| {
                    value.map(|value| {
                        (
                            key.to_string_lossy().into_owned(),
                            value.to_string_lossy().into_owned(),
                        )
                    })
                })
                .collect();
            assert_eq!(envs.get("PYTHONIOENCODING").map(String::as_str), Some("utf-8"));
            assert_eq!(envs.get("PYTHONUTF8").map(String::as_str), Some("1"));
            assert_eq!(envs.get("PYTHONUNBUFFERED").map(String::as_str), Some("1"));
        }
        let python = EngineRuntime::Python {
            program: PathBuf::from("python.exe"),
            script: script.clone(),
        }
        .command();
        let args: Vec<String> = python
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args.len(), 2);
        assert_eq!(args[0], "-u");
        assert_eq!(Path::new(&args[1]), script.as_path());
    }

    #[test]
    fn trace_and_existing_job_kinds_are_allowlisted_with_titles() {
        for (kind, title) in [
            ("train", "Training candidate"),
            ("test_single", "Test single capture"),
            ("test_batch", "Test batch"),
            ("machine_scan", "Machine Test - live capture"),
            ("trace_extract", "Trace Lab - extract trace features"),
            ("trace_train", "Trace Lab - training candidate"),
            ("trace_test", "Trace Lab - family scoring"),
            ("ioc_import", "IOC layer - import local feed"),
            ("ioc_scan", "IOC layer - match evidence hashes"),
        ] {
            assert!(ALLOWED_KINDS.contains(&kind), "missing job kind {kind}");
            assert_eq!(title_for_kind(kind), title);
        }
        assert_eq!(ALLOWED_KINDS.len(), 9);
        assert!(!ALLOWED_KINDS.contains(&"trace_delete"));
        assert!(!ALLOWED_KINDS.contains(&"train_trace"));
    }

    #[test]
    fn engine_job_request_builds_the_shared_sidecar_envelope() {
        let request = engine_job_request(
            "job-123",
            IOC_QUERY_KIND,
            json!({"target": "indicators", "limit": 5}),
            Path::new("C:/work"),
            Path::new("C:/work/data/cases.db"),
            vec!["C:/res/models".to_string()],
            "abc123",
        );
        assert_eq!(request["job_id"], "job-123");
        assert_eq!(request["kind"], "ioc_query");
        assert_eq!(request["payload"], json!({"target": "indicators", "limit": 5}));
        assert_eq!(request["workspace"], "C:/work");
        assert_eq!(request["project_root"], "C:/work");
        assert_eq!(request["db_path"], "C:/work/data/cases.db");
        assert_eq!(request["model_roots"], json!(["C:/res/models"]));
        assert_eq!(request["code_commit"], "abc123");

        let without_commit = engine_job_request(
            "oneshot-1",
            IOC_STATUS_KIND,
            json!({}),
            Path::new("C:/work"),
            Path::new("C:/work/data/cases.db"),
            Vec::new(),
            "",
        );
        assert!(without_commit["code_commit"].is_null());
        assert_eq!(without_commit["model_roots"], json!([]));
        assert_eq!(without_commit["job_id"], "oneshot-1");
    }

    #[test]
    fn oneshot_parser_returns_result_and_surfaces_engine_errors() {
        let stdout = "{\"type\":\"phase\",\"phase\":\"query\"}\n\
                      {\"type\":\"result\",\"data\":{\"ok\":true}}\n\
                      {\"type\":\"done\",\"ok\":true}\n";
        assert_eq!(
            parse_oneshot_engine_output(stdout, "", true, "IOC query").unwrap(),
            json!({"ok": true})
        );

        let failed = "{\"type\":\"error\",\"message\":\"Unknown indicator filter key(s): bogus\"}\n\
                      {\"type\":\"done\",\"ok\":false}\n";
        let error = parse_oneshot_engine_output(failed, "", false, "IOC query").unwrap_err();
        assert!(error.contains("IOC query failed"));
        assert!(error.contains("Unknown indicator filter key(s): bogus"));

        let no_result = parse_oneshot_engine_output(
            "not json\n",
            "stderr line one\nstderr line two\n",
            false,
            "IOC store status",
        )
        .unwrap_err();
        assert!(no_result.contains("IOC store status returned no result"));
        assert!(no_result.contains("stderr line one"));
        assert!(no_result.contains("stderr line two"));

        let dirty_exit = "{\"type\":\"result\",\"data\":{\"ok\":true}}\n";
        let error = parse_oneshot_engine_output(dirty_exit, "", false, "IOC query").unwrap_err();
        assert!(error.contains("did not complete cleanly"));
        let not_done = "{\"type\":\"result\",\"data\":{\"ok\":true}}\n{\"type\":\"done\",\"ok\":false}\n";
        let error = parse_oneshot_engine_output(not_done, "", true, "IOC query").unwrap_err();
        assert!(error.contains("did not complete cleanly"));
    }

    #[test]
    fn ioc_oneshot_kinds_are_not_background_job_kinds() {
        assert_eq!(IOC_STATUS_KIND, "ioc_status");
        assert_eq!(IOC_QUERY_KIND, "ioc_query");
        assert!(!ALLOWED_KINDS.contains(&IOC_STATUS_KIND));
        assert!(!ALLOWED_KINDS.contains(&IOC_QUERY_KIND));
    }
}
