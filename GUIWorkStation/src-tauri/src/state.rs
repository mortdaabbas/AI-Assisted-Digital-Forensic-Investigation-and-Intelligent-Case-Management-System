//! Shared application state: workspace paths, sync status and running jobs.
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::db;
use crate::util::{detect_workspace, now_iso, sha256_file};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncStatus {
    pub state: String,
    pub last_synced_at: Option<String>,
    pub data_version: Option<String>,
    pub source_commit: Option<String>,
    pub message: String,
    pub changed: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_app_version: Option<String>,
}

pub struct RunningJob {
    pub child: Arc<Mutex<Child>>,
    pub cancelled: Arc<AtomicBool>,
}

pub struct Inner {
    pub workspace_root: PathBuf,
    pub sync: SyncStatus,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub resource_dir: Option<PathBuf>,
    pub db_path: PathBuf,
    pub seed_path: Option<PathBuf>,
    pub seed_sha256: String,
    pub inner: Arc<Mutex<Inner>>,
    pub jobs: Arc<Mutex<HashMap<String, RunningJob>>>,
    pub stage_lock: Mutex<()>,
    /// Serializes the sync state transition and job-start reservation so a sync
    /// can never race a Python engine job or a second sync.
    pub sync_lock: Mutex<()>,
}

fn find_seed(app: &tauri::AppHandle, resource_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(res) = resource_dir {
        candidates.push(res.join("resources").join("seed.db"));
        candidates.push(res.join("seed.db"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("resources").join("seed.db"));
            candidates.push(dir.join("seed.db"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("resources").join("seed.db"));
            }
        }
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources").join("seed.db"));
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("src-tauri").join("resources").join("seed.db"));
    let _ = app;
    candidates.into_iter().find(|path| path.is_file())
}

fn resource_dir_of(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path().resource_dir().ok()
}

fn app_data_dir_of(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map_err(|e| format!("Could not resolve the application data directory: {e}"))
}

impl AppState {
    pub fn from_app(app: &tauri::AppHandle) -> Result<Self, String> {
        let data_dir = app_data_dir_of(app)?;
        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Could not create application data directory {}: {e}", data_dir.display()))?;
        fs::create_dir_all(data_dir.join("logs").join("jobs"))
            .map_err(|e| format!("Could not create log directory: {e}"))?;
        let db_path = data_dir.join("workstation.db");
        let resource_dir = resource_dir_of(app);
        let seed_path = find_seed(app, resource_dir.as_deref());
        let existed = db_path.is_file();
        let seed_sha256 = match &seed_path {
            Some(path) => sha256_file(path).unwrap_or_default(),
            None => String::new(),
        };

        if !existed {
            if let Some(seed) = &seed_path {
                fs::copy(seed, &db_path).map_err(|e| {
                    format!(
                        "Could not seed the integrated database from {}: {e}",
                        seed.display()
                    )
                })?;
            }
        }

        let mut conn = db::open_db(&db_path)?;
        db::ensure_ws_schema(&conn)?;
        if !existed && seed_path.is_some() {
            // Clean the seed on first launch as a safety net; it is already clean.
            let _ = db::purge_removed_engines(&mut conn);
            let _ = db::set_meta(&conn, "seed_sha256", &seed_sha256);
            let _ = db::set_meta(&conn, "created_at", &now_iso());
        }

        let stored_workspace = db::get_meta(&conn, "workspace_root")
            .map(PathBuf::from)
            .filter(|path| path.is_dir());
        let workspace_root = stored_workspace.unwrap_or_else(|| {
            let detected = match std::env::var_os("FORENSIC_WORKSPACE") {
                Some(raw) if !raw.is_empty() => {
                    let path = PathBuf::from(raw);
                    if path.is_dir() { Some(path) } else { None }
                }
                _ => None,
            };
            detected
                .or_else(|| detect_workspace(&data_dir))
                .unwrap_or_else(|| data_dir.clone())
        });
        let _ = db::set_meta(&conn, "workspace_root", &workspace_root.to_string_lossy());

        let stored_seed_sha = db::get_meta(&conn, "seed_sha256").unwrap_or_default();
        let final_seed_sha = if seed_sha256.is_empty() { stored_seed_sha } else { seed_sha256 };

        let last_synced_at = db::get_meta(&conn, "last_synced_at")
            .or_else(|| db::get_meta(&conn, "seed_generated_at"));
        let data_version = db::get_meta(&conn, "data_version").or_else(|| {
            db::get_meta(&conn, "source_db_sha256").map(|hash| hash.chars().take(16).collect())
        });
        let source_commit = db::get_meta(&conn, "source_commit");
        let sync_message = db::get_meta(&conn, "sync_message").unwrap_or_else(|| {
            if workspace_root.join("data").join("cases.db").is_file() || workspace_root.join("cases.db").is_file() {
                "Workstation database is ready. Run Sync now to import the selected project's database, results and models."
                    .to_string()
            } else {
                "Workstation database initialized from the bundled clean seed. Choose a project folder in Settings to enable local sync."
                    .to_string()
            }
        });
        let sync = SyncStatus {
            state: if data_version.is_some() || !final_seed_sha.is_empty() {
                "synced".to_string()
            } else {
                "offline".to_string()
            },
            last_synced_at,
            data_version,
            source_commit,
            message: sync_message,
            changed: 0,
            update_available: None,
            latest_app_version: None,
        };
        drop(conn);

        Ok(Self {
            data_dir,
            resource_dir,
            db_path,
            seed_path,
            seed_sha256: final_seed_sha,
            inner: Arc::new(Mutex::new(Inner { workspace_root, sync })),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            stage_lock: Mutex::new(()),
            sync_lock: Mutex::new(()),
        })
    }

    pub fn project_root(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|inner| inner.workspace_root.clone())
            .unwrap_or_else(|_| self.data_dir.clone())
    }

    pub fn sync_status(&self) -> SyncStatus {
        self.inner
            .lock()
            .map(|inner| inner.sync.clone())
            .unwrap_or_else(|_| SyncStatus {
                state: "error".to_string(),
                last_synced_at: None,
                data_version: None,
                source_commit: None,
                message: "Workstation state lock was poisoned; restart the application.".to_string(),
                changed: 0,
                update_available: None,
                latest_app_version: None,
            })
    }

    pub fn set_sync_status(&self, status: SyncStatus) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sync = status;
        }
    }

    pub fn set_workspace_root(&self, path: &Path) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.workspace_root = path.to_path_buf();
        }
    }

    pub fn has_running_jobs(&self) -> bool {
        self.jobs
            .lock()
            .map(|map| map.values().any(|job| !job.cancelled.load(std::sync::atomic::Ordering::SeqCst)))
            .unwrap_or(false)
    }
}
