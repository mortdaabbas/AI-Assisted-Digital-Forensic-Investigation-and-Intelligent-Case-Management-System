//! Shared application state: workspace paths, sync status and running jobs.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
}

pub struct RunningJob {
    pub child: Arc<Mutex<Child>>,
    pub cancelled: Arc<AtomicBool>,
}

pub struct Inner {
    pub workspace_root: PathBuf,
    pub sync: SyncStatus,
}

pub const ACCESS_DENIED_MESSAGE: &str =
    "Access Denied: this workstation must run as Administrator. Restart it as Administrator to continue.";

/// Defense-in-depth guard for privileged Tauri commands. The React startup
/// gate shows the Access Denied screen, and the same rule is enforced here so
/// no command can bypass it.
pub fn check_administrator(elevated: bool) -> Result<(), String> {
    if elevated {
        Ok(())
    } else {
        Err(ACCESS_DENIED_MESSAGE.to_string())
    }
}

/// One-shot capability probe cache used to overlap the bundled engine warm-up
/// with webview startup and to deduplicate concurrent probe requests.
#[derive(Default)]
pub struct CapabilityCache {
    state: Mutex<CapabilityCacheState>,
    ready: Condvar,
}

#[derive(Default)]
struct CapabilityCacheState {
    in_flight: HashSet<String>,
    ready: HashMap<String, Value>,
    background: Option<BackgroundProbe>,
}

pub enum CapabilityClaim {
    Ready(Value),
    Run,
}

/// Handle to the startup background probe. When the frontend needs a
/// different capability key (for example a saved Volatility path), the unused
/// warm-up process can be cancelled instead of competing for CPU and disk.
#[derive(Clone)]
pub struct BackgroundProbe {
    key: String,
    cancelled: Arc<AtomicBool>,
    pid: Arc<AtomicU32>,
}

impl BackgroundProbe {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_string(),
            cancelled: Arc::new(AtomicBool::new(false)),
            pid: Arc::new(AtomicU32::new(0)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn set_pid(&self, pid: u32) {
        self.pid.store(pid, Ordering::SeqCst);
    }

    pub fn clear_pid(&self) {
        self.pid.store(0, Ordering::SeqCst);
    }

    fn cancel(&self) -> Option<u32> {
        self.cancelled.store(true, Ordering::SeqCst);
        let pid = self.pid.load(Ordering::SeqCst);
        (pid != 0).then_some(pid)
    }
}

impl CapabilityCache {
    /// Return a prewarmed result, wait for an in-flight probe to finish, or
    /// claim the probe so this caller runs it.
    pub fn claim(&self, key: &str) -> CapabilityClaim {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if let Some(value) = state.ready.remove(key) {
                return CapabilityClaim::Ready(value);
            }
            if state.in_flight.insert(key.to_string()) {
                return CapabilityClaim::Run;
            }
            state = match self.ready.wait(state) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }

    /// Reserve the startup background probe if no probe for this key is ready
    /// or already running. Returns a handle used to observe/cancel it.
    pub fn start_background(&self, key: &str) -> Option<BackgroundProbe> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.ready.contains_key(key) || state.in_flight.contains(key) {
            return None;
        }
        state.in_flight.insert(key.to_string());
        let background = BackgroundProbe::new(key);
        state.background = Some(background.clone());
        Some(background)
    }

    /// Cancel the startup background probe when a caller needs a different
    /// capability key. Returns the process id to terminate when the sidecar
    /// had already been spawned.
    pub fn cancel_background_except(&self, key: &str) -> Option<u32> {
        let state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let background = state.background.as_ref()?;
        if background.key == key || !state.in_flight.contains(&background.key) {
            return None;
        }
        background.cancel()
    }

    /// Publish a completed probe result and wake any waiting callers. Passing
    /// `None` abandons the probe so a later caller can run it again.
    pub fn publish(&self, key: &str, value: Option<Value>) {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state
            .background
            .as_ref()
            .is_some_and(|background| background.key == key)
        {
            state.background = None;
        }
        state.in_flight.remove(key);
        if let Some(value) = value {
            state.ready.insert(key.to_string(), value);
        }
        self.ready.notify_all();
    }
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub resource_dir: Option<PathBuf>,
    pub db_path: PathBuf,
    pub seed_path: Option<PathBuf>,
    pub seed_sha256: String,
    /// Whether this process token is elevated (Administrator) at startup.
    pub elevated: bool,
    pub inner: Arc<Mutex<Inner>>,
    pub jobs: Arc<Mutex<HashMap<String, RunningJob>>>,
    pub stage_lock: Mutex<()>,
    /// Serializes the sync state transition and job-start reservation so a sync
    /// can never race a Python engine job or a second sync.
    pub sync_lock: Mutex<()>,
    /// Deduplicates capability probes and shares the startup warm-up result.
    pub capability_cache: Arc<CapabilityCache>,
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
        let elevated = crate::elevation::is_elevated();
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
            release_notes: None,
        };
        drop(conn);

        Ok(Self {
            data_dir,
            resource_dir,
            db_path,
            seed_path,
            seed_sha256: final_seed_sha,
            elevated,
            inner: Arc::new(Mutex::new(Inner { workspace_root, sync })),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            stage_lock: Mutex::new(()),
            sync_lock: Mutex::new(()),
            capability_cache: Arc::new(CapabilityCache::default()),
        })
    }

    /// Enforce the Administrator requirement for privileged commands.
    pub fn require_elevated(&self) -> Result<(), String> {
        check_administrator(self.elevated)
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
                release_notes: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrator_guard_reports_explicit_access_denied() {
        assert!(check_administrator(true).is_ok());
        let error = check_administrator(false).expect_err("non-elevated must be rejected");
        assert!(error.contains("Access Denied"));
        assert!(error.contains("Administrator"));
    }

    #[test]
    fn capability_cache_shares_one_probe_result() {
        let cache = CapabilityCache::default();
        let background = cache
            .start_background("")
            .expect("background probe should start");
        assert!(cache.start_background("").is_none());
        assert_eq!(cache.cancel_background_except(""), None);
        assert!(!background.is_cancelled());
        cache.publish("", Some(serde_json::json!({"backend_available": true})));
        match cache.claim("") {
            CapabilityClaim::Ready(value) => {
                assert_eq!(value["backend_available"], serde_json::json!(true))
            }
            CapabilityClaim::Run => panic!("prewarmed result was not returned"),
        }
        assert!(matches!(cache.claim(""), CapabilityClaim::Run));
        cache.publish("", Some(serde_json::json!({"backend_available": true})));
    }

    #[test]
    fn capability_cache_cancels_background_probe_for_other_key() {
        let cache = CapabilityCache::default();
        let background = cache
            .start_background("")
            .expect("background probe should start");
        background.set_pid(12345);
        assert_eq!(
            cache.cancel_background_except("C:/Tools/vol.exe"),
            Some(12345)
        );
        assert!(background.is_cancelled());
        // The killed prewarm must not publish a fallback as a usable result.
        cache.publish("", None);
        assert!(matches!(cache.claim(""), CapabilityClaim::Run));
        cache.publish("", Some(serde_json::json!({"backend_available": true})));
    }
}
