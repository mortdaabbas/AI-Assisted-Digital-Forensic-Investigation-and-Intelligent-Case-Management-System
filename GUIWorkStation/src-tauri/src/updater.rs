//! Signed application updates through the Tauri v2 updater plugin.
//!
//! Code/EXE updates come from separate stable and beta GitHub Releases
//! manifests selected per check, and are verified against the Tauri updater
//! signing public key before an installer is ever launched. Update checks
//! never upload evidence, and the installer runs only after an explicit
//! analyst action in Settings.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, Updater, UpdaterExt};

use crate::db;
use crate::state::{AppState, SyncStatus};

const STABLE_ENDPOINT: &str = "https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/latest/download/latest.json";
const BETA_ENDPOINT: &str = "https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/download/beta/latest.json";
const UPDATE_PROGRESS_EVENT: &str = "update:progress";

/// Structured progress payload emitted while an analyst-confirmed update is
/// fetched, verified and handed to the installer. The frontend uses the same
/// fields for the progress bar, speed/ETA readout and release details window.
#[derive(Clone, Debug, Serialize)]
struct UpdateProgress {
    stage: String,
    channel: String,
    endpoint: String,
    current_version: String,
    version: Option<String>,
    target: Option<String>,
    download_url: Option<String>,
    file_name: Option<String>,
    published_at: Option<String>,
    release_notes: Option<String>,
    bytes_downloaded: u64,
    content_length: Option<u64>,
    percent: Option<f64>,
    speed_bytes_per_sec: f64,
    eta_seconds: Option<f64>,
    elapsed_seconds: f64,
    message: String,
    error: Option<String>,
}

#[derive(Clone, Debug)]
struct ReleaseMetadata {
    channel: UpdateChannel,
    current_version: String,
    version: String,
    target: String,
    download_url: String,
    file_name: Option<String>,
    published_at: Option<String>,
    release_notes: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct ProgressMetrics {
    bytes_downloaded: u64,
    content_length: Option<u64>,
    speed_bytes_per_sec: f64,
    eta_seconds: Option<f64>,
    elapsed_seconds: f64,
}

fn percent_of(downloaded: u64, content_length: Option<u64>) -> Option<f64> {
    content_length
        .filter(|total| *total > 0)
        .map(|total| ((downloaded as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
}

fn eta_seconds(downloaded: u64, content_length: Option<u64>, speed: f64) -> Option<f64> {
    let total = content_length?;
    if total <= downloaded || speed <= 0.0 || !speed.is_finite() {
        return None;
    }
    Some((total - downloaded) as f64 / speed)
}

fn file_name_from_path(path: &str) -> Option<String> {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .map(str::to_string)
}

fn checking_progress(channel: UpdateChannel, current_version: &str) -> UpdateProgress {
    UpdateProgress {
        stage: "checking".to_string(),
        channel: channel.as_str().to_string(),
        endpoint: channel.endpoint().to_string(),
        current_version: current_version.to_string(),
        version: None,
        target: None,
        download_url: None,
        file_name: None,
        published_at: None,
        release_notes: None,
        bytes_downloaded: 0,
        content_length: None,
        percent: None,
        speed_bytes_per_sec: 0.0,
        eta_seconds: None,
        elapsed_seconds: 0.0,
        message: format!(
            "Fetching the signed {} release manifest from GitHub...",
            channel.as_str()
        ),
        error: None,
    }
}

fn failed_progress(
    channel: UpdateChannel,
    current_version: &str,
    message: &str,
    error: &str,
) -> UpdateProgress {
    let mut progress = checking_progress(channel, current_version);
    progress.stage = "failed".to_string();
    progress.message = message.to_string();
    progress.error = Some(error.to_string());
    progress
}

fn release_metadata(update: &Update, channel: UpdateChannel) -> ReleaseMetadata {
    ReleaseMetadata {
        channel,
        current_version: update.current_version.clone(),
        version: update.version.clone(),
        target: update.target.clone(),
        download_url: update.download_url.to_string(),
        file_name: file_name_from_path(update.download_url.path()),
        published_at: update.date.as_ref().map(|date| date.to_string()),
        release_notes: update
            .body
            .clone()
            .unwrap_or_default()
            .chars()
            .take(4000)
            .collect(),
    }
}

fn progress_payload(
    release: &ReleaseMetadata,
    stage: &str,
    metrics: ProgressMetrics,
    message: String,
    error: Option<String>,
) -> UpdateProgress {
    UpdateProgress {
        stage: stage.to_string(),
        channel: release.channel.as_str().to_string(),
        endpoint: release.channel.endpoint().to_string(),
        current_version: release.current_version.clone(),
        version: Some(release.version.clone()),
        target: Some(release.target.clone()),
        download_url: Some(release.download_url.clone()),
        file_name: release.file_name.clone(),
        published_at: release.published_at.clone(),
        release_notes: Some(release.release_notes.clone()),
        bytes_downloaded: metrics.bytes_downloaded,
        content_length: metrics.content_length,
        percent: percent_of(metrics.bytes_downloaded, metrics.content_length),
        speed_bytes_per_sec: metrics.speed_bytes_per_sec,
        eta_seconds: metrics.eta_seconds,
        elapsed_seconds: metrics.elapsed_seconds,
        message,
        error,
    }
}

fn emit_update_progress(app: &AppHandle, progress: &UpdateProgress) {
    let _ = app.emit(UPDATE_PROGRESS_EVENT, progress);
}

/// Release channel selected for an update check or installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Beta,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }

    /// Prerelease builds follow the beta channel unless the analyst picks
    /// otherwise; plain semantic versions follow stable.
    pub fn from_version(version: &str) -> Self {
        let core = version.split('+').next().unwrap_or(version);
        if core.contains('-') {
            Self::Beta
        } else {
            Self::Stable
        }
    }

    pub fn resolve(requested: &str, current_version: &str) -> Result<Self, String> {
        match requested.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::from_version(current_version)),
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            other => Err(format!(
                "Unsupported update channel '{other}'. Choose auto, stable or beta."
            )),
        }
    }

    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Stable => STABLE_ENDPOINT,
            Self::Beta => BETA_ENDPOINT,
        }
    }
}

fn build_updater(app: &AppHandle, channel: UpdateChannel) -> Result<Updater, String> {
    let endpoint = channel
        .endpoint()
        .parse()
        .map_err(|error| format!("invalid {} updater endpoint: {error}", channel.as_str()))?;
    app.updater_builder()
        .endpoints(vec![endpoint])
        .map_err(|error| error.to_string())?
        .build()
        .map_err(|error| error.to_string())
}

/// Record an update audit entry while briefly taking the sync state lock so
/// the hash-chained log is not appended concurrently with a sync or staging
/// run. Best-effort by design: an audit failure must not hide the updater's
/// own error message from the analyst.
fn audit_update(app: &AppHandle, kind: &str, subject: &str, detail: &Value) {
    let state = app.state::<AppState>();
    let Ok(_guard) = state.sync_lock.lock() else {
        return;
    };
    let Ok(conn) = db::open_db(&state.db_path) else {
        return;
    };
    if db::ensure_ws_schema(&conn).is_ok() {
        let _ = db::audit_append(&conn, kind, Some(subject), detail);
    }
}

/// Merge the update result into the in-memory sync status while preserving
/// the sync fields (state, last sync time, data version, source commit and
/// changed-row count). The lock is held only for this short state/audit step.
fn apply_update_status(
    app: &AppHandle,
    update_available: bool,
    latest_version: Option<String>,
    release_notes: Option<String>,
    message: String,
    audit_kind: &str,
    audit_subject: &str,
    audit_detail: &Value,
) -> Result<SyncStatus, String> {
    let state = app.state::<AppState>();
    let guard = state
        .sync_lock
        .lock()
        .map_err(|_| "The sync state lock was poisoned; restart the application.".to_string())?;
    let mut status = state.sync_status();
    status.update_available = Some(update_available);
    status.latest_app_version = latest_version;
    status.release_notes = release_notes;
    status.message = message;
    state.set_sync_status(status.clone());
    if let Ok(conn) = db::open_db(&state.db_path) {
        if db::ensure_ws_schema(&conn).is_ok() {
            let _ = db::audit_append(&conn, audit_kind, Some(audit_subject), audit_detail);
        }
    }
    drop(guard);
    let _ = app.emit("sync:status", &status);
    Ok(status)
}

#[tauri::command]
pub async fn check_for_updates(app: AppHandle, channel: String) -> Result<SyncStatus, String> {
    {
        let state = app.state::<AppState>();
        state.require_elevated()?;
    }
    let channel = match UpdateChannel::resolve(&channel, env!("CARGO_PKG_VERSION")) {
        Ok(channel) => channel,
        Err(message) => {
            audit_update(
                &app,
                "update_check_failed",
                env!("CARGO_PKG_VERSION"),
                &json!({
                    "update_available": Value::Null,
                    "requested_channel": channel,
                    "error": message,
                }),
            );
            return Err(message);
        }
    };
    let updater = match build_updater(&app, channel) {
        Ok(updater) => updater,
        Err(error) => {
            let message = format!(
                "The signed {} updater is not configured: {error}. Configure the Tauri updater \
                 public key and GitHub Releases endpoint before checking for updates.",
                channel.as_str()
            );
            audit_update(
                &app,
                "update_check_failed",
                env!("CARGO_PKG_VERSION"),
                &json!({
                    "update_available": Value::Null,
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "error": message,
                }),
            );
            return Err(message);
        }
    };

    // Network I/O happens without holding the sync lock so local sync and
    // workstation writes are never blocked on GitHub latency.
    match updater.check().await {
        Ok(Some(update)) => {
            let current_version = update.current_version.clone();
            let version = update.version.clone();
            let target = update.target.clone();
            let download_url = update.download_url.to_string();
            let notes: String = update
                .body
                .clone()
                .unwrap_or_default()
                .chars()
                .take(4000)
                .collect();
            let published_at = update.date.map(|date| date.to_string());
            let message = format!(
                "Signed {} update {version} is available (current v{current_version}). \
                 Review the release notes and install only after explicit confirmation.",
                channel.as_str()
            );
            let detail = json!({
                "update_available": true,
                "channel": channel.as_str(),
                "endpoint": channel.endpoint(),
                "current_version": &current_version,
                "latest_version": &version,
                "target": &target,
                "download_url": &download_url,
                "published_at": published_at,
                "notes": notes,
                "note": "Signed application update announced by GitHub Releases. Nothing was downloaded, installed or uploaded by this check.",
            });
            apply_update_status(
                &app,
                true,
                Some(version.clone()),
                Some(notes.clone()),
                message,
                "update_available",
                &version,
                &detail,
            )
        }
        Ok(None) => {
            let current_version = env!("CARGO_PKG_VERSION").to_string();
            let message = format!(
                "You are running the latest signed {} release (v{current_version}). No update is available.",
                channel.as_str()
            );
            let detail = json!({
                "update_available": false,
                "channel": channel.as_str(),
                "endpoint": channel.endpoint(),
                "current_version": &current_version,
                "latest_version": Value::Null,
                "note": "No newer signed release was announced by the configured channel endpoint.",
            });
            apply_update_status(
                &app,
                false,
                None,
                None,
                message,
                "update_checked",
                &current_version,
                &detail,
            )
        }
        Err(error) => {
            let current_version = env!("CARGO_PKG_VERSION");
            let message = format!(
                "Could not check the signed {} update channel: {error}. Check the network \
                 connection and the configured release endpoint, then try again.",
                channel.as_str()
            );
            audit_update(
                &app,
                "update_check_failed",
                current_version,
                &json!({
                    "update_available": Value::Null,
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "current_version": current_version,
                    "error": message,
                }),
            );
            Err(message)
        }
    }
}

#[tauri::command]
pub async fn install_update(app: AppHandle, channel: String) -> Result<(), String> {
    {
        let state = app.state::<AppState>();
        state.require_elevated()?;
    }
    let current_version = env!("CARGO_PKG_VERSION");
    let channel = UpdateChannel::resolve(&channel, current_version).map_err(|message| {
        audit_update(
            &app,
            "update_install_failed",
            current_version,
            &json!({
                "requested_channel": channel,
                "error": message,
            }),
        );
        message
    })?;

    emit_update_progress(&app, &checking_progress(channel, current_version));

    let updater = build_updater(&app, channel).map_err(|error| {
        let message = format!(
            "The signed {} updater is not configured: {error}. Configure the Tauri updater public \
             key and GitHub Releases endpoint before installing updates.",
            channel.as_str()
        );
        emit_update_progress(
            &app,
            &failed_progress(channel, current_version, &message, &message),
        );
        audit_update(
            &app,
            "update_install_failed",
            current_version,
            &json!({
                "channel": channel.as_str(),
                "endpoint": channel.endpoint(),
                "error": message,
            }),
        );
        message
    })?;

    // Re-check the signed release manifest for the selected channel before
    // downloading anything. The download URL and signature always come from
    // that signed manifest.
    let update = match updater.check().await {
        Ok(Some(update)) => update,
        Ok(None) => {
            let message = "No signed update is available to install. Check for updates again before installing."
                .to_string();
            emit_update_progress(
                &app,
                &failed_progress(channel, current_version, &message, &message),
            );
            audit_update(
                &app,
                "update_install_failed",
                current_version,
                &json!({
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "error": &message,
                }),
            );
            return Err(message);
        }
        Err(error) => {
            let message = format!(
                "Could not verify the signed {} update before installation: {error}. No update was installed.",
                channel.as_str()
            );
            emit_update_progress(
                &app,
                &failed_progress(channel, current_version, &message, &message),
            );
            audit_update(
                &app,
                "update_install_failed",
                current_version,
                &json!({
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "error": &message,
                }),
            );
            return Err(message);
        }
    };

    let release = release_metadata(&update, channel);
    let current_version = release.current_version.clone();
    let version = release.version.clone();
    let target = release.target.clone();
    let download_url = release.download_url.clone();

    audit_update(
        &app,
        "update_install_started",
        &version,
        &json!({
            "channel": channel.as_str(),
            "endpoint": channel.endpoint(),
            "current_version": &current_version,
            "version": &version,
            "target": &target,
            "download_url": &download_url,
            "note": "Explicit analyst confirmation received. Signed update download and signature verification started; no evidence was uploaded.",
        }),
    );

    emit_update_progress(
        &app,
        &progress_payload(
            &release,
            "downloading",
            ProgressMetrics::default(),
            format!("Downloading signed update v{version} from GitHub..."),
            None,
        ),
    );

    let downloaded_total = Arc::new(AtomicU64::new(0));
    let content_total = Arc::new(AtomicU64::new(0));
    let started_at = Instant::now();
    let finish_started_at = started_at;

    let chunk_app = app.clone();
    let chunk_release = release.clone();
    let chunk_downloaded = downloaded_total.clone();
    let chunk_content = content_total.clone();
    let mut last_emit_at = started_at;
    let mut last_emit_bytes = 0u64;
    let mut smoothed_speed = 0.0f64;
    let mut emitted_any = false;

    let finish_app = app.clone();
    let finish_release = release.clone();
    let finish_downloaded = downloaded_total.clone();
    let finish_content = content_total.clone();

    let download_result = update
        .download(
            move |chunk_length: usize, content_length: Option<u64>| {
                let downloaded = chunk_downloaded
                    .fetch_add(chunk_length as u64, Ordering::SeqCst)
                    + chunk_length as u64;
                if let Some(total) = content_length {
                    if total > 0 {
                        chunk_content.store(total, Ordering::SeqCst);
                    }
                }

                let now = Instant::now();
                let elapsed = now.duration_since(started_at).as_secs_f64();
                let total = chunk_content.load(Ordering::SeqCst);
                let content_length = (total > 0).then_some(total);
                let is_complete = content_length.is_some_and(|total| downloaded >= total);
                let should_emit = !emitted_any
                    || now.duration_since(last_emit_at) >= Duration::from_millis(120)
                    || is_complete;
                if !should_emit {
                    return;
                }

                let interval = now.duration_since(last_emit_at).as_secs_f64();
                let delta_bytes = downloaded.saturating_sub(last_emit_bytes) as f64;
                let instant_speed = if interval > 0.0 {
                    delta_bytes / interval
                } else {
                    0.0
                };
                let average_speed = if elapsed >= 0.05 {
                    downloaded as f64 / elapsed
                } else {
                    0.0
                };
                if smoothed_speed <= 0.0 {
                    smoothed_speed = instant_speed.max(average_speed);
                } else if instant_speed > 0.0 {
                    smoothed_speed = smoothed_speed * 0.65 + instant_speed * 0.35;
                }
                let speed = if elapsed < 0.05 {
                    0.0
                } else if interval < 0.02 {
                    average_speed
                } else {
                    smoothed_speed
                };
                let eta = eta_seconds(downloaded, content_length, speed);
                emit_update_progress(
                    &chunk_app,
                    &progress_payload(
                        &chunk_release,
                        "downloading",
                        ProgressMetrics {
                            bytes_downloaded: downloaded,
                            content_length,
                            speed_bytes_per_sec: speed,
                            eta_seconds: eta,
                            elapsed_seconds: elapsed,
                        },
                        format!("Downloading signed update v{}...", chunk_release.version),
                        None,
                    ),
                );
                emitted_any = true;
                last_emit_at = now;
                last_emit_bytes = downloaded;
            },
            move || {
                let downloaded = finish_downloaded.load(Ordering::SeqCst);
                let total = finish_content.load(Ordering::SeqCst);
                let content_length = (total > 0).then_some(total).or(Some(downloaded));
                let elapsed = finish_started_at.elapsed().as_secs_f64();
                let speed = if elapsed >= 0.05 {
                    downloaded as f64 / elapsed
                } else {
                    0.0
                };
                emit_update_progress(
                    &finish_app,
                    &progress_payload(
                        &finish_release,
                        "verifying",
                        ProgressMetrics {
                            bytes_downloaded: downloaded,
                            content_length,
                            speed_bytes_per_sec: speed,
                            eta_seconds: None,
                            elapsed_seconds: elapsed,
                        },
                        "Download complete. Verifying the update signature with the embedded updater public key..."
                            .to_string(),
                        None,
                    ),
                );
            },
        )
        .await;

    let bytes = match download_result {
        Ok(bytes) => bytes,
        Err(error) => {
            let downloaded = downloaded_total.load(Ordering::SeqCst);
            let total = content_total.load(Ordering::SeqCst);
            let content_length = (total > 0).then_some(total);
            let elapsed = started_at.elapsed().as_secs_f64();
            let speed = if elapsed >= 0.05 {
                downloaded as f64 / elapsed
            } else {
                0.0
            };
            let message = format!(
                "Could not download or install the signed {} update: {error}. No update was installed.",
                channel.as_str()
            );
            emit_update_progress(
                &app,
                &progress_payload(
                    &release,
                    "failed",
                    ProgressMetrics {
                        bytes_downloaded: downloaded,
                        content_length,
                        speed_bytes_per_sec: speed,
                        eta_seconds: None,
                        elapsed_seconds: elapsed,
                    },
                    message.clone(),
                    Some(message.clone()),
                ),
            );
            audit_update(
                &app,
                "update_install_failed",
                &version,
                &json!({
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "current_version": &current_version,
                    "version": &version,
                    "target": &target,
                    "download_url": &download_url,
                    "bytes_downloaded": downloaded,
                    "content_length": content_length,
                    "error": message,
                }),
            );
            return Err(message);
        }
    };

    let downloaded = bytes.len() as u64;
    let total = content_total.load(Ordering::SeqCst);
    let content_length = (total > 0).then_some(total).or(Some(downloaded));
    let elapsed = started_at.elapsed().as_secs_f64();
    let speed = if elapsed >= 0.05 {
        downloaded as f64 / elapsed
    } else {
        0.0
    };

    emit_update_progress(
        &app,
        &progress_payload(
            &release,
            "installing",
            ProgressMetrics {
                bytes_downloaded: downloaded,
                content_length,
                speed_bytes_per_sec: speed,
                eta_seconds: None,
                elapsed_seconds: elapsed,
            },
            format!(
                "Signature verified. Launching the signed installer for v{version}; the workstation will restart..."
            ),
            None,
        ),
    );

    audit_update(
        &app,
        "update_verified",
        &version,
        &json!({
            "channel": channel.as_str(),
            "endpoint": channel.endpoint(),
            "current_version": &current_version,
            "version": &version,
            "target": &target,
            "download_url": &download_url,
            "bytes_downloaded": downloaded,
            "content_length": content_length,
            "verified_signature": true,
            "note": "Downloaded signed update verified with the configured updater public key; handing off to the installer.",
        }),
    );

    // Give the webview a brief moment to paint the final installing state
    // before the Windows installer handoff exits this process.
    std::thread::sleep(Duration::from_millis(220));

    match update.install(bytes) {
        Ok(()) => {
            let elapsed = started_at.elapsed().as_secs_f64();
            emit_update_progress(
                &app,
                &progress_payload(
                    &release,
                    "completed",
                    ProgressMetrics {
                        bytes_downloaded: downloaded,
                        content_length,
                        speed_bytes_per_sec: speed,
                        eta_seconds: None,
                        elapsed_seconds: elapsed,
                    },
                    "Signed update installed. The workstation will restart if it has not already relaunched."
                        .to_string(),
                    None,
                ),
            );
            audit_update(
                &app,
                "update_installed",
                &version,
                &json!({
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "current_version": &current_version,
                    "version": &version,
                    "target": &target,
                    "download_url": &download_url,
                    "verified_signature": true,
                    "note": "Signed update verified with the configured updater public key and handed to the installer. The application exits for the installer to relaunch it.",
                }),
            );
            Ok(())
        }
        Err(error) => {
            let message = format!(
                "Could not download or install the signed {} update: {error}. No update was installed.",
                channel.as_str()
            );
            let elapsed = started_at.elapsed().as_secs_f64();
            emit_update_progress(
                &app,
                &progress_payload(
                    &release,
                    "failed",
                    ProgressMetrics {
                        bytes_downloaded: downloaded,
                        content_length,
                        speed_bytes_per_sec: speed,
                        eta_seconds: None,
                        elapsed_seconds: elapsed,
                    },
                    message.clone(),
                    Some(message.clone()),
                ),
            );
            audit_update(
                &app,
                "update_install_failed",
                &version,
                &json!({
                    "channel": channel.as_str(),
                    "endpoint": channel.endpoint(),
                    "current_version": &current_version,
                    "version": &version,
                    "target": &target,
                    "download_url": &download_url,
                    "error": message,
                }),
            );
            Err(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_defaults_follow_prerelease_version() {
        assert_eq!(UpdateChannel::from_version("1.0.0-beta.1"), UpdateChannel::Beta);
        assert_eq!(UpdateChannel::from_version("1.2.3-rc.1+build.5"), UpdateChannel::Beta);
        assert_eq!(UpdateChannel::from_version("1.0.0"), UpdateChannel::Stable);
        assert_eq!(UpdateChannel::from_version("1.0.0+20260101"), UpdateChannel::Stable);
    }

    #[test]
    fn resolve_accepts_auto_and_explicit_channels() {
        assert_eq!(UpdateChannel::resolve("", "1.0.0-beta.1").unwrap(), UpdateChannel::Beta);
        assert_eq!(UpdateChannel::resolve("auto", "1.0.0").unwrap(), UpdateChannel::Stable);
        assert_eq!(
            UpdateChannel::resolve(" Stable ", "1.0.0-beta.1").unwrap(),
            UpdateChannel::Stable
        );
        assert_eq!(UpdateChannel::resolve("beta", "1.0.0").unwrap(), UpdateChannel::Beta);
        assert!(UpdateChannel::resolve("nightly", "1.0.0").is_err());
    }

    #[test]
    fn channel_endpoints_are_distinct_signed_manifests() {
        assert!(UpdateChannel::Stable
            .endpoint()
            .ends_with("/releases/latest/download/latest.json"));
        assert!(UpdateChannel::Beta
            .endpoint()
            .ends_with("/releases/download/beta/latest.json"));
        assert_ne!(UpdateChannel::Stable.endpoint(), UpdateChannel::Beta.endpoint());
        assert!(UpdateChannel::Stable.endpoint().starts_with("https://github.com/"));
        assert!(UpdateChannel::Beta.endpoint().starts_with("https://github.com/"));
    }

    #[test]
    fn progress_helpers_compute_percent_eta_and_file_name() {
        assert_eq!(percent_of(50, Some(200)), Some(25.0));
        assert_eq!(percent_of(250, Some(200)), Some(100.0));
        assert_eq!(percent_of(50, None), None);
        assert_eq!(percent_of(50, Some(0)), None);
        assert_eq!(eta_seconds(50, Some(150), 10.0), Some(10.0));
        assert_eq!(eta_seconds(150, Some(150), 10.0), None);
        assert_eq!(eta_seconds(50, None, 10.0), None);
        assert_eq!(eta_seconds(50, Some(150), 0.0), None);
        assert_eq!(
            file_name_from_path("/org/repo/releases/download/v1.2.3/App_1.2.3_x64-setup.exe"),
            Some("App_1.2.3_x64-setup.exe".to_string())
        );
        assert_eq!(file_name_from_path("/org/repo/"), Some("repo".to_string()));
        assert_eq!(file_name_from_path(""), None);
    }

    #[test]
    fn progress_payload_serializes_download_details() {
        let release = ReleaseMetadata {
            channel: UpdateChannel::Beta,
            current_version: "1.1.0-beta.1".to_string(),
            version: "1.1.0-beta.2".to_string(),
            target: "windows-x86_64".to_string(),
            download_url: "https://github.com/org/repo/releases/download/v1.1.0-beta.2/App_1.1.0-beta.2_x64-setup.exe".to_string(),
            file_name: Some("App_1.1.0-beta.2_x64-setup.exe".to_string()),
            published_at: Some("2026-12-25T12:00:00Z".to_string()),
            release_notes: "- Faster updater progress window\n- Fixed example".to_string(),
        };
        let payload = progress_payload(
            &release,
            "downloading",
            ProgressMetrics {
                bytes_downloaded: 25,
                content_length: Some(100),
                speed_bytes_per_sec: 12.5,
                eta_seconds: Some(6.0),
                elapsed_seconds: 2.0,
            },
            "Downloading signed update v1.1.0-beta.2...".to_string(),
            None,
        );
        assert_eq!(payload.stage, "downloading");
        assert_eq!(payload.channel, "beta");
        assert_eq!(payload.percent, Some(25.0));
        assert_eq!(payload.file_name.as_deref(), Some("App_1.1.0-beta.2_x64-setup.exe"));
        assert_eq!(payload.eta_seconds, Some(6.0));
        assert!(payload.error.is_none());

        let value = serde_json::to_value(&payload).expect("progress payload serializes");
        assert_eq!(value["stage"], "downloading");
        assert_eq!(value["bytes_downloaded"], 25);
        assert_eq!(value["content_length"], 100);
        assert_eq!(value["percent"], 25.0);
        assert_eq!(value["speed_bytes_per_sec"], 12.5);
        assert_eq!(value["release_notes"], "- Faster updater progress window\n- Fixed example");
        assert_eq!(value["version"], "1.1.0-beta.2");
        assert_eq!(value["target"], "windows-x86_64");

        let failed = failed_progress(
            UpdateChannel::Stable,
            "1.1.0",
            "Update failed.",
            "signature mismatch",
        );
        assert_eq!(failed.stage, "failed");
        assert_eq!(failed.error.as_deref(), Some("signature mismatch"));
        assert_eq!(failed.channel, "stable");
    }
}
