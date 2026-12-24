//! Signed application updates through the Tauri v2 updater plugin.
//!
//! Code/EXE updates come from separate stable and beta GitHub Releases
//! manifests selected per check, and are verified against the Tauri updater
//! signing public key before an installer is ever launched. Update checks
//! never upload evidence, and the installer runs only after an explicit
//! analyst action in Settings.
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Updater, UpdaterExt};

use crate::db;
use crate::state::{AppState, SyncStatus};

const STABLE_ENDPOINT: &str = "https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/latest/download/latest.json";
const BETA_ENDPOINT: &str = "https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/download/beta/latest.json";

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
    let channel = UpdateChannel::resolve(&channel, env!("CARGO_PKG_VERSION")).map_err(|message| {
        audit_update(
            &app,
            "update_install_failed",
            env!("CARGO_PKG_VERSION"),
            &json!({
                "requested_channel": channel,
                "error": message,
            }),
        );
        message
    })?;
    let updater = build_updater(&app, channel).map_err(|error| {
        let message = format!(
            "The signed {} updater is not configured: {error}. Configure the Tauri updater public \
             key and GitHub Releases endpoint before installing updates.",
            channel.as_str()
        );
        audit_update(
            &app,
            "update_install_failed",
            env!("CARGO_PKG_VERSION"),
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
    let update = updater
        .check()
        .await
        .map_err(|error| {
            format!(
                "Could not verify the signed {} update before installation: {error}. No update was installed.",
                channel.as_str()
            )
        })?
        .ok_or_else(|| {
            "No signed update is available to install. Check for updates again before installing."
                .to_string()
        })?;

    let current_version = update.current_version.clone();
    let version = update.version.clone();
    let target = update.target.clone();
    let download_url = update.download_url.to_string();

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

    let install_result = update
        .download_and_install(
            |chunk_length: usize, content_length: Option<u64>| {
                let _ = (chunk_length, content_length);
            },
            || {},
        )
        .await;

    match install_result {
        Ok(()) => {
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
                    "note": "Signed update verified with the configured updater public key and handed to the Windows installer. The application exits for the installer to relaunch it.",
                }),
            );
            Ok(())
        }
        Err(error) => {
            let message = format!(
                "Could not download or install the signed {} update: {error}. No update was installed.",
                channel.as_str()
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
}
