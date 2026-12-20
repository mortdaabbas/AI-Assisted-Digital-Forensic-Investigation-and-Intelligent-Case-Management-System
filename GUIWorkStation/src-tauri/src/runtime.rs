//! Startup runtime privilege status and window lifecycle commands.
use serde_json::{json, Value};
use tauri::{AppHandle, State};

use crate::elevation;
use crate::state::AppState;

/// Lightweight status used by the React startup gate before Welcome loads.
#[tauri::command]
pub fn get_runtime_status(state: State<'_, AppState>) -> Value {
    json!({
        "elevated": state.elevated,
        "admin_required": cfg!(windows),
        "platform": format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
    })
}

/// Open a UAC elevation prompt for a new instance and exit this non-elevated one.
#[tauri::command]
pub fn restart_as_administrator(app: AppHandle) -> Result<(), String> {
    elevation::relaunch_elevated()?;
    app.exit(0);
    Ok(())
}

/// Close the workstation window (used by the Access Denied screen).
#[tauri::command]
pub fn quit_app(app: AppHandle) {
    app.exit(0);
}
