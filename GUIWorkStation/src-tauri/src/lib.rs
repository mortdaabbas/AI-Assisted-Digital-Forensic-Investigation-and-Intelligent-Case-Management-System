//! AI-Assisted Digital Forensic Investigation and Intelligent Case Management System — Forensic Workstation runtime library.
//!
//! The Rust host owns workspace access, the integrated SQLite database, local
//! sync, Python sidecar supervision, hash-chained audit logging and signed
//! updates. The React frontend only talks to the typed Tauri commands below.
mod bootstrap;
mod data_pack;
mod db;
mod discord;
mod elevation;
mod jobs;
mod runtime;
mod staging;
mod state;
mod sync;
mod sysmon;
mod trace;
mod tray;
mod updater;
mod util;
mod workstation;

use tauri::Manager;

use crate::state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(tray::TrayState::new())
        .setup(|app| {
            let state = match AppState::from_app(app.handle()) {
                Ok(state) => state,
                Err(error) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        format!("Could not initialize the workstation state: {error}"),
                    )
                    .into());
                }
            };
            if state.elevated {
                jobs::spawn_capability_prewarm(&state);
            }
            app.manage(state);
            discord::init(app.handle());
            tray::init(app.handle());
            Ok(())
        })
        .on_window_event(|window, event| tray::on_window_event(window, event))
        .invoke_handler(tauri::generate_handler![
            runtime::get_runtime_status,
            runtime::restart_as_administrator,
            runtime::quit_app,
            discord::get_discord_status,
            discord::set_discord_enabled,
            discord::set_discord_activity,
            tray::set_close_to_tray,
            workstation::get_bootstrap,
            workstation::get_table_rows,
            jobs::start_job,
            jobs::cancel_job,
            jobs::get_job,
            sync::get_sync_status,
            sync::sync_now,
            sync::set_workspace,
            workstation::save_scan,
            workstation::save_candidate,
            workstation::label_scan,
            workstation::stage_labeled_scans,
            trace::save_trace_analysis,
            trace::delete_trace_analysis,
            updater::check_for_updates,
            updater::install_update,
            jobs::machine_capabilities,
            jobs::ioc_store_status,
            jobs::ioc_query_store,
            sysmon::get_sysmon_status,
            sysmon::install_sysmon,
            workstation::verify_audit_chain,
            workstation::write_report,
            data_pack::check_data_pack,
            data_pack::install_data_pack,
        ])
        .build(tauri::generate_context!())
        .expect("error while building AI-Assisted Digital Forensic Investigation and Intelligent Case Management System")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                discord::shutdown(app_handle);
                jobs::terminate_all(app_handle);
            }
        });
}
