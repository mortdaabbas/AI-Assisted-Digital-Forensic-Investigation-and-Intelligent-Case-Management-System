//! Discord-style system tray integration.
//!
//! The workstation keeps a notification-area icon while it is running. Closing
//! the main window hides it to the tray instead of quitting (unless the user
//! turns "Close to tray" off in Settings). Left-clicking the icon restores the
//! window; right-clicking opens a small menu with Open, Settings and Exit.
//!
//! The menu handlers are intentionally pure functions where possible so the
//! behaviour can be unit-tested without a display server.
use std::sync::atomic::{AtomicBool, Ordering};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, Window, WindowEvent};

/// Stable id of the workstation tray icon.
pub const TRAY_ID: &str = "forensic-workstation-tray";
/// Label of the main application window.
pub const MAIN_WINDOW_LABEL: &str = "main";

/// Tray menu item ids.
pub const MENU_ID_OPEN: &str = "tray:open";
pub const MENU_ID_SETTINGS: &str = "tray:settings";
pub const MENU_ID_EXIT: &str = "tray:exit";

/// Event emitted to the renderer when the tray asks to navigate somewhere.
pub const NAVIGATE_EVENT: &str = "tray:navigate";
pub const NAVIGATE_SETTINGS: &str = "settings";

const TOOLTIP: &str = "Forensic Workstation";
const MENU_OPEN_LABEL: &str = "Open Forensic Workstation";
const MENU_SETTINGS_LABEL: &str = "Settings";
const MENU_EXIT_LABEL: &str = "Exit";

/// Action requested by a tray menu item or tray icon interaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    Settings,
    Exit,
    None,
}

/// Runtime tray state managed by Tauri.
pub struct TrayState {
    /// True once the tray icon was created successfully.
    available: AtomicBool,
    /// Mirrors the renderer's "Close to tray" preference.
    close_to_tray: AtomicBool,
}

impl TrayState {
    pub const fn new() -> Self {
        Self {
            available: AtomicBool::new(false),
            // Matches the renderer default so closing the window before the
            // frontend syncs still hides to the tray.
            close_to_tray: AtomicBool::new(true),
        }
    }

    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::SeqCst)
    }

    fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    pub fn close_to_tray(&self) -> bool {
        self.close_to_tray.load(Ordering::SeqCst)
    }

    pub fn set_close_to_tray(&self, enabled: bool) {
        self.close_to_tray.store(enabled, Ordering::SeqCst);
    }

    /// Whether a window close request should hide the window to the tray.
    pub fn should_hide_on_close(&self) -> bool {
        should_hide_on_close(self.is_available(), self.close_to_tray())
    }
}

impl Default for TrayState {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure close-request decision: hide only when the tray exists and the user
/// kept "Close to tray" enabled.
pub fn should_hide_on_close(tray_available: bool, close_to_tray: bool) -> bool {
    tray_available && close_to_tray
}

/// Map a tray menu id to the action it performs.
pub fn action_for_menu_id(id: &str) -> TrayAction {
    match id {
        MENU_ID_OPEN => TrayAction::Open,
        MENU_ID_SETTINGS => TrayAction::Settings,
        MENU_ID_EXIT => TrayAction::Exit,
        _ => TrayAction::None,
    }
}

/// Map a tray icon click to an action. Only a completed left click restores
/// the window; right clicks are reserved for the context menu and presses are
/// ignored so Windows' down/up pair does not trigger twice.
pub fn action_for_tray_click(button: MouseButton, state: MouseButtonState) -> TrayAction {
    match (button, state) {
        (MouseButton::Left, MouseButtonState::Up) => TrayAction::Open,
        _ => TrayAction::None,
    }
}

/// Show, unminimize and focus the main workstation window.
pub fn show_main_window(app: &AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) else {
        return;
    };
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

/// Execute a tray menu action against the running application.
pub fn handle_menu_event(app: &AppHandle, id: &str) {
    match action_for_menu_id(id) {
        TrayAction::Open => show_main_window(app),
        TrayAction::Settings => {
            show_main_window(app);
            let _ = app.emit(NAVIGATE_EVENT, NAVIGATE_SETTINGS);
        }
        TrayAction::Exit => app.exit(0),
        TrayAction::None => {}
    }
}

/// Create the tray icon and menu. Failures are non-fatal: the workstation still
/// runs and closing the window simply exits like a normal window.
pub fn init(app: &AppHandle) -> bool {
    let Some(state) = app.try_state::<TrayState>() else {
        return false;
    };
    if state.is_available() {
        return true;
    }
    match build_tray(app) {
        Ok(()) => {
            state.set_available(true);
            true
        }
        Err(error) => {
            eprintln!("[tray] system tray icon unavailable: {error}");
            false
        }
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, MENU_ID_OPEN, MENU_OPEN_LABEL, true, None::<&str>)?;
    let settings_item =
        MenuItem::with_id(app, MENU_ID_SETTINGS, MENU_SETTINGS_LABEL, true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let exit_item = MenuItem::with_id(app, MENU_ID_EXIT, MENU_EXIT_LABEL, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &settings_item, &separator, &exit_item])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip(TOOLTIP)
        // Left click restores the window; right click opens the menu.
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| handle_menu_event(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button,
                button_state,
                ..
            } = event
            {
                if action_for_tray_click(button, button_state) == TrayAction::Open {
                    show_main_window(tray.app_handle());
                }
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

/// Handle window events from the Tauri builder: intercept close requests for the
/// main window and hide it to the tray when enabled.
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if window.label() != MAIN_WINDOW_LABEL {
        return;
    }
    if let WindowEvent::CloseRequested { api, .. } = event {
        let hide = window
            .app_handle()
            .try_state::<TrayState>()
            .map(|state| state.should_hide_on_close())
            .unwrap_or(false);
        if hide {
            api.prevent_close();
            let _ = window.hide();
        }
    }
}

/// Mirror the renderer's "Close to tray" preference into the tray state.
#[tauri::command]
pub fn set_close_to_tray(state: State<'_, TrayState>, enabled: bool) {
    state.set_close_to_tray(enabled);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_map_to_expected_actions() {
        assert_eq!(action_for_menu_id(MENU_ID_OPEN), TrayAction::Open);
        assert_eq!(action_for_menu_id(MENU_ID_SETTINGS), TrayAction::Settings);
        assert_eq!(action_for_menu_id(MENU_ID_EXIT), TrayAction::Exit);
        assert_eq!(action_for_menu_id("tray:unknown"), TrayAction::None);
        assert_eq!(action_for_menu_id("quit"), TrayAction::None);
        assert_eq!(action_for_menu_id(""), TrayAction::None);
    }

    #[test]
    fn only_completed_left_clicks_restore_the_window() {
        assert_eq!(
            action_for_tray_click(MouseButton::Left, MouseButtonState::Up),
            TrayAction::Open
        );
        assert_eq!(
            action_for_tray_click(MouseButton::Left, MouseButtonState::Down),
            TrayAction::None
        );
        assert_eq!(
            action_for_tray_click(MouseButton::Right, MouseButtonState::Up),
            TrayAction::None
        );
        assert_eq!(
            action_for_tray_click(MouseButton::Right, MouseButtonState::Down),
            TrayAction::None
        );
        assert_eq!(
            action_for_tray_click(MouseButton::Middle, MouseButtonState::Up),
            TrayAction::None
        );
    }

    #[test]
    fn close_hides_only_when_tray_is_available_and_enabled() {
        assert!(should_hide_on_close(true, true));
        assert!(!should_hide_on_close(true, false));
        assert!(!should_hide_on_close(false, true));
        assert!(!should_hide_on_close(false, false));
    }

    #[test]
    fn tray_state_defaults_and_updates() {
        let state = TrayState::new();
        assert!(!state.is_available());
        assert!(state.close_to_tray());
        // Tray not created yet: closing must behave like a normal window.
        assert!(!state.should_hide_on_close());

        state.set_available(true);
        assert!(state.should_hide_on_close());

        state.set_close_to_tray(false);
        assert!(!state.close_to_tray());
        assert!(!state.should_hide_on_close());

        state.set_close_to_tray(true);
        state.set_available(false);
        assert!(!state.should_hide_on_close());
        assert!(TrayState::default().close_to_tray());
    }

    #[test]
    fn menu_ids_are_stable_for_the_frontend_contract() {
        assert_eq!(MENU_ID_OPEN, "tray:open");
        assert_eq!(MENU_ID_SETTINGS, "tray:settings");
        assert_eq!(MENU_ID_EXIT, "tray:exit");
        assert_eq!(NAVIGATE_EVENT, "tray:navigate");
        assert_eq!(NAVIGATE_SETTINGS, "settings");
        assert_eq!(MAIN_WINDOW_LABEL, "main");
    }
}
