//! Optional Discord Rich Presence for generic workstation activity.
//!
//! Presence is intentionally constrained: the renderer only sends fixed
//! activity tokens, and Rust maps each token to hard-coded, generic copy.
//! Case names, IDs, paths, hashes, usernames, process data, labels, scores,
//! verdicts and scan contents can never reach Discord. The local Discord
//! desktop client is contacted over its named pipe on a background thread;
//! if Discord is not running the worker silently retries on a fixed interval
//! and never blocks application startup or shows an error.
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use discord_rich_presence::activity::{Activity, Assets, Timestamps};
use discord_rich_presence::{DiscordIpc, DiscordIpcClient};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

/// Public Discord application ID (not a secret) for the "Forensic Workstation"
/// application in the Discord Developer Portal. It is committed here so
/// installed builds enable Rich Presence automatically; end users never need
/// to configure an ID. `FORENSIC_DISCORD_APPLICATION_ID` may override it at
/// build time or runtime for development.
const BUILTIN_APPLICATION_ID: &str = "1585308553684586580";

const RECONNECT_INTERVAL: Duration = Duration::from_secs(15);
const WORKER_TICK: Duration = Duration::from_millis(250);
const INITIAL_ACTIVITY: &str = "welcome";
/// Asset key uploaded to the Discord Developer Portal application's Rich
/// Presence Art Assets (the detective/magnifier logo from `public/logo.svg`,
/// exported as `src-tauri/icons/discord-logo.png`).
const PRESENCE_LOGO_ASSET: &str = "forensic_detective_logo";
const PRESENCE_LOGO_TEXT: &str = "Forensic Workstation";

/// Hard-coded Discord copy for one allowed activity token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityCopy {
    pub details: &'static str,
    pub state: &'static str,
}

/// Map an allow-listed renderer token to static generic presence text.
pub fn activity_copy(token: &str) -> Option<ActivityCopy> {
    use ActivityCopy as Copy;
    Some(match token {
        "welcome" => Copy {
            details: "In the workstation",
            state: "Preparing workspace",
        },
        "dashboard" => Copy {
            details: "In the workstation",
            state: "Command center",
        },
        "cases" => Copy {
            details: "Reviewing cases",
            state: "Case management",
        },
        "case_detail" => Copy {
            details: "Reviewing a case dossier",
            state: "Case management",
        },
        "timeline" => Copy {
            details: "Reviewing the timeline",
            state: "Investigation timeline",
        },
        "evidence" => Copy {
            details: "Reviewing evidence",
            state: "Evidence Locker",
        },
        "machine_test" => Copy {
            details: "In Machine Test",
            state: "Ready for live capture",
        },
        "scans" => Copy {
            details: "Reviewing Scan History",
            state: "Human-in-the-loop review",
        },
        "training" => Copy {
            details: "In Training Studio",
            state: "Preparing candidate models",
        },
        "test_bench" => Copy {
            details: "In Test Bench",
            state: "Evaluating captures",
        },
        "models" => Copy {
            details: "Reviewing Model Vault",
            state: "Model registry",
        },
        "datasets" => Copy {
            details: "Reviewing datasets",
            state: "Data & provenance",
        },
        "database" => Copy {
            details: "Inspecting the database",
            state: "Query explorer",
        },
        "audit" => Copy {
            details: "Checking audit & health",
            state: "Integrity verification",
        },
        "settings" => Copy {
            details: "Configuring workstation",
            state: "Local preferences",
        },
        "machine_test:prepare" => Copy {
            details: "Running Machine Test",
            state: "Preparing scan",
        },
        "machine_test:eventlog" => Copy {
            details: "Running Machine Test",
            state: "Processing event logs",
        },
        "machine_test:cmdline" => Copy {
            details: "Running Machine Test",
            state: "Scoring processes",
        },
        "machine_test:memory" => Copy {
            details: "Running Machine Test",
            state: "Parsing memory image",
        },
        "machine_test:combine" => Copy {
            details: "Running Machine Test",
            state: "Combining results",
        },
        "machine_test:complete" => Copy {
            details: "Running Machine Test",
            state: "Finalizing scan",
        },
        "machine_test:other" => Copy {
            details: "Running Machine Test",
            state: "Scanning",
        },
        "training:prepare" => Copy {
            details: "Training a candidate model",
            state: "Preparing dataset",
        },
        "training:validate" => Copy {
            details: "Training a candidate model",
            state: "Cross-validating",
        },
        "training:fit" => Copy {
            details: "Training a candidate model",
            state: "Training model",
        },
        "training:write" => Copy {
            details: "Training a candidate model",
            state: "Writing candidate artifacts",
        },
        "training:complete" => Copy {
            details: "Training a candidate model",
            state: "Finalizing candidate",
        },
        "training:other" => Copy {
            details: "Training a candidate model",
            state: "Running training",
        },
        "test_bench:prepare" => Copy {
            details: "Running Test Bench",
            state: "Preparing captures",
        },
        "test_bench:score" => Copy {
            details: "Running Test Bench",
            state: "Scoring captures",
        },
        "test_bench:summarize" => Copy {
            details: "Running Test Bench",
            state: "Summarizing results",
        },
        "test_bench:complete" => Copy {
            details: "Running Test Bench",
            state: "Finalizing results",
        },
        "test_bench:other" => Copy {
            details: "Running Test Bench",
            state: "Evaluating captures",
        },
        "trace_lab" => Copy {
            details: "In Trace Lab",
            state: "Behavior trace workspace",
        },
        "trace_lab:extract" => Copy {
            details: "Analyzing trace features",
            state: "Trace Lab",
        },
        "trace_lab:score" => Copy {
            details: "Scoring trace families",
            state: "Trace Lab",
        },
        "trace_lab:complete" => Copy {
            details: "Trace analysis ready",
            state: "Trace Lab",
        },
        "trace_lab:other" => Copy {
            details: "In Trace Lab",
            state: "Working",
        },
        "ioc_lab" => Copy {
            details: "In IOC Lab",
            state: "Local IOC matching",
        },
        _ => return None,
    })
}

fn parse_application_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 32
        && trimmed.bytes().all(|byte| byte.is_ascii_digit())
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn application_id() -> Option<String> {
    std::env::var("FORENSIC_DISCORD_APPLICATION_ID")
        .ok()
        .and_then(|value| parse_application_id(&value))
        .or_else(|| option_env!("FORENSIC_DISCORD_APPLICATION_ID").and_then(parse_application_id))
        .or_else(|| parse_application_id(BUILTIN_APPLICATION_ID))
}

/// Status reported to the Settings screen.
#[derive(Clone, Debug, Serialize)]
pub struct DiscordStatus {
    pub configured: bool,
    pub enabled: bool,
    pub connected: bool,
}

enum Command {
    SetEnabled(bool),
    SetActivity(ActivityCopy),
    Shutdown,
}

/// Managed handle to the background Discord IPC worker.
pub struct DiscordPresence {
    commands: Mutex<Sender<Command>>,
    status: Arc<Mutex<DiscordStatus>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl DiscordPresence {
    fn send(&self, command: Command) -> Result<(), String> {
        let sender = self
            .commands
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sender
            .send(command)
            .map_err(|_| "Discord Rich Presence is not available.".to_string())
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<(), String> {
        self.send(Command::SetEnabled(enabled))
    }

    pub fn set_activity(&self, copy: ActivityCopy) -> Result<(), String> {
        self.send(Command::SetActivity(copy))
    }

    pub fn status(&self) -> DiscordStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn shutdown(&self) {
        let _ = self.send(Command::Shutdown);
        let handle = self
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

/// Start the background Discord IPC worker. It begins disabled so a
/// previously saved `discordPresence=false` preference never flashes a
/// status before the renderer restores its settings.
pub fn init(app: &AppHandle) {
    let (sender, receiver) = mpsc::channel();
    let app_id = application_id();
    let configured = app_id.is_some();
    let status = Arc::new(Mutex::new(DiscordStatus {
        configured,
        enabled: false,
        connected: false,
    }));
    let worker_status = Arc::clone(&status);
    let join = thread::Builder::new()
        .name("forensic-discord-presence".to_string())
        .spawn(move || worker_loop(app_id, receiver, worker_status))
        .ok();
    app.manage(DiscordPresence {
        commands: Mutex::new(sender),
        status,
        join: Mutex::new(join),
    });
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

struct Worker {
    app_id: Option<String>,
    enabled: bool,
    client: Option<DiscordIpcClient>,
    current: ActivityCopy,
    sent: Option<ActivityCopy>,
    /// Fixed at app launch so Discord's elapsed time keeps counting across
    /// screen and job-phase changes for the whole workstation session.
    session_started_ms: i64,
    last_attempt: Option<Instant>,
    status: Arc<Mutex<DiscordStatus>>,
}

impl Worker {
    fn publish(&self) {
        let mut status = self
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        status.enabled = self.enabled;
        status.connected = self.client.is_some();
    }

    fn apply_activity(&mut self, copy: ActivityCopy) {
        self.current = copy;
    }

    fn connect_if_needed(&mut self) {
        if !self.enabled || self.client.is_some() {
            return;
        }
        let Some(app_id) = self.app_id.as_deref() else {
            return;
        };
        if let Some(last) = self.last_attempt {
            if last.elapsed() < RECONNECT_INTERVAL {
                return;
            }
        }
        let mut client = DiscordIpcClient::new(app_id);
        match client.connect() {
            Ok(()) => {
                self.client = Some(client);
                self.sent = None;
                self.last_attempt = None;
                self.publish();
            }
            Err(_) => {
                self.client = None;
                self.last_attempt = Some(Instant::now());
                self.publish();
            }
        }
    }

    fn send_if_needed(&mut self) {
        if self.client.is_none() || self.sent == Some(self.current) {
            return;
        }
        let payload = Activity::new()
            .details(self.current.details)
            .state(self.current.state)
            .assets(
                Assets::new()
                    .large_image(PRESENCE_LOGO_ASSET)
                    .large_text(PRESENCE_LOGO_TEXT),
            )
            .timestamps(Timestamps::new().start(self.session_started_ms));
        let result = match self.client.as_mut() {
            Some(client) => client.set_activity(payload),
            None => return,
        };
        match result {
            Ok(()) => {
                self.sent = Some(self.current);
            }
            Err(_) => {
                // The Discord client likely restarted or closed the pipe.
                // Drop the stale connection and retry after the reconnect interval.
                self.client = None;
                self.sent = None;
                self.last_attempt = Some(Instant::now());
                self.publish();
            }
        }
    }

    fn disconnect(&mut self) {
        let Some(mut client) = self.client.take() else {
            return;
        };
        let _ = client.clear_activity();
        let _ = client.close();
        self.sent = None;
        self.last_attempt = None;
        self.publish();
    }
}

fn worker_loop(
    app_id: Option<String>,
    receiver: Receiver<Command>,
    status: Arc<Mutex<DiscordStatus>>,
) {
    let initial = activity_copy(INITIAL_ACTIVITY).unwrap_or(ActivityCopy {
        details: "In the workstation",
        state: "Forensic Workstation",
    });
    let mut worker = Worker {
        app_id,
        enabled: false,
        client: None,
        current: initial,
        sent: None,
        session_started_ms: now_ms(),
        last_attempt: None,
        status,
    };

    loop {
        worker.connect_if_needed();
        if worker.enabled {
            worker.send_if_needed();
        } else {
            worker.disconnect();
        }

        match receiver.recv_timeout(WORKER_TICK) {
            Ok(Command::SetEnabled(enabled)) => {
                if worker.enabled != enabled {
                    worker.enabled = enabled;
                    if enabled {
                        worker.last_attempt = None;
                    }
                    worker.publish();
                }
            }
            Ok(Command::SetActivity(copy)) => {
                if copy != worker.current {
                    // Copy changes only; the session timer deliberately stays
                    // fixed so Discord's elapsed time never resets on task
                    // switches such as starting Machine Test.
                    worker.apply_activity(copy);
                }
            }
            Ok(Command::Shutdown) => break,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    worker.disconnect();
}

#[tauri::command]
pub fn get_discord_status(presence: State<'_, DiscordPresence>) -> DiscordStatus {
    presence.status()
}

#[tauri::command]
pub fn set_discord_enabled(
    presence: State<'_, DiscordPresence>,
    enabled: bool,
) -> Result<(), String> {
    presence.set_enabled(enabled)
}

#[tauri::command]
pub fn set_discord_activity(
    presence: State<'_, DiscordPresence>,
    activity: String,
) -> Result<(), String> {
    let copy = activity_copy(activity.trim())
        .ok_or_else(|| "Unsupported Discord activity.".to_string())?;
    presence.set_activity(copy)
}

/// Clear presence and stop the worker when the application exits.
pub fn shutdown(app: &AppHandle) {
    if let Some(presence) = app.try_state::<DiscordPresence>() {
        presence.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlisted_tokens_map_to_generic_copy() {
        let machine = activity_copy("machine_test:eventlog").expect("machine token");
        assert_eq!(machine.details, "Running Machine Test");
        assert_eq!(machine.state, "Processing event logs");
        assert_eq!(
            activity_copy("machine_test").expect("route token").details,
            "In Machine Test"
        );
        assert_eq!(
            activity_copy("settings").expect("route token").state,
            "Local preferences"
        );
        assert_eq!(
            activity_copy("ioc_lab").expect("route token").details,
            "In IOC Lab"
        );
        assert_eq!(
            activity_copy("ioc_lab").expect("route token").state,
            "Local IOC matching"
        );
        assert!(activity_copy("Case Alpha").is_none());
        assert!(activity_copy("machine_test:secret-path").is_none());
        assert!(activity_copy("").is_none());
    }

    #[test]
    fn every_route_and_job_token_is_registered() {
        for token in [
            "welcome",
            "dashboard",
            "cases",
            "case_detail",
            "timeline",
            "evidence",
            "machine_test",
            "scans",
            "training",
            "test_bench",
            "trace_lab",
            "ioc_lab",
            "models",
            "datasets",
            "database",
            "audit",
            "settings",
            "machine_test:prepare",
            "machine_test:eventlog",
            "machine_test:cmdline",
            "machine_test:memory",
            "machine_test:combine",
            "machine_test:complete",
            "machine_test:other",
            "training:prepare",
            "training:validate",
            "training:fit",
            "training:write",
            "training:complete",
            "training:other",
            "test_bench:prepare",
            "test_bench:score",
            "test_bench:summarize",
            "test_bench:complete",
            "test_bench:other",
            "trace_lab:extract",
            "trace_lab:score",
            "trace_lab:complete",
            "trace_lab:other",
        ] {
            assert!(activity_copy(token).is_some(), "missing token {token}");
        }
    }

    #[test]
    fn presence_copy_is_generic_and_never_sensitive() {
        for token in [
            "welcome",
            "dashboard",
            "cases",
            "case_detail",
            "timeline",
            "evidence",
            "machine_test",
            "scans",
            "training",
            "test_bench",
            "trace_lab",
            "ioc_lab",
            "models",
            "datasets",
            "database",
            "audit",
            "settings",
        ] {
            let copy = activity_copy(token).expect("route token");
            let combined = format!("{} {}", copy.details, copy.state).to_lowercase();
            assert!(!combined.contains("read-only"));
            assert!(!combined.contains("case name"));
            assert!(!combined.contains("sha"));
            assert!(!combined.contains("verdict"));
            assert!(combined.len() < 64);
        }
    }

    #[test]
    fn application_id_accepts_only_digits() {
        assert_eq!(
            parse_application_id(" 123456789012345678 "),
            Some("123456789012345678".to_string())
        );
        assert_eq!(parse_application_id(""), None);
        assert_eq!(parse_application_id("not-an-id"), None);
        assert_eq!(parse_application_id("123 456"), None);
    }

    #[test]
    fn builtin_application_id_is_valid() {
        assert_eq!(
            parse_application_id(BUILTIN_APPLICATION_ID),
            Some("1585308553684586580".to_string())
        );
        assert!(application_id().is_some());
    }

    #[test]
    fn switching_activities_keeps_the_session_timer() {
        let session_started_ms = 1_700_000_000_000;
        let initial = activity_copy("welcome").expect("welcome token");
        let mut worker = Worker {
            app_id: None,
            enabled: true,
            client: None,
            current: initial,
            sent: None,
            session_started_ms,
            last_attempt: None,
            status: Arc::new(Mutex::new(DiscordStatus {
                configured: true,
                enabled: true,
                connected: false,
            })),
        };
        let machine = activity_copy("machine_test:eventlog").expect("machine token");
        assert_ne!(machine.details, worker.current.details);
        worker.apply_activity(machine);
        assert_eq!(worker.current, machine);
        assert_eq!(worker.session_started_ms, session_started_ms);
        let dashboard = activity_copy("dashboard").expect("dashboard token");
        worker.apply_activity(dashboard);
        assert_eq!(worker.current, dashboard);
        assert_eq!(worker.session_started_ms, session_started_ms);
    }

    #[test]
    fn activity_includes_the_logo_asset() {
        let activity = Activity::new()
            .details("In the workstation")
            .state("Preparing workspace")
            .assets(
                Assets::new()
                    .large_image(PRESENCE_LOGO_ASSET)
                    .large_text(PRESENCE_LOGO_TEXT),
            );
        let value = serde_json::to_value(activity).expect("serialize activity");
        assert_eq!(value["assets"]["large_image"], "forensic_detective_logo");
        assert_eq!(value["assets"]["large_text"], "Forensic Workstation");
    }
}
