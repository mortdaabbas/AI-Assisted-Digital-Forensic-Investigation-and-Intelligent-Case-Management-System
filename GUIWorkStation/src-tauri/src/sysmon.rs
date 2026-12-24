//! Optional one-click Microsoft Sysmon installation.
//!
//! Normal Machine Test scans remain non-modifying. This module implements a
//! separate, explicitly confirmed analyst action: after the analyst accepts
//! the Microsoft Sysinternals license terms, it downloads the official Sysmon
//! zip over HTTPS, extracts only `Sysmon64.exe`, verifies its Microsoft
//! Authenticode signature, installs it with a bundled conservative
//! configuration, verifies the service and event channel, and appends
//! hash-chained audit entries. It never runs during a scan and never
//! overwrites an existing Sysmon installation.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager};

use crate::db;
use crate::state::AppState;
use crate::util::{compact_utc, find_in_path, hidden_command, sha256_bytes, sha256_file};

pub const SYSMON_DOWNLOAD_URL: &str = "https://download.sysinternals.com/files/Sysmon.zip";
pub const SYSMON_EULA_URL: &str = "https://learn.microsoft.com/sysinternals/license-terms";
const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
const SYSMON_CONFIG_XML: &str = include_str!("../resources/sysmon-config.xml");
const MAX_SYSMON_ZIP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SYSMON_EXE_BYTES: u64 = 32 * 1024 * 1024;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);
const READY_TIMEOUT: Duration = Duration::from_secs(15);

static INSTALL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct InstallGuard;

impl Drop for InstallGuard {
    fn drop(&mut self) {
        INSTALL_IN_PROGRESS.store(false, Ordering::Release);
    }
}

const VERIFY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$path = $env:FORENSIC_SYSMON_VERIFY_PATH
if (-not $path) { throw 'Missing Sysmon verification path' }
$sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
$cert = $sig.SignerCertificate
$subject = ''
$issuer = ''
$thumbprint = ''
$notBefore = ''
$notAfter = ''
if ($cert) {
  $subject = [string]$cert.Subject
  $issuer = [string]$cert.Issuer
  $thumbprint = [string]$cert.Thumbprint
  $notBefore = $cert.NotBefore.ToUniversalTime().ToString('o')
  $notAfter = $cert.NotAfter.ToUniversalTime().ToString('o')
}
[ordered]@{
  status = [string]$sig.Status
  status_message = [string]$sig.StatusMessage
  subject = $subject
  issuer = $issuer
  thumbprint = $thumbprint
  not_before = $notBefore
  not_after = $notAfter
} | ConvertTo-Json -Compress
"#;

#[derive(Clone, Debug, Serialize)]
pub struct SysmonStatus {
    pub supported: bool,
    pub installed: bool,
    pub channel_available: bool,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_name: Option<String>,
    pub service_state: Option<String>,
    pub driver_installed: bool,
    pub driver_running: bool,
    pub driver_name: Option<String>,
    pub driver_state: Option<String>,
    pub binary_path: Option<String>,
    pub config_sha256: String,
    pub download_url: String,
    pub eula_url: String,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthenticodeInfo {
    #[serde(default)]
    status: String,
    #[serde(default)]
    status_message: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    thumbprint: String,
    #[serde(default)]
    not_before: String,
    #[serde(default)]
    not_after: String,
}

#[derive(Clone, Debug)]
struct ServiceProbe {
    installed: bool,
    running: bool,
    state: Option<String>,
}

#[derive(Clone, Debug)]
struct CommandCapture {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn bundled_config_sha256() -> String {
    sha256_bytes(SYSMON_CONFIG_XML.as_bytes())
}

fn system_root() -> Option<PathBuf> {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
}

fn resolve_wevtutil() -> Option<PathBuf> {
    find_in_path("wevtutil").or_else(|| {
        system_root()
            .map(|root| root.join("System32").join("wevtutil.exe"))
            .filter(|path| path.is_file())
    })
}

fn resolve_powershell() -> Option<PathBuf> {
    find_in_path("powershell")
        .or_else(|| find_in_path("pwsh"))
        .or_else(|| {
            system_root()
                .map(|root| {
                    root.join("System32")
                        .join("WindowsPowerShell")
                        .join("v1.0")
                        .join("powershell.exe")
                })
                .filter(|path| path.is_file())
        })
}

fn probe_channel_available() -> bool {
    #[cfg(windows)]
    {
        let Some(wevtutil) = resolve_wevtutil() else {
            return false;
        };
        let mut command = hidden_command(&wevtutil);
        command.args(["gl", SYSMON_CHANNEL]).stdin(Stdio::null());
        command
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn probe_service(name: &str) -> ServiceProbe {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let wide: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return ServiceProbe {
                installed: false,
                running: false,
                state: None,
            };
        }
        let service = OpenServiceW(manager, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(manager);
            return ServiceProbe {
                installed: false,
                running: false,
                state: None,
            };
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(service, &mut status);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            return ServiceProbe {
                installed: true,
                running: false,
                state: Some("unknown".to_string()),
            };
        }
        let (state, running) = match status.dwCurrentState {
            1 => ("stopped", false),
            2 => ("start_pending", false),
            3 => ("stop_pending", false),
            SERVICE_RUNNING => ("running", true),
            5 => ("continue_pending", false),
            6 => ("pause_pending", false),
            7 => ("paused", false),
            _ => ("unknown", false),
        };
        ServiceProbe {
            installed: true,
            running,
            state: Some(state.to_string()),
        }
    }
}

#[cfg(not(windows))]
fn probe_service(_name: &str) -> ServiceProbe {
    ServiceProbe {
        installed: false,
        running: false,
        state: None,
    }
}

/// Probe the host without changing it.
pub fn probe_status() -> SysmonStatus {
    let config_sha256 = bundled_config_sha256();
    #[cfg(windows)]
    {
        let channel_available = probe_channel_available();
        let service64 = probe_service("Sysmon64");
        let service32 = probe_service("Sysmon");
        let driver = probe_service("SysmonDrv");
        let (service_installed, service_running, service_name, service_state) =
            if service64.installed {
                (
                    true,
                    service64.running,
                    Some("Sysmon64".to_string()),
                    service64.state,
                )
            } else if service32.installed {
                (
                    true,
                    service32.running,
                    Some("Sysmon".to_string()),
                    service32.state,
                )
            } else {
                (false, false, None, None)
            };
        let installed = service_installed || driver.installed || channel_available;
        let binary_names: &[&str] = match service_name.as_deref() {
            Some("Sysmon") => &["Sysmon.exe", "Sysmon64.exe"],
            _ => &["Sysmon64.exe", "Sysmon.exe"],
        };
        let binary_path = system_root().and_then(|root| {
            binary_names
                .iter()
                .map(|name| root.join(name))
                .find(|path| path.is_file())
                .map(|path| path.to_string_lossy().to_string())
        });
        let note = if installed {
            format!(
                "Sysmon was detected through the Windows service controller and event channel (service state: {}; driver state: {}).",
                service_state.as_deref().unwrap_or("not installed"),
                driver.state.as_deref().unwrap_or("not installed")
            )
        } else {
            "Sysmon is not installed on this host. Machine Test will report the Sysmon event channel as unavailable until you explicitly install it.".to_string()
        };
        SysmonStatus {
            supported: true,
            installed,
            channel_available,
            service_installed,
            service_running,
            service_name,
            service_state,
            driver_installed: driver.installed,
            driver_running: driver.running,
            driver_name: driver.installed.then(|| "SysmonDrv".to_string()),
            driver_state: driver.state,
            binary_path,
            config_sha256,
            download_url: SYSMON_DOWNLOAD_URL.to_string(),
            eula_url: SYSMON_EULA_URL.to_string(),
            note,
        }
    }
    #[cfg(not(windows))]
    {
        SysmonStatus {
            supported: false,
            installed: false,
            channel_available: false,
            service_installed: false,
            service_running: false,
            service_name: None,
            service_state: None,
            driver_installed: false,
            driver_running: false,
            driver_name: None,
            driver_state: None,
            binary_path: None,
            config_sha256,
            download_url: SYSMON_DOWNLOAD_URL.to_string(),
            eula_url: SYSMON_EULA_URL.to_string(),
            note: "Sysmon installation is only supported on Windows.".to_string(),
        }
    }
}

fn validate_authenticode(info: &AuthenticodeInfo) -> Result<(), String> {
    if !info.status.trim().eq_ignore_ascii_case("Valid") {
        return Err(format!(
            "Microsoft Authenticode signature verification failed (status: {}; {}). Sysmon64.exe was not executed.",
            info.status.trim(),
            info.status_message.trim()
        ));
    }
    let subject = info.subject.to_ascii_lowercase();
    let issuer = info.issuer.to_ascii_lowercase();
    let microsoft_org = subject.contains("o=microsoft corporation");
    let microsoft_name = subject.contains("cn=microsoft windows publisher")
        || subject.contains("cn=microsoft corporation");
    let microsoft_issuer = issuer.contains("o=microsoft corporation");
    if !(microsoft_org && microsoft_name && microsoft_issuer) {
        return Err(format!(
            "Sysmon64.exe is not signed by Microsoft (subject: {}; issuer: {}). Sysmon64.exe was not executed.",
            info.subject.trim(),
            info.issuer.trim()
        ));
    }
    if info.thumbprint.trim().is_empty() {
        return Err(
            "The Microsoft Authenticode signature has no signer certificate thumbprint. Sysmon64.exe was not executed."
                .to_string(),
        );
    }
    Ok(())
}

fn run_command_capture(
    mut command: std::process::Command,
    timeout: Duration,
    label: &str,
) -> Result<CommandCapture, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("Could not start {label}: {error}"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {} seconds.",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Could not wait for {label}: {error}"));
            }
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("Could not collect {label} output: {error}"))?;
    Ok(CommandCapture {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

fn verify_authenticode(path: &Path) -> Result<AuthenticodeInfo, String> {
    let powershell = resolve_powershell().ok_or_else(|| {
        "Windows PowerShell was not found, so the Sysmon64.exe Authenticode signature could not be verified. Sysmon was not installed."
            .to_string()
    })?;
    let mut command = hidden_command(&powershell);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            VERIFY_SCRIPT,
        ])
        .env("FORENSIC_SYSMON_VERIFY_PATH", path);
    let capture =
        run_command_capture(command, VERIFY_TIMEOUT, "PowerShell signature verification")?;
    if !capture.status.success() {
        let detail = if !capture.stderr.is_empty() {
            &capture.stderr
        } else {
            &capture.stdout
        };
        return Err(format!(
            "Microsoft Authenticode signature verification could not run: {}. Sysmon was not installed.",
            truncate(detail, 800)
        ));
    }
    let json_line = capture
        .stdout
        .lines()
        .rev()
        .map(str::trim)
        .map(|line| line.trim_start_matches('\u{feff}'))
        .find(|line| line.starts_with('{'))
        .ok_or_else(|| {
            format!(
                "Microsoft Authenticode signature verification returned no JSON result: {}. Sysmon was not installed.",
                truncate(&capture.stdout, 400)
            )
        })?;
    serde_json::from_str::<AuthenticodeInfo>(json_line).map_err(|error| {
        format!(
            "Microsoft Authenticode signature verification result could not be parsed: {error}. Sysmon was not installed."
        )
    })
}

fn is_official_sysmon_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host == "download.sysinternals.com"
        || host.ends_with(".sysinternals.com")
        || host == "microsoft.com"
        || host.ends_with(".microsoft.com")
}

#[allow(deprecated)]
fn build_http_client() -> Result<reqwest::Client, String> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects while downloading Sysmon");
        }
        let redirect_error = {
            let url = attempt.url();
            let host = url.host_str().unwrap_or_default();
            if url.scheme() != "https" || !is_official_sysmon_host(host) {
                Some(format!(
                    "Sysmon download redirect left HTTPS Microsoft hosts ({url})"
                ))
            } else {
                None
            }
        };
        if let Some(message) = redirect_error {
            return attempt.error(message);
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .user_agent(format!(
            "Forensic-Workstation/{} (Sysmon installer)",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(120))
        .redirect(redirect_policy)
        .build()
        .map_err(|error| {
            format!("Could not create the HTTPS client for the Sysmon download: {error}")
        })
}

async fn download_sysmon(client: &reqwest::Client) -> Result<(Vec<u8>, String), String> {
    let mut response = client
        .get(SYSMON_DOWNLOAD_URL)
        .send()
        .await
        .map_err(|error| {
            format!("Could not download Sysmon from {SYSMON_DOWNLOAD_URL}: {error}")
        })?;
    let final_url = response.url().to_string();
    let parsed = response.url().clone();
    if parsed.scheme() != "https" {
        return Err(format!(
            "Sysmon download was redirected to a non-HTTPS URL ({final_url}); nothing was installed."
        ));
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if !is_official_sysmon_host(&host) {
        return Err(format!(
            "Sysmon download was redirected to an unexpected host ({host}); nothing was installed."
        ));
    }
    if !response.status().is_success() {
        return Err(format!(
            "Microsoft Sysmon download failed with HTTP {}; nothing was installed.",
            response.status()
        ));
    }
    if let Some(length) = response.content_length() {
        if length > MAX_SYSMON_ZIP_BYTES {
            return Err(format!(
                "Microsoft Sysmon archive is unexpectedly large ({length} bytes, limit {MAX_SYSMON_ZIP_BYTES}); nothing was installed."
            ));
        }
    }
    let capacity = response
        .content_length()
        .unwrap_or(0)
        .min(MAX_SYSMON_ZIP_BYTES) as usize;
    let mut bytes: Vec<u8> = Vec::with_capacity(capacity);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("Could not read the Microsoft Sysmon download: {error}"))?
    {
        if bytes.len().saturating_add(chunk.len()) as u64 > MAX_SYSMON_ZIP_BYTES {
            return Err(format!(
                "Microsoft Sysmon archive exceeded the {MAX_SYSMON_ZIP_BYTES} byte limit; nothing was installed."
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(
            "Microsoft Sysmon download returned an empty file; nothing was installed.".to_string(),
        );
    }
    Ok((bytes, final_url))
}

fn truncate(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut result: String = trimmed.chars().take(max_chars).collect();
    result.push_str("... (truncated)");
    result
}

fn describe_exit_status(status: &std::process::ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => "terminated before reporting an exit code".to_string(),
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("Could not create {}: {error}", path.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("Could not write {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("Could not flush {}: {error}", path.display()))?;
    Ok(())
}

fn extract_sysmon64_from_zip(zip_path: &Path, destination: &Path) -> Result<(), String> {
    let file = File::open(zip_path).map_err(|error| {
        format!(
            "Could not open downloaded Sysmon archive {}: {error}",
            zip_path.display()
        )
    })?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| format!("Downloaded Sysmon archive is not a valid zip file: {error}"))?;
    let mut found_index: Option<usize> = None;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| format!("Could not read Sysmon archive entry #{index}: {error}"))?;
        if entry.name().eq_ignore_ascii_case("Sysmon64.exe") {
            found_index = Some(index);
            break;
        }
    }
    let Some(index) = found_index else {
        return Err(
            "The downloaded Microsoft Sysmon archive does not contain a root Sysmon64.exe entry; nothing was installed."
                .to_string(),
        );
    };
    let entry = archive.by_index(index).map_err(|error| {
        format!("Could not open Sysmon64.exe in the downloaded archive: {error}")
    })?;
    if entry.is_dir() {
        return Err(
            "Sysmon64.exe in the downloaded archive is a directory; nothing was installed."
                .to_string(),
        );
    }
    if entry.size() > MAX_SYSMON_EXE_BYTES {
        return Err(format!(
            "Sysmon64.exe in the downloaded archive is unexpectedly large ({} bytes, limit {MAX_SYSMON_EXE_BYTES}); nothing was installed.",
            entry.size()
        ));
    }
    let capacity = entry.size().min(MAX_SYSMON_EXE_BYTES) as usize;
    let mut bytes: Vec<u8> = Vec::with_capacity(capacity);
    let mut limited = entry.take(MAX_SYSMON_EXE_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(|error| {
        format!("Could not extract Sysmon64.exe from the downloaded archive: {error}")
    })?;
    if bytes.len() as u64 > MAX_SYSMON_EXE_BYTES {
        return Err(format!(
            "Extracted Sysmon64.exe exceeded the {MAX_SYSMON_EXE_BYTES} byte limit; nothing was installed."
        ));
    }
    if !bytes.starts_with(b"MZ") {
        return Err("Extracted Sysmon64.exe is not a Windows executable (missing MZ header); nothing was installed.".to_string());
    }
    write_new_file(destination, &bytes)
}

fn run_sysmon_install(
    exe_path: &Path,
    config_path: &Path,
    work_dir: &Path,
) -> Result<CommandCapture, String> {
    let mut command = hidden_command(exe_path);
    command
        .arg("-accepteula")
        .arg("-i")
        .arg(config_path)
        .current_dir(work_dir);
    let capture = run_command_capture(command, INSTALL_TIMEOUT, "Sysmon installer")?;
    if !capture.status.success() {
        let detail = if !capture.stderr.is_empty() {
            &capture.stderr
        } else {
            &capture.stdout
        };
        return Err(format!(
            "Sysmon installer failed ({}): {}.",
            describe_exit_status(&capture.status),
            truncate(detail, 1200)
        ));
    }
    Ok(capture)
}

fn sysmon_is_ready(status: &SysmonStatus) -> bool {
    status.service_installed
        && status.service_running
        && status.driver_installed
        && status.driver_running
        && status.channel_available
}

fn wait_for_sysmon_ready() -> SysmonStatus {
    let started = Instant::now();
    loop {
        let status = probe_status();
        if sysmon_is_ready(&status) {
            return status;
        }
        if started.elapsed() >= READY_TIMEOUT {
            return status;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn audit_sysmon(db_path: &Path, kind: &str, detail: &Value) -> Result<(), String> {
    let conn = db::open_db(db_path)?;
    db::ensure_ws_schema(&conn)?;
    db::audit_append(&conn, kind, Some("Sysmon64"), detail)?;
    Ok(())
}

fn audit_failure(db_path: &Path, install_id: &str, config_sha256: &str, error: &str) {
    let _ = audit_sysmon(
        db_path,
        "sysmon_install_failed",
        &json!(
            {
                "source_url": SYSMON_DOWNLOAD_URL,
                "eula_url": SYSMON_EULA_URL,
                "install_id": install_id,
                "config_sha256": config_sha256,
                "error": truncate(error, 2000),
                "note": "Sysmon installation did not complete. No silent retry or automatic installation is performed.",
            }
        ),
    );
}

fn install_downloaded_sysmon(
    zip_bytes: &[u8],
    final_url: &str,
    install_dir: &Path,
    config_path: &Path,
    config_sha256: &str,
    db_path: &Path,
) -> Result<Value, String> {
    let zip_path = install_dir.join("Sysmon.zip");
    write_new_file(&zip_path, zip_bytes)?;
    let zip_sha256 = sha256_file(&zip_path)?;
    let exe_path = install_dir.join("Sysmon64.exe");
    extract_sysmon64_from_zip(&zip_path, &exe_path)?;
    let exe_sha256 = sha256_file(&exe_path)?;
    let signature = verify_authenticode(&exe_path)?;
    validate_authenticode(&signature)?;
    let capture = run_sysmon_install(&exe_path, config_path, install_dir)?;
    let status = wait_for_sysmon_ready();
    if !sysmon_is_ready(&status) {
        return Err(format!(
            "Sysmon installer exited but post-install verification failed (service installed: {}, service running: {}, service state: {}; driver installed: {}, driver running: {}, driver state: {}; channel available: {}). The host was changed; refresh Sysmon status before retrying.",
            status.service_installed,
            status.service_running,
            status.service_state.as_deref().unwrap_or("unknown"),
            status.driver_installed,
            status.driver_running,
            status.driver_state.as_deref().unwrap_or("unknown"),
            status.channel_available
        ));
    }
    let installer_output = truncate(&format!("{}\n{}", capture.stdout, capture.stderr), 2000);
    let status_value = serde_json::to_value(&status)
        .map_err(|error| format!("Could not serialize Sysmon status: {error}"))?;
    let signature_value = serde_json::to_value(&signature)
        .map_err(|error| format!("Could not serialize Sysmon signature details: {error}"))?;
    let detail = json!({
        "source_url": SYSMON_DOWNLOAD_URL,
        "final_download_url": final_url,
        "eula_url": SYSMON_EULA_URL,
        "zip_sha256": &zip_sha256,
        "exe_sha256": &exe_sha256,
        "config_path": config_path.to_string_lossy(),
        "config_sha256": config_sha256,
        "install_dir": install_dir.to_string_lossy(),
        "signature": &signature_value,
        "verified_signature": true,
        "installer_output": &installer_output,
        "status": &status_value,
        "note": "Explicit analyst-confirmed Sysmon installation completed and verified. Normal Machine Test scans remain non-modifying.",
    });
    let audit_error = audit_sysmon(db_path, "sysmon_installed", &detail).err();
    let message = match &audit_error {
        None => "Microsoft Sysmon was installed, verified and recorded in the audit log.".to_string(),
        Some(error) => format!(
            "Microsoft Sysmon was installed and verified, but the audit log entry could not be recorded: {}",
            truncate(error, 400)
        ),
    };
    Ok(json!({
        "message": message,
        "status": status_value,
        "signature": signature_value,
        "zip_sha256": zip_sha256,
        "exe_sha256": exe_sha256,
        "config_path": config_path.to_string_lossy(),
        "config_sha256": config_sha256,
        "install_dir": install_dir.to_string_lossy(),
        "installer_output": installer_output,
        "download_url": SYSMON_DOWNLOAD_URL,
        "final_download_url": final_url,
        "eula_url": SYSMON_EULA_URL,
        "audited": audit_error.is_none(),
        "audit_error": audit_error,
    }))
}

#[tauri::command]
pub async fn get_sysmon_status(app: AppHandle) -> Result<Value, String> {
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = task_app.state::<AppState>();
        state.require_elevated()?;
        serde_json::to_value(probe_status())
            .map_err(|error| format!("Could not serialize Sysmon status: {error}"))
    })
    .await
    .map_err(|error| format!("The Sysmon status check could not be joined: {error}"))?
}

#[tauri::command]
pub async fn install_sysmon(app: AppHandle, accept_eula: bool) -> Result<Value, String> {
    let (db_path, data_dir, elevated) = {
        let state = app.state::<AppState>();
        (
            state.db_path.clone(),
            state.data_dir.clone(),
            state.elevated,
        )
    };
    crate::state::check_administrator(elevated)?;
    if !cfg!(windows) {
        return Err("Sysmon installation is only supported on Windows.".to_string());
    }
    if !accept_eula {
        return Err(
            "Sysmon was not installed because the Microsoft Sysinternals license terms were not accepted."
                .to_string(),
        );
    }
    if INSTALL_IN_PROGRESS
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(
            "Another Sysmon installation is already in progress. Wait for it to finish before retrying."
                .to_string(),
        );
    }
    let _install_guard = InstallGuard;
    let before = probe_status();
    if before.installed {
        return Err(format!(
            "Sysmon is already present on this host (service installed: {}, channel available: {}). This installer only installs when Sysmon is missing and does not overwrite an existing configuration.",
            before.service_installed, before.channel_available
        ));
    }
    let install_id = format!(
        "{}_{}",
        compact_utc(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let config_sha256 = sha256_bytes(SYSMON_CONFIG_XML.as_bytes());
    let install_dir = data_dir.join("sysmon").join("installs").join(&install_id);
    if let Err(error) = std::fs::create_dir_all(&install_dir) {
        let message = format!(
            "Could not create the Sysmon installation work directory {}: {error}",
            install_dir.display()
        );
        audit_failure(&db_path, &install_id, &config_sha256, &message);
        return Err(message);
    }
    let config_path = install_dir.join("sysmon-config.xml");
    if let Err(error) = write_new_file(&config_path, SYSMON_CONFIG_XML.as_bytes()) {
        let message = format!("Could not write the bundled Sysmon configuration: {error}");
        audit_failure(&db_path, &install_id, &config_sha256, &message);
        return Err(message);
    }
    let prior_status = serde_json::to_value(&before).unwrap_or(Value::Null);
    let _ = audit_sysmon(
        &db_path,
        "sysmon_install_started",
        &json!({
            "source_url": SYSMON_DOWNLOAD_URL,
            "eula_url": SYSMON_EULA_URL,
            "accept_eula": true,
            "config_source": "bundled conservative config (resources/sysmon-config.xml)",
            "config_path": config_path.to_string_lossy(),
            "config_sha256": &config_sha256,
            "install_id": &install_id,
            "install_dir": install_dir.to_string_lossy(),
            "prior_status": prior_status,
            "note": "Explicit analyst-confirmed Sysmon installation started. Normal Machine Test scans remain non-modifying.",
        }),
    );
    let client = match build_http_client() {
        Ok(client) => client,
        Err(error) => {
            audit_failure(&db_path, &install_id, &config_sha256, &error);
            return Err(error);
        }
    };
    let (zip_bytes, final_url) = match download_sysmon(&client).await {
        Ok(value) => value,
        Err(error) => {
            audit_failure(&db_path, &install_id, &config_sha256, &error);
            return Err(error);
        }
    };
    let db_path_for_task = db_path.clone();
    let install_id_for_task = install_id.clone();
    let config_sha_for_task = config_sha256.clone();
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        install_downloaded_sysmon(
            &zip_bytes,
            &final_url,
            &install_dir,
            &config_path,
            &config_sha256,
            &db_path,
        )
    })
    .await;
    match outcome {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error)) => {
            audit_failure(
                &db_path_for_task,
                &install_id_for_task,
                &config_sha_for_task,
                &error,
            );
            Err(error)
        }
        Err(join_error) => {
            let error = format!("The Sysmon installation task could not be joined: {join_error}");
            audit_failure(
                &db_path_for_task,
                &install_id_for_task,
                &config_sha_for_task,
                &error,
            );
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn microsoft_signature() -> AuthenticodeInfo {
        AuthenticodeInfo {
            status: "Valid".to_string(),
            status_message: "Signature verified.".to_string(),
            subject: "CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
                .to_string(),
            issuer: "CN=Windows Production PCA 2023, O=Microsoft Corporation, C=US".to_string(),
            thumbprint: "C7B28FFBE4A672C24099F8819C66EA85D319AF72".to_string(),
            not_before: "2026-06-18T21:40:20Z".to_string(),
            not_after: "2027-06-17T21:40:20Z".to_string(),
        }
    }

    #[test]
    fn accepts_only_valid_microsoft_authenticode_signature() {
        let valid = microsoft_signature();
        assert!(validate_authenticode(&valid).is_ok());

        let mut unsigned = valid.clone();
        unsigned.status = "NotSigned".to_string();
        assert!(validate_authenticode(&unsigned).is_err());

        let mut other_signer = valid.clone();
        other_signer.subject = "CN=Evil Publisher, O=Evil Corp, L=Nowhere, C=US".to_string();
        other_signer.issuer = "CN=Evil Root, O=Evil Corp, C=US".to_string();
        assert!(validate_authenticode(&other_signer).is_err());

        let mut wrong_issuer = valid.clone();
        wrong_issuer.issuer = "CN=Other Root, O=Other Org, C=US".to_string();
        assert!(validate_authenticode(&wrong_issuer).is_err());

        let mut missing_thumbprint = valid;
        missing_thumbprint.thumbprint.clear();
        assert!(validate_authenticode(&missing_thumbprint).is_err());
    }

    #[test]
    fn bundled_config_is_conservative_and_well_formed() {
        let config = SYSMON_CONFIG_XML;
        assert!(config.contains("<Sysmon schemaversion=\"4.91\">"));
        assert!(config.contains("<HashAlgorithms>sha256</HashAlgorithms>"));
        assert!(config.contains("<DnsLookup>false</DnsLookup>"));
        assert!(config.contains("<ProcessCreate onmatch=\"exclude\" />"));
        assert!(config.contains("<ProcessAccess onmatch=\"include\">"));
        assert!(config.contains("<GrantedAccess condition=\"is\">0x1FFFFF</GrantedAccess>"));
        assert!(config.contains("<WmiEvent onmatch=\"exclude\" />"));
        // High-volume or privacy-sensitive telemetry is explicitly disabled by
        // an empty include block (Sysmon logs nothing for empty include rules).
        for disabled in [
            "ImageLoad",
            "ClipboardChange",
            "RawAccessRead",
            "PipeEvent",
            "FileDelete",
            "FileDeleteDetected",
            "FileCreateStreamHash",
            "ProcessTerminate",
        ] {
            let needle = format!("<{disabled} onmatch=\"include\" />");
            assert!(
                config.contains(&needle),
                "missing conservative disable rule for {disabled}"
            );
        }
        assert!(!config
            .to_ascii_lowercase()
            .contains("<captureclipboard>true"));
    }

    #[test]
    fn accepts_only_official_microsoft_download_hosts() {
        assert!(SYSMON_DOWNLOAD_URL.starts_with("https://download.sysinternals.com/"));
        assert!(SYSMON_EULA_URL.starts_with("https://learn.microsoft.com/"));
        assert!(build_http_client().is_ok());
        for allowed in [
            "download.sysinternals.com",
            "download.sysinternals.com.",
            "cdn.sysinternals.com",
            "microsoft.com",
            "learn.microsoft.com",
        ] {
            assert!(
                is_official_sysmon_host(allowed),
                "{allowed} should be allowed"
            );
        }
        for rejected in [
            "sysinternals.com.evil.example",
            "evil-sysinternals.com",
            "download.sysinternals.com.evil.example",
            "microsoft.com.evil.example",
            "notmicrosoft.com",
            "",
        ] {
            assert!(
                !is_official_sysmon_host(rejected),
                "{rejected} should be rejected"
            );
        }
    }

    #[test]
    fn extracts_root_sysmon64_entry_name_case_insensitively() {
        let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        archive
            .start_file("SYSMON64.EXE", options)
            .expect("start test entry");
        archive.write_all(b"MZ-test").expect("write test entry");
        let cursor = archive.finish().expect("finish test zip");
        let bytes = cursor.into_inner();
        let dir = std::env::temp_dir().join(format!(
            "forensic-sysmon-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let zip_path = dir.join("Sysmon.zip");
        std::fs::write(&zip_path, &bytes).expect("write test zip");
        let destination = dir.join("Sysmon64.exe");
        extract_sysmon64_from_zip(&zip_path, &destination).expect("extract test executable");
        assert_eq!(
            std::fs::read(&destination).expect("read extracted"),
            b"MZ-test"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
