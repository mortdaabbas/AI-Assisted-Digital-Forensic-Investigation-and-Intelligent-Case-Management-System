//! Windows Administrator privilege detection and elevation relaunch.
//!
//! The workstation requires an elevated (Administrator) token to start. The
//! runtime check is performed against the current process token rather than a
//! manifest `requireAdministrator` entry so a non-elevated launch can show an
//! explicit Access Denied screen with a "Restart as Administrator" action.
use std::ffi::OsStr;

/// Returns true when the current process token is elevated.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use core::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
            let mut returned: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Quote one argument for the Windows command-line parser.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|ch| matches!(ch, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut quoted = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            other => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(other);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

fn join_windows_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let quoted: Vec<String> = args
        .into_iter()
        .map(|arg| quote_windows_arg(arg.as_ref()))
        .collect();
    if quoted.is_empty() {
        None
    } else {
        Some(quoted.join(" "))
    }
}

#[cfg(windows)]
fn to_wide(value: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Relaunch the current executable through the Windows UAC elevation prompt.
///
/// Returns Ok(()) once the elevated process was started (the caller should
/// then exit the non-elevated instance). A cancelled UAC prompt or shell
/// failure is reported as an error instead of silently retrying.
pub fn relaunch_elevated() -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()
            .map_err(|error| format!("Could not resolve the application executable: {error}"))?;
        let args: Vec<String> = std::env::args().skip(1).collect();
        let params = join_windows_args(args.iter().map(String::as_str));
        let verb = to_wide(OsStr::new("runas"));
        let file = to_wide(exe.as_os_str());
        let params_wide = params.as_deref().map(|value| to_wide(OsStr::new(value)));
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params_wide
                    .as_ref()
                    .map(|value| value.as_ptr())
                    .unwrap_or(std::ptr::null()),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = result as isize;
        // ShellExecuteW returns a value greater than 32 on success.
        if code <= 32 {
            let detail = match code {
                5 => "the elevation request was cancelled or denied (access denied)".to_string(),
                other => format!("Windows returned ShellExecuteW code {other}"),
            };
            return Err(format!("Could not restart as Administrator: {detail}."));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("Restarting as Administrator is only supported on Windows.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_probe_returns_a_boolean_without_failing() {
        let _ = is_elevated();
    }

    #[test]
    fn quotes_windows_arguments_with_spaces_and_quotes() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg("with space"), "\"with space\"");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_windows_arg("C:\\Program Files\\"), "\"C:\\Program Files\\\\\"");
        assert_eq!(
            join_windows_args(["C:\\My App\\app.exe", "--flag"]),
            Some("\"C:\\My App\\app.exe\" --flag".to_string())
        );
        assert_eq!(join_windows_args(Vec::<String>::new()), None);
    }
}
