//! Small shared helpers: timestamps, hashing, path lookup and JSON access.
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn compact_utc() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sha256_reader<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut hasher = Sha256::new();
    // Heap allocation on purpose: the Windows main thread only has a 1 MiB
    // stack, and startup hashes the seed database on that thread.
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    sha256_reader(&mut file).map_err(|e| format!("{}: {e}", path.display()))
}

/// Find an executable on PATH (checks PATHEXT-style suffixes on Windows).
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let direct = Path::new(name);
    if direct.is_absolute() || name.contains('/') || name.contains('\\') {
        return if direct.is_file() {
            Some(direct.to_path_buf())
        } else {
            None
        };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = dir.join(format!("{name}.exe"));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}

/// Build a Command that never flashes a console window on Windows.
pub fn hidden_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

pub fn read_json_file(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()
}

pub fn parse_json_or(value: Option<&str>, default: Value) -> Value {
    match value {
        Some(text) if !text.trim().is_empty() => serde_json::from_str::<Value>(text).unwrap_or(default),
        _ => default,
    }
}

pub fn parse_json_string(value: &Option<String>, default: Value) -> Value {
    parse_json_or(value.as_deref(), default)
}

pub fn resolve_against(root: Option<&Path>, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = root {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

pub fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Directories that may contain the model artifacts bundled with the app.
/// Tauri's resource directory can be the executable directory or its
/// `resources/` subdirectory depending on platform and install mode, so both
/// layouts are probed alongside the development resource tree.
pub fn model_resource_dirs(resource_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(resource) = resource_dir {
        candidates.push(resource.join("models"));
        candidates.push(resource.join("resources").join("models"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("models"));
            candidates.push(parent.join("resources").join("models"));
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest.join("resources").join("models"));
    let mut directories: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        if !candidate.is_dir() {
            continue;
        }
        let key = candidate.to_string_lossy().to_ascii_lowercase();
        if directories
            .iter()
            .any(|existing| existing.to_string_lossy().to_ascii_lowercase() == key)
        {
            continue;
        }
        directories.push(candidate);
    }
    directories
}

/// Resolve a model artifact or manifest path against the workspace roots
/// first, then against the flat bundled model resource directory by relative
/// path or file name. Mirrors `JobContext.resolve_path` in the engine.
pub fn resolve_model_file(root: &Path, resource_dirs: &[PathBuf], raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        return candidate.to_path_buf();
    }
    let direct = root.join(candidate);
    if direct.is_file() {
        return direct;
    }
    if let Some(name) = candidate.file_name() {
        let synced = root.join("models").join(name);
        if synced.is_file() {
            return synced;
        }
        for directory in resource_dirs {
            let by_relative = directory.join(candidate);
            if by_relative.is_file() {
                return by_relative;
            }
            let by_name = directory.join(name);
            if by_name.is_file() {
                return by_name;
            }
        }
    }
    direct
}

/// Resolve a dataset or result path the same way the sidecar context does.
pub fn resolve_existing(
    workspace: &Path,
    project_root: Option<&Path>,
    value: Option<&str>,
) -> Option<PathBuf> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    let candidate = Path::new(raw);
    if candidate.is_absolute() && candidate.exists() {
        return Some(candidate.to_path_buf());
    }
    let name = candidate.file_name()?;
    let mut probes: Vec<PathBuf> = Vec::new();
    if let Some(root) = project_root {
        probes.push(root.join(candidate));
        probes.push(root.join("models").join(name));
        probes.push(root.join("backend").join("app").join("models").join(name));
        probes.push(root.join("data").join("results").join(name));
    }
    probes.push(workspace.join(candidate));
    probes.push(workspace.join("models").join(name));
    probes.push(workspace.join(name));
    for probe in probes {
        if probe.is_file() {
            return Some(probe);
        }
    }
    if candidate.is_absolute() {
        Some(candidate.to_path_buf())
    } else if let Some(root) = project_root {
        Some(root.join(candidate))
    } else {
        Some(workspace.join(candidate))
    }
}

/// Detect a project folder containing `data/cases.db` (or `cases.db`) near the
/// running application. Development builds walk up to the repository root;
/// installed builds fall back to the user's selected workspace.
pub fn detect_workspace(_fallback: &Path) -> Option<PathBuf> {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            starts.push(dir.to_path_buf());
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    starts.push(manifest.join(".."));
    starts.push(manifest);
    for start in starts {
        let mut current: Option<&Path> = Some(start.as_path());
        for _ in 0..8 {
            let Some(dir) = current else { break };
            if dir.join("data").join("cases.db").is_file() || dir.join("cases.db").is_file() {
                return Some(dir.to_path_buf());
            }
            current = dir.parent();
        }
    }
    None
}

pub fn json_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|item| item.as_str()).map(|s| s.to_string())
}

pub fn json_i64(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(|item| {
        item.as_i64()
            .or_else(|| item.as_f64().map(|n| n as i64))
    })
}

pub fn json_f64(value: &Value, key: &str) -> Option<f64> {
    value.get(key).and_then(|item| {
        item.as_f64()
            .or_else(|| item.as_i64().map(|n| n as f64))
            .or_else(|| item.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
    })
}

/// Current commit of the workspace git repository, when the workspace is a checkout.
pub fn git_commit(root: &Path) -> Option<String> {
    if !root.join(".git").exists() {
        return None;
    }
    let program = find_in_path("git").unwrap_or_else(|| PathBuf::from("git"));
    let output = hidden_command(&program)
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "forensic-workstation-util-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn model_resource_dirs_finds_installed_resources_layout() {
        let root = temp_root("resource-dirs");
        let models = root.join("resources").join("models");
        fs::create_dir_all(&models).expect("create models dir");
        fs::write(models.join("xgboost_eventlog_model.json"), b"{}").expect("write model");
        let dirs = model_resource_dirs(Some(&root));
        assert!(dirs.contains(&root.join("resources").join("models")));
        let nested = model_resource_dirs(Some(&root.join("resources")));
        assert!(nested.contains(&models));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn resolve_model_file_prefers_workspace_then_bundled_models() {
        let root = temp_root("resolve-model");
        let workspace = root.join("appdata-workspace");
        let bundled = root.join("resources").join("models");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(&bundled).expect("create bundled models");
        let bundled_model = bundled.join("xgboost_eventlog_model.json");
        fs::write(&bundled_model, b"{}").expect("write bundled model");
        let dirs = vec![bundled.clone()];
        assert_eq!(
            resolve_model_file(
                &workspace,
                &dirs,
                "backend/app/models/xgboost_eventlog_model.json"
            ),
            bundled_model
        );
        assert_eq!(
            resolve_model_file(&workspace, &dirs, "xgboost_eventlog_model.json"),
            bundled_model
        );
        let synced_root = root.join("synced-workspace");
        let synced = synced_root.join("backend").join("app").join("models");
        fs::create_dir_all(&synced).expect("create synced models");
        let synced_model = synced.join("xgboost_eventlog_model.json");
        fs::write(&synced_model, b"{}").expect("write synced model");
        assert_eq!(
            resolve_model_file(
                &synced_root,
                &dirs,
                "backend/app/models/xgboost_eventlog_model.json"
            ),
            synced_model
        );
        assert_eq!(
            resolve_model_file(&workspace, &dirs, "backend/app/models/missing.json"),
            workspace.join("backend").join("app").join("models").join("missing.json")
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sha256_reader_works_on_a_small_thread_stack() {
        // Windows main-thread startup hashes the seed database with only a
        // 1 MiB stack; keep the hash buffer off the stack.
        let data: Vec<u8> = (0..2_000_000u32).map(|value| (value % 251) as u8).collect();
        let expected = sha256_bytes(&data);
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                let mut cursor = Cursor::new(data);
                sha256_reader(&mut cursor).expect("hash succeeds")
            })
            .expect("spawn hashing thread");
        assert_eq!(handle.join().expect("hashing thread completes"), expected);
    }
}
