//! Signed Sync Data Packs: offline signature + hash verification and atomic
//! import of clean DB/model/result snapshots.
//!
//! A pack is a zip archive containing `manifest.json`, its minisign/Ed25519
//! signature in `manifest.json.sig` (same signing key as the Tauri updater) and
//! a signed `payload/` tree. The manifest lists every payload file with its
//! SHA-256 and byte size. Verification happens before anything is extracted:
//! the signature is checked against the public key embedded in
//! `tauri.conf.json`, every listed file is hashed, and only an explicit allow
//! list of paths (`payload/data/cases.db`, JSON models, JSON results) is
//! accepted. Nothing in a pack is ever executed.
//!
//! Installation extracts the verified files into a fresh directory under the
//! application data folder, validates the SQLite snapshot without modifying it, then hands
//! that directory to the same locked atomic sync pipeline used for local
//! workspace sync (snapshot, preserve `ws_*` state, purge removed engines,
//! replace with rollback, audit). The previous database is restored if the
//! replacement fails.
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use minisign_verify::{PublicKey, Signature};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, State};

use crate::db;
use crate::state::{AppState, SyncStatus};
use crate::sync::{self, PackSyncInfo};

const PACK_FORMAT: &str = "forensic-sync-data-pack";
const PACK_SCHEMA_VERSION: u64 = 1;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;
const MAX_PACK_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_PACK_FILES: usize = 4096;
const MAX_PACK_ARCHIVE_ENTRIES: usize = MAX_PACK_FILES + 32;

/// The Tauri configuration is embedded at compile time so the release build
/// carries the updater/data-pack public key patched in by the release workflow.
const TAURI_CONF: &str = include_str!("../tauri.conf.json");

struct PackFile {
    path: String,
    sha256: String,
    size: u64,
}

struct VerifiedPack {
    manifest: Value,
    manifest_sha256: String,
    signature_trusted_comment: String,
    zip_sha256: String,
    files: Vec<PackFile>,
}

fn updater_pubkey() -> Result<String, String> {
    let config: Value = serde_json::from_str(TAURI_CONF).map_err(|error| {
        format!("Could not parse the embedded Tauri configuration for data pack verification: {error}")
    })?;
    let key = config
        .pointer("/plugins/updater/pubkey")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if key.is_empty() || key.contains("REPLACE_WITH") {
        return Err(
            "Sync Data Pack verification is not configured: the Tauri updater public key is still a placeholder. Build the app with the release signing public key.".to_string(),
        );
    }
    Ok(key.to_string())
}

fn verify_manifest_signature(
    pubkey_raw: &str,
    manifest_bytes: &[u8],
    signature_raw: &str,
) -> Result<String, String> {
    let pubkey_decoded = base64::engine::general_purpose::STANDARD
        .decode(pubkey_raw.trim())
        .map_err(|error| format!("The configured updater public key is not valid base64: {error}"))?;
    let pubkey_text = String::from_utf8(pubkey_decoded)
        .map_err(|_| "The configured updater public key is not valid UTF-8 minisign text.".to_string())?;
    let public_key = PublicKey::decode(&pubkey_text)
        .map_err(|error| format!("The configured updater public key is not a valid minisign key: {error}"))?;

    let signature_decoded = base64::engine::general_purpose::STANDARD
        .decode(signature_raw.trim())
        .map_err(|error| format!("The Sync Data Pack manifest signature is not valid base64: {error}"))?;
    let signature_text = String::from_utf8(signature_decoded)
        .map_err(|_| "The Sync Data Pack manifest signature is not valid UTF-8 minisign text.".to_string())?;
    let signature = Signature::decode(&signature_text)
        .map_err(|error| format!("The Sync Data Pack manifest signature is malformed: {error}"))?;
    public_key.verify(manifest_bytes, &signature, true).map_err(|error| {
        format!("The Sync Data Pack manifest signature could not be verified with the configured updater public key: {error}")
    })?;
    Ok(signature.trusted_comment().to_string())
}

fn read_zip_entry(
    archive: &mut zip::ZipArchive<File>,
    name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let entry = archive
        .by_name(name)
        .map_err(|error| format!("The data pack is missing or cannot open required entry '{name}': {error}"))?;
    if entry.is_dir() {
        return Err(format!("Data pack entry '{name}' is a directory, not a file."));
    }
    if entry.size() > max_bytes {
        return Err(format!(
            "Data pack entry '{name}' declares {} bytes, above the {} byte limit for this entry.",
            entry.size(),
            max_bytes
        ));
    }
    let capacity = entry.size().min(1024 * 1024) as usize;
    let mut bytes = Vec::with_capacity(capacity);
    // Read at most one byte past the declared limit so a zip bomb cannot
    // expand arbitrarily in memory even if the compressed stream lies about
    // its uncompressed size.
    let mut limited = entry.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read data pack entry '{name}': {error}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "Data pack entry '{name}' expands beyond the {} byte limit for this entry.",
            max_bytes
        ));
    }
    Ok(bytes)
}

fn valid_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Only the SQLite snapshot, JSON model artifacts and JSON result records are
/// accepted. Every segment is restricted to safe ASCII characters so the
/// extracted relative path can never escape the staging directory.
fn safe_payload_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 260
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
    {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.first().copied() != Some("payload") || parts.len() < 2 {
        return false;
    }
    if parts.iter().any(|part| {
        part.is_empty()
            || *part == "."
            || *part == ".."
            || !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    }) {
        return false;
    }
    if path == "payload/data/cases.db" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("payload/backend/app/models/") {
        return !rest.is_empty() && rest.ends_with(".json") && !rest.contains('/');
    }
    if let Some(rest) = path.strip_prefix("payload/data/results/") {
        return !rest.is_empty() && rest.ends_with(".json");
    }
    false
}

fn relative_under(root: &Path, relative: &str) -> PathBuf {
    let mut target = root.to_path_buf();
    for part in relative.split('/') {
        target.push(part);
    }
    target
}

fn verify_version_binding(trusted_comment: &str, app_version: &str) -> Result<(), String> {
    let signed_version = trusted_comment
        .split('\t')
        .find_map(|field| field.strip_prefix("version:"))
        .map(str::trim)
        .unwrap_or("");
    if signed_version.is_empty() {
        return Err(
            "The Sync Data Pack manifest signature is not bound to an app_version. Sign the manifest with `tauri signer sign --app-version <version>`."
                .to_string(),
        );
    }
    if signed_version != app_version {
        return Err(format!(
            "The Sync Data Pack signature is bound to app version '{signed_version}', but the signed manifest declares app_version '{app_version}'."
        ));
    }
    Ok(())
}

fn valid_app_version(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 80
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

fn load_and_verify(
    path: &Path,
    extract_root: Option<&Path>,
    pubkey_raw: &str,
) -> Result<VerifiedPack, String> {
    let mut file = File::open(path)
        .map_err(|error| format!("Could not open the selected data pack '{}': {error}", path.display()))?;
    let zip_sha256 = crate::util::sha256_reader(&mut file)
        .map_err(|error| format!("Could not hash the selected data pack file: {error}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|error| format!("Could not rewind the selected data pack file: {error}"))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| format!("The selected file is not a readable Sync Data Pack zip archive: {error}"))?;
    if archive.len() > MAX_PACK_ARCHIVE_ENTRIES {
        return Err(format!(
            "The data pack archive declares {} entries, above the limit of {MAX_PACK_ARCHIVE_ENTRIES}.",
            archive.len()
        ));
    }

    let manifest_bytes = read_zip_entry(&mut archive, "manifest.json", MAX_MANIFEST_BYTES)?;
    let manifest_sha256 = crate::util::sha256_bytes(&manifest_bytes);
    let signature_bytes = read_zip_entry(&mut archive, "manifest.json.sig", MAX_SIGNATURE_BYTES)?;
    let signature_text = String::from_utf8(signature_bytes)
        .map_err(|_| "The data pack manifest signature is not valid UTF-8 text.".to_string())?;
    let signature_trusted_comment =
        verify_manifest_signature(pubkey_raw, &manifest_bytes, &signature_text)?;

    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("The signed data pack manifest is not valid JSON: {error}"))?;
    let format = manifest.get("format").and_then(Value::as_str).unwrap_or("");
    if format != PACK_FORMAT {
        return Err(format!(
            "Unsupported data pack format '{format}'. Expected '{PACK_FORMAT}'."
        ));
    }
    let schema_version = manifest
        .get("schema_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if schema_version != PACK_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported Sync Data Pack schema version {schema_version}. This build supports version {PACK_SCHEMA_VERSION}."
        ));
    }
    let app_version = manifest
        .get("app_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if !valid_app_version(app_version) {
        return Err(
            "The signed data pack manifest has a missing or invalid app_version.".to_string(),
        );
    }
    verify_version_binding(&signature_trusted_comment, app_version)?;
    let pack_version = manifest
        .get("pack_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if pack_version.is_empty()
        || pack_version.len() > 80
        || !pack_version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return Err("The signed data pack manifest has a missing or invalid pack_version.".to_string());
    }

    let files_value = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "The signed data pack manifest has no files list.".to_string())?;
    if files_value.is_empty() || files_value.len() > MAX_PACK_FILES {
        return Err(format!(
            "The signed data pack manifest must list between 1 and {MAX_PACK_FILES} files."
        ));
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<PackFile> = Vec::with_capacity(files_value.len());
    let mut total_bytes: u64 = 0;
    for item in files_value {
        let file_path = item.get("path").and_then(Value::as_str).unwrap_or("");
        if !safe_payload_path(file_path) {
            return Err(format!(
                "The signed data pack manifest lists an unsupported or unsafe path '{file_path}'. Only payload/data/cases.db, payload/backend/app/models/*.json and payload/data/results/**/*.json are allowed."
            ));
        }
        if !seen.insert(file_path.to_string()) {
            return Err(format!(
                "The signed data pack manifest lists '{file_path}' more than once."
            ));
        }
        let sha256 = item
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if !valid_sha256(&sha256) {
            return Err(format!(
                "The signed data pack manifest has a missing or invalid SHA-256 for '{file_path}'."
            ));
        }
        let size = item
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("The signed data pack manifest has no valid size for '{file_path}'."))?;
        if size > MAX_PACK_UNCOMPRESSED_BYTES {
            return Err(format!(
                "Data pack file '{file_path}' declares {size} bytes, above the {} byte pack limit.",
                MAX_PACK_UNCOMPRESSED_BYTES
            ));
        }
        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| "The data pack size total overflowed.".to_string())?;
        if total_bytes > MAX_PACK_UNCOMPRESSED_BYTES {
            return Err(format!(
                "The data pack declares more than the {} byte uncompressed limit.",
                MAX_PACK_UNCOMPRESSED_BYTES
            ));
        }
        files.push(PackFile {
            path: file_path.to_string(),
            sha256,
            size,
        });
    }
    if !seen.contains("payload/data/cases.db") {
        return Err(
            "The signed data pack manifest must include the required payload/data/cases.db snapshot."
                .to_string(),
        );
    }

    // The archive must contain exactly the signed manifest, its signature and
    // the listed payload files: no duplicate names and no unlisted extras.
    let mut listed: BTreeSet<String> = BTreeSet::new();
    listed.insert("manifest.json".to_string());
    listed.insert("manifest.json.sig".to_string());
    listed.extend(files.iter().map(|file| file.path.clone()));
    let mut archive_names: BTreeSet<String> = BTreeSet::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| format!("The data pack archive contains an unreadable entry: {error}"))?;
        if entry.is_dir() {
            return Err(format!(
                "The data pack archive contains an unexpected directory entry '{}'.",
                entry.name()
            ));
        }
        let name = entry.name().to_string();
        if !archive_names.insert(name.clone()) {
            return Err(format!("The data pack archive contains duplicate entry '{name}'."));
        }
        if !listed.contains(&name) {
            return Err(format!(
                "The data pack archive contains an entry not listed in the signed manifest: '{name}'."
            ));
        }
    }
    for expected in &listed {
        if !archive_names.contains(expected) {
            return Err(format!(
                "The data pack archive is missing the signed manifest entry '{expected}'."
            ));
        }
    }

    for entry in &files {
        let bytes = read_zip_entry(&mut archive, &entry.path, entry.size)?;
        let actual_sha256 = crate::util::sha256_bytes(&bytes);
        if bytes.len() as u64 != entry.size || actual_sha256 != entry.sha256 {
            return Err(format!(
                "Integrity check failed for data pack file '{}' (expected {} bytes / sha256 {}, got {} bytes / sha256 {}).",
                entry.path,
                entry.size,
                entry.sha256,
                bytes.len(),
                actual_sha256
            ));
        }
        if let Some(root) = extract_root {
            let relative = entry.path.strip_prefix("payload/").unwrap_or("");
            let target = relative_under(root, relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    format!(
                        "Could not create the staging directory for '{}': {error}",
                        entry.path
                    )
                })?;
            }
            let mut output = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|error| {
                    format!(
                        "Could not write verified data pack file '{}' to staging: {error}",
                        entry.path
                    )
                })?;
            output.write_all(&bytes).map_err(|error| {
                format!(
                    "Could not write verified data pack file '{}' to staging: {error}",
                    entry.path
                )
            })?;
            output.sync_all().map_err(|error| {
                format!(
                    "Could not flush verified data pack file '{}' to disk: {error}",
                    entry.path
                )
            })?;
        }
    }

    Ok(VerifiedPack {
        manifest,
        manifest_sha256,
        signature_trusted_comment,
        zip_sha256,
        files,
    })
}

fn pack_files_json(files: &[PackFile]) -> Value {
    Value::Array(
        files
            .iter()
            .map(|file| {
                json!({
                    "path": &file.path,
                    "size": file.size,
                    "sha256": &file.sha256,
                })
            })
            .collect(),
    )
}

fn pack_summary(verified: &VerifiedPack, path: &Path) -> Value {
    let manifest = &verified.manifest;
    let total_bytes: u64 = verified.files.iter().map(|file| file.size).sum();
    json!({
        "ok": true,
        "format": PACK_FORMAT,
        "schema_version": PACK_SCHEMA_VERSION,
        "pack_version": manifest.get("pack_version").cloned().unwrap_or(Value::Null),
        "created_at": manifest.get("created_at").cloned().unwrap_or(Value::Null),
        "app_version": manifest.get("app_version").cloned().unwrap_or(Value::Null),
        "source_commit": manifest.get("source_commit").cloned().unwrap_or(Value::Null),
        "notes": manifest.get("notes").cloned().unwrap_or(Value::Null),
        "manifest_sha256": &verified.manifest_sha256,
        "zip_path": path.to_string_lossy(),
        "zip_sha256": &verified.zip_sha256,
        "signature_verified": true,
        "signature_trusted_comment": &verified.signature_trusted_comment,
        "files": pack_files_json(&verified.files),
        "file_count": verified.files.len(),
        "total_bytes": total_bytes,
        "requires_confirmation": true,
        "note": "minisign/Ed25519 signature and per-file SHA-256 hashes were verified offline. Nothing was extracted, installed or uploaded by this check.",
    })
}

fn validate_pack_database(db_file: &Path) -> Result<(), String> {
    let conn = db::open_readonly(db_file)
        .map_err(|error| format!("The data pack database could not be opened for verification: {error}"))?;
    let mut stmt = conn
        .prepare("PRAGMA integrity_check")
        .map_err(|error| format!("The data pack database integrity check could not start: {error}"))?;
    let messages: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| format!("The data pack database integrity check failed: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("The data pack database integrity check failed: {error}"))?;
    drop(stmt);
    if messages.len() != 1 || !messages[0].eq_ignore_ascii_case("ok") {
        let detail = if messages.is_empty() {
            "no result".to_string()
        } else {
            messages.join("; ")
        };
        return Err(format!(
            "The data pack database failed PRAGMA integrity_check: {detail}"
        ));
    }
    for table in ["cases", "runs", "models"] {
        if !db::table_exists(&conn, table) {
            return Err(format!(
                "The data pack database is missing the required '{table}' table."
            ));
        }
    }
    Ok(())
}

fn sanitized_version(version: &str) -> String {
    let cleaned: String = version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "pack".to_string()
    } else {
        cleaned
    }
}

fn install_data_pack_impl(app: &AppHandle, raw_path: &str) -> Result<SyncStatus, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("No Sync Data Pack file was selected.".to_string());
    }
    let path = PathBuf::from(trimmed);
    let state = app.state::<AppState>();
    let pubkey = updater_pubkey()?;
    if state.has_running_jobs() {
        return Err(
            "A Python engine job is still running. Wait for it to finish or cancel it before installing a Sync Data Pack."
                .to_string(),
        );
    }

    let packs_root = state.data_dir.join("data-packs");
    fs::create_dir_all(&packs_root)
        .map_err(|error| format!("Could not create the data pack directory: {error}"))?;
    let staging = packs_root.join(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&staging)
        .map_err(|error| format!("Could not create the data pack staging directory: {error}"))?;

    let verified = match load_and_verify(&path, Some(&staging), &pubkey) {
        Ok(verified) => verified,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };

    let staged_db = staging.join("data").join("cases.db");
    if !staged_db.is_file() {
        let _ = fs::remove_dir_all(&staging);
        return Err("The verified data pack did not contain data/cases.db after extraction.".to_string());
    }
    if let Err(error) = validate_pack_database(&staged_db) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    let pack_version = verified
        .manifest
        .get("pack_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let short_hash: String = verified.manifest_sha256.chars().take(12).collect();
    let mut final_dir = packs_root.join(format!(
        "pack-{}-{}",
        sanitized_version(&pack_version),
        short_hash
    ));
    if final_dir.exists() {
        final_dir = packs_root.join(format!(
            "pack-{}-{}-{}",
            sanitized_version(&pack_version),
            short_hash,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
    }
    if let Err(error) = fs::rename(&staging, &final_dir) {
        let _ = fs::remove_dir_all(&staging);
        return Err(format!("Could not finalize the verified data pack workspace: {error}"));
    }

    let source_commit = verified
        .manifest
        .get("source_commit")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let audit_detail = json!({
        "source": "signed_sync_data_pack",
        "schema_version": PACK_SCHEMA_VERSION,
        "created_at": verified.manifest.get("created_at").cloned().unwrap_or(Value::Null),
        "app_version": verified.manifest.get("app_version").cloned().unwrap_or(Value::Null),
        "source_commit": source_commit.clone().map(Value::String).unwrap_or(Value::Null),
        "pack_zip_path": path.to_string_lossy(),
        "pack_zip_sha256": &verified.zip_sha256,
        "signature_verified": true,
        "signature_trusted_comment": &verified.signature_trusted_comment,
        "files": pack_files_json(&verified.files),
        "payload_extracted_to": final_dir.to_string_lossy(),
        "note": "Signed Sync Data Pack verified offline (minisign/Ed25519), checked file-by-file with SHA-256, validated with SQLite integrity_check, then merged through the locked atomic snapshot pipeline. Only DB, JSON model and JSON result files were materialized; no pack content was executed. Workstation scans, analyst labels, candidates and the audit chain were preserved.",
    });
    let pack_info = PackSyncInfo {
        pack_version: pack_version.clone(),
        manifest_sha256: verified.manifest_sha256.clone(),
        source_commit,
        audit_detail,
    };

    match sync::sync_workspace_pack(app, state.inner(), &final_dir, &pack_info) {
        Ok(status) => Ok(status),
        Err(error) => {
            // Keep the materialized pack: if the failure happened after the
            // database replacement, the integrated DB may already reference
            // this workspace directory. The atomic pipeline restores the
            // previous database on replacement failure; leftover verified
            // pack directories are harmless and can be pruned manually.
            Err(error)
        }
    }
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------
#[tauri::command]
pub fn check_data_pack(state: State<'_, AppState>, path: String) -> Result<Value, String> {
    state.require_elevated()?;
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("No Sync Data Pack file was selected.".to_string());
    }
    let path = PathBuf::from(trimmed);
    let pubkey = updater_pubkey()?;
    let verified = load_and_verify(&path, None, &pubkey)?;
    Ok(pack_summary(&verified, &path))
}

#[tauri::command]
pub async fn install_data_pack(app: AppHandle, path: String) -> Result<SyncStatus, String> {
    {
        let state = app.state::<AppState>();
        state.require_elevated()?;
    }
    let task_app = app.clone();
    tauri::async_runtime::spawn_blocking(move || install_data_pack_impl(&task_app, &path))
        .await
        .map_err(|error| format!("The data pack task could not be joined: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public test vector generated with `tauri signer generate` and
    // `tauri signer sign --app-version 1.0.0-beta.1`. The matching private key
    // was temporary and is intentionally not stored in the repository.
    const TEST_PUBKEY_B64: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEZEM0UzOURENDEwRkJGRDIKUldUU3Z3OUIzVGsrL1U2bDVjeENDVUJDTlRScCtFYUV0ZzZqcGtydFRCOEEzZCt4cHNQVlJPNXYK";
    const TEST_SIGNATURE_B64: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUU3Z3OUIzVGsrL2IwT2lIRnJ4MUxtc3ZreFp5MlFRSTZzWTFZb1MyNHhnNmwyR1VXa3NGQzdaemFQR0V3K2FIUnR0a1RuQy9kN1A1UVRoUDZiajNtOEppcjVhUVQ4dkEwPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk3NjE0MjcwCWZpbGU6bWFuaWZlc3QuanNvbgl2ZXJzaW9uOjEuMC4wLWJldGEuMQpnUjRXTHB0aXRtUkdwOGIxL25wYzJFbXZvQlBmazdrdXNZb0NmWUJHN3B3ZTBaTGZ6dlFOUUVHYmg2RmZWWUVEcWwyVFlaMkUra05kUTdWb1RkbVRCdz09Cg==";
    const TEST_MANIFEST: &[u8] = b"\xef\xbb\xbf{\"hello\":\"world\"}";

    #[test]
    fn verifies_tauri_signed_manifest() {
        let trusted = verify_manifest_signature(TEST_PUBKEY_B64, TEST_MANIFEST, TEST_SIGNATURE_B64)
            .expect("the Tauri-produced signature must verify");
        assert!(trusted.contains("version:1.0.0-beta.1"));
    }

    #[test]
    fn rejects_tampered_manifest_or_signature() {
        assert!(verify_manifest_signature(TEST_PUBKEY_B64, b"{\"hello\":\"evil\"}", TEST_SIGNATURE_B64).is_err());
        assert!(verify_manifest_signature(TEST_PUBKEY_B64, TEST_MANIFEST, "not-base64").is_err());
    }

    #[test]
    fn allows_only_expected_payload_paths() {
        assert!(safe_payload_path("payload/data/cases.db"));
        assert!(safe_payload_path("payload/backend/app/models/xgboost_eventlog_model.json"));
        assert!(safe_payload_path("payload/data/results/run_1/test.json"));
        assert!(!safe_payload_path("payload/data/results/../../etc/passwd.json"));
        assert!(!safe_payload_path("payload/data/cases.db/extra"));
        assert!(!safe_payload_path("payload/engine/forensic-engine.exe"));
        assert!(!safe_payload_path("payload/backend/app/models/nested/model.json"));
        assert!(!safe_payload_path("payload/backend/app/models/script.py"));
        assert!(!safe_payload_path("payload/data/results/windows\\evil.json"));
        assert!(!safe_payload_path("manifest.json"));
    }

    #[test]
    fn sanitizes_pack_version_for_directory_names() {
        assert_eq!(sanitized_version("1.0.0-beta.1/data"), "1.0.0-beta.1_data");
        assert_eq!(sanitized_version("..\\.."), ".._..");
        assert_eq!(sanitized_version(""), "pack");
    }

    #[test]
    fn binds_signature_version_to_manifest_app_version() {
        let comment = "timestamp:1797614270\tfile:manifest.json\tversion:1.0.0-beta.1";
        assert!(verify_version_binding(comment, "1.0.0-beta.1").is_ok());
        assert!(verify_version_binding(comment, "1.0.0-beta.2").is_err());
        assert!(verify_version_binding("timestamp:1\tfile:manifest.json", "1.0.0-beta.1").is_err());
        assert!(valid_app_version("1.0.0-beta.1"));
        assert!(!valid_app_version("1.0.0 beta"));
        assert!(!valid_app_version(""));
    }
}
