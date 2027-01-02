# Local Sync and Signed Sync Data Packs

The workstation keeps its own clean integrated SQLite database. Project data
reaches it in exactly two ways:

1. **Local sync** — import a clean snapshot of the selected project folder's
   database (and its model/result metadata) into the integrated database.
2. **Signed Sync Data Pack** — verify offline and atomically merge a signed
   zip snapshot (database + JSON model files + JSON result files) produced by
   the release pipeline.

Sync is **manual**: it runs when the analyst clicks *Sync now* (Settings or
TopBar) or switches the workspace in Settings. There is no background sync
loop, no remote polling and no automatic upload of evidence, labels or scans.

The offline IOC store (`<workspace>/data/ioc_store.db` by default) is
deliberately outside both paths: local sync snapshots only the workspace
database (`cases.db`) plus workstation `ws_*` tables, and Sync Data Packs carry
only the allow-listed `cases.db`, model JSON and result JSON payloads. IOC
feeds, indicators, observations and matches are never copied, purged, bundled
or installed by sync or data packs.

---

## Local sync pipeline (`src-tauri/src/sync.rs`)

1. **Lock and preconditions.** `sync_lock` serializes the sync. If a Python
   engine job is running, sync is refused with a clear message ("A Python
   engine job is still running…"). The workspace must contain
   `data/cases.db` (primary) or `cases.db` (fallback). Selecting
   `data/cases.db` itself in the folder picker resolves to its project root.
2. **Non-modifying snapshot.** The source database is opened without modification and copied
   with SQLite `VACUUM INTO` into `<app_data>/sync/workstation-<utc>-<uuid>.db`.
   The source file's SHA-256 is computed first; the source database is never
   written, vacuumed or modified in place.
3. **Normalize and purge.** The staged snapshot is switched to
   `PRAGMA journal_mode = DELETE`, its stale `ws_*` tables are dropped and
   recreated with the workstation schema, and `purge_removed_engines` removes
   every trace of the retired `host` / `host_web` engines (rows, dataset
   names, path tokens and nested JSON keys/strings).
4. **Preserve workstation state.** The live integrated database is attached
   without modification under the alias `live`. The following tables are copied into the
   staged snapshot with explicit column lists:
   `ws_meta`, `ws_scans` (labels/reports/evidence dirs), `ws_scan_artifacts`,
   `ws_jobs`, `ws_candidates`, `ws_trace_analyses` (local Trace Lab analyses,
   never synced project/case content), `ws_audit_log` (hash chain intact), plus
   any analyst-staged dataset registrations in `datasets`
   (`label_counts_json LIKE '%workstation_labeled_scans%'`). A row-count delta
   across content tables is computed for `SyncStatus.changed`. The sync status
   message and counts report preserved trace analysis records alongside scans
   and candidates.
5. **Atomic replacement with rollback.** Sidecar files (`-wal`, `-shm`,
   `-journal`) are removed. The current database is renamed to
   `workstation.db.prev`, the staged snapshot is renamed into place. The
   returned backup path is kept until commit succeeds.
6. **Commit metadata and audit.** `ws_meta` is updated (`workspace_root`,
   `last_synced_at`, `data_version` = first 16 hex chars of staged SHA-256,
   `data_sha256`, `source_db_sha256`, `source_db_path`, `source_commit`,
   `sync_message`, app/display versions, brand) and a `sync_completed` audit
   entry is appended.
7. **Success/failure.** On success the rollback backup is deleted. If the
   metadata/audit commit fails, `rollback_replacement` moves the failed
   database aside, restores `workstation.db.prev` (or re-renames it on
   failure) and returns an error stating the previous database was restored.
   Status is emitted on `sync:status`; failures also persist the error message
   in `ws_meta.sync_message`.

### Removed engines

`db.rs` defines the removed engine set as `host` and `host_web`. Purge/scrub
logic runs on every sync and covers:

- `runs` rows and model/dataset rows for those engines,
- dataset names `host_training_data` / `host_web_training_data`,
- path tokens such as `xgboost_host_model` / `host_feature_stats`,
- nested JSON keys/tokens (`xgboost_host`, `host_feature`, `host_training`,
  `host_web`, `host_model`) in JSON columns and embedded report strings.

The source result JSON files in the project were scrubbed as well, so
re-syncing cannot reintroduce removed engines. The clean seed
(`src-tauri/resources/seed.db`) and browser preview (`public/dev-data.json`)
are generated from the clean database and include an empty `trace_analyses`
list (`ws_trace_analyses` is workstation-owned and starts empty) plus the
explicitly activated trace model #23 (`xgboost_trace_model`, `validated_oof`)
with its default registry entry and manifest, alongside the existing active
models. They carry no raw WinMET/MALVADA reports, `.7z` archives or feature
stores.

### Trace Lab library and sync

`ws_trace_analyses` is a workstation-owned library of local Trace Lab analyses.
It follows the same rule as the other `ws_*` tables: local sync and data-pack
merges **preserve** existing trace analysis rows from the live integrated
database, while a pack's `payload/data/cases.db` cannot add, replace or read
them (the activated trace model row and registry metadata do come from the
source `cases.db`; the bundled seed ships model #23). Trace analyses never
enter the project/case database, are never written
into a signed Sync Data Pack by `.github/scripts/build_data_pack.py`, and are
never imported into training automatically. A saved analysis is family-only
local history (payload + optional family score), with `trace_analysis_saved` /
`trace_analysis_deleted` audit entries.

### SyncStatus

`get_sync_status` and `sync_now` return:

```json
{
  "state": "synced | syncing | offline | error | preview",
  "last_synced_at": "ISO-8601 or null",
  "data_version": "first 16 hex chars of staged DB SHA-256",
  "source_commit": "workspace git commit or null",
  "message": "human-readable status",
  "changed": 0,
  "update_available": true,
  "latest_app_version": "optional"
}
```

`update_available` / `latest_app_version` are merged from updater checks
without clobbering sync fields (see [UPDATER_AND_SIGNING.md](UPDATER_AND_SIGNING.md)).

---

## Signed Sync Data Pack format

A Sync Data Pack is a zip archive with a deterministic entry order and
fixed zip timestamps (1980-01-01), built by `.github/scripts/build_data_pack.py`.

### Archive layout

```
manifest.json
manifest.json.sig
payload/data/cases.db                         (required)
payload/backend/app/models/<name>.json        (flat, *.json only; includes the
                                               activated xgboost_trace_model.json)
payload/data/results/<any relative path>.json (*.json only)
```

No other entries are permitted. Directories, duplicate names, unlisted files
and path traversal (`..`, absolute paths, `\`, `:`, NUL) are rejected.

### Limits enforced by the verifier

| Limit | Value |
| --- | --- |
| Manifest size | 4 MiB |
| Signature size | 64 KiB |
| Archive entries | ≤ 4096 payload files + 32 extra (manifest/signature/overhead) |
| Files listed in manifest | 1 – 4096 |
| Payload path length | ≤ 260 bytes |
| Payload path characters | `A-Z a-z 0-9 . _ -` per segment |
| Total uncompressed payload | ≤ 2 GiB |
| Per-entry read | bounded by `take(max + 1)` so a lying compressed stream cannot expand unbounded in memory |

### Manifest (`manifest.json`)

```json
{
  "format": "forensic-sync-data-pack",
  "schema_version": 1,
  "pack_version": "1.2.0-beta.2",
  "app_version": "1.2.0-beta.2",
  "created_at": "2027-01-02T00:00:00Z",
  "source_commit": "<40-hex git sha or 'unknown'>",
  "thresholds": { "malicious": 80, "suspicious_high": 65, "suspicious_low": 55 },
  "notes": "…",
  "files": [
    { "path": "payload/data/cases.db", "size": 123, "sha256": "<64 lower hex>" }
  ]
}
```

`pack_version` and `app_version` are restricted to 1–80 characters from
`[A-Za-z0-9._-+]`. `files` must list each file once, must include
`payload/data/cases.db`, and the archive must contain exactly the listed
entries plus `manifest.json` and `manifest.json.sig`. The example shows the
`1.2.0-beta.2` release pack; the earlier immutable `1.2.0-beta.1` pack remains
published under `v1.2.0-beta.1`.

### Signature (`manifest.json.sig`)

- Produced by `npx tauri signer sign <pack>/manifest.json --app-version <version>`
  using the same Tauri updater signing key.
- The file is the base64 text of a standard minisign signature whose trusted
  comment is `timestamp:<unix>\tfile:manifest.json\tversion:<app_version>`.
- Verification in Rust (`minisign_verify::PublicKey::verify(..., allow_legacy=true)`)
  checks the key id, the Ed25519 signature over `manifest.json` bytes **and**
  the global signature over `(signature || trusted_comment)`, so the trusted
  comment is cryptographically bound to the manifest.
- `verify_version_binding` requires the trusted comment's `version:` field to
  be present and exactly equal to the manifest's `app_version`.
- The public key comes from the embedded `tauri.conf.json`
  `plugins.updater.pubkey`; a build with the placeholder key refuses all pack
  verification/installation.

### Programmatic packaging (`.github/scripts/build_data_pack.py`)

Two stages so the release workflow can sign between them:

```bash
# Stage payload + manifest.json (filters removed-engine models/results, non-JSON)
python .github/scripts/build_data_pack.py prepare \
  --source-db data/cases.db \
  --models-dir backend/app/models \
  --results-dir data/results \
  --out-dir "$PACK_DIR" \
  --pack-version "$VERSION" --app-version "$VERSION" \
  --source-commit "$GITHUB_SHA" --notes "…"

# Sign manifest.json (creates manifest.json.sig next to it)
npx tauri signer sign "$PACK_DIR/manifest.json" --app-version "$VERSION"

# Verify staged hashes/signature file shape and write the deterministic zip
python .github/scripts/build_data_pack.py package \
  --dir "$PACK_DIR" \
  --output "$RUNNER_TEMP/release-assets/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_${VERSION}_sync_data_pack.zip"
```

`prepare` validates the source database without modifying it (`PRAGMA integrity_check`,
required `cases`, `runs`, `models` tables), limits each source file to 512 MiB
and the total payload to 2 GiB, and skips removed-engine model/result paths
(tokens `host_web`, `xgboost_host`, `host_feature`, `host_training`,
`host_model`). `package` re-checks staged file sizes and SHA-256 hashes,
rejects unlisted files, requires a syntactically valid signature file, and
writes the zip atomically via a `.tmp` + `os.replace`.

---

## Verification and installation in the app

### Check (verification only)

`Settings → Sync Data Pack channel → Check data pack.` opens a native `.zip`
picker and calls `check_data_pack(path)`, which:

- Opens the selected file once, hashes it, rewinds, and parses the zip from
  the same file handle (avoids re-open TOCTOU).
- Reads `manifest.json` and `manifest.json.sig`, verifies the minisign
  signature and the version binding, parses and validates the manifest
  (format, schema version, versions, files, sizes, SHA-256 shapes, allow-list
  paths, archive-vs-manifest entry set equality).
- Reads every payload entry with bounded memory and verifies byte length and
  SHA-256 against the manifest.
- Performs **no extraction, no database writes and no network access**.
- Returns a verification summary: `ok`, `format`, `schema_version`,
  `pack_version`, `created_at`, `app_version`, `source_commit`, `notes`,
  `manifest_sha256`, `zip_path`, `zip_sha256`, `signature_verified`,
  `signature_trusted_comment`, `files` (`path`, `size`, `sha256`),
  `file_count`, `total_bytes`, `requires_confirmation`, `note`.

### Install (explicit confirmation)

After verification succeeds the UI shows the summary and an *Install verified
pack.* button. Clicking it requires explicit confirmation and then calls
`install_data_pack(path)`, which:

1. Refuses while a Python engine job is running.
2. Re-verifies the archive while extracting verified files only into a fresh
   `<app_data>/data-packs/.staging-<uuid>/` directory (files created with
   `create_new`, flushed with `sync_all`).
3. Verifies the extracted `data/cases.db` without modifying it using
   `PRAGMA integrity_check` and checks required tables `cases`, `runs`,
   `models`.
4. Moves the staging directory to a durable
   `<app_data>/data-packs/pack-<version>-<manifest-hash12>/` (with a random
   suffix if it already exists).
5. Calls `sync_workspace_pack`, i.e. the same locked atomic pipeline as local
   sync, with the pack directory as workspace root. This preserves all
   `ws_*` state and the audit chain, purges removed engines and rolls back to
   the previous database if the commit fails.
6. Appends two audit entries: `sync_completed` (with `source_commit`,
   `row_count_delta`, purged count, counts) and `data_pack_installed` (pack
   version, manifest SHA-256, zip SHA-256, trusted comment, file list,
   extraction directory, note). Failures are reported; a verified pack
   directory may remain on disk after a late failure if the database already
   referenced it.

### What packs never do

- Nothing in a pack is executed. Only SQLite data and JSON files are
  materialized; executable/script/config paths are rejected by the allow-list.
- Packs are **not** fetched or polled from the network automatically. They are
  explicitly selected local files.
- Packs never carry or overwrite the local Trace Lab library (`ws_trace_analyses`)
  or raw WinMET/MALVADA reports/feature stores; preserved trace analyses come
  only from the analyst's existing integrated database. A pack does carry the
  activated `xgboost_trace_model.json` artifact under
  `payload/backend/app/models/` like other deployed model JSON files; it is
  hash-verified and never executed.
- Packs do not certify truth or replace analyst judgement; they carry clean
  snapshots signed by the project's release key.

### Automated tests

- `src-tauri/src/data_pack.rs` unit tests: Tauri-generated signature vector
  verification, tampered manifest/signature rejection, allow-list path
  checks, version directory sanitization, trusted-comment version binding.
- `GUIWorkStation/scripts/tests/test_release_scripts.py` tests:
  deterministic packaging, removed-engine filtering, tampered file/extra
  file/unsafe manifest path rejection, missing signature rejection, and
  allow-list parity between Python and Rust.
