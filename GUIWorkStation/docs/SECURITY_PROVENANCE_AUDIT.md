# Security, Provenance and Audit

AI-Assisted Digital Forensic Investigation and Intelligent Case Management System is a forensic workstation. This document
records the trust model, integrity guarantees and the exact boundaries of what
the application does and does not do.

---

## Trust model

| Boundary | Trust / control |
| --- | --- |
| Analyst's workspace & evidence | Owned by the analyst. Source databases are opened without modification; sync snapshots via `VACUUM INTO`. Nothing on the host is modified by a Machine Test scan. The desktop EXE requires an elevated Administrator token at startup; a non-elevated launch shows Access Denied and privileged commands enforce the same guard in Rust. Optional Microsoft Sysmon installation is a separate, explicitly confirmed host change handled by `sysmon.rs`. |
| Optional Sysmon install | Only runs on Windows from the explicit Machine Test `Install Sysmon` action after EULA acceptance and confirmation. Downloads the official Microsoft Sysmon archive over HTTPS, checks the final redirect stays on a Microsoft host, bounds archive/entry sizes, extracts only root `Sysmon64.exe`, requires a valid Microsoft Authenticode signature before execution, refuses when Sysmon is already present, installs with the bundled conservative config and records start/success/failure in the audit chain. |
| Integrated workstation database | App-owned SQLite file at `<app_data>/workstation.db`. All mutations go through Rust commands; the renderer has no direct filesystem/DB access. |
| Python engine sidecar | Executes ML/parser/acquisition code with the Administrator privileges of the elevated workstation process. Treat `forensic-engine.exe` / `engine/` as application code; it is not a sandbox. It receives one request per process and never writes the integrated database. |
| Renderer (webview) | Runs the bundled React build under a strict CSP (`tauri.conf.json` `app.security.csp`). Commands are allow-listed in `src-tauri/src/lib.rs`; capabilities grant `dialog`, `opener`, `process`, `updater` and `core:default` only to the `main` window. |
| Signing key | Single Tauri/minisign (Ed25519) publisher key signs both the installer updater artifact and Sync Data Pack manifests. Public key is embedded at compile time; private key and password exist only as GitHub Actions secrets (never committed). |
| Sync Data Pack | Untrusted input until verified offline: signature, version binding, allow-listed paths, exact entry set, size/hash per file, SQLite integrity. Nothing in a pack is executed. |
| Discord Rich Presence (optional) | Enabled by default and controlled by the Settings toggle. The Rust host connects only to the local Discord desktop IPC pipe with the public application ID; no bot, login, token, server or outbound network call is involved. Renderer input is limited to allow-listed activity tokens mapped to hard-coded generic text in Rust. |
| Behavior Trace inputs (WinMET/MALVADA reports, label files) | Untrusted files until parsed: Trace Lab and trace training read **extracted** CAPE JSON reports and optional consensus/label JSON through a bounded pure-stdlib parser (64 MiB per report, UTF-8-sig JSON object with report markers). Samples are never executed and `.7z` archives are never opened (extract them separately first; direct `.7z` paths are rejected). Label/verdict fields are excluded from features, `(n/a)`/empty labels are excluded, and consensus files keep only 64-hex sample keys. No raw dataset, feature store or archives are bundled in the repository, installer, seed, preview or data pack. The single explicitly activated trace model #23 (`xgboost_trace_model.json`, 90,834,497 bytes, SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`) and its provenance manifest are bundled as hash-verified model data in `backend/app/models/`, `src-tauri/resources/models/` and the seed registry; see the WinMET license caveat in [TRACE_LAB.md](TRACE_LAB.md). |
| IOC inputs and local store | Untrusted analyst-supplied local feed files (MalwareBazaar hash list/zip, recent CSV, generic CSV/JSON) and read-only evidence paths are parsed deterministically offline with bounded reads; malformed rows/feeds fail closed or are skipped with explicit counts/warnings. The store is a separate user-local SQLite file (`<workspace>/data/ioc_store.db` by default, override `IOC_STORE_PATH`/`--store`/`store_path`), never the integrated DB, `seed.db`, `cases.db` or a Sync Data Pack. There are no network calls, feed downloads, bundled indicators, training uses, feed delete/clear actions or writes to evidence; read-only status/query actions never create or modify a missing store and are not written to `ws_jobs`. The renderer reaches IOC only through `start_job` (`ioc_import`/`ioc_scan`) and elevated one-shot `ioc_store_status`/`ioc_query_store` commands. Browser preview is an empty read-only stub with no fake data. |

No telemetry, no cloud backend and no automatic upload of evidence, scans,
labels or workspace contents exists anywhere in the codebase. The optional
Discord Rich Presence feature shares only generic activity text with the
locally running Discord desktop client, as described below.

---

## Evidence integrity

### Machine Test (non-modifying scans; optional separate Sysmon installation)

- **Non-modifying sources only during scans:** `wevtutil` exports event channels;
  PowerShell/CIM queries command lines; Volatility 3 only reads an
  already-existing memory dump. Machine Test scans never stop/terminate
  processes, delete or modify logs/registry/files, change services, firewall/AV
  settings or host configuration, quarantine, or capture memory itself.
- **Curated memory plugin allow-list:** Machine Test never runs every
  Volatility plugin. It probes `vol --help` and runs only the curated Fast
  (`windows.info` + `windows.pslist` + `windows.malfind`, 10-feature partial
  vector) or Full (`windows.info` + nine scoring families, 49-feature vector)
  profile, plus explicitly selected optional deep plugins. Gated YARA plugins
  are listed but never selected because they require analyst-supplied rules.
  Registry dumping, `dumpfiles`, `hashdumps` and YARA scans without explicit
  rules/inputs are not run. Each plugin runs in an isolated subprocess with
  stdout/stderr redirected to bounded temporary files, a per-plugin timeout,
  an output-size cap and process-tree termination on timeout/cap violation.
  Required plugin absence/failure makes memory unavailable with the exact
  plugin name; optional plugin failure continues with explicit warnings and
  incomplete coverage. Raw per-plugin JSON and `memory_features.json` are
  written into the fresh scan directory and hashed; missing feature evidence
  is never silently zero-filled.
- **Optional Sysmon installation is separate, explicit and audited:** when
  Sysmon is missing, Machine Test offers an `Install Sysmon` control that opens
  a confirmation dialog. Nothing happens until the analyst accepts the Microsoft
  Sysinternals license terms and confirms. The Rust host downloads
  `https://download.sysinternals.com/files/Sysmon.zip` over HTTPS (redirects
  limited and restricted to Microsoft hosts), bounds archive/entry sizes,
  extracts only a root `Sysmon64.exe`, verifies via PowerShell
  `Get-AuthenticodeSignature` that the status is `Valid` with a Microsoft
  Windows Publisher/Microsoft Corporation subject, Microsoft Corporation issuer
  and a signer thumbprint before executing it, installs it with
  `-accepteula -i <bundled sysmon-config.xml>`, verifies the service, driver
  and `Microsoft-Windows-Sysmon/Operational` channel, and appends
  `sysmon_install_started`, `sysmon_installed` or `sysmon_install_failed`
  entries (with URLs, SHA-256 hashes, signature details, installer output and
  status). Existing Sysmon installations are never overwritten, installation
  is serialized in-process, and scans never trigger it. Declining leaves the
  channel reported honestly as unavailable. Installer work files are kept under
  `<app_data>/sysmon/installs/<install_id>/`; there is no automatic uninstall.
- **Fresh per-scan directory:** every scan writes into
  `<workspace>/evidence/machine_scans/<scan_id>/` created with
  `mkdir(exist_ok=False)`; each artifact is recorded in `ws_scan_artifacts`
  with engine, kind, name, path, **SHA-256** and size.
- **Honest unavailability:** missing tools, denied channels, missing dumps,
  missing Volatility and missing/failed required memory plugins (with the exact
  plugin name) are reported in `unavailable_sources`; the engine block is
  marked `available: false` and is never counted as benign evidence. Optional
  memory plugin failures/unavailability are surfaced as warnings with
  incomplete coverage. See `docs/ENGINE_PROTOCOL.md`.
- **Reports** written with `write_report` are written atomically (temp file +
  rename with backup/restore on Windows), re-read to verify the written
  SHA-256 matches the content, and recorded in the audit log
  (`report_exported`) with path, byte count and SHA-256.

### Behavior Trace (Trace Lab and candidate training)

- **Offline, non-executing analysis:** Trace Lab parses already-extracted CAPE JSON
  report files; it never runs samples, is not a sandbox, never opens `.7z` archives
  and has no live ETW/Sysmon capture. CAPE files inside a folder are processed in
  sorted order; `.7z` files present in a folder are ignored with a warning. The
  parser caps reports at **64 MiB**, validates a UTF-8-sig JSON object containing
  report markers, caps the analyst view (40 processes, 10 sample calls/process, 8
  top APIs/process, 12 entries per summary list, truncated strings) and emits
  warnings when processes/API calls/PE metadata are absent.
- **Leakage control:** `trace-behavior-v1` (84 fixed features) is built only from
  structural behaviour/PE shape signals. Label- and detection-bearing fields
  (`avclass_detection`, `detections`, `signatures`, YARA rule names, VirusTotal
  results, `clamiv`, `cape_type`) are never features. Family labels are selected
  separately by the documented consensus/embedded precedence; `(n/a)`/empty labels
  are excluded, family identity is case-folded, and non-hash keys in consensus label
  files are ignored.
- **Family-only persistence validation:** saved Trace Lab analyses live in the
  workstation-owned `ws_trace_analyses` table and are written only through Rust
  `save_trace_analysis` / `delete_trace_analysis`. Validation rejects a non-object
  analysis, invalid/over-long `analysis_id`, missing/non-object payload, any
  non-null `verdict`, `threat_level` or `risk_score` on payload or score, a payload
  not marked `feature_schema: "trace-behavior-v1"` / `family_only: true`, a non
  64-hex `sample_sha256`, anything other than exactly **84 finite numeric**
  features, an invalid `mode`, and scores that are not `family_only: true`, have no
  `predicted_family`, empty/duplicate/invalid probability entries (outside 0..1)
  or omit the predicted family. A null score is stored as SQL `NULL`. Upserts keep
  the original `created_at`. Audit entries `trace_analysis_saved` and
  `trace_analysis_deleted` record the action (`family_only: true`, local-only
  note).
- **Local-only library, preserved across sync:** `ws_trace_analyses` is copied from
  the live integrated database during local sync/pack merges like other `ws_*`
  state. It is never project/case content, never written into a Sync Data Pack by
  the pack builder, and never imported into training automatically. Seed/preview
  start with an empty `trace_analyses` list and ship trace model #23 activated
  in the registry.
- **Candidate-only training:** `trace_train` accepts a `trace-behavior-v1` feature
  store or raw extracted reports, requires explicit family labels, deduplicates by
  `sample_sha256`, requires ≥2 samples and ≥2 families, reports rare-class and
  imbalance warnings, and writes a brand-new candidate folder
  (`cand-trace-*` with `xgboost_trace_candidate.json` + `manifest.json`, hash
  re-verified). It records `family_only: true` and `candidate_only: true`,
  stores class names/schema/family-only flags as booster attributes, and never
  modifies active models or the registry. Nothing auto-promotes; scoring requires
  an explicitly active `trace` model. The bundled seed ships trace model #23
  explicitly activated as the default for `1.2.0-beta.2`.
- **Family-only scoring:** `trace_test` returns ranked family probabilities, top-3
  families and top feature contributions (`pred_contribs=True`), with explicit
  `family_only: true` and semantics text. It never emits a benign/malicious verdict,
  threat level or risk score, is not wired into Machine Test/Test Bench, and the
  `80/65/55` thresholds do not apply. Active-model validation warnings are surfaced.
- **No bundled raw data; active model artifact bundled:** the repository, installer,
  seed, preview and data packs contain no WinMET/MALVADA reports, `.7z` archives,
  consensus label files or feature-store files. The explicitly activated model #23
  artifact (`backend/app/models/xgboost_trace_model.json` + `.manifest.json`, copied
  byte-identically to `src-tauri/resources/models/`) is bundled model data and is
  hash-verified against its registry row (`validated_oof`). Dataset licensing
  signals conflict (Zenodo metadata `gpl-3.0-or-later` vs MDPI paper CC BY-NC 4.0);
  verify terms before use.

### IOC layer (local store, imports and scans)

- **Local-only / no network by construction:** `ioc_layer.py` imports only
  Python standard-library modules; there is no download, API lookup or remote
  sync path. Capabilities advertise `local_only: true`, `network_calls: 0`,
  `deterministic: true`, `trains_models: false` and `writes_integrated_db:
  false`. Indicators are never used as model features or training labels, and
  IOC Lab has no verdict/risk/threat output and no effect on Machine Test,
  Test Bench or Trace Lab.
- **Separate store and no integrated/case DB writes:** all IOC tables
  (`ioc_meta`, `ioc_feeds`, `ioc_indicators`, `ioc_observations`, `ioc_matches`)
  live in the user-local store (`ioc-store-v2`), opened with SQLite WAL, foreign
  keys on and a 30 s busy timeout. The engine never opens `workstation.db`,
  `seed.db` or `cases.db` for IOC work; renderer and engine never receive an
  integrated DB handle for the store. Existing `ioc-store-v1` files migrate
  atomically (`PRAGMA foreign_keys=OFF`, `BEGIN IMMEDIATE`/`COMMIT`, rollback on
  error); foreign files missing core IOC tables fail closed when opened
  read-only rather than being replaced.
- **Bounded parsing and evidence handling:** feed imports stream SHA-256 lists
  and reject unknown formats/keys/empty feeds; canonical import filters are
  stored as compact sorted UTF-8 JSON with a SHA-256 digest, and idempotency is
  keyed by `(source, feed_format, source_sha256, filter_sha256)`.
  `malwarebazaar_sha256` rejects metadata filters (only `limit` is accepted).
  Evidence scanning is read-only over inputs: file hashing is capped at 256 MiB,
  content extraction at 64 MiB in 1 MiB chunks (64-hex values deduped across
  chunk boundaries), globs are matched case-insensitively with exclude winning,
  and files beyond `max_files` are skipped and counted. Notes/context are
  bounded and sanitised. Match filters suppress findings/`ioc_matches` rows but
  never delete observations; only the local store is written.
- **Read-only one-shot queries and elevation:** `ioc_status` and `ioc_query` are
  not in `jobs.rs::ALLOWED_KINDS`, are never persisted to `ws_jobs` or audited,
  and run via `run_oneshot_engine_request` (`spawn_blocking`,
  `require_elevated`, unique `oneshot-<uuid>` request id, clean exit + `result`
  event + no `error` + `done.ok != false`). Queries reject unknown
  filters/sorts/targets, clamp `limit` to 500 (default 100) and return an empty
  page with `store_exists: false` if the store file is missing without creating
  it. No feed deletion or store clear action exists in the UI, jobs or CLI.
- **No bundled data and honest preview:** the repository, `seed.db`, installer,
  Sync Data Packs, `public/dev-data.json` and training datasets contain no IOC
  feeds, indicators, observations or matches, and the store is not part of sync
  snapshots. The browser preview shows the `ioc-preview-notice`, disables all
  IOC inputs/actions, issues no IOC queries and renders empty read-only states
  with no fabricated hashes.

### Discord Rich Presence privacy

- **Local IPC only.** A background Rust worker connects to
  `\\?\pipe\discord-ipc-0` through `discord-ipc-9` using the
  `discord-rich-presence` client crate. It never contacts a remote server,
  never opens a listening socket and never needs a bot, OAuth login, token or
  client secret. If the Discord desktop client is absent or closes, the worker
  retries quietly every 15 seconds and never blocks application startup.
- **Allow-listed tokens, hard-coded copy.** The renderer sends only a fixed
  activity token for the current screen or running job phase (for example
  `settings` or `machine_test:eventlog`). `discord.rs` rejects any other token
  and maps valid tokens to static generic `details`/`state` strings, the fixed
  logo asset key `forensic_detective_logo` (with static hover text *Forensic Workstation*)
  and a single session-start timestamp that stays fixed across screen and
  job-phase changes. No case name or ID, evidence path, hash,
  username, process or scan content, label, score, verdict or free-form log
  message or dynamic image URL is accepted by the presence command or sent
  over IPC.
- **Opt-out and cleanup.** Presence is enabled by default (matching ordinary
  desktop apps) and stored in local webview preferences. Turning the Settings
  toggle off or exiting the app clears the Discord activity and closes the IPC
  connection. Resetting preferences restores the default.
- **Build configuration.** The public Discord Developer Portal application ID
  (`1585308553684586580`, *Forensic Workstation*) is committed in
  `src-tauri/src/discord.rs` and compiled into the binary, so installed builds
  connect without any user setup or secret. `FORENSIC_DISCORD_APPLICATION_ID`
  may override it at build time or runtime for development; an invalid
  override falls back to the committed ID.

### Sync snapshots

- Local sync opens the workspace database without modifying it and copies it with SQLite
  `VACUUM INTO`, computing the source file's SHA-256 first. The source file is
  never written.
- The staged snapshot is normalized and swapped atomically with a rollback
  backup (`workstation.db.prev`). If the metadata/audit commit fails, the
  backup is restored and the error reports both failures.
- `ws_meta` records `source_db_sha256`, `data_sha256`, `data_version`,
  `source_commit` and `last_synced_at`.

### Sync Data Packs

See [SYNC_AND_DATA_PACKS.md](SYNC_AND_DATA_PACKS.md) for limits and format.
Security-relevant properties:

- **Signature:** minisign/Ed25519 over `manifest.json` plus the global
  signature over `(signature || trusted_comment)`, verified with
  `minisign-verify` 0.2.4 against the embedded publisher key. The trusted
  comment's `version:` must equal the manifest's `app_version`.
- **No TOCTOU re-open:** the pack zip is hashed from the same opened `File`
  handle that is passed to the zip reader after rewind.
- **Strict allow-list:** only `payload/data/cases.db`,
  `payload/backend/app/models/<flat>.json` and
  `payload/data/results/<rel>.json` (plus `manifest.json` and
  `manifest.json.sig`) are accepted. Absolute paths, `..`, backslashes,
  colons, NULs, directories, duplicate entries, unlisted entries and missing
  listed entries are rejected. Manifest path segments are limited to
  `A-Za-z0-9._-`.
- **Bounds:** manifest ≤ 4 MiB, signature ≤ 64 KiB, 1–4096 files, ≤ 2 GiB
  total payload, per-entry reads bounded with `Read::take(max + 1)` so a zip
  bomb cannot expand unbounded in memory.
- **SQLite validation:** extracted `cases.db` is opened without modification and checked
  with `PRAGMA integrity_check` and required tables `cases`, `runs`, `models`
  before it is moved into the verified pack directory and merged.
- **No code execution:** nothing in a pack is run or loaded as Python/JS. Only
  SQLite data and JSON files are materialized.
- **Fail-closed placeholder:** if the compiled build still carries the
  placeholder updater pubkey, both data-pack verification and signed update
  installs fail with an explicit "not configured" message.
- **Explicit local import only:** packs are chosen via a native file picker;
  there is no automatic remote fetch/poll of packs.

---

## Append-only, hash-chained audit log

Table `ws_audit_log` (see `src-tauri/src/db.rs`):

| Column | Meaning |
| --- | --- |
| `id` | Auto-increment entry number. |
| `ts` | UTC ISO-8601 timestamp of the entry. |
| `kind` | Event type (see below). |
| `subject` | Optional identifier (job id, scan id, dataset, pack version, …). |
| `detail_json` | JSON object with structured details. |
| `prev_hash` | `entry_hash` of the previous entry (`null`/empty for genesis). |
| `entry_hash` | `SHA-256(prev_hash_or_"GENESIS" | ts | kind | subject | detail_json)`. |

- **Append-only enforced in SQLite:** triggers `ws_audit_log_no_update` and
  `ws_audit_log_no_delete` abort `UPDATE` and `DELETE`.
- **Hashing:** `entry_hash = SHA-256(prev_unwrap_or("GENESIS") + "|" + ts + "|" + kind + "|" + subject + "|" + detail_json)`, where `prev_*` is the previous row's `entry_hash` (empty/absent for the first entry) and `subject` is the empty string when absent.
- **Verification:** `verify_audit_chain` (UI: **Audit & Health**) re-reads
  every entry in order, checks that each `prev_hash` links to the previous
  entry's `entry_hash`, and recomputes the expected hash. It returns
  `{ ok, entries, verified_hashes, broken_at?, detail }`; a broken link or
  content hash is surfaced with the failing entry id, never hidden.
- **Preserved across sync and data packs:** sync copies `ws_audit_log`,
  `ws_meta`, `ws_scans`, `ws_scan_artifacts`, `ws_jobs`, `ws_candidates`,
  `ws_trace_analyses` and workstation-staged dataset rows from the live DB into
  the new snapshot before the atomic swap; subsequent entries continue the
  existing chain.

### Audit event kinds

| Kind | Appended when |
| --- | --- |
| `sync_completed` | Local sync or data-pack merge committed (counts, row delta, hashes, source commit). Sync failures are not appended as audit rows; they update `ws_meta.sync_message` and emit an error sync status. |
| `data_pack_installed` | Verified data pack merged (pack_version, manifest SHA-256, zip SHA-256, trusted comment, file list, extraction dir). Installs also append `sync_completed` with pack provenance. |
| `scan_saved` | Machine Test scan persisted (unlabelled). |
| `scan_labeled` | Analyst set/updated a scan's ground-truth label (records `previous_label`, analyst, note, and the prediction context as informational only). |
| `dataset_staged` | Analyst-labelled scans staged into a new immutable dataset version. |
| `trace_analysis_saved` | Trace Lab analysis explicitly saved/updated in `ws_trace_analyses` (analysis id, sample/report hashes, mode, file name/path, family label/source, `feature_count: 84`, `has_score`, `scored_at`, `family_only: true`, local-only note). |
| `trace_analysis_deleted` | Trace Lab analysis explicitly deleted (analysis id, sample SHA-256, file name, label/source, `had_score`, note that case data/models/synced records were not modified). |
| `candidate_saved` | Training candidate registered in `ws_candidates` with `status: "candidate"` (model/manifest SHA-256 recorded; model hash checked against manifest `model.sha256` when present). |
| `job_completed` | Engine job finished (kind, ok, exit code, result recorded, stderr line count). |
| `job_cancelled` | Analyst cancelled a running job. |
| `report_exported` | Report exported with path, byte count and verified SHA-256. |
| `update_check_failed` | Updater check failed (error text, current version). |
| `update_available` / `update_checked` | Updater check found an update / confirmed up to date (versions, URL, notes ≤ 1000 chars). |
| `update_install_started` / `update_verified` / `update_installed` / `update_install_failed` | Signed installer flow outcomes: start records channel/endpoint/current version/target/URL after explicit confirmation; verification success records `verified_signature: true` and download byte counts; install success records `verified_signature: true` after the installer handoff; failure records the error and byte progress. |
| `sysmon_install_started` / `sysmon_installed` / `sysmon_install_failed` | Explicitly confirmed optional Sysmon installation: start records EULA acceptance, prior status, source URL and bundled config hash; success records verified Microsoft Authenticode details, zip/exe/config SHA-256, installer output and post-install service/driver/channel status; failure records the error. |

Audit failures are best-effort in the sense that they never silently mask the
primary operation error; integrity verification is always available to the
analyst.

---

## Human-in-the-loop controls

| Stage | Rule | Implementation |
| --- | --- | --- |
| Scan capture | Scans are saved **unlabelled** (`label = NULL`). Engine verdicts are stored as results, never as labels. | `workstation.rs::save_scan`, `machine_scan.py` |
| Labelling | Only an analyst assigns label `0`/`1` with analyst name/note; re-labelling is allowed but audited with old→new values. | `workstation.rs::label_scan` |
| Dataset staging | Labelled scans only, grouped by engine, written as a **new** versioned CSV + provenance manifest with `create_new` (no overwrite). Registered in `datasets` with label counts. | `staging.rs` |
| Training | Consumes only the chosen dataset; outputs a new candidate folder + manifest; active models are never modified. | `engine/train.py` |
| Candidate registration | Registered only in `ws_candidates` with `status: "candidate"`; its model and manifest SHA-256 values are computed and recorded, and the model hash is rejected if it disagrees with the manifest's `model.sha256`. Never promoted automatically. | `workstation.rs::save_candidate` |
| Promotion | **Not implemented as automatic behaviour.** The UI labels candidates as awaiting analyst review; there is no silent active-model overwrite path. The bundled seed ships trace model #23 from an explicit local promotion decision for `1.2.0-beta.2`; training and UI remain candidate-only. | `ModelVault.tsx`, `TrainingStudio.tsx` |
| Dataset overwrite | No command replaces an existing dataset file; version numbers are chosen by scanning existing files and `create_new` fails on collision. | `staging.rs` |
| Trace Lab saving | Extracted trace analyses are shown in memory only; persistence requires an explicit *Save to library* / *Save all N* action. Saved records are local workstation history, are not auto-used as training labels, and can be deleted only with explicit confirmation. | `trace.rs::save_trace_analysis` / `delete_trace_analysis`, `TraceLab.tsx` |
| Trace training | `trace_train` consumes a `trace-behavior-v1` feature store or raw extracted reports with explicit family labels (no benign/malicious labels, no model predictions as labels); requires ≥2 samples and ≥2 families; writes a candidate folder + manifest only; never modifies active models/registry and never auto-promotes. | `engine/trace_train.py` |
| Trace scoring | Family-only: requires an already-active `trace` model row; returns ranked family probabilities/top-3/feature contributions with `family_only: true`; no verdict/threat/risk score; not used by Machine Test/Test Bench. | `engine/trace_scoring.py`, `TraceLab.tsx` |

### Removed engines

The retired `host` and `host_web` engines are purged by
`db::purge_removed_engines` / `scrub_removed_value` on every sync and pack
merge, both for rows/paths and nested JSON keys (`xgboost_host`,
`host_feature`, `host_training`, `host_web`, `host_model`). The project's
source result JSON files and the seed DB/dev preview payload were scrubbed so
re-sync cannot reintroduce them.

---

## Updates and signing security

- Updater checks and installs occur only in the desktop runtime; results are
  audited. Installation requires an explicit click on *Install update…* in
  Settings after the update is found; that action opens the progress dialog
  and starts the download. No update is downloaded or installed before that
  click.
- `install_update` re-checks the signed manifest endpoint, emits staged
  `update:progress` events from real download/verify/install callbacks
  (`checking` → `downloading` → `verifying` → `installing` →
  `completed`/`failed`), calls Tauri `Update::download` (which verifies the
  signature with the embedded public key and fails closed) and only then
  `Update::install(bytes)` (which re-verifies and launches the NSIS installer
  with `installMode: passive`). The progress window shows release metadata,
  changelog, real byte/speed/ETA progress (indeterminate without
  `Content-Length`), stages and honest failures; it never simulates progress
  and cannot be closed while active. Browser preview refuses to install.
- The update URL is fixed to the configured GitHub Releases endpoint; there is
  no user-supplied URL input.
- Release secrets (`TAURI_SIGNING_PRIVATE_KEY`,
  `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `TAURI_UPDATER_PUBKEY`) are consumed
  only from GitHub Actions secrets. The workflow fails fast if any is missing,
  empty or a placeholder, or if `TAURI_UPDATER_PUBKEY` is not valid base64
  minisign public-key text.
- `tauri.conf.json` in the repository carries the placeholder
  `REPLACE_WITH_TAURI_SIGNING_PUBLIC_KEY`; release builds patch it in the
  workflow workspace before `cargo test`/`tauri build`. Nothing patches or
  commits keys back to the repository.

Full signing workflow: [UPDATER_AND_SIGNING.md](UPDATER_AND_SIGNING.md).

---

## Frontend safety

- Browser preview (`npm run dev` without Tauri) serves only a static
  metadata-only snapshot (`public/dev-data.json`). Every privileged action
  (sync, workspace switch, engine jobs, labelling, staging, candidate
  registration, updates, data-pack check/install, optional Sysmon installation,
  report writes to disk, DB writes) is disabled with an honest message instead
  of being simulated. Trace Lab preview disables extraction, saving, scoring and
  deletion (API persistence calls reject with `"Trace analysis persistence is
  available in the desktop app."`), shows the static saved library snapshot, and
  states that those operations require the desktop app; JSON export remains a
  local browser download.
- Trace Lab is family-only in the UI as well as in Rust: badges/notices label
  output as family-only, no benign/malicious verdict or risk score is shown or
  stored, and the no-active-trace-model state (for workspaces without an active
  trace model) leaves extraction/history usable while disabling family scoring
  with an explanatory title. The bundled preview shows active model #23 and
  keeps extraction/saving/scoring/deletion disabled in browser mode.
- External links are opened through `tauri-plugin-opener`; reports can be
  saved with the native dialog or downloaded in preview.
- Error boundary wraps the shell; job events are scoped by `job_id`.
- Preferences that are stored (`reducedMotion`, `ambientMotion`, `disable3d`,
  `denseTables`, `consoleFollow`) are all wired to real behaviour. The
  previous dead `autoSync` toggle was removed; sync is manual by design.
- Update check on desktop runs automatically once per mount of TopBar plus a
  manual Check button against the fixed public GitHub Releases channel
  endpoints; nothing is downloaded or installed until the analyst clicks
  **Install update…** in Settings, which opens the progress window and invokes
  the signed updater. The installer signature is verified before execution,
  and the progress window reports only real backend events or honest errors.
