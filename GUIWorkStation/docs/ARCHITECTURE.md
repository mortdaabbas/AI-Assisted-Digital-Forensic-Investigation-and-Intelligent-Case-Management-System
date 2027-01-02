# Architecture

AI-Assisted Digital Forensic Investigation and Intelligent Case Management System is a three-runtime desktop workstation:

```
┌────────────────────────────┐        invoke / events         ┌──────────────────────────────┐
│ React 19 renderer (Vite)   │  <──────────────────────────>  │ Rust Tauri v2 host           │
│  · typed pages/stores      │                                │  · state, locks, SQLite      │
│  · browser preview mode    │                                │  · sync, audit, updater      │
└────────────────────────────┘                                │  · signed data packs         │
                                                              └──────────────┬───────────────┘
                                                                             │ stdio JSON-lines
                                                                             ▼
                                                              ┌──────────────────────────────┐
                                                              │ Python engine sidecar        │
                                                              │  · frozen PyInstaller EXE or │
                                                              │    dev .venv __main__.py     │
                                                              │  · ML scoring, training,     │
                                                              │    EVTX/CIM acquisition      │
                                                              └──────────────────────────────┘
```

The renderer never touches the filesystem or database directly. Every
privileged action goes through a narrow typed Tauri command implemented in
Rust. The Python engine never writes to the integrated database: it receives
one request on stdin, emits protocol lines on stdout and returns its result to
Rust, which validates and persists state.

---

## Frontend (`src/`)

- **Routing / shell** — `App.tsx` mounts the hash router and everything else:
  Sidebar, TopBar, global command palette (`Ctrl+K`), job dock, error boundary
  and the Welcome pre-flight gate. The desktop startup `RuntimeGate` calls
  `get_runtime_status` and blocks all content behind an explicit **Access
  Denied** screen when the process is not elevated (with *Restart as
  Administrator* via UAC, *Recheck privileges* and *Exit*). Data is loaded
  through TanStack Query (`store`/`queries`) from `api.bootstrap()`. The
  Welcome gate blocks entry until required runtime/database checks pass;
  entering switches to the workstation shell.
- **Dual data adapter (`lib/api.ts`)** — In the Tauri runtime it calls
  `invoke()` commands; in a plain browser it serves `/dev-data.json` (a
  metadata-only snapshot of the clean seed) and disables actions that need the
  desktop runtime instead of faking them.
- **Pre-flight check (`lib/preflight.ts`, `lib/requirements.ts`,
  `components/RequirementsPanel.tsx`)** — Pure requirement assessment plus a
  shared TanStack Query hook that calls `machine_capabilities` (with optional
  stored Volatility path, served from a startup-prewarmed cache deduplicating
  concurrent probes and cancelling an unused default warm-up when another key
  is requested), `get_bootstrap` and `get_runtime_status`. Required
  failures (including Administrator privileges) block entry on Welcome; the
  same panel is shown in Settings. A pending engine probe shows a **"Starting
  engine..."** progress state with elapsed seconds. Optional host tools are
  reported honestly; browser preview remains enterable with a note.
- **State (`store/`)** — `app.ts` (settings persisted in `localStorage`, UI
  flags), `jobs.ts` (streaming job log/phase/progress state). Preferences:
  `reducedMotion`, `ambientMotion`, `disable3d`, `denseTables`,
  `consoleFollow`, `volatilityPath` (optional Volatility 3 executable path
  selected in the Welcome pre-flight gate, Settings, or Machine Test). The OS
  `prefers-reduced-motion` setting is additionally respected in CSS/reactivity.
- **Pages (`pages/`)** — one component per screen listed in the README.
  Large tables (Database Explorer, Evidence Locker, etc.) use
  `@tanstack/react-table` + `@tanstack/react-virtual`; the Database Explorer
  requests pages through `get_table_rows` rather than loading full tables.
  Machine Test (`MachineTest.tsx`, `MemoryResultDetails.tsx`,
  `lib/memoryPlugins.ts`) exposes the memory profile selector (Fast/Full),
  optional deep-plugin checklist, catalog/profile availability warnings and
  per-plugin status/coverage/artifact details. Settings opens
  `UpdateInstallDialog.tsx` when the analyst clicks *Install update*; the
  portal dialog subscribes to `update:progress` and shows release metadata,
  progress bar, speed/ETA, stages, process log and honest failures. **Trace Lab
  (`TraceLab.tsx`, `/trace-lab`)** is the offline Behavior Trace workspace:
  extract `trace-behavior-v1` features and a pruned view from one extracted
  WinMET/MALVADA CAPE JSON report or folder, explicitly save analyses to the
  local `ws_trace_analyses` library, rescore with an active trace model, export
  JSON and delete records. It is family-only (never a benign/malicious verdict),
  disables extraction/saving/scoring in browser preview, and explains the
  no-active-trace-model state while keeping extraction/history usable. The
  bundled seed and browser preview include explicitly activated trace model #23
  (`xgboost_trace_model`, 301 families, 84 `trace-behavior-v1` features), so
  family scoring works offline in the desktop app without setup; raw WinMET
  reports and feature stores are not bundled. Training Studio and Model Vault
  show Behavior Trace as the fourth engine with multiclass family metrics.
  **IOC Lab (`IocLab.tsx`, `/ioc-lab`)** is the offline IOC workspace over the
  separate user-local store (`<workspace>/data/ioc_store.db`): store status and
  feed history, an import panel (`ioc_import` job with optional import
  filters), a scan panel (`ioc_scan` job with file globs, hashing/content
  toggles, max-files bound and match filters) that exports JSON/Markdown
  `ioc-match-v1` reports, and read-only indicators/match-history browsers with
  server-side filters, sorting and 25-row pagination through `ioc_query`. It
  shows an explicit empty read-only notice and composes no queries in browser
  preview; it never changes Machine Test, Test Bench or Trace Lab results.
- **3D Evidence Constellation** — `components/dashboard/Constellation.tsx`
  renders an interactive graph with React Three Fiber. It falls back to an
  accessible 2D/SVG representation when `disable3d` is enabled or WebGL is
  unavailable; reduced-motion stops ambient animation.
- **Reports (`lib/report.ts`)** — builds JSON and HTML test reports locally;
  exports use the native save dialog (`write_report`) or a browser download
  in preview mode.

---

## Rust host (`src-tauri/src/`)

| Module | Responsibility |
| --- | --- |
| `main.rs` / `lib.rs` | Entry point, plugin registration (dialog, opener, process, updater), setup, command registration, cleanup of engine processes on exit. |
| `state.rs` | `AppState`: app data dir, workspace root, integrated DB path, seed fingerprint, startup `elevated` flag, sync status, running jobs map, `sync_lock`, `stage_lock`, capability-probe cache. Resolves the workspace from stored metadata, `FORENSIC_WORKSPACE`, or ancestor detection. Initializes the integrated DB from `resources/seed.db` on first launch. |
| `elevation.rs` / `runtime.rs` | Windows Administrator token probe (`OpenProcessToken` + `GetTokenInformation(TokenElevation)`), `ShellExecuteW("runas")` relaunch helper, `get_runtime_status` / `restart_as_administrator` / `quit_app` commands, and the shared `Access Denied` guard used by privileged commands. |
| `db.rs` | SQLite schema for `ws_*` tables, audit hash chain (`audit_append`, `verify_audit_chain`), append-only triggers, and the removed-engine purge/scrub (`purge_removed_engines`, `scrub_removed_value`). |
| `sync.rs` | Locked atomic local sync pipeline: non-modifying `VACUUM INTO` snapshot, journal normalization, workstation state copy, removed-engine purge, atomic swap with rollback backup, metadata/audit commit, status emission. |
| `data_pack.rs` | Signed Sync Data Pack verification (minisign/Ed25519 via `minisign-verify`), manifest validation, allow-listed extraction, SQLite validation, atomic installation through `sync_workspace_pack`. |
| `jobs.rs` | Python sidecar supervision: runtime resolution (frozen binary first, then dev Python), process spawn with hidden window, one-request stdin, stdout JSON event forwarding, log files, failure/crash handling, cancellation, persistence in `ws_jobs`, capability probe (passing an optional Volatility path as `FORENSIC_VOLATILITY_BIN` and returning the curated `memory_plugins` catalog, with an honest fallback shape when the probe fails), job-start lock reservation. `ALLOWED_KINDS` (9 persisted kinds) includes `ioc_import` and `ioc_scan`; the one-shot read-only `ioc_status`/`ioc_query` actions are deliberately excluded from it and run through `run_oneshot_engine_request` for the `ioc_store_status` / `ioc_query_store` commands (`spawn_blocking` + `require_elevated`, unique `oneshot-<uuid>` request ids, clean-exit/result/no-error validation, no `ws_jobs` or audit writes). |
| `sysmon.rs` | Optional one-click Microsoft Sysmon installation (`get_sysmon_status`, `install_sysmon`): read-only service/driver/channel probe, explicit EULA flag check, in-process install serialization, HTTPS download from the official Microsoft URL with redirect-host/size bounds, bounded extraction of only root `Sysmon64.exe`, PowerShell Authenticode verification requiring a valid Microsoft signer before execution, install with the compiled-in conservative `resources/sysmon-config.xml`, post-install service/driver/channel verification, and hash-chained audit entries. Never called by a scan or when Sysmon is already installed. |
| `staging.rs` | Immutable, versioned dataset staging from analyst-labelled scans (`create_new` CSV + provenance manifest, `datasets` registration). |
| `trace.rs` | Trace Lab persistence commands (`save_trace_analysis`, `delete_trace_analysis`): family-only validation of analysis payloads/scores (rejects verdict/threat/risk keys, requires `trace-behavior-v1`, `family_only: true`, 64-hex sample SHA, exactly 84 finite features, valid ranked probabilities), upsert into `ws_trace_analyses` preserving `created_at`, and hash-chained audit entries (`trace_analysis_saved`/`trace_analysis_deleted`). |
| `workstation.rs` | Commands: bootstrap, table rows, save scan, label scan, save candidate, stage labelled scans, write report, verify audit chain. |
| `bootstrap.rs` | Builds the typed `BootstrapData` payload from the integrated database and workspace (cases, runs, models, datasets, documents, scans, candidates, jobs, audit log, graph, timeline, tables, health, sync, app metadata). `build_trace_analyses` exposes `ws_trace_analyses` rows as `trace_analyses` with parsed `payload`/`score` objects; stats include the `trace_analyses` count. |
| `updater.rs` | Tauri updater check/install commands, channel endpoint selection, staged `update:progress` event stream (`checking` → `downloading` → `verifying` → `installing` → `completed`/`failed` with bytes, speed, ETA, elapsed, release metadata), audit entries (`update_available`/`update_checked`/`update_verified`/`update_install_started`/`update_installed`/`update_install_failed`), status merge; network I/O runs without holding the sync lock. |
| `discord.rs` | Optional Discord Rich Presence worker: local IPC connection with background retry, fixed allow-listed activity copy, status query commands, clear/close on disable or exit. The renderer never supplies presence text or case data; `DiscordPresenceBridge` only reports the current route or running job phase token. |
| `util.rs` | Timestamps, SHA-256 helpers (`sha256_bytes`, `sha256_file`, `sha256_reader`), workspace detection, git commit lookup, command helpers. |

### Concurrency and locking

- **`sync_lock`** serializes the state transition of a sync or data-pack
  install. Job start uses `try_lock` (fails fast while a sync is running);
  workstation writes try-lock and report a friendly busy error; staging
  blocks until the lock is available; updater audit/status steps take the
  lock only briefly and the network I/O is performed outside it.
- **`stage_lock`** serializes dataset staging runs.
- **Sysmon install guard** (`INSTALL_IN_PROGRESS` atomic in `sysmon.rs`)
  rejects concurrent optional Sysmon installation attempts; scans never touch
  the installer.
- Rust sidecar supervision owns process lifetime: `terminate_all` runs on
  app exit; cancellation kills the child and records a `job_cancelled` audit
  entry. A `done` event is forwarded only after the process exits
  successfully, so a crash can never masquerade as a successful job.
- Frontend job events arrive through the single Tauri event channel
  `job:event`; sync changes through `sync:status`; update install progress
  through `update:progress`.

### Integrated database

The integrated database is a regular SQLite file at
`<app_data_dir>/workstation.db` (Tauri's platform app-data directory for
`com.aiassistedforensic.workstation`, e.g.
`%APPDATA%\com.aiassistedforensic.workstation\workstation.db`).

It combines:

- The clean project data copied by sync: `cases`, `runs`, `models`,
  `datasets`, `documents`, `alerts` (where present) and related project
  tables.
- Workstation-owned `ws_*` tables:

| Table | Contents |
| --- | --- |
| `ws_meta` | Key/value metadata: workspace root, sync timestamps, data hash, versions, brand. |
| `ws_scans` | Live Machine Test scans (`scan_id`, times, status, channels, verdict, threat level, risk score, summary, report JSON, evidence dir, analyst label fields `label`, `label_note`, `labeled_by`, `labeled_at`). |
| `ws_scan_artifacts` | Content-addressed evidence artefacts per scan (engine, kind, name, path, SHA-256, size, metadata). |
| `ws_jobs` | Persisted engine job records (`job_id`, kind, title, status, params/result JSON, log path). One-shot read-only IOC status/query calls are never written here. |
| `ws_candidates` | Registered candidate models and provenance (never active models). |
| `ws_trace_analyses` | Local Trace Lab analyses (`analysis_id` unique, timestamps, mode, file name/input path, `sample_sha256`, `report_sha256`, family label/source, feature schema, payload JSON, optional score JSON/scored_at). Preserved across local sync, never synced as project case data or data-pack content, never auto-used as training labels. |
| `ws_audit_log` | Append-only hash-chained audit entries. SQLite triggers reject `UPDATE` and `DELETE`. |

Other project tables remain visible to the Database Explorer; table access is
restricted to tables that exist and columns are safely quoted
(`quote_ident`).

---

## Python engine (`engine/`)

| Module | Responsibility |
| --- | --- |
| `__main__.py` | stdio JSON-lines entrypoint: `--capabilities` probe or one JSON request line. |
| `capabilities.py` | Honest host capability probing (xgboost/pandas/sklearn/evtx, `wevtutil`, PowerShell, Volatility 3) and reasons for unavailable tools; the Volatility `--help` probe also returns the curated `memory_plugins` catalog summary (profiles, optional and gated plugins). |
| `memory_plugins.py` | Curated Volatility 3 allow-list registry, plugin/profile/optional validation, `vol --help` plugin parsing, capability catalog summary, 10-feature partial, 49-feature full and 8-feature informative netscan formulas. |
| `context.py` | `JobContext` + `Emitter` (phase/progress/log/result/error/done), per-job event throttling, query-only DB access, model metadata, scoring/combine helpers, file hashing. |
| `features.py` | Feature construction, thresholds (`80/65/55`), verdict mapping, aggregate/corroboration logic. |
| `taxonomy.py` | Event families/signals mapping used by Machine Test evidence summaries. |
| `scoring.py` | Test Bench single-capture and batch scoring jobs. |
| `train.py` | Dataset validation, grouped out-of-fold validation, warnings, candidate model + manifest writing. |
| `trace_features.py` | Pure-stdlib `trace-behavior-v1` feature projection (84 fixed features across process/call/bucket/summary/path/registry/command/behavior/argument/PE groups, 15 API buckets, 13 summary lists). |
| `trace_parser.py` | Pure-stdlib bounded parser for WinMET/MALVADA CAPE JSON reports: 64 MiB cap, marker validation, sample/report SHA-256, consensus/embedded label selection (excluding `(n/a)`), pruned analyst view caps, folder iteration excluding `reports_consensus_label.json`. |
| `trace_scoring.py` | `trace_extract` (single report or bounded folder, no model required) and `trace_test` (family-only probability ranking, top-3 families and per-family feature contributions using the active `trace` model; explicit error when no trace model is active). |
| `trace_train.py` | Candidate-only multiclass XGBoost training (`trace_train`) from a `trace-behavior-v1` feature store or raw reports: dedupe by `sample_sha256`, stratified OOF where possible, family metrics/confusions, booster class/schema metadata, fresh candidate folder + manifest, never auto-promotes. |
| `ioc_layer.py` | Offline IOC layer over a separate user-local SQLite store (`ioc-store-v2`, default `<workspace>/data/ioc_store.db`, automatic atomic v1→v2 migration): MalwareBazaar SHA-256/recent and generic CSV/JSON feed imports with canonical filter JSON/digest idempotency, bounded evidence hashing and 64-hex content extraction with include/exclude globs, indicator match filters, `ioc-match-v1` JSON/Markdown reports, read-only status/query (`ioc-status-v1`/`ioc-query-v1`) and job handlers `run_ioc_import`/`run_ioc_scan`/`run_ioc_status`/`run_ioc_query`. No network calls, no writes to the integrated DB or `cases.db`, never used for training. |
| `machine_scan.py` | Non-modifying live acquisition and scoring (event logs, optional command lines, optional existing memory dump). Memory parsing runs only the curated allow-list for the Fast (10-feature) or Full (49-feature) profile plus separately selected optional deep plugins, in isolated per-plugin subprocesses with timeout/output caps, process-tree cleanup, 10-second heartbeats, SHA-256 artifacts and explicit required-vs-optional failure/coverage reporting. |

The engine module code mirrors the project's existing feature engineering,
policy thresholds and scoring formulas so workstation behaviour stays
consistent with the project pipeline. It is packaged as a one-folder set
(`forensic-engine.exe` plus `_internal/`) by `scripts/build_sidecar.py` and
located by `jobs.rs` (frozen executable in bundled resources first, dev
`.venv` fallback second). One-folder packaging avoids per-start self-extraction
of the runtime; the host also prewarms the default capability probe in the
background at startup, caches/deduplicates probe results and cancels the
default warm-up if the first request needs a different probe key.

---

## Data flow summaries

### Local sync / data pack install

1. Acquire `sync_lock`; reject if any job is running.
2. Resolve the workspace database (`<root>/data/cases.db` or `<root>/cases.db`).
3. Snapshot it with `VACUUM INTO` into `<app_data>/sync/` without writing to the source.
4. Normalize journal mode, clear stale `ws_*` rows in the staged snapshot,
   purge removed engines.
5. Attach the current integrated DB, copy workstation state (`ws_*` tables
   and analyst-staged dataset rows) into the staged snapshot, compute a
   row-count delta.
6. Atomically swap the staged snapshot over the integrated database, keeping
   the previous file as `workstation.db.prev`.
7. Commit metadata + `sync_completed` (and `data_pack_installed` for packs)
   audit entries. On failure, restore the backup and report both errors; on
   success, delete the backup.

### Engine job

1. `start_job` checks the allow-listed kind, validates the payload object,
   reserves under `sync_lock`, resolves runtime, creates a `ws_jobs` row and
   spawns the sidecar.
2. Rust writes one JSON request line to stdin and streams stdout lines to
   `job:event`, appending to a per-job log file under `<app_data>/logs/jobs/`.
3. The engine emits `phase`/`progress`/`log` events and a final `result`
   plus `done`. Rust verifies exit status, persists the result, records audit
   entries and emits a final `done`.
4. The frontend consumes events in `store/jobs.ts`, shows streaming logs in
   `JobConsole`, and refreshes data on completion.

### Scan → label → stage → train

1. Machine Test creates a scan via `save_scan` with no label; evidence
   artefacts are stored with hashes.
2. An analyst explicitly calls `label_scan` with `label` 0/1, analyst name
   and optional note; audit records `scan_labeled`.
3. `stage_labeled_scans` writes a new versioned CSV + provenance manifest
   under `<workspace>/datasets/` (`create_new`, never overwriting) and
   registers it in the `datasets` table; audit records `dataset_staged`.
4. Training Studio starts a `train` job on a selected dataset. The engine
   validates schema, hashes the dataset, validates grouped splits, writes a
   candidate directory under `<workspace>/candidates/<candidate_id>/` with
   model and manifest, and returns metrics/warnings. Active models are never
   modified; `save_candidate` registers the candidate in `ws_candidates` and
   verifies model/manifest hashes.

### Trace Lab extract → save → family scoring

1. Trace Lab starts `trace_extract` with `{path, label_source, max_files?,
   consensus_labels_path?}`. The engine parses one extracted CAPE JSON report
   or a sorted bounded folder of reports (`.7z` never opened), projects the
   84 `trace-behavior-v1` features, builds the pruned view and selects a family
   label from consensus/embedded sources (`(n/a)` excluded). No model is
   required.
2. Extraction results are shown in the UI only; nothing is persisted until the
   analyst clicks *Save to library* / *Save all N*. The renderer invokes
   `save_trace_analysis` (`trace.rs` validates family-only payload/score rules)
   and Rust upserts a deterministic `analysis_id` (`trace-<sample sha[:16]>`)
   into `ws_trace_analyses` with audit entry `trace_analysis_saved`.
3. Scoring calls `trace_test` with the saved analysis payload. The engine
   resolves the latest active `trace` model (`models`), verifies class names
   and exact 84-feature schema, computes family probabilities/top-3 and
   `pred_contribs` feature contributions, and returns family-only output with
   no verdict/risk. The UI upserts the saved record with the returned score;
   rescoring follows the same path.
4. Deletion is an explicit confirmed `delete_trace_analysis`, audited as
   `trace_analysis_deleted`. `ws_trace_analyses` is preserved across sync/pack
   merges and stays local workstation state.

### Trace candidate training

1. Training Studio starts `trace_train` with a feature-store file or raw
   report folder, label source, optional consensus labels path and optional
   `max_files`; parameters are `n_estimators`, `max_depth`, `learning_rate`
   and `seed`.
2. The engine validates rows/features, deduplicates by `sample_sha256`,
   requires at least two samples and two families, runs `StratifiedKFold` OOF
   where possible (`unvalidated` otherwise), emits rare-class/imbalance
   warnings, refits on all deduplicated rows and writes a new candidate folder
   (`cand-trace-<utc>-<uuid8>/`) with `xgboost_trace_candidate.json` and
   `manifest.json` (booster attrs carry class names/schema/family-only).
3. Candidates remain candidates: active models and the registry are not
   touched; the standard explicit candidate registration applies and nothing
   auto-promotes. Trace Lab scoring requires an active `trace` model row, so
   family scoring stays disabled in any workspace without one. The bundled
   seed ships trace model #23 as an explicit promotion decision for
   `1.2.0-beta.2` (model JSON + manifest in `backend/app/models/` and
   `src-tauri/resources/models/`).

### IOC Lab import → scan → read-only query

1. IOC Lab loads status through `api.iocStatus()` → Rust `ioc_store_status` →
   one-shot `ioc_status` sidecar request. A missing
   `<workspace>/data/ioc_store.db` reports `exists: false` with zero counts and
   is not created; any other engine route never opens or writes this store.
2. **Import** starts a persisted `ioc_import` job with the analyst-selected
   feed file, format (`auto` or explicit), optional source name and optional
   filters (`families`, `tags`, `file_types`, `min_confidence`, `seen_since`,
   `seen_until`, `limit`). The engine creates/migrates the local store to
   `ioc-store-v2`, records feed rows keyed by source/format/source SHA-256 and
   canonical `filter_sha256`, enriches existing indicators and returns counts.
   `ioc_import` appears in `ws_jobs`.
3. **Scan** starts a persisted `ioc_scan` job with evidence path(s), optional
   case name, `hash_artifacts`/`scan_content` toggles, `max_files`,
   include/exclude globs and indicator match filters. The engine requires an
   existing store, writes observations/match rows only to the local store and
   returns the deterministic `ioc-match-v1` JSON plus Markdown report; the UI
   can export either through `api.exportReport`. Observations are retained even
   when match filters suppress findings/matches.
4. **Browse** uses `api.iocQuery()` → Rust `ioc_query_store` → one-shot
   `ioc_query` sidecar request for indicators or match history with
   server-side filters, sorts and pagination (25 rows per page in the UI,
   default 100/clamp 500, `ioc-query-v1`). Queries are read-only, return an
   empty page if the store is missing and never write `ws_jobs`,
   `workstation.db` or `cases.db`. Succeeded import/scan jobs invalidate the
   status and query caches.
5. **Isolation:** IOC state is never part of local sync snapshots or Sync Data
   Packs (which copy only `ws_*` / integrated DB state and snapshots
   `cases.db`), never enters `public/dev-data.json`, and has no path into
   Machine Test, Test Bench or Trace Lab scoring. v1 has no feed deletion or
   store clear action.

---

## Performance and accessibility

- **Large data** handled in Rust: SQLite queries with server-side paging and
  parameterized search (`get_table_rows`), streaming stdout parsing, bounded
  zip entry reads (anti zip-bomb), and background `spawn_blocking` for sync,
  staging and data-pack installation so the UI thread stays responsive.
- **Frontend** virtualizes long lists/tables; heavy 3D only mounts on the
  dashboard and can be disabled; bundle splitting via Vite dynamic imports for
  Tauri APIs.
- **Accessibility**: semantic buttons/labels, `role="switch"` toggles,
  keyboard command palette, visible focus styles, reduced-motion handling,
  `aria-*` labels for charts and status regions, high-contrast theme tokens.
- **Fallbacks**: static browser preview snapshot when not running in Tauri;
  2D evidence map when WebGL is unavailable; development Python runtime when
  no frozen sidecar is bundled; error boundary around the app shell.
