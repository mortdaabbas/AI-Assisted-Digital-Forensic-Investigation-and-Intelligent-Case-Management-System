# Diagnostics and Limitations

This document lists what the application deliberately does **not** do, what
the current environment could not verify, and how to gather local diagnostics.

---

## Deliberate product limitations

| Area | Limitation |
| --- | --- |
| Sync | Manual only (Settings/TopBar "Sync now" or workspace switch). No background/automatic sync loop, no remote polling. |
| Sync Data Packs | Imported from a **local file** selected by the analyst. The app does not fetch, poll or auto-update data packs from GitHub or any server. Only the format, verification and install path are implemented. |
| Startup pre-flight | The desktop startup gate **requires Administrator privileges**; a non-elevated launch shows an Access Denied screen (Restart as Administrator / Recheck / Exit) and privileged Rust commands reject the request with an explicit `Access Denied` error. The Welcome gate then verifies required runtime components before entry (bundled Python engine one-folder sidecar, XGBoost/pandas/numpy/scikit-learn, python-evtx, host safety guard, SQLite `integrity_check = ok`) with a "Starting engine..." elapsed-time progress state. Missing required components or errors block entry; pending probes disable both the button and the Enter shortcut. Optional host tools (`wevtutil`, PowerShell/CIM, Volatility 3) are shown honestly and never block entry, and unavailable tools are never simulated. The static browser preview remains enterable with an explicit note. |
| Engine uploads | None. Scans, labels, datasets, reports and workspace contents are never uploaded anywhere. |
| Machine Test host scope | Windows only for live acquisition. Reads event channels via `wevtutil`, optional command lines via PowerShell/CIM, and only an **existing** memory dump if Volatility 3 is installed. A scan does not capture memory, does not remediate, delete, quarantine, change host configuration or trigger privilege elevation itself (the application requires and verifies Administrator elevation at startup; the Access Denied screen offers an explicit Restart as Administrator action). A channel that is not installed (for example Sysmon) or cannot be read is reported as unavailable rather than simulated. The workstation's own non-modifying PowerShell/CIM helper is excluded from command-line scoring so it cannot flag itself. |
| Optional Sysmon install | Separate from scans and never triggered automatically. Available on Windows in Machine Test when Sysmon is missing; requires the analyst to accept the Microsoft Sysinternals license terms and confirm in a dialog. Requires network access to `download.sysinternals.com` and the already-elevated desktop process. Downloads the official archive over HTTPS, bounds zip/entry size, extracts only root `Sysmon64.exe`, verifies a valid Microsoft Authenticode signature before execution, refuses to overwrite an existing Sysmon service/driver/channel, installs with the bundled conservative config, verifies the service/driver/channel and appends audit entries (the success response's `audited` flag reports whether the audit append succeeded). It changes the host (resident service + kernel driver, event channel and logs), keeps work files under `<app_data>/sysmon/installs/<install_id>/`, and has no automatic uninstall or rollback path. If the user declines or installation fails/signature verification fails, nothing is silently installed or retried and scans keep reporting the channel honestly. Installed configs other than the conservative bundled profile are not managed or remediated. |
| Memory scoring | Requires Volatility 3 (`vol` on `PATH`, `FORENSIC_VOLATILITY_BIN`/`VOLATILITY_BIN`, or a local `.exe`/`.py` path selected in the Welcome pre-flight gate, Settings, or Machine Test). A `.py` entrypoint needs a real Python interpreter; packaged builds use `FORENSIC_VOLATILITY_PYTHON` when it is not found automatically. The capability probe runs `--help` to verify the executable, report its version, and parse the installed plugins into the curated catalog. Machine Test only runs the curated allow-list: **Fast** = `windows.info` + `windows.pslist` + `windows.malfind` (10-feature partial vector); **Full** = `windows.info` + the nine scoring plugins (`pslist`, `malfind`, `dlllist`, `handles`, `ldrmodules`, `psxview`, `modules`, `svcscan`, `callbacks`; 49-feature vector). Optional deep plugins (for example `windows.netscan`, `windows.psscan`, `windows.cmdline`, `windows.pstree`, `windows.vadinfo`, `windows.filescan`) are selected separately; YARA plugins are listed as gated and never selected because they require analyst-supplied rules. Each plugin runs in an isolated process with the configurable per-plugin timeout (5–30 min), 10-second elapsed heartbeats, an output-size cap and process-tree cleanup on timeout/cap violations. A missing required plugin or a required plugin failure makes memory unavailable and names the exact plugin; optional plugin failures/unavailability continue with explicit warnings and incomplete coverage, never silently zero-filled. Each successful plugin's raw JSON artifact (`memory_<plugin>.vol.json`) and `memory_features.json` are written with SHA-256 hashes. Registry dumping, `dumpfiles`, `hashdumps` and YARA scans without explicit rules/inputs are not run. The active memory models (#18 full 49-feature, #19 partial 10-feature) carry `validation_status: failed_test`: grouped 5-fold out-of-fold ROC AUC 1.0000 on 58,611 real rows, while external Test1/Test2/Test4 previously scored BENIGN (0/3 parseable malicious captures detected; Test3 could not be parsed) and were not re-scored after the retrain. Scoring reports that warning honestly; no validation result is fabricated and no retraining is performed automatically. |
| Training | Produces candidate models and manifests only. Model promotion is not automatic and the Vault exposes query-only views. This includes the fourth (Behavior Trace) engine's candidate-only family classifier. |
| Behavior Trace / Trace Lab | Offline analysis workspace over **extracted** WinMET/MALVADA CAPEv2 JSON reports; not a sandbox, never executes samples, never reads `.7z` archives directly (extract first with Zenodo password `infected`) and has no live ETW/Sysmon capture. **Family-only malware-family classification**: no benign/malicious verdict, threat level or risk score; not wired into Machine Test, Test Bench or the `80/65/55` thresholds. No raw dataset or feature store is bundled. One explicitly activated trace model (#23, `xgboost_trace_model`, 301 families) and its manifest are bundled in `backend/app/models/` and `resources/models/`/seed so family scoring works offline; training still produces candidates only and never auto-promotes. License caveat: Zenodo metadata lists `gpl-3.0-or-later` while the MDPI paper states CC BY-NC 4.0 — verify dataset terms before use. Browser preview disables trace extraction/saving/scoring/deletion and shows the saved library snapshot only. See [TRACE_LAB.md](TRACE_LAB.md). |
| IOC Lab / IOC layer | Local-only offline workspace over a separate SQLite store (`ioc-store-v2`, default `<workspace>/data/ioc_store.db`), never the integrated `workstation.db`, `cases.db`, seed, installer, Sync Data Packs or training data. Feeds are analyst-supplied local files; there is no feed download, API lookup, remote sync or other network call, no feed deletion or store clear action in v1, and no store-path chooser UI (override only via `IOC_STORE_PATH`, CLI `--store` or engine payload `store_path`). Imports create/migrate the store; scans require an existing store and read evidence without modifying it. Match filters suppress findings and `ioc_matches` rows while observations are still recorded. Queries (`ioc_status`/`ioc_query`) are read-only one-shot actions that never create a missing store. IOC Lab has no verdict/risk score and does not affect Machine Test, Test Bench or Trace Lab results. Browser preview shows an empty read-only state with every action disabled and no fake data; `public/dev-data.json` carries no IOC data. See [IOC_LAYER.md](IOC_LAYER.md). |
| 3D constellation | WebGL-dependent; falls back to a 2D representation and can be disabled in Settings (`disable3d`) or by OS reduced-motion. |
| Browser preview | `npm run dev` in a normal browser is a metadata-only snapshot. Desktop actions are disabled with explicit messages rather than simulated. |
| Discord Rich Presence | Generic activity in the Discord desktop app, enabled by default and toggleable in Settings. Uses local Discord IPC only with the committed public Developer Portal application ID (no bot, login, token, server or remote call); retries silently when Discord is absent and never blocks startup. Only fixed allow-listed generic activity copy is sent. |
| Audit log | Append-only and hash-chained within the database; SQLite triggers block `UPDATE`/`DELETE` through the app, but a user with raw file access to `workstation.db` can of course rewrite the file; the chain verifier will detect inconsistency against recomputation of stored rows but is not anchored to an external timestamp/ledger. |
| Engine sandboxing | The Python sidecar runs with the administrator privileges of the elevated workstation process. It is trusted application code, not a sandbox. |

---

## Verification coverage and remaining gaps

Local verification on Windows (Rust stable with MSVC, Node 26.13, Python 3.15.2
build environment, PyInstaller 6.22.3, WebView2) covered the frontend,
engine and helper suites, the frozen sidecar build and capability probe,
`cargo test --lib`, the release/NSIS build with a local updater key, and the
rebuilt EXE's Welcome pre-flight flow (inspected through the WebView2 runtime)
including selecting a local Volatility 3 executable.

| Item | Local status | Where verified / needed |
| --- | --- | --- |
| Full Rust compile and `cargo test --lib` (including data-pack, optional Sysmon, updater progress, Discord presence, Trace Lab save/delete validation, sync preservation of `ws_trace_analyses`, bootstrap trace analyses, trace job allow-list, IOC one-shot bridge output parsing/request wiring, `ioc_lab` Discord token and Discord trace tokens) | Executed locally (44 tests, 0 failed) | Local + `.github/workflows/ci.yml` (`rust` job) |
| Frontend typecheck, tests and production build (including Trace Lab, Trace training, Model Vault trace UI and IOC Lab) | Executed locally: `npx tsc --noEmit` clean, Vitest 19 files / 112 tests passed, `npm run build` passed | Local + `.github/workflows/ci.yml` (`frontend` job) |
| Behavior Trace engine (features, parser, extraction, training, scoring) | Executed locally: engine suite 257 tests OK (1 skipped), including `test_trace_features.py` (9) and `test_trace_pipeline.py` (43, including dataset-builder tests); synthetic fixtures cover bounded parsing, 84-feature determinism, label precedence, folder bounds, multiclass candidate training with rare-class/imbalance/unvalidated cases and family-only scoring with contributions. Offline `scripts/build_trace_dataset.py` smoke-tested on a real MALVADA sample (24 rows / 13 families from 25 report files, resume and `.csv.gz` output). | Local; dataset-wide model #23 activated from reviewed candidate (OOF only; no independent campaign holdout) |
| IOC layer (store, import/scan filters, read-only queries, sidecar jobs, CLI) | Executed locally: `test_ioc_layer.py` (29 tests) covers feed formats/import filters/canonical digest/idempotency, `malwarebazaar_sha256` filter restriction, v1→v2 migration, include/exclude globs, hash/content toggles and size bounds, match-filter suppression with observations retained, read-only status/query filters/sorts/pagination/missing-store behavior, one-shot and job round-trips and capability metadata; root `tests/test_ioc_tool_cli.py` (2 tests) covers `scripts/ioc_tool.py import|scan|status|query`; frontend `ioc-lab.test.tsx` (9 tests) plus `api.test.ts`/`discord.test.ts` cover preview stubs, import/scan flows, validation, queries, exports, invalidation and the `ioc_lab` token; Rust tests cover one-shot parsing/wiring. | Local + CI engine/frontend/rust tests; no real feed data is bundled or committed |
| Real WinMET/MALVADA trace model training and activation | Executed locally and explicitly activated as trace model #23: 24,007 labelled rows across 301 families (minimum 5 samples per family), 84 `trace-behavior-v1` features. Five-fold sample-grouped OOF: accuracy 0.7350, macro F1 0.5609, weighted F1 0.7229, top-3 accuracy 0.8862. Model + manifest copied byte-identically to `backend/app/models/` and `src-tauri/resources/models/` (SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`); `data/cases.db`, seed and preview carry model #23 active with an empty trace library. End-to-end `trace_test` scoring verified on a seed DB copy in repo and bundled-model-root modes (identical family-only 301-probability output, top-3 families, contributions, no verdict/risk keys). No independent campaign holdout; rare families remain weak (31 families F1 = 0, 126 below 0.5). | Local; OOF only, external validation and beta.2 release verification remain open |
| Trace Lab browser preview state | Executed locally against regenerated `public/dev-data.json` (version `1.2.0-beta.2` / `1.2.0beta.2`) in the Vite dev server: Welcome shows `v1.2.0beta.2`; `/trace-lab` shows the active-model badge `#23 · xgboost_trace_model`, hash `3bf5370b8818…d5d958fe`, `0 saved` and disabled preview actions (extraction/saving/scoring/deletion); `/models` shows `4 of 4 engines active` with Behavior Trace `1 active`, `Active: #23 xgboost_trace_model`, `1 on record`, a working Open Trace Lab link and a model-list row with `OOF validated`, hash verified, `trace_feature_store_min5.jsonl`, accuracy 73.5% and 301 families; `/training` shows Behavior Trace as the fourth engine with its trace input panel and training disabled in preview; Log Changes shows `1.2.0beta.2` / `2027-01-02` with eight beta.2 entries; no console errors | Local dev server smoke check |
| IOC Lab browser preview state | Executed locally against the same regenerated `public/dev-data.json` (version `1.2.0-beta.2` / `1.2.0beta.2`) in the Vite dev server: `/#/ioc-lab` shows the Engine Room → IOC Lab entry, the `ioc-preview-notice` ("Browser preview shows an empty, read-only IOC Lab..."), `ioc-store-v2 · ioc-query-v1` and `not created yet` / "No local IOC store yet", honest empty indicators and match-history states with no fake hashes, all 39 inputs and every action button (Refresh, Import feed, Scan evidence, both Apply filters) disabled, no IOC status/query requests (only static Vite assets and `dev-data.json`), eight beta.2 entries in Log Changes, and no console errors | Local dev server smoke check |
| Optional Sysmon install flow | Rust/Vitest tests cover Microsoft signature validation, official redirect-host allow-list, conservative config guardrails, bounded zip extraction, EULA-gated confirmation, cancel/error/disabled states and API argument wiring; the bundled config's event/field rules were checked against the Sysmon 4.91 schema; the PowerShell Authenticode verification script was checked against the downloaded official Sysmon 15.31.0.0 executable (Valid, Microsoft Windows Publisher); the installed app showed honest not-installed status and the EULA-gated confirmation dialog | Local + CI tests; end-to-end installation on the host is not executed locally because it requires accepting Microsoft's license terms and changing the host, and remains an explicit analyst action |
| `tauri build --bundles nsis --ci` and installer/updater artifact naming | Executed locally with the production updater key patched in temporarily; committed `tauri.conf.json` restored to placeholder | Local + `release.yml` |
| PyInstaller freeze (`scripts/build_sidecar.py`) and frozen `forensic-engine.exe` probe | Executed locally with PyInstaller 6.22.3; `--capabilities` verified without Volatility and with a configured local `vol.exe` (detected as Volatility 3 Framework 2.28.2, 192 plugins discovered, Fast/Full profile plugins available, 12 optional and 2 gated plugins listed). The frozen probe reports `memory_plugins` and the build script requires the curated plugin catalog summary | Local + `ci.yml` (`engine` job), `release.yml` |
| Curated memory plugin hardening | Engine tests cover registry/profile validation, required vs optional plugin failures, output caps, timeout process-tree cleanup, 10/49/netscan feature formulas, catalog parsing and artifacts with SHA-256; frontend tests cover profile/catalog availability and result details; frozen sidecar probe reports the catalog | Local + CI engine/frontend tests |
| Updater progress window | Rust tests cover progress payload serialization, speed/ETA/percent/file-name helpers and channel endpoints; Vitest covers subscribe-before-install ordering, progress/speed/ETA, indeterminate downloads, stages, changelog/metadata, failure reporting and completion. The desktop window shows only backend `update:progress` events (no simulated progress) | Local + CI tests; end-to-end newer-version install remains a post-release VM check |
| Startup pre-flight gate | Unit/component tests pass; rebuilt release EXE verified elevated and non-elevated (Access Denied), showed the "Starting engine..." progress state with entry disabled, then all required checks ready and entry enabled, and accepted a local Volatility 3 path (optional check ready, version shown, preference persisted) | Local + CI frontend tests |
| Discord Rich Presence | Rust/Vitest tests cover allow-listed tokens, generic copy, logo asset serialization, route/job-phase mapping and the default/toggle setting; local IPC handshake (connect, set activity with the `forensic_detective_logo` large image, clear activity, close) verified against the running Discord desktop client using the committed public application ID | Local + CI tests |
| `Cargo.lock` and SBOM input | `Cargo.lock` is committed and updated with dependency changes; `build_sbom.py --require-cargo-lock` reads it after the build. | Local + `release.yml` |
| Live Volatility 3 memory-dump scoring | Exercised against `D:\AsyncRAT_Win10.mem` with Volatility 3 Framework 2.28.2 in both profiles before the Dec 26 memory retrain (then-active models #4/#5). Fast: 3 required plugins succeeded, model #5 returned `MALICIOUS` (risk 99.92, 5/10 features clamped). Full + optional `windows.netscan`: all 10 required plugins and netscan succeeded, 49 features computed, model #4 returned `BENIGN` (risk 0.01) with 34/49 features clamped. Current active models #18/#19 remain `failed_test`; see the validation notes below | Local verification with a real memory image; results remain subject to the active models' `failed_test` validation warning |
| End-to-end signed installer download/verify/install | Installer and updater `.sig` generated locally on the `1.0.0-beta.1` build (trusted comment binds asset name and version `1.0.0-beta.1`). The `v1.2.0-beta.1` and `v1.2.0-beta.2` GitHub Actions release workflows publish the signed assets for their versioned prereleases; the rolling `beta` `latest.json` advertises `1.2.0-beta.2` from the versioned `v1.2.0-beta.2` prerelease, while the earlier `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases keep their immutable assets and the legacy `1.0beta` release retains the earlier `1.0.0-beta.1` manifest (against which the installed `1.0.0-beta.1` build's live update check was verified). Downloading and installing a newer signed build through auto-update remains a post-release VM verification | Post-release verification checklist, `v<version>` workflow run |
| Real signed Sync Data Pack install with production keys | Format/verification logic tested locally (including a temporary Tauri-generated keypair); the release workflow builds and signs the production-key pack, while manual install verification remains a post-release checklist item | `release.yml` + manual install test |
| GitHub Actions workflows | YAML and helper logic validated locally; the public repository's hosted CI/release workflows execute on GitHub, and the versioned `v*` release publishing path is exercised for beta tags (`v1.1.0-beta.1`, `v1.1.1-beta.1`, `v1.1.2-beta.1`, `v1.2.0-beta.1`, `v1.2.0-beta.2`) | GitHub Actions |
| `gh release` publish path | Not executed locally (no `gh`/auth) | `release.yml` |
| Code signing certificate (Authenticode) for the EXE/installer | Not configured in the repo; Tauri updater signatures (minisign) are used for updater trust. Authenticode signing would require an additional certificate secret and bundler config. | Out of scope until a certificate is provisioned |

`check_for_updates` / data-pack checks in a build compiled with the
placeholder key fail closed with clear messages. `tauri.conf.json` is patched
in the release workflow before building, so released binaries embed the real
public key.

CI workflow action versions use standard mutable tags (`actions/checkout@v4`,
`actions/setup-node@v4`, `actions/setup-python@v5`,
`dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`). Pinning these to
commit SHAs is a recommended hardening step for a public repository.

---

## Local diagnostics

### In-app

- **Audit & Health** page shows integrity/foreign-key/row-count health and
  the audit-chain verifier result (`ok`, entry count, `verified_hashes`,
  `broken_at` when broken), plus recent audit entries.
- **Welcome pre-flight gate**: the same live capability probe, runtime
  Administrator check, and SQLite bootstrap health are checked before entering
  via Welcome, and shown on **Settings → Requirements before use**. Required
  failures block entry with concrete messages; optional tools are reported
  honestly and a local Volatility 3 executable path can be selected there. A
  non-elevated desktop launch shows **Access Denied** before Welcome.
- **Environment capabilities** are also probed and displayed on the **Machine
  Test** page (`machine_capabilities` command, refreshable) so unavailable
  tools/sources are explained before a scan. The page also shows Sysmon
  service/driver/channel status (`get_sysmon_status`) and offers the separate
  EULA-gated `Install Sysmon` action when Sysmon is missing.
- **Settings → Runtime & diagnostics**: *Copy diagnostics JSON* and *Export
  diagnostics* produce a JSON snapshot containing app/workspace metadata,
  sync status, table/row stats, health summary (integrity, FK issues, schema
  version, audit issue count, `audit_ok`, seed SHA-256), preferences and
  update-check info — no evidence contents, model blobs or raw host data, and
  no upload.
- **Job Console**: streaming phase/log/error events; per-job log file at
  `<app_data>/logs/jobs/<job_id>.log`.

### Manual commands

```powershell
# Frontend checks
cd GUIWorkStation
npm run typecheck
npm run test
npm run build

# Engine + helper tests (includes trace feature/parser/training/scoring and IOC layer tests)
..\.venv\Scripts\python.exe -m unittest discover -s engine\tests -v
..\.venv\Scripts\python.exe -m unittest discover -s scripts\tests -v
..\.venv\Scripts\python.exe -m unittest discover -s ..\tests -v

# Offline IOC CLI (developer tool, not shipped; --store is required)
..\.venv\Scripts\python.exe ..\scripts\ioc_tool.py status --store D:\ioc\ioc_store.db

# Offline Behavior Trace feature-store builder (developer tool, not shipped;
# extract WinMET/MALVADA .7z volumes with password "infected" first)
cd ..
.venv\Scripts\python.exe scripts\build_trace_dataset.py D:\winmet\extracted\reports `
  -o D:\datasets\trace_feature_store.jsonl
cd GUIWorkStation

# Capability probe (dev Python)
..\.venv\Scripts\python.exe -m engine --capabilities

# Frozen sidecar probe
src-tauri\resources\engine\forensic-engine.exe --capabilities

# Probe with a local Volatility 3 executable (optional component)
$env:FORENSIC_VOLATILITY_BIN = "C:\Tools\volatility3\vol.exe"
src-tauri\resources\engine\forensic-engine.exe --capabilities
```

In the bundled resources folder, the rebuilt sidecar is typically at
`src-tauri\target\release\resources\engine\forensic-engine.exe`.

### Log and state locations

| Path | Contents |
| --- | --- |
| `<app_data>/workstation.db` | Integrated SQLite DB. Default app data dir on Windows: `%APPDATA%\com.aiassistedforensic.workstation\`. |
| `<app_data>/logs/jobs/<job_id>.log` | Job protocol log + stderr lines. |
| `<app_data>/sync/` | Temporary snapshots (removed on success/failure). |
| `<app_data>/data-packs/` | Extracted verified packs (permanent per installed pack). |
| `<app_data>/sysmon/installs/<install_id>/` | Optional explicitly confirmed Sysmon installation work files: bundled config, downloaded zip and extracted signed `Sysmon64.exe`. |
| `<workspace>/evidence/machine_scans/<scan_id>/` | Machine Test evidence files. |
| `<workspace>/datasets/` | Analyst-staged immutable dataset versions + manifests. |
| `<workspace>/candidates/<candidate_id>/` | Trained candidate models + manifests (including `cand-trace-*` feature/origin manifests; never active models). |
| `<workspace>/data/ioc_store.db` | Separate user-local IOC SQLite store (`ioc-store-v2`; override with `IOC_STORE_PATH`, CLI `--store` or engine payload `store_path`). Not created by read-only status/query calls, never bundled, synced, committed or written into `workstation.db`/`cases.db`. |
| Raw WinMET/MALVADA data and feature stores | Analyst-managed, outside the repository/app data/installer; never bundled or uploaded. The activated trace model #23 artifact and manifest are bundled as model data (`resources/models/xgboost_trace_model.json` + `.manifest.json`, hash-verified). Trace analyses selected for the library are stored locally in `workstation.db` (`ws_trace_analyses`), preserved across sync. |

### Environment variables

| Variable | Effect |
| --- | --- |
| `FORENSIC_WORKSPACE` | Initial workspace root when none is stored yet (stored value wins afterwards). |
| `FORENSIC_PYTHON` | Preferred Python interpreter for the dev sidecar fallback. |
| `FORENSIC_ENGINE_BIN` | Explicit frozen engine binary path. |
| `FORENSIC_VOLATILITY_BIN` / `VOLATILITY_BIN` | Explicit Volatility 3 binary or `.py` entrypoint. |
| `IOC_STORE_PATH` | Overrides the default local IOC store path (`<workspace>/data/ioc_store.db`); CLI `--store` and engine payload `store_path` take precedence. |
| `SOURCE_DATE_EPOCH` | Fixes timestamps in data-pack and SBOM packaging. |

---

## Real memory-image validation notes

Local end-to-end memory-only Machine Test runs (no event channels or command-line
scan requested) used Volatility 3 Framework 2.28.2 (`vol.exe`),
`D:\AsyncRAT_Win10.mem` (2.00 GiB), a 900-second per-plugin timeout and
10-second heartbeats. The models active during these live runs (before the
Dec 26 memory retrain) were memory model #5 (`xgboost_memory_model`,
10-feature partial) and model #4 (`xgboost_memory_full_model`, 49-feature
full), both with `validation_status: failed_test`. The current active models
after the retrain are #19 (10-feature partial, default) and #18 (49-feature
full), both still `failed_test` with the note *Grouped 5-fold out-of-fold ROC
AUC 1.0000 on 58,611 real rows (MalMem2022 + 15 Volatility-3 rows extracted
from Vedaang/Zenodo raw dumps; case_id groups). External Test1/Test2/Test4
previously scored BENIGN (0/3 parseable malicious captures detected; Test3
could not be parsed). Those external captures were not re-scored after the
retrain, so validation status remains failed_test.* The live runs observed
below exercised plugin execution and scoring with #5/#4; they were not re-run
with #18/#19.

### Fast profile (`memory-partial-v1`, 10 features)

- Exit code 0; all three required plugins succeeded: `windows.info` (20 rows,
  29.9 s), `windows.pslist` (95 rows, 33.0 s), `windows.malfind` (2 rows,
  802.6 s). Wall time was 909.7 s while local frontend/Rust tests ran
  concurrently; an earlier baseline run on the same image took 538.6 s
  (malfind 408.8 s).
- 95 processes, 2 malfind regions, 2 injected PIDs. Model #5 was selected for
  the exact 10-feature schema and returned `MALICIOUS` / `CRITICAL`, risk
  99.92 (probability 0.9992), corroborated by `malfind injections=2`.
- `windows.pslist` in this Volatility 3 build emitted `Handles: null` on the
  image, so the raw partial handle features (`pslist.avg_handlers`,
  `handles.nhandles`, `handles.avg_handles_per_proc`) were 0.0 rather than
  invented values. Five features were clamped to the training p01/p99 bounds
  (`pslist.nproc`, `pslist.avg_handlers`, `handles.nhandles`,
  `handles.avg_handles_per_proc`, `malfind.protection`) and reported as a
  `feature clamping` flag.
- The `failed_test` model validation warning was present in the memory
  warnings and UI payload. Three raw plugin artifacts, `memory_features.json`
  and `scan_report.json` were written; every recorded SHA-256 matched the file
  on disk. `unavailable_sources` was empty.

### Full profile (`memory-full-v1`, 49 features) + optional `windows.netscan`

- Exit code 0 in 1407.7 s (~23.5 min). All ten required plugins succeeded
  (`windows.info` 20 rows/18.6 s, `windows.pslist` 95/16.5 s, `windows.malfind`
  2/516.6 s, `windows.dlllist` 1158/19.7 s, `windows.handles` 28658/132.8 s,
  `windows.ldrmodules` 38/67.9 s, `windows.psxview` 93/137.6 s,
  `windows.modules` 190/13.5 s, `windows.svcscan` 38863/327.4 s,
  `windows.callbacks` 320/62.2 s), plus the separately selected optional
  `windows.netscan` (108 rows/61.4 s). Coverage reported
  `plugin_completeness: 1.0` and `model_feature_completeness: 1.0`.
- The 49-feature full model #4 was selected for the exact schema and returned
  `BENIGN` / `LOW`, risk 0.01 (probability 0.0001), even though `windows.malfind`
  reported 2 injected regions. 34 of 49 features were clamped to training
  bounds (including `handles.*`, `svcscan.*`, `ldrmodules.*`, `modules.nmodules`,
  `callbacks.*` and `malfind.protection`) and reported as a `feature clamping`
  flag. This disagreement with the partial model on the same known-malicious
  image is consistent with both models' `failed_test` validation status; the
  full model's verdict must not be treated as reliable.
- `windows.netscan` produced eight informative features reported separately
  (`netscan.nconns` 108, TCP 38, UDP 70, listening 27, established 3, unique
  remote ports 4, suspicious ports 0, avg per process 1.137) and an explicit
  warning that they are excluded from the 49-feature model inputs.
- The `failed_test` model validation warning was included. Eleven raw plugin
  artifacts, `memory_features.json` and `scan_report.json` were written; every
  recorded SHA-256 matched the file on disk. `unavailable_sources` was empty.

No threshold change was performed. The retrain produced models #18/#19, which
remain `failed_test` until externally validated; these runs verify plugin
execution, feature computation, artifact hashing, coverage/failure reporting
and honest warning propagation only.

---

## Behavior Trace validation notes

The fourth engine (Behavior Trace / Trace Lab) now ships with one explicitly
activated real WinMET/MALVADA model in `1.2.0-beta.2`:

- Model #23 (`xgboost_trace_model`) was trained locally from 24,007 labelled
  rows across 301 families (families with at least 5 samples; 1,126 rows from
  716 rare families excluded) using 84 `trace-behavior-v1` features. Five-fold
  sample-grouped OOF: accuracy 0.734994, macro F1 0.560943, weighted F1
  0.722855, top-3 accuracy 0.886200. There is no independent campaign holdout,
  the class imbalance is 887:1, and rare families remain weak (31 families have
  F1 = 0 and 126 are below 0.5).
- The model JSON and manifest are copied byte-identically to
  `backend/app/models/` and `GUIWorkStation/src-tauri/resources/models/`
  (SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`).
  `data/cases.db`, the bundled seed and browser preview carry the model row and
  `default` registry entry (5 active models overall; `trace_analyses` is empty).
  Raw WinMET/MALVADA reports, `.7z` archives and feature stores remain outside
  the repository, installer, seed, preview and data packs.
- The original candidate remains at
  `candidates/cand-trace-20270101T202317Z-16557f12/`. Activation was an explicit
  local promotion decision for `1.2.0-beta.2`, never automatic. Training still
  writes candidate folders only and never modifies active models or the
  registry; workspaces without an active trace model keep extraction/history
  usable and disable family scoring with a notice.
- End-to-end family scoring through `trace_test` was verified on a seed DB copy
  in both repo mode and bundled-model-root mode: identical family-only output
  with 301 ranked probabilities summing to 1.0, top-3 families, per-family
  feature contributions, empty warnings and no verdict/risk/threat keys. The
  synthetic verification report scored `virut` 0.5094, `berbew` 0.4200 and
  `mydoom` 0.0108; this is a plumbing check, not external validation.
- The offline builder (`scripts/build_trace_dataset.py`, repository root, not
  shipped) was smoke-tested on a small real MALVADA subset: 25 report files
  yielded 24 labelled rows across 13 families; resume skipped already-imported
  files by `(source, report_sha256)`/`sample_sha256`, and `.csv.gz` output was
  rewritten/chunked without duplicating rows.
- WinMET/MALVADA provenance and the license caveat (Zenodo metadata says
  `gpl-3.0-or-later`, the MDPI paper says CC BY-NC 4.0) are documented in
  [TRACE_LAB.md](TRACE_LAB.md).
- Behavior Trace is family-only: it produces no benign/malicious verdict, threat
  level or risk score, does not use the `80/65/55` thresholds, is not wired into
  Machine Test or Test Bench, and its candidates are never auto-promoted.
- Not yet claimed: independent campaign holdout or external validation of model
  #23, interactive desktop-installer/frozen-sidecar verification of
  `1.2.0-beta.2`, and auto-update from `1.2.0-beta.1` to `1.2.0-beta.2` (both
  post-release VM checks).

---

## IOC layer validation notes

The offline IOC layer and IOC Lab page (`/ioc-lab`) are covered by local
automated tests only; no real threat-intelligence feed data is committed or
bundled, and the browser preview intentionally carries no IOC data.

- `GUIWorkStation/engine/tests/test_ioc_layer.py` (29 tests): MalwareBazaar
  SHA-256 zip/text and recent CSV imports, generic CSV/JSON adapters, invalid
  feed fail-closed handling, text extraction bounds/deduplication, file-hash
  and content matching, chunk-boundary extraction, existing-store/input
  requirements, sidecar `ioc_import`/`ioc_scan` round-trips, canonical table
  shape (no model columns), import filters/counts/digest/idempotency, tag/file
  type/timestamp filters, filter validation, hash-only feed restriction and
  streaming limit, v1→v2 migration preserving rows, missing/foreign store
  read-only failure, include/exclude globs, content toggle/size warnings,
  match-filter suppression with retained observations, read-only status/query
  filters/sorts/pagination/limit clamp/missing store, one-shot/filter
  round-trips and capability metadata.
- Root `tests/test_ioc_tool_cli.py` (2 tests): `scripts/ioc_tool.py`
  `import|scan|status|query` round-trip and error handling.
- Frontend `src/test/ioc-lab.test.tsx` (9 tests), `api.test.ts` (+2) and
  `discord.test.ts` (+1): empty read-only browser preview with no queries,
  desktop store/import/scan flows, filter validation, read-only indicator/match
  queries with paging/sorting, JSON/Markdown report exports, cache invalidation
  after succeeded jobs, preview status/query stubs and the `ioc_lab` Discord
  token.
- Rust `jobs.rs` tests cover one-shot IOC engine output parsing and request
  wiring; `discord.rs` tests cover the `ioc_lab` token and generic copy;
  `lib.rs` registers `ioc_store_status` and `ioc_query_store`.
- Browser preview smoke check (Vite dev server over regenerated
  `public/dev-data.json`): `/#/ioc-lab` shows the `ioc-preview-notice`, the
  store is reported as not created, indicators and match history show honest
  empty read-only states with no fake hashes, all 39 inputs and every action
  button are disabled, no IOC status/query requests are issued, and there are
  no console errors.
- Boundaries verified by construction and tests: local-only (no network calls),
  separate `<workspace>/data/ioc_store.db` default store, no writes to the
  integrated database or workspace `cases.db`, no bundled/seed/preview/data-pack
  IOC data, read-only one-shot queries that never create a missing store, no
  write to `ws_jobs` for status/query, no feed deletion or store clear action
  in v1, and no effect on Machine Test, Test Bench or Trace Lab verdicts.
- Not exercised locally in the desktop EXE: an end-to-end IOC Lab run through an
  installed/frozen beta.2 build (the UI flows and engine jobs are covered by
  Vitest/engine/Rust tests and the read-only browser preview check); real
  analyst feed files are intentionally not committed.

---

## Platform assumptions

- Built and supported for **Windows 10/11 x64** (NSIS installer, WebView2).
- SQLite is bundled via `rusqlite` (`bundled`), so no system SQLite is
  required.
- The frozen sidecar embeds Python, XGBoost, pandas, numpy, scikit-learn and
  python-evtx; the resulting EXE is large (hundreds of MB expected) — the
  exact size is reported by `scripts/build_sidecar.py` at build time.
- No claim is made about macOS/Linux desktop builds. The Rust code avoids
  platform-specific assumptions where practical, but release artifacts and
  live acquisition target Windows.
