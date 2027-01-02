# AI-Assisted Digital Forensic Investigation and Intelligent Case Management System

**Windows digital forensics workstation and ML-assisted investigation pipeline.**

Version `1.2.0-beta.2` (`1.2.0beta.2`) · Created by **[Abdullah Fadil Korjy](https://github.com/lllFreemanlll)** ([@lllFreemanlll](https://github.com/lllFreemanlll)) and **[Mortada Abbas Fadil](https://github.com/mortdaabbas)** ([@mortdaabbas](https://github.com/mortdaabbas), contributor)

> Non-modifying evidence acquisition · Human-in-the-loop labelling and review · Offline-verified updates and Sync Data Packs · Nothing uploaded automatically

---

## Overview

This repository contains the complete project in two complementary layers:

- **`GUIWorkStation/`** — a standalone Windows x64 desktop application (Tauri v2 + Rust, React/TypeScript, and a frozen Python engine sidecar) for digital forensic triage, case management, dataset preparation, model testing and audit. It ships with its own clean SQLite database, a custom dark NSIS installer and separate beta/stable signed update channels. Machine Test scans do not modify the host, and nothing is uploaded automatically. Optional Microsoft Sysmon installation is a separate, explicitly confirmed host action.
- **Core Python pipeline** — supervised XGBoost models, feature extractors, artifact parsers, a metadata-only SQLite case ledger (`data/cases.db`), and a query-only local browser UI for cases, artifacts, features, runs, alerts, models and datasets.

The desktop workstation is independent of the raw data and backend UI at runtime. It connects only through explicit local sync or an optional, offline-verified signed Sync Data Pack imported by the analyst.

---

## Key capabilities

### Digital forensic workflows

- **Windows Event Log pipeline** — maps `.evtx` activity to MITRE ATT&CK-style families and signals, derives baseline-relative features, and trains/evaluates XGBoost models with host-grouped validation.
- **Memory forensics pipeline** — consumes Volatility 3 plugin output (processes, DLLs, handles, malfind, callbacks, services, network, command lines) to build memory features and memory/command-line models.
- **Command-line analysis** — XGBoost command-line classifier fused with memory findings in the end-to-end memory pipeline.
- **Corroboration policy** — an aggregate score alone cannot label a case `MALICIOUS/CRITICAL`. Uncorroborated high scores are downgraded to `SUSPICIOUS/HIGH` until concrete artifacts support them (`backend/app/engines/policy.py`).
- **Case database and reader** — `data/cases.db` stores metadata and provenance, never row-level training data or raw evidence; `python scripts/run_db_ui.py` serves the query-only local UI at `http://127.0.0.1:8765`.

### GUIWorkStation desktop application

- **Pre-flight requirements gate** — the desktop app requires an elevated **Administrator** session; a non-elevated launch fails closed with an explicit Access Denied screen (Restart as Administrator / Exit) and no engine or host probe runs. The Welcome screen then probes the bundled one-folder Python sidecar, XGBoost/scikit-learn, python-evtx, host safety guard and SQLite integrity before entry, showing a "Starting engine..." elapsed-time progress state while probing. Required failures or a pending probe block entry (including the Enter shortcut); optional host tools are reported honestly and a local `vol.exe`/`vol.py` path can be selected there.
- **Machine Test** - live, non-modifying acquisition of Windows event logs via `wevtutil`, optional command lines via PowerShell/CIM, and an existing memory image only when Volatility 3 is available. Memory parsing runs only a curated Volatility plugin allow-list with **Fast** (`windows.info` + `windows.pslist` + `windows.malfind`, 10-feature partial vector) or **Full** (`windows.info` + nine scoring plugin families, 49-feature vector) profiles plus separately selected optional deep plugins, isolated per-plugin subprocesses/timeouts/output caps, raw JSON artifacts with SHA-256, and explicit required-vs-optional coverage/failure reporting. Unavailable sources and failed required plugins are reported honestly and never counted as benign evidence. When Microsoft Sysmon is missing, Machine Test also offers a separate **one-click optional Install Sysmon** action: after the analyst accepts the Microsoft Sysinternals license terms and confirms, the Rust host downloads the official Sysmon archive over HTTPS, extracts only `Sysmon64.exe`, verifies its Microsoft Authenticode signature before execution, installs it with a bundled conservative configuration, verifies the service/driver/event channel and records source URL, SHA-256 hashes, signature details and outcome in the hash-chained audit log. Normal scans never install or reconfigure Sysmon, and declining leaves the channel honestly reported as unavailable.
- **Scan History and Training Studio** — completed scans are saved unlabelled; analyst labels stage into new immutable, versioned datasets. Models produce candidate outputs only and never overwrite active models automatically.
- **Test Bench** — single and batch testing with per-engine probabilities, verdicts, evidence, validation warnings and JSON/HTML reports.
- **Model Vault and Evidence Locker** - query-only model registry with manifests, metrics, split strategy and on-disk hash verification; content-addressed evidence with SHA-256 digests. Model Vault shows four engine classification cards (Event Log, Memory, Command Line, Behavior Trace); the Behavior Trace card is always visible (and shows active model #23 in the bundled seed).
- **Trace Lab and Behavior Trace models** - offline family-classification workspace for extracted WinMET/MALVADA-shaped CAPE JSON reports (not a sandbox; samples are never executed and `.7z` archives are never opened). Analysts parse reports, preview the 84-feature `trace-behavior-v1` vector, explicitly **Save to library** into the local-only `ws_trace_analyses` table, then score saved analyses with an active `trace` model for **family-only** ranked probabilities, top-3 families and top feature contributions — no benign/malicious verdict, threat level or risk score, and no Machine Test/Test Bench integration. Behavior Trace is a fourth engine in Training Studio and the fourth Model Vault card; candidate-only multiclass XGBoost training accepts a labeled `trace-behavior-v1` feature store (built offline with `scripts/build_trace_dataset.py`) or raw extracted reports with explicit family labels. An explicitly activated real WinMET/MALVADA model (#23, `xgboost_trace_model`, 301 families, `validated_oof`) and its manifest are bundled in `backend/app/models/` and `src-tauri/resources/models/` and shipped active in the seed; the reviewed candidate remains at `candidates/cand-trace-20270101T202317Z-16557f12/`. Raw reports, archives and feature stores are not bundled, and training never auto-promotes.
- **IOC Lab** - offline IOC workspace at `/ioc-lab` over a separate user-local SQLite store (`ioc-store-v2`, default `<workspace>/data/ioc_store.db`). Import MalwareBazaar SHA-256/recent and generic CSV/JSON feeds (with family/tag/file-type/confidence/seen-date/limit filters, canonical filter digests and idempotency), scan evidence folders/files for file hashes and 64-hex content indicators (include/exclude globs, hash/content toggles, max-files bound, match filters with observations retained), export deterministic `ioc-match-v1` JSON/Markdown reports, and browse indicators and match history through read-only filtered/sorted/paged queries (`ioc_status`/`ioc_query` one-shot actions). `ioc_import`/`ioc_scan` sidecar jobs and the root `scripts/ioc_tool.py` CLI provide the same local capabilities. No network calls, no writes to the integrated database or `cases.db`, no feed delete/clear in v1, no IOC data in the repository, seed, installer, data packs or model training, and no effect on Machine Test, Test Bench or Trace Lab verdicts. Browser preview shows an empty, read-only notice.
- **Audit & Health** — append-only, hash-chained `ws_audit_log`, SQLite integrity checks and full-chain verification.
- **Signed updates and Sync Data Packs** - Tauri updater artifacts and data packs are verified offline with Ed25519/minisign signatures plus per-file SHA-256 and SQLite integrity checks before any merge or installation. Application updates use separate **stable** (non-prerelease Latest release) and **beta** (prerelease versioned releases plus rolling `beta` manifest) channels, selectable in Settings as Auto/Stable/Beta; Auto defaults prerelease builds such as `1.2.0-beta.2` to beta.
- **Discord Rich Presence** - optional generic workstation activity in the Discord desktop app, enabled by default with a toggle and status in Settings. Shows the app logo as the large image, connects only to the local Discord desktop client (no bot, login, token or server), retries quietly when Discord is not running, and never sends case names, paths, hashes, usernames, process/scan data or verdicts.

### Shared verdict thresholds

| Score | Verdict |
| --- | --- |
| ≥ 80 | `MALICIOUS` |
| ≥ 65 | `SUSPICIOUS/HIGH` |
| ≥ 55 | `SUSPICIOUS/MEDIUM` |
| < 55 | `BENIGN/LOW` |

The thresholds **80 / 65 / 55** are fixed across training, scoring and the desktop app.

---

## Repository layout

```text
.
├── GUIWorkStation/              Standalone Windows desktop application (Tauri v2)
│   ├── src/                     React 19 + TypeScript frontend
│   ├── engine/                  Python sidecar (XGBoost, parsers, tests)
│   ├── scripts/                 Sidecar freeze, seed DB and icon builders, release-helper tests
│   ├── src-tauri/               Rust backend, bundled seed.db, capabilities, icons, config
│   │   └── installer/           Custom dark NSIS template, sidebar, OFL fonts and branding plugin
│   ├── docs/                    Architecture, build/runtime, sync/data packs, signing, security, CI, Trace Lab, IOC layer
│   └── README.md                Desktop workstation documentation
├── backend/
│   ├── app/engines/             Event Log, Memory, Command-Line and Behavior Trace XGBoost engines + policy
│   ├── app/parsers/             Event Log and memory artifact feature extractors
│   ├── app/models/              Deployed model artifacts, feature stats and manifests
│   ├── app/db/                  SQLite schema, store, ingestion helpers
│   └── app/api/                 Query-only local HTTP server and browser UI
├── scripts/                     Training, scoring, feature building, DB sync/backfill, UI runner
│   ├── build_trace_dataset.py   Offline WinMET/MALVADA → trace-behavior-v1 feature-store builder (not shipped)
│   └── ioc_tool.py              Offline IOC CLI (import | scan | status | query; not shipped)
├── tests/                       Python tests for policy, Event Log flags, DB schema, adapters and IOC CLI
├── data/
│   ├── cases.db                 Tracked metadata ledger (WAL/SHM sidecars stay local)
│   ├── parsed_json/             Parsed artifacts and feature JSON per case
│   └── results/                 Training/scoring export inbox + manifest
├── docs/                        Database provenance and export documentation
├── .github/                     CI and signed Windows release workflows + release helper scripts
├── PROJECT_CONTEXT.txt          Project continuation notes
├── DATASET_RECOMMENDATIONS.txt  Dataset suggestions for extending training
└── mitre_att_ck_host_event_log_reference.txt
```

---

## Installation

The application is delivered as a signed Windows NSIS installer
(`AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe`).
It bundles the desktop EXE, the frozen Python engine sidecar (`forensic-engine.exe`
+ `_internal/`) and the clean `seed.db`, so **no Python, Node.js, Rust, MSVC,
Windows SDK, NSIS or other build tools are required**.

System requirements:

- **Windows 10/11 x64**.
- **Administrator account + UAC approval.** The app requires an elevated token;
  a normal double-click shows **Access Denied** → click **Restart as Administrator**
  (or launch with *Run as administrator*).
- **WebView2 Evergreen Runtime.** Windows 11 usually includes it; if missing, the
  installer downloads the bootstrapper, so internet is needed once (or preinstall
  WebView2 Evergreen).
- **Optional:** Volatility 3 (`vol.exe`/`vol.py`) for scoring an existing memory
  image; live RAM capture is not implemented. Event-log and command-line scans
  need only built-in Windows tools. Optional Microsoft Sysmon can be installed
  from Machine Test after accepting the Microsoft Sysinternals license terms and
  explicitly confirming; that action needs internet access to
  `download.sysinternals.com` and changes the host (service, driver and event
  channel).
- Disk space: allow several hundred MB for the installer and installed app plus
  evidence/scan output. The activated Behavior Trace model adds a 90.8 MB model
  JSON to `src-tauri/resources/models/` (the resources model folder totals
  ≈ 93 MB uncompressed; compressed in the installer) and is also included in the
  Sync Data Pack under `payload/backend/app/models/`.

Release and update notes:

- Release assets are downloaded from the public GitHub **Releases** page. The
  versioned `v1.2.0-beta.2` prerelease hosts the `1.2.0-beta.2` setup
  executable, `.sig`, Sync Data Pack, SBOM, signed `latest.json` and
  `SHA256SUMS.txt`; the earlier `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases
  keep their immutable assets and the legacy `1.0beta` release keeps the
  `1.0.0-beta.1` assets. The rolling `beta` prerelease serves the current beta
  updater manifest (`1.2.0-beta.2`) at `/releases/download/beta/latest.json`.
- `1.2.0-beta.2` (`1.2.0beta.2`) is the current Trace Lab / Behavior Trace beta
  release with the offline IOC Lab. It activates Behavior Trace model #23
  (`xgboost_trace_model`, 301 families) in the bundled seed and installer; the
  signed GitHub Actions release workflow builds and publishes its installer,
  updater signature, Sync Data Pack, SBOM and manifests from tag
  `v1.2.0-beta.2`.
- `1.2.0-beta.1` (`1.2.0beta`) is the earlier Trace Lab / Behavior Trace beta
  release; its versioned prerelease and assets stay immutable.
- Tauri updater signatures verify installer bytes, but there is no Authenticode
  certificate yet, so SmartScreen may show **“Unknown publisher”**; click
  **More info → Run anyway** and verify `SHA256SUMS.txt` from the release.
- In-app updates use the signed Tauri v2 updater. The desktop app checks the
  matching GitHub Releases `latest.json` automatically at launch (once per
  session) and on demand from Settings; when a newer signed release is
  available, **Install update** downloads, signature-verifies and runs the
  installer only after explicit confirmation. Signed `latest.json` manifests
  for `1.2.0-beta.2` are published on the rolling `beta` prerelease
  (`/releases/download/beta/latest.json`) and on the versioned
  `v1.2.0-beta.2` prerelease. The earlier `v1.2.0-beta.1` and
  `v1.1.2-beta.1` prereleases retain their immutable assets, and the legacy
  `1.0beta` release retains the earlier `1.0.0-beta.1` manifest (and serves
  `/releases/latest/download/latest.json` while it is the latest non-prerelease
  release). Installed older beta builds check the beta channel endpoint and are
  offered the current beta release; the current version reports up to date.
  Publishing a newer signed version requires a version bump, a commit and a
  `v<version>` release workflow run.
- The standalone `GUIWorkStation/release/forensic-workstation.exe` is a local
  build artifact, not a complete portable app; install the application with the
  setup executable.

---

## Quick start (development)

### Prerequisites (building from source)

- Windows 10/11 x64
- Python 3.12+
- Node.js 24+ and npm (desktop UI)
- Rust stable (MSRV 1.94) with the MSVC toolchain and Windows SDK (desktop shell)
- WebView2 (desktop shell)
- Optional: [Volatility 3](https://github.com/volatilityfoundation/volatility3) (`vol`) for existing memory-image scoring

Raw forensic images (`*.raw`, `*.E01`, disk images, etc.) are gitignored and never committed.

### Core Python pipeline and case database

```powershell
python -m pip install -r backend\requirements.txt

# Initialise/refresh the metadata ledger
python scripts\db_init.py
python scripts\db_backfill.py
python scripts\db_sync.py --once

# Launch the query-only local case database UI (http://127.0.0.1:8765)
python scripts\run_db_ui.py

# Score a parsed case with the Event Log or Memory pipeline
python scripts\run_eventlog_pipeline.py --case Lab2
python scripts\run_memory_pipeline.py --case Lab2

# Search from the CLI
python scripts\db_search.py stats
python scripts\db_search.py runs --verdict MALICIOUS --min-risk 80

# Root Python tests
python -m unittest discover -s tests -v

# Validate every engine against its real training dataset (no model writes)
python scripts\validate_all_engines.py

# Optional: build a trace-behavior-v1 feature store from extracted WinMET/MALVADA
# CAPE JSON reports (raw data stays outside the repository/installer; .7z must
# be extracted first — WinMET archives use password "infected")
python scripts\build_trace_dataset.py <reports-folder> -o trace_feature_store.jsonl
```

Case inputs live under `data/parsed_json/<case>/`; memory features can be generated from Volatility 3 output with `scripts/run_volatility.py`. See [`data/results/README.md`](data/results/README.md) for expected exports and dataset provenance.

### GUIWorkStation development

```powershell
cd GUIWorkStation
npm ci

# Browser preview with the clean seed snapshot only
npm run dev

# Python engine dependencies and tests
python -m pip install -r engine\requirements.txt
python -m unittest discover -s engine\tests -v
python -m unittest discover -s scripts\tests -v

# Build the frozen sidecar, then run the desktop shell
python -m pip install -r engine\requirements-build.txt
python scripts\build_sidecar.py
npm run typecheck
npm run test
npm run tauri dev
```

The browser preview serves static seed data only; desktop-only actions (workspace switching, local sync, engine jobs, labelling, updates and data-pack import) are intentionally disabled there with honest messages. Full build, local signing, release packaging and environment-variable details are in [`GUIWorkStation/README.md`](GUIWorkStation/README.md) and [`GUIWorkStation/docs/`](GUIWorkStation/docs/).

---

## Verification status

Verified locally on Windows:

- Frontend: TypeScript typecheck, 112 Vitest tests (19 files, including pre-flight assessment, the forced Administrator runtime gate / Access Denied screen, "Starting engine..." progress, the gated Welcome screen, update-channel API/types, the update install progress dialog (subscribe-before-install, real progress/speed/ETA, stages, metadata/changelog, honest failures), memory profile/catalog/result-detail UI, optional Sysmon EULA-gated confirmation/error/disabled-state tests, validation/policy notices, Log Changes, Discord presence activity mapping/default setting, Trace Lab tests (no-model notice, preview read-only, library/save flow, family scoring gated on an active trace model), a fourth Behavior Trace engine in Training Studio with multiclass results, four Model Vault engine cards with family-only records, and IOC Lab tests (empty read-only preview, import/scan flows, validation, indicator/match queries, export, invalidation) plus preview status/query stubs and the `ioc_lab` Discord token), production build.
- Python: root project tests (66, including `tests/test_ioc_tool_cli.py` for the `scripts/ioc_tool.py import|scan|status|query` CLI), GUIWorkStation engine tests (257, including curated memory plugin registry/profiles/feature formulas, isolated plugin runner failure/output-cap/timeout cleanup, Volatility heartbeat/timeout reporting, frozen-build `.py` handling, Trace Lab parser/84-feature schema/label precedence/trace_extract/trace_train/trace_test/offline builder tests, and IOC layer tests for feed formats/import filters/digests/idempotency, `malwarebazaar_sha256` filter restriction, v1→v2 migration, scan globs/toggles/size bounds, match-filter suppression with retained observations, read-only status/query filters/sorts/pagination and missing-store behavior), release/data-pack helper tests (21, including separate beta/stable manifest validation, `1.2.0-beta.2` changelog/release expectations and `changelog.generated.nsh` sync).
- Trace dataset builder smoke test: `scripts/build_trace_dataset.py` run against real extracted MALVADA CAPE JSON reports (24 rows across 13 families from 25 files), verifying resume fast-path, `.jsonl`/`.csv.gz` output and that the resulting store trains in `trace_train`.
- Behavior Trace model #23 activation: the reviewed WinMET/MALVADA candidate was copied byte-identically to `backend/app/models/` and `src-tauri/resources/models/` (model SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`; 301 families, 84 `trace-behavior-v1` features, `validated_oof`, 24,007 rows), registered as model #23 with a `default` registry entry in `data/cases.db`, and baked into the regenerated `seed.db` and `public/dev-data.json` (five active models overall, empty trace library). End-to-end `trace_test` on a seed-database copy gave identical family-only output in repo mode and bundled-model-root mode (301 ranked probabilities summing to 1.0, top-3 families, per-family feature contributions, `warnings: []`, no verdict/risk/threat/threshold keys); this is a plumbing check, not external validation.
- Trace Lab browser preview (static `public/dev-data.json` at `1.2.0-beta.2`): `/trace-lab`, `/models` and `/training` checked in the Vite dev server — `/trace-lab` shows active model `#23 · xgboost_trace_model`, hash `3bf5370b8818…d5d958fe`, `0 saved` and disabled preview actions; Welcome shows `v1.2.0beta.2`; `/models` shows `4 of 4 engines active` with Behavior Trace `1 active`, `Active: #23 xgboost_trace_model`, `1 on record` and the trace model row (`OOF validated`, hash verified, accuracy 73.5%, 301 families); `/training` offers the fourth Behavior Trace engine; Log Changes shows `1.2.0beta.2` / `2027-01-02` with the eight beta.2 entries; no console errors.
- IOC Lab browser preview (same static `public/dev-data.json` at `1.2.0-beta.2`): `/#/ioc-lab` checked in the Vite dev server — the sidebar exposes Engine Room → IOC Lab, the `ioc-preview-notice` states "Browser preview shows an empty, read-only IOC Lab...", the store panel shows `not created yet` / "No local IOC store yet", indicators and match history show honest empty read-only states with no fake hashes, all 39 inputs and every action button (Refresh, Import feed, Scan evidence, both Apply filters) are disabled, no IOC status/query requests are issued (only static Vite assets and `dev-data.json`), and there are no console errors.
- Rust: `cargo test --lib` (44 tests, including elevation, command-guard checks, updater channel selection and progress payload/formatting helpers, optional Sysmon Microsoft-signature/official-host/conservative-config/zip-extraction checks, Discord presence token allow-listing/copy/logo-asset/continuous-session-timer checks, trace analysis save/delete validation, family-only enforcement, audit and bootstrap/build checks, and IOC one-shot bridge output parsing/request wiring plus the `ioc_lab` Discord token), release build and signed NSIS installer build with the production updater key patched in temporarily for 1.1.2 (committed `tauri.conf.json` keeps the placeholder).
- Discord Rich Presence: local Discord desktop IPC handshake (connect, set activity with the `forensic_detective_logo` large-image asset, clear activity, close) verified against the running Discord desktop client with the committed public application ID; no bot, login, token or server is used, and only fixed generic activity tokens/copy and the static logo key are sent.
- Frozen Python sidecar: PyInstaller one-folder build (`forensic-engine.exe` + `_internal/`) and `--capabilities` probe, verified with and without a configured local Volatility 3 path (reports `Volatility 3 Framework 2.28.2`, 192 discovered plugins, curated Fast/Full profiles available, 12 optional and 2 gated plugins when configured).
- Live memory-dump scoring: memory-only Machine Test runs against `D:\AsyncRAT_Win10.mem` with Volatility 3 Framework 2.28.2 in **Fast** (3 required plugins; then-active model #5 returned `MALICIOUS`, risk 99.92, 5/10 features clamped) and **Full + optional `windows.netscan`** (all 10 required plugins and netscan succeeded, 49 features computed; then-active model #4 returned `BENIGN`, risk 0.01 with 34/49 features clamped) profiles, with every per-plugin/features/report SHA-256 verified and honest `failed_test` warnings preserved; see [`GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md`](GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md).
- Rebuilt release EXE: verified elevated (Welcome engine-start progress then pre-flight checks enabled entry; selecting the local `vol.exe` updated the optional memory-scoring check and persisted the preference) and non-elevated (explicit Access Denied screen blocks the app). A command-line-only Machine Test scan also completed end-to-end (`SUCCEEDED`, three hashed artefacts, saved to Scan History).
- Installer: custom dark NSIS template (`GUIWorkStation/src-tauri/installer/`) with branded sidebar, bundled OFL fonts and branding plugin, plus updater `.sig`; the locally verified 1.0beta build's signature trusted comment bound asset name and version `1.0.0-beta.1`, and the release workflow produces the same signed layout for `1.2.0-beta.1` and `1.2.0-beta.2` (from tag `v1.2.0-beta.2`). Interactive, passive (`/P`), silent (`/S`, `/S /NS /R`), `/UPDATE`, maintenance/reinstall, `/DELETEAPPDATA` uninstall and Per-Monitor V2 DPI awareness were verified locally.
- Update channels: stable and beta manifests use separate GitHub Releases endpoints, with Auto/Stable/Beta in Settings; Auto defaults prerelease builds to beta. The production updater keypair is stored outside the repository and the three GitHub Actions secrets (`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `TAURI_UPDATER_PUBKEY`) are configured. The rolling `beta` prerelease serves the current beta manifest (`1.2.0-beta.2`) and the versioned `v1.2.0-beta.2` prerelease publishes the signed `1.2.0-beta.2` assets; the earlier `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases keep their immutable assets, and the legacy `1.0beta` release keeps the earlier `1.0.0-beta.1` manifest, which the installed build's live update check was verified against.
- GitHub Actions workflows (`ci.yml`, `release.yml`) cover the frontend, Python engine/scripts and Rust backend jobs on `windows-latest`; CI passed on the latest `main` commit.

Still requiring a release environment, explicit analyst action or real evidence:

- Real end-to-end installation of a newer auto-update: the signed beta `latest.json` feed publishes `1.2.0-beta.2` from the immutable `v1.2.0-beta.2` prerelease (the earlier `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases keep their assets), and the installed `1.0.0-beta.1` build's update check was verified against the earlier manifest; downloading and installing a newer signed build (including `1.2.0-beta.1` → `1.2.0-beta.2`) through the updater remains a post-release VM check.
- End-to-end Sysmon installation on a host: not executed during local verification because it requires accepting Microsoft's license terms and intentionally modifying the host. Rust/Vitest tests, schema validation of the bundled conservative config, Authenticode validation against the official downloaded Sysmon 15.31.0.0 executable, and the installed app's pre-install status and EULA-gated confirmation flow were verified; installation remains an explicit analyst action.
- Authenticode code signing of the EXE/installer (no certificate provisioned); SmartScreen may show "Unknown publisher".
- Reliable memory-dump scoring: both active memory models (#18 full 49-feature, #19 partial 10-feature) remain `validation_status: failed_test` — grouped 5-fold out-of-fold ROC AUC 1.0000 on 58,611 real rows, but external Test1/Test2/Test4 previously scored BENIGN (0/3 parseable malicious captures detected; Test3 could not be parsed) and were not re-scored after retrain. The recorded local `D:\AsyncRAT_Win10.mem` runs used the then-active models #4/#5 and returned `BENIGN` for the full model and `MALICIOUS` for the partial model on the same image; re-scoring with current #18/#19 is not claimed. Scores carry the validation warning and must not be treated as reliable. Retraining is deferred until a suitable labelled memory dataset is supplied; no validation result is fabricated.
- Behavior Trace external validation, frozen-sidecar installer verification and release state: the reviewed WinMET/MALVADA candidate was explicitly promoted to model #23 (`xgboost_trace_model`, 301 families, 84 `trace-behavior-v1` features) and is bundled active in `backend/app/models/`, `src-tauri/resources/models/`, `seed.db` and `public/dev-data.json`; end-to-end `trace_test` scoring was verified on a seed DB copy in repo mode and bundled-model-root mode. Its metrics are 5-fold sample-grouped OOF only (accuracy 0.7350, macro F1 0.5609, weighted F1 0.7229, top-3 0.8862) from 24,007 labelled rows; there is no independent campaign holdout, class imbalance is 887:1 and rare families remain weak (31 families F1 = 0, 126 below 0.5). The raw WinMET/MALVADA reports, `.7z` archives and feature store are not bundled; the original candidate remains at `candidates/cand-trace-20270101T202317Z-16557f12/`. WinMET/MALVADA licence signals conflict (`gpl-3.0-or-later` in Zenodo metadata vs CC BY-NC 4.0 in the paper), so verify terms before use. A desktop-installer/frozen-sidecar run of beta.2 and auto-update from beta.1 to beta.2 remain post-release checks.

See [`GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md`](GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md) for the full list of known verification gaps.

---

## Documentation

| Document | Contents |
| --- | --- |
| [`GUIWorkStation/README.md`](GUIWorkStation/README.md) | Desktop workstation features, installation requirements, release channels, repository layout, development and build quick start |
| [`GUIWorkStation/docs/ARCHITECTURE.md`](GUIWorkStation/docs/ARCHITECTURE.md) | Frontend, Rust host and Python sidecar architecture; database schema; locking and accessibility |
| [`GUIWorkStation/docs/BUILD_AND_RUNTIME.md`](GUIWorkStation/docs/BUILD_AND_RUNTIME.md) | Toolchain, build steps, sidecar freezing, custom NSIS installer theme, runtime paths and environment variables |
| [`GUIWorkStation/docs/SYNC_AND_DATA_PACKS.md`](GUIWorkStation/docs/SYNC_AND_DATA_PACKS.md) | Local sync pipeline, rollback and signed Sync Data Pack format |
| [`GUIWorkStation/docs/UPDATER_AND_SIGNING.md`](GUIWorkStation/docs/UPDATER_AND_SIGNING.md) | Updater signing, beta/stable channels, `latest.json`, release secrets and asset naming |
| [`GUIWorkStation/docs/SECURITY_PROVENANCE_AUDIT.md`](GUIWorkStation/docs/SECURITY_PROVENANCE_AUDIT.md) | Threat model, evidence integrity, audit hash chain and data-pack security |
| [`GUIWorkStation/docs/ENGINE_PROTOCOL.md`](GUIWorkStation/docs/ENGINE_PROTOCOL.md) | Stdio JSON-lines engine contract, capabilities and job kinds |
| [`GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md`](GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md) | Local diagnostics and honest verification limitations |
| [`GUIWorkStation/docs/TRACE_LAB.md`](GUIWorkStation/docs/TRACE_LAB.md) | Trace Lab / Behavior Trace: WinMET provenance and licence caveat, `trace-behavior-v1` features, labels, `ws_trace_analyses`, trace jobs, offline dataset builder and limitations |
| [`GUIWorkStation/docs/IOC_LAYER.md`](GUIWorkStation/docs/IOC_LAYER.md) | IOC Lab / offline IOC layer: local store schema/migration, import and scan filters, `ioc-match-v1` reports, read-only query layer, sidecar jobs, Rust one-shot bridge, CLI, UI and verification |
| [`GUIWorkStation/docs/CI_RELEASE.md`](GUIWorkStation/docs/CI_RELEASE.md) | CI/release workflows, required secrets, SBOM and checksum assets |
| [`docs/DB_PROVENANCE.md`](docs/DB_PROVENANCE.md) | Training/scoring provenance, schema v4–v6 changes and evaluation honesty invariants |
| [`docs/ENGINE_VALIDATION.md`](docs/ENGINE_VALIDATION.md) | All-engine dataset validation: recomputed OOF/holdout metrics, artifact checks, limitations and behaviour-control failures |
| [`data/results/README.md`](data/results/README.md) | Expected export files, dataset composition and validation notes |

---

## Integrity principles

- **Host inspection without changes** - Machine Test never remediates, deletes, stops, disables or uploads anything on the host.
- **Human-in-the-loop** — predictions are never treated as labels; model promotion is never automatic; scans start unlabelled; Trace Lab analyses are saved only on explicit action and trace candidates never auto-promote.
- **Family-only trace classification** — Behavior Trace reports malware-family probabilities only, never a benign/malicious verdict, threat level or risk score, and trace library entries stay local to the workstation.
- **Local-only IOC layer** — IOC feeds, observations and matches stay in a separate user-local store (`<workspace>/data/ioc_store.db` by default), never in the integrated database, `cases.db`, seed, installer, Sync Data Packs or training; there are no network calls, no bundled indicator data, and read-only status/query calls never create or modify a missing store.
- **Honest unavailability** — missing tools, memory dumps or channels are recorded as unavailable instead of being silently treated as benign.
- **Evidence integrity** — acquired evidence is written to a fresh scan directory with SHA-256 digests; audit actions are appended to a hash chain.
- **Explicit sharing only** - no automatic uploads. Data moves between installs only through analyst-selected local sync or signed Sync Data Packs. Optional Discord Rich Presence shares only fixed generic activity text with the local Discord desktop client.

---

## Credits

- **[Abdullah Fadil Korjy](https://github.com/lllFreemanlll)** — contributor(Frontend+GUIWorkStation) · GitHub [@lllFreemanlll](https://github.com/lllFreemanlll)
- **[Mortada Abbas Fadil](https://github.com/mortdaabbas)** — contributor(Backend+Trainer) · GitHub [@mortdaabbas](https://github.com/mortdaabbas)
