# AI-Assisted Digital Forensic Investigation and Intelligent Case Management System

**Windows digital forensics workstation and ML-assisted investigation pipeline.**

Version `1.2.0-beta.1` (`1.2.0beta`) · Created by **[Abdullah Fadil Korjy](https://github.com/lllFreemanlll)** ([@lllFreemanlll](https://github.com/lllFreemanlll)) and **[Mortada Abbas Fadil](https://github.com/mortdaabbas)** ([@mortdaabbas](https://github.com/mortdaabbas), contributor)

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
- **Model Vault and Evidence Locker** - query-only model registry with manifests, metrics, split strategy and on-disk hash verification; content-addressed evidence with SHA-256 digests. Model Vault shows four engine classification cards (Event Log, Memory, Command Line, Behavior Trace), including the Behavior Trace card even when no active trace model exists.
- **Trace Lab and Behavior Trace models** - offline family-classification workspace for extracted WinMET/MALVADA-shaped CAPE JSON reports (not a sandbox; samples are never executed and `.7z` archives are never opened). Analysts parse reports, preview the 84-feature `trace-behavior-v1` vector, explicitly **Save to library** into the local-only `ws_trace_analyses` table, then score saved analyses with an active `trace` model for **family-only** ranked probabilities, top-3 families and top feature contributions — no benign/malicious verdict, threat level or risk score, and no Machine Test/Test Bench integration. Behavior Trace is a fourth engine in Training Studio and the fourth Model Vault card; candidate-only multiclass XGBoost training accepts a labeled `trace-behavior-v1` feature store (built offline with `scripts/build_trace_dataset.py`) or raw extracted reports with explicit family labels. No dataset, feature store or active trace model is bundled; a candidate-only real WinMET/MALVADA model is committed under `candidates/cand-trace-20270101T202317Z-16557f12/` (not registered or activated).
- **Audit & Health** — append-only, hash-chained `ws_audit_log`, SQLite integrity checks and full-chain verification.
- **Signed updates and Sync Data Packs** - Tauri updater artifacts and data packs are verified offline with Ed25519/minisign signatures plus per-file SHA-256 and SQLite integrity checks before any merge or installation. Application updates use separate **stable** (non-prerelease Latest release) and **beta** (prerelease versioned releases plus rolling `beta` manifest) channels, selectable in Settings as Auto/Stable/Beta; Auto defaults prerelease builds such as `1.2.0-beta.1` to beta.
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
│   ├── docs/                    Architecture, build/runtime, sync/data packs, signing, security, CI, Trace Lab
│   └── README.md                Desktop workstation documentation
├── backend/
│   ├── app/engines/             Event Log, Memory and Command-Line XGBoost engines + policy
│   ├── app/parsers/             Event Log and memory artifact feature extractors
│   ├── app/models/              Deployed model artifacts, feature stats and manifests
│   ├── app/db/                  SQLite schema, store, ingestion helpers
│   └── app/api/                 Query-only local HTTP server and browser UI
├── scripts/                     Training, scoring, feature building, DB sync/backfill, UI runner
│   └── build_trace_dataset.py   Offline WinMET/MALVADA → trace-behavior-v1 feature-store builder (not shipped)
├── tests/                       Python tests for policy, Event Log flags, DB schema and adapters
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
- Disk space: installer ≈ 95 MB, installed app ≈ 250 MB, plus evidence/scan output.

Release and update notes:

- Release assets are downloaded from the public GitHub **Releases** page. The
  versioned `v1.2.0-beta.1` prerelease hosts the setup executable, `.sig`, Sync
  Data Pack, SBOM, signed `latest.json` and `SHA256SUMS.txt`; the earlier
  `v1.1.2-beta.1` prerelease keeps its immutable assets and the legacy `1.0beta`
  release keeps the `1.0.0-beta.1` assets. The rolling `beta` prerelease serves
  the current beta updater manifest (`1.2.0-beta.1`) at
  `/releases/download/beta/latest.json`.
- `1.2.0-beta.1` (`1.2.0beta`) is the Trace Lab / Behavior Trace beta release.
  Its installer, updater signature, Sync Data Pack and SBOM are produced by the
  `v1.2.0-beta.1` GitHub Actions release workflow.
- Tauri updater signatures verify installer bytes, but there is no Authenticode
  certificate yet, so SmartScreen may show **“Unknown publisher”**; click
  **More info → Run anyway** and verify `SHA256SUMS.txt` from the release.
- In-app updates use the signed Tauri v2 updater. The desktop app checks the
  matching GitHub Releases `latest.json` automatically at launch (once per
  session) and on demand from Settings; when a newer signed release is
  available, **Install update** downloads, signature-verifies and runs the
  installer only after explicit confirmation. Signed `latest.json` manifests
  for `1.2.0-beta.1` are published on the rolling `beta` prerelease
  (`/releases/download/beta/latest.json`) and on the versioned
  `v1.2.0-beta.1` prerelease. The earlier `v1.1.2-beta.1` prerelease retains its
  assets, and the legacy `1.0beta` release retains the earlier
  `1.0.0-beta.1` manifest (and serves `/releases/latest/download/latest.json`
  while it is the latest non-prerelease release). Installed older beta builds
  check the beta channel endpoint and are offered the newer prerelease; the
  current `1.2.0-beta.1` build reports up to date. Publishing a newer signed
  version requires a version bump and a `v<version>` release workflow run.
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

- Frontend: TypeScript typecheck, 101 Vitest tests (18 files, including pre-flight assessment, the forced Administrator runtime gate / Access Denied screen, "Starting engine..." progress, the gated Welcome screen, update-channel API/types, the update install progress dialog (subscribe-before-install, real progress/speed/ETA, stages, metadata/changelog, honest failures), memory profile/catalog/result-detail UI, optional Sysmon EULA-gated confirmation/error/disabled-state tests, validation/policy notices, Log Changes, Discord presence activity mapping/default setting, Trace Lab no-model/preview/save-flow tests, a fourth Behavior Trace engine in Training Studio with multiclass results, and four Model Vault engine cards with family-only records), production build.
- Python: root project tests (41), GUIWorkStation engine tests (228, including curated memory plugin registry/profiles/feature formulas, isolated plugin runner failure/output-cap/timeout cleanup, Volatility heartbeat/timeout reporting, frozen-build `.py` handling, and Trace Lab parser/84-feature schema/label precedence/trace_extract/trace_train/trace_test/offline builder tests), release/data-pack helper tests (21, including separate beta/stable manifest validation and changelog rendering).
- Trace dataset builder smoke test: `scripts/build_trace_dataset.py` run against real extracted MALVADA CAPE JSON reports (24 rows across 13 families from 25 files), verifying resume fast-path, `.jsonl`/`.csv.gz` output and that the resulting store trains in `trace_train`.
- Trace Lab browser preview (static `public/dev-data.json`): `/trace-lab`, `/models` and `/training` checked in the Vite dev server with zero bundled trace models/analyses — no-model notice and empty library with extraction/saving/scoring disabled, four Model Vault engine cards with the Trace Lab link, and the Behavior Trace engine/input panel in Training Studio.
- Rust: `cargo test --lib` (41 tests, including elevation, command-guard checks, updater channel selection and progress payload/formatting helpers, optional Sysmon Microsoft-signature/official-host/conservative-config/zip-extraction checks, Discord presence token allow-listing/copy/logo-asset/continuous-session-timer checks, and trace analysis save/delete validation, family-only enforcement, audit and bootstrap/build checks), release build and signed NSIS installer build with the production updater key patched in temporarily for 1.1.2 (committed `tauri.conf.json` keeps the placeholder).
- Discord Rich Presence: local Discord desktop IPC handshake (connect, set activity with the `forensic_detective_logo` large-image asset, clear activity, close) verified against the running Discord desktop client with the committed public application ID; no bot, login, token or server is used, and only fixed generic activity tokens/copy and the static logo key are sent.
- Frozen Python sidecar: PyInstaller one-folder build (`forensic-engine.exe` + `_internal/`) and `--capabilities` probe, verified with and without a configured local Volatility 3 path (reports `Volatility 3 Framework 2.28.2`, 192 discovered plugins, curated Fast/Full profiles available, 12 optional and 2 gated plugins when configured).
- Live memory-dump scoring: memory-only Machine Test runs against `D:\AsyncRAT_Win10.mem` with Volatility 3 Framework 2.28.2 in **Fast** (3 required plugins; then-active model #5 returned `MALICIOUS`, risk 99.92, 5/10 features clamped) and **Full + optional `windows.netscan`** (all 10 required plugins and netscan succeeded, 49 features computed; then-active model #4 returned `BENIGN`, risk 0.01 with 34/49 features clamped) profiles, with every per-plugin/features/report SHA-256 verified and honest `failed_test` warnings preserved; see [`GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md`](GUIWorkStation/docs/DIAGNOSTICS_AND_LIMITATIONS.md).
- Rebuilt release EXE: verified elevated (Welcome engine-start progress then pre-flight checks enabled entry; selecting the local `vol.exe` updated the optional memory-scoring check and persisted the preference) and non-elevated (explicit Access Denied screen blocks the app). A command-line-only Machine Test scan also completed end-to-end (`SUCCEEDED`, three hashed artefacts, saved to Scan History).
- Installer: custom dark NSIS template (`GUIWorkStation/src-tauri/installer/`) with branded sidebar, bundled OFL fonts and branding plugin, plus updater `.sig`; the locally verified 1.0beta build's signature trusted comment bound asset name and version `1.0.0-beta.1`, and the release workflow produces the same signed layout for `1.2.0-beta.1`. Interactive, passive (`/P`), silent (`/S`, `/S /NS /R`), `/UPDATE`, maintenance/reinstall, `/DELETEAPPDATA` uninstall and Per-Monitor V2 DPI awareness were verified locally.
- Update channels: stable and beta manifests use separate GitHub Releases endpoints, with Auto/Stable/Beta in Settings; Auto defaults prerelease builds to beta. The production updater keypair is stored outside the repository and the three GitHub Actions secrets (`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `TAURI_UPDATER_PUBKEY`) are configured. The versioned `v1.2.0-beta.1` prerelease publishes signed `1.2.0-beta.1` assets and the rolling `beta` prerelease serves the `1.2.0-beta.1` manifest; the earlier `v1.1.2-beta.1` prerelease keeps its immutable assets, and the legacy `1.0beta` release keeps the earlier `1.0.0-beta.1` manifest, which the installed build's live update check was verified against.
- GitHub Actions workflows (`ci.yml`, `release.yml`) cover the frontend, Python engine/scripts and Rust backend jobs on `windows-latest`; CI passed on the latest `main` commit.

Still requiring a release environment, explicit analyst action or real evidence:

- Real end-to-end installation of a newer auto-update: the signed beta `latest.json` feed publishes `1.2.0-beta.1` from the immutable `v1.2.0-beta.1` prerelease (the earlier `v1.1.2-beta.1` prerelease keeps its assets), and the installed `1.0.0-beta.1` build's update check was verified against the earlier manifest; downloading and installing the newer signed build through the updater remains a post-release VM check.
- End-to-end Sysmon installation on a host: not executed during local verification because it requires accepting Microsoft's license terms and intentionally modifying the host. Rust/Vitest tests, schema validation of the bundled conservative config, Authenticode validation against the official downloaded Sysmon 15.31.0.0 executable, and the installed app's pre-install status and EULA-gated confirmation flow were verified; installation remains an explicit analyst action.
- Authenticode code signing of the EXE/installer (no certificate provisioned); SmartScreen may show "Unknown publisher".
- Reliable memory-dump scoring: both active memory models (#18 full 49-feature, #19 partial 10-feature) remain `validation_status: failed_test` — grouped 5-fold out-of-fold ROC AUC 1.0000 on 58,611 real rows, but external Test1/Test2/Test4 previously scored BENIGN (0/3 parseable malicious captures detected; Test3 could not be parsed) and were not re-scored after retrain. The recorded local `D:\AsyncRAT_Win10.mem` runs used the then-active models #4/#5 and returned `BENIGN` for the full model and `MALICIOUS` for the partial model on the same image; re-scoring with current #18/#19 is not claimed. Scores carry the validation warning and must not be treated as reliable. Retraining is deferred until a suitable labelled memory dataset is supplied; no validation result is fabricated.
- Real Behavior Trace training and active trace model: Trace Lab extraction, family scoring and `trace_train` are implemented and covered by fixture/synthetic tests; the offline builder was smoke-tested on a real MALVADA sample. A real WinMET/MALVADA candidate was trained from 24,007 labelled rows across 301 families (5-fold sample-grouped OOF: accuracy 0.7350, macro F1 0.5609, weighted F1 0.7229, top-3 0.8862) and committed candidate-only at `candidates/cand-trace-20270101T202317Z-16557f12/` (model + manifest + result). No raw dataset, feature store or active trace model is bundled; the default seed/preview still carry zero trace models and analyses, and activation remains an explicit analyst action. The WinMET licence signals conflict (`gpl-3.0-or-later` in Zenodo metadata vs CC BY-NC 4.0 in the paper), so verify terms before use.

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
| [`GUIWorkStation/docs/CI_RELEASE.md`](GUIWorkStation/docs/CI_RELEASE.md) | CI/release workflows, required secrets, SBOM and checksum assets |
| [`docs/DB_PROVENANCE.md`](docs/DB_PROVENANCE.md) | Training/scoring provenance, schema v4–v6 changes and evaluation honesty invariants |
| [`docs/ENGINE_VALIDATION.md`](docs/ENGINE_VALIDATION.md) | All-engine dataset validation: recomputed OOF/holdout metrics, artifact checks, limitations and behaviour-control failures |
| [`data/results/README.md`](data/results/README.md) | Expected export files, dataset composition and validation notes |

---

## Integrity principles

- **Host inspection without changes** - Machine Test never remediates, deletes, stops, disables or uploads anything on the host.
- **Human-in-the-loop** — predictions are never treated as labels; model promotion is never automatic; scans start unlabelled; Trace Lab analyses are saved only on explicit action and trace candidates never auto-promote.
- **Family-only trace classification** — Behavior Trace reports malware-family probabilities only, never a benign/malicious verdict, threat level or risk score, and trace library entries stay local to the workstation.
- **Honest unavailability** — missing tools, memory dumps or channels are recorded as unavailable instead of being silently treated as benign.
- **Evidence integrity** — acquired evidence is written to a fresh scan directory with SHA-256 digests; audit actions are appended to a hash chain.
- **Explicit sharing only** - no automatic uploads. Data moves between installs only through analyst-selected local sync or signed Sync Data Packs. Optional Discord Rich Presence shares only fixed generic activity text with the local Discord desktop client.

---

## Credits

- **[Abdullah Fadil Korjy](https://github.com/lllFreemanlll)** — contributor(Frontend+GUIWorkStation) · GitHub [@lllFreemanlll](https://github.com/lllFreemanlll)
- **[Mortada Abbas Fadil](https://github.com/mortdaabbas)** — contributor(Backend+Trainer) · GitHub [@mortdaabbas](https://github.com/mortdaabbas)
