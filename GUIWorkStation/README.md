# AI-Assisted Digital Forensic Investigation and Intelligent Case Management System — Forensic Workstation (`GUIWorkStation/`)

> **Product:** AI-Assisted Digital Forensic Investigation and Intelligent Case Management System · **Version:** 1.2.0beta.2 (`1.2.0-beta.2`)  
> **Created by:** [Abdullah Fadil Korjy](https://github.com/lllFreemanlll) ([@lllFreemanlll](https://github.com/lllFreemanlll)) and [Mortada Abbas Fadil](https://github.com/mortdaabbas) ([@mortdaabbas](https://github.com/mortdaabbas), contributor)  
> **Platform:** Windows x64 desktop application (Tauri v2)

A digital forensics workstation for Windows event logs, command
lines, memory images, WinMET/MALVADA-style family trace reports, case
databases and machine-learning model candidates.
The workstation is self-contained: it ships its own clean integrated SQLite
database, runs a frozen Python engine sidecar for ML/parser jobs, and keeps
all evidence on the analyst's computer. Nothing is uploaded automatically.

The Windows desktop EXE **requires an Administrator session**. If it is
started without elevation, startup fails closed with an explicit **Access
Denied** screen (with *Restart as Administrator* and *Exit*); no engine probe,
host inspection or workstation view runs until the app is elevated.

This folder is independent of the project's raw data, scripts and backend UI
at runtime. The only link is the explicit local sync (or optional signed Sync
Data Pack import) selected by the analyst.

---

## Installation and requirements

No compiler, SDK or build toolchain is required. Install the signed NSIS setup
executable
(`AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe`);
it bundles the desktop EXE, the frozen Python sidecar (`forensic-engine.exe` +
`_internal/`), the active registry model JSON artifacts (`resources/models/`)
and the clean `seed.db`. The standalone
`forensic-workstation.exe` is not a complete portable package on its own; always
install through the setup executable.

| Requirement | Notes |
| --- | --- |
| Windows 10/11 x64 | Target platform (Tauri v2 + WebView2). |
| Administrator account + UAC | The app requires an elevated token. A normal double-click shows **Access Denied** → click **Restart as Administrator** (or use *Run as administrator*). |
| WebView2 Evergreen Runtime | Usually present on Windows 10/11. If missing, the installer downloads the bootstrapper, so internet is needed once; or preinstall WebView2 Evergreen. |
| Optional Volatility 3 | Only for scoring an **existing** memory image (`vol.exe`/`vol.py` selected in Welcome, Settings or Machine Test). Live RAM capture is not implemented. |
| Network | Not required for normal scans; used only for update checks/downloads, the optional explicitly confirmed Sysmon download and first-time WebView2 download. |
| Disk space | Allow several hundred MB for the installer and installed app plus workspace/evidence/scan output. The activated Behavior Trace model adds a 90.8 MB model JSON under `resources/models/` (≈ 92.9 MB total there; compressed in the installer) and is also carried in Sync Data Packs. |

Release and update notes:

- `1.2.0-beta.2` (`1.2.0beta.2`) is the current beta release. It activates
  Behavior Trace model #23 in the bundled seed and installer (model JSON +
  manifest in `resources/models/`) and adds the offline IOC Lab over a separate
  user-local store. The signed GitHub Actions release workflow (`release.yml`)
  builds and publishes its installer, updater signature, Sync Data Pack, SBOM
  and updater manifests from tag `v1.2.0-beta.2`.
- `1.2.0-beta.1` (`1.2.0beta`) is the earlier Trace Lab / Behavior Trace beta
  release, published from tag `v1.2.0-beta.1` by the signed release workflow;
  its versioned prerelease and assets stay immutable.
- Release assets are downloaded from the public GitHub **Releases** page. The
  versioned `v1.2.0-beta.2` prerelease hosts the setup executable, `.sig`, Sync
  Data Pack, SBOM, signed `latest.json` and `SHA256SUMS.txt`; the earlier
  `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases keep their immutable assets
  and the legacy `1.0beta` release keeps the earlier `1.0.0-beta.1` assets. The
  rolling `beta` prerelease serves the current beta updater manifest
  (`1.2.0-beta.2`) at `/releases/download/beta/latest.json`.
- The Tauri updater endpoints are unauthenticated GitHub release URLs looking
  for `latest.json`. The desktop app checks automatically once per session on
  launch and on demand via **Check for updates** in Settings. When a newer
  signed release is announced, **Install update** downloads the installer from
  the signed manifest, verifies its updater signature against the embedded
  production public key, runs the NSIS installer in passive mode and restarts
  only after explicit confirmation. Installed older beta builds check the same
  beta channel endpoint and are offered the current beta release; the current
  version reports up to date. Publishing a newer signed version requires a
  version bump, a commit and a signed `v<version>` release workflow run.
- The installer is Tauri-updater-signed (signature verifies installer bytes) but
  has no Authenticode certificate, so SmartScreen may show **“Unknown
  publisher”**. Verify `SHA256SUMS.txt` from the release and choose **More info →
  Run anyway** if needed.
- Local generated artifacts live under `GUIWorkStation/release/` (gitignored):
  the standalone EXE, setup executable and `.sig`.

---

## What it does

| Screen | Purpose |
| --- | --- |
| **Welcome / Splash** | Pre-flight entry gate. The desktop startup gate first requires an elevated Administrator token (otherwise an **Access Denied** screen offers *Restart as Administrator* / *Exit* / *Recheck privileges*). Before entering Welcome, the EXE runs the live sidecar capability probe (with a **Starting engine...** elapsed-time progress state) and requires a working Python engine, XGBoost/pandas/numpy/scikit-learn, python-evtx, host safety guard and SQLite integrity/audit check. Required failures or a pending probe disable entry (and the Enter shortcut); optional host tools are reported honestly and a local Volatility 3 executable can be located here or in Settings. |
| **Dashboard** | Case/finding overview with a 3D Evidence Constellation (with an automatic 2D fallback and a manual "disable 3D" preference). |
| **Cases / Dossiers** | Browse case records, findings, linked evidence and per-case detail. |
| **Machine Test** | Live acquisition of this PC without changing it during a scan: Windows event logs via `wevtutil`, optional command lines via PowerShell/CIM, and an existing memory image only when Volatility 3 is installed. Memory parsing uses a curated Volatility plugin allow-list with **Fast** (`windows.info` + `windows.pslist` + `windows.malfind`, 10-feature partial vector) or **Full** (`windows.info` + nine scoring plugin families, 49-feature vector) profiles plus separately selected optional deep plugins; each plugin runs in an isolated subprocess with timeout/output caps, raw JSON artifacts are hashed, and missing/failed required plugins make memory honestly unavailable while optional failures show incomplete coverage. Unavailable sources are reported honestly and never counted as evidence. A local `vol.exe`/`vol.py` can be selected in the Welcome pre-flight gate, Settings, or Machine Test itself. When Sysmon is missing, a separate **Install Sysmon** action requires accepting the Microsoft Sysinternals license terms and explicit confirmation, then downloads the official archive over HTTPS, verifies the Microsoft Authenticode signature before execution, installs a bundled conservative config and records the change in the audit log. Normal scans never install Sysmon automatically. |
| **Scan History** | Every completed scan is saved **unlabelled**. Analysts assign ground-truth labels; labelled scans are staged into new immutable, versioned datasets. |
| **Training Studio** | Native dataset picker + drag-and-drop, schema validation, SHA-256 hashing, grouped-split checks, streaming phase/log console, cancellation, and candidate-only outputs. Never overwrites active models. Supports four engines: Event Log, Memory, Command Line and **Behavior Trace** (fourth option: `trace-behavior-v1` feature-store file or raw extracted WinMET/MALVADA report folder, label source, optional consensus labels/max files; multiclass OOF metrics, per-family PRF/support and off-diagonal confusion on a candidate only). |
| **Test Bench** | Single-capture and batch testing with per-engine probabilities, verdicts, flags, evidence, honest validation warnings, and JSON/HTML reports. Behavior Trace is family-only and intentionally not part of Machine Test or Test Bench. |
| **IOC Lab** (`/ioc-lab`) | Offline IOC workspace over a separate user-local SQLite store (`ioc-store-v2`, default `<workspace>/data/ioc_store.db`): MalwareBazaar SHA-256/recent and generic CSV/JSON feed import with optional filters (`ioc_import`), evidence hashing/content scan with include/exclude globs, toggle and size bounds plus match filters (`ioc_scan`), deterministic `ioc-match-v1` JSON/Markdown reports, and read-only filtered/sorted/paged indicator and match-history browsers (`ioc_status`/`ioc_query` one-shot actions). Also available through the root `scripts/ioc_tool.py` CLI. No runtime network calls, no writes to the integrated database or `cases.db`, no feed delete/clear in v1, and no IOC data in the repository, seed database, installer, data packs or model training. Browser preview shows an empty, read-only notice. See [docs/IOC_LAYER.md](docs/IOC_LAYER.md). |
| **Trace Lab** | Offline analysis workspace for extracted WinMET/MALVADA-shaped CAPE JSON reports (not a sandbox; never executes samples or opens `.7z`). Parses bounded reports into the 84-feature `trace-behavior-v1` vector, shows warnings, and saves only on explicit **Save to library** / **Save all N** into the local-only `ws_trace_analyses` table. Saved analyses are scored with an active `trace` model for family-only ranked probabilities, top-3 families and top feature contributions — no benign/malicious verdict, threat level or risk score. The bundled seed ships active trace model #23 (`xgboost_trace_model`, 301 families, 84 `trace-behavior-v1` features), so family scoring works offline in the desktop app; workspaces with no active trace model still allow extraction/history while disabling family scoring with a notice. Browser preview shows the active-model summary and static library snapshot with extraction/saving/scoring/deletion disabled. Raw WinMET/MALVADA reports, archives and feature stores are not bundled. |
| **Model Vault** | Query-only registry of active models and candidates with manifests, metrics, split strategy and on-disk hash verification. Promotion is never automatic. Shows four engine classification cards (Event Log, Memory, Command Line, Behavior Trace); the Behavior Trace card is always visible (showing active model #23 in the bundled seed, or "no active model" when empty) and links to Trace Lab, and multiclass trace metrics/candidates render family-only PRF, weighted F1, top-3 accuracy and confusion data instead of binary verdict metrics. |
| **Datasets** | Dataset provenance, label counts, paths and hashes. |
| **Evidence Locker** | Content-addressed scan artefacts and evidence files with hashes and sizes. |
| **Timeline** | Combined investigation timeline across cases, runs and analyst activity. |
| **Database Explorer** | Interactive, paginated, searchable browser over every table in the integrated workstation database. |
| **Audit & Health** | SQLite integrity, foreign keys, and full verification of the append-only, hash-chained audit log. |
| **Settings** | Workspace selection, local sync, signed application updates with **Auto/Stable/Beta** release-channel selector, signed Sync Data Pack import, accessibility preferences, Discord Rich Presence toggle/status and local diagnostics export. |

### Discord Rich Presence

Discord Rich Presence is enabled by default and can be switched off in
**Settings** at any time; the Settings row also reports whether the app is
connected to the Discord desktop client. When Discord is not running the app
starts normally and retries quietly in the background (every 15 seconds). No
Discord login, bot, token or server is used: the Rust host connects only to the
local Discord desktop IPC pipe with the public application ID baked into the
build.

The status uses a small fixed set of generic phrases (for example *In the
workstation*, *Running Machine Test* with a generic phase such as *Scoring
processes*, or the current screen name). The activity shows the app logo as its
large image (the static `forensic_detective_logo` asset uploaded to the Developer Portal
application, with hover text *Forensic Workstation*). Case names, IDs, paths,
hashes, usernames, process or scan contents, labels, scores and verdicts are
never sent to Discord. The renderer can only send an allow-listed activity
token; Rust validates the token and maps it to hard-coded copy. Disabling the
feature or exiting the app clears the activity.

### Integrity guarantees

- **Host inspection without changes during scans.** Machine Test scans never
  remediate, delete, stop, disable, reconfigure or upload anything on the host.
  Every evidence file is written to a fresh scan directory with a SHA-256
  digest.
- **Optional Sysmon installation is explicit and audited.** If Microsoft Sysmon
  is missing, Machine Test shows an `Install Sysmon` control that requires
  accepting the Microsoft Sysinternals license terms and confirming the host
  change. `sysmon.rs` downloads only the official Microsoft Sysmon archive over
  HTTPS (redirects restricted to Microsoft hosts), bounds zip/entry sizes,
  extracts only root `Sysmon64.exe`, verifies a valid Microsoft Authenticode
  signature before execution, never overwrites an existing Sysmon installation,
  installs with the bundled conservative `resources/sysmon-config.xml`, verifies
  the service, driver and `Microsoft-Windows-Sysmon/Operational` channel, and
  appends `sysmon_install_started` / `sysmon_installed` /
  `sysmon_install_failed` audit entries. Scans never trigger installation, and
  declining leaves the channel honestly reported as unavailable.
- **Honest unavailability.** Missing `wevtutil`, PowerShell, Volatility 3, a
  missing dump, or an unavailable channel is recorded in
  `unavailable_sources` and marked `available: false`, never silently treated
  as benign evidence.
- **Human-in-the-loop.** Engine predictions are never used as labels.
  Predictions never auto-promote a model. Scans start unlabelled.
- **Immutable staging.** Analyst-labelled scans are staged into brand-new
  versioned dataset files and manifests (`create_new`, never overwritten).
- **Append-only audit chain.** Every meaningful action appends a
  hash-chained entry to `ws_audit_log`; **Audit & Health** recomputes the
  chain.
- **Calibrated thresholds unchanged:** **80 / 65 / 55** — `MALICIOUS` at
  ≥ 80, `SUSPICIOUS/HIGH` at ≥ 65, `SUSPICIOUS/MEDIUM` at ≥ 55, otherwise
  `BENIGN/LOW`. These binary thresholds do not apply to Behavior Trace, which is
  family-only and emits no verdict, threat level or risk score.
- **Family-only, local-only trace classification.** Trace Lab and `trace_train`
  accept only extracted CAPE JSON reports / labeled `trace-behavior-v1` feature
  stores with explicit family labels; labels such as `(n/a)` are excluded and
  label/detection fields are never used as features. Saved analyses live in the
  workstation-owned `ws_trace_analyses` table (validated in Rust as 84 finite
  features, `family_only: true`, no verdict/risk fields, 64-hex sample hash),
  are preserved across local sync, never travel in Sync Data Packs, and never
  become training data automatically. `trace_train` writes a fresh candidate
  folder (`cand-trace-*`) and never promotes it; family scoring requires an
  explicitly active `trace` model. The bundled seed ships trace model #23 as an
  explicit promotion decision from the reviewed candidate; its model JSON and
  provenance manifest are hash-verified in `backend/app/models/` and
  `src-tauri/resources/models/`. No raw WinMET/MALVADA reports, feature store or
  `.7z` archive are bundled (see the WinMET licence caveat in
  [docs/TRACE_LAB.md](docs/TRACE_LAB.md)).
- **Local-only IOC layer.** IOC feeds, observations and matches live only in
  the separate user-local store (`<workspace>/data/ioc_store.db` by default;
  never `workstation.db`, `seed.db`, `cases.db` or Sync Data Packs). Feeds are
  analyst-supplied local files; there are no feed downloads, API lookups,
  network calls, bundled indicators or feed deletion/clear actions in v1.
  Imported indicators never feed model training and IOC Lab does not change
  Machine Test, Test Bench or Trace Lab verdicts. Status/query calls are
  read-only one-shot engine requests that never create a missing store; browser
  preview disables all IOC actions and shows an empty read-only state without
  fake data.
- **Signed updates only.** Tauri v2 updater artifacts are verified against
  the embedded publisher public key before installation, and installation
  always requires explicit confirmation. **Stable** (Latest non-prerelease) and
  **beta** (prerelease + rolling `beta` manifest) channels are separate signed
  manifests; the two channels share one publisher key.
- **Signed Sync Data Packs only.** Database/model/result snapshots are
  verified offline (minisign/Ed25519 + per-file SHA-256 + SQLite integrity)
  and merged atomically with rollback. Nothing in a pack is ever executed.
- **Privacy-preserving Discord presence.** The optional Rich Presence worker
  contacts only the local Discord desktop IPC pipe, retries quietly without
  blocking startup, and shares only hard-coded generic activity copy. No case,
  evidence, host or scan data can reach Discord.

---

## Technology stack

| Layer | Technology |
| --- | --- |
| UI | React 19, TypeScript, Vite, Tailwind CSS v4, Three.js / React Three Fiber, TanStack Query/Table/Virtual, Zustand, Motion |
| Desktop shell | Tauri v2 (`@tauri-apps/cli` 2.13.x), Rust (MSRV 1.94) |
| Integrated database | SQLite via bundled `rusqlite` |
| Engine sidecar | Python 3.12+ (PyInstaller one-folder `forensic-engine.exe` + `_internal/`), XGBoost, pandas, scikit-learn, python-evtx |
| Optional host tools | Windows `wevtutil`, PowerShell CIM, Volatility 3 (`vol.exe` or `vol.py`; path selectable in the Welcome pre-flight gate, Settings, or Machine Test), and optional Microsoft Sysmon (one-click install from Machine Test with EULA confirmation and signature verification) |

---

## Repository layout

```
GUIWorkStation/
├── src/                     React frontend (pages, components, store, lib)
├── src/test/                Vitest unit tests
├── public/                  Static preview data and logo
├── engine/                  Python sidecar package + pinned requirements (trace parser/features/train/scoring, offline IOC layer)
│   └── tests/               Python unittest suite (257 tests)
├── scripts/
│   ├── build_sidecar.py     PyInstaller freeze + --capabilities probe
│   ├── build_seed_db.py     Clean seed DB + browser preview payload
│   ├── generate_icons.py    Brand icon generator
│   └── tests/               Release/data-pack helper tests
├── src-tauri/               Rust backend
│   ├── src/                 db, sync, jobs, staging, workstation, trace, updater, data_pack, sysmon, bootstrap, state, util
│   ├── resources/seed.db    Bundled clean seed database
│   ├── resources/models/    Bundled active model JSONs, manifest and feature stats
│   ├── capabilities/        Tauri permission capability (main window)
│   ├── icons/               Custom app icons (SVG/PNG/ICO)
│   ├── installer/           Custom dark NSIS template, sidebar, OFL fonts + licenses, forensic_ui branding plugin
│   ├── tauri.conf.json      Product config, CSP, updater endpoints, bundle/installer settings
│   └── Cargo.toml           Rust dependencies (rust-version = 1.94)
├── docs/                    Architecture, build, sync, signing, security, protocol, CI, Trace Lab docs
└── release/                 Local build artifacts (gitignored): standalone EXE, setup EXE + .sig
```

Tooling outside this folder:

- `.github/workflows/ci.yml` — CI (frontend, Python engine + scripts, Rust).
- `.github/workflows/release.yml` — signed Windows release pipeline.
- `.github/scripts/` — data pack builder, `latest.json`, SBOM, checksums, config patcher.
- `../scripts/build_trace_dataset.py` — offline developer/analyst builder that converts extracted WinMET/MALVADA CAPE JSON reports into a `trace-behavior-v1` feature store (JSONL/CSV, resumable; not shipped in the installer and not bundled with raw data).

---

## Quick start (development only)

These tools are only needed to build or modify the app; installing and running
the released application requires none of them.

Prerequisites: Windows 10/11 x64, Node.js 24+, Python 3.12+, Rust 1.94+
(`stable`) with the MSVC toolchain and Windows SDK, and WebView2.

```powershell
cd GUIWorkStation

# 1. Frontend dependencies
npm ci

# 2. Python engine dependencies (optional isolation shown with the repo venv)
..\.venv\Scripts\python.exe -m pip install -r engine\requirements.txt

# 3. Run the browser preview (static clean seed snapshot)
npm run dev

# 4. Run tests
npm run typecheck
npm run test
..\.venv\Scripts\python.exe -m unittest discover -s engine\tests -v
..\.venv\Scripts\python.exe -m unittest discover -s scripts\tests -v

# 5. Build the frozen one-folder sidecar into src-tauri/resources/engine/
#    (forensic-engine.exe plus _internal/)
..\.venv\Scripts\python.exe -m pip install -r engine\requirements-build.txt
..\.venv\Scripts\python.exe scripts\build_sidecar.py

# 6. Run the desktop app from an elevated (Administrator) terminal
#    (patch the updater pubkey first for signed testing)
npx tauri dev   # or: npm run tauri dev

# Optional (from the repository root): build a trace-behavior-v1 feature store
# from extracted WinMET/MALVADA CAPE JSON reports for Training Studio / Trace Lab
# (extract .7z archives first — WinMET uses password "infected")
..\.venv\Scripts\python.exe ..\scripts\build_trace_dataset.py <reports-folder> -o trace_feature_store.jsonl
```

The browser preview (`npm run dev` without Tauri) serves the clean seed
snapshot only, including active trace model #23 and its summary. Actions that
require the desktop runtime (workspace switching, local sync, engine jobs,
labelling, staging, updates, data-pack verification; Trace Lab extraction,
saving, scoring and deletion) are disabled with honest messages instead of
being simulated.

The desktop build requires the Tauri updater public key to be configured. For
local signed builds follow [docs/UPDATER_AND_SIGNING.md](docs/UPDATER_AND_SIGNING.md)
and [docs/BUILD_AND_RUNTIME.md](docs/BUILD_AND_RUNTIME.md).

---

## Signed updates and release channels

- **Stable channel:** `https://github.com/<owner>/<repo>/releases/latest/download/latest.json`,
  published from a non-prerelease release marked Latest (for a plain version
  such as `1.0.0`).
- **Beta channel:** `https://github.com/<owner>/<repo>/releases/download/beta/latest.json`,
  published from a rolling `beta` prerelease carrying only `latest.json`. Each
  versioned prerelease tag (for example the published `v1.2.0-beta.1` or the
  upcoming `v1.2.0-beta.2`) keeps its immutable installer + `.sig` and its
  manifest points at that versioned tag.
- **In-app selector:** Settings → *Signed app updates* offers **Auto / Stable /
  Beta**. Auto resolves to beta for prerelease versions (such as the
  `1.2.0-beta.2` source build and published `1.2.0-beta.1`) and stable for plain
  versions. Installation always requires explicit confirmation and signature
  verification.
- **Release pipeline:** pushing a `v<version>` tag matching
  `tauri.conf.json` triggers `.github/workflows/release.yml`, which freezes the
  sidecar, builds the EXE, builds and signs the custom NSIS installer, packages
  the Sync Data Pack/SBOM/checksums/`latest.json`, and publishes the versioned
  release plus (for beta) the rolling `beta` prerelease.
- **Current release feed:** the versioned `v1.2.0-beta.2` prerelease holds the
  signed `1.2.0-beta.2` installer, `.sig`, Sync Data Pack, SBOM, checksums and
  `latest.json`; the rolling `beta` prerelease serves the `1.2.0-beta.2` signed
  `latest.json` at the beta endpoint. The earlier `v1.2.0-beta.1` and
  `v1.1.2-beta.1` prereleases keep their immutable assets, and the legacy
  `1.0beta` release keeps the earlier `1.0.0-beta.1` installer and manifest
  (and serves it at the stable endpoint while it remains the latest
  non-prerelease release). Installed older beta builds check the beta channel
  and are offered the current beta release; the current version reports up to
  date.
- **In-app installer pull:** after explicit confirmation in Settings, the
  Tauri updater downloads the signed installer from the manifest URL, verifies
  its signature before execution and launches it in passive mode; evidence and
  labels are never uploaded.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Frontend/backend/engine architecture, data flow, database schema, locks, performance and accessibility. |
| [docs/BUILD_AND_RUNTIME.md](docs/BUILD_AND_RUNTIME.md) | Toolchain, dev/build steps, sidecar freezing, custom NSIS installer theme, runtime paths, environment variables, troubleshooting. |
| [docs/SYNC_AND_DATA_PACKS.md](docs/SYNC_AND_DATA_PACKS.md) | Local sync pipeline, removed-engine purge, rollback, Sync Data Pack format and installation. |
| [docs/UPDATER_AND_SIGNING.md](docs/UPDATER_AND_SIGNING.md) | Tauri updater signing, stable/beta channels, `latest.json`, secrets, release tag contract. |
| [docs/ENGINE_PROTOCOL.md](docs/ENGINE_PROTOCOL.md) | stdio JSON-lines engine contract, capabilities, job kinds, thresholds, validation warnings. |
| [docs/SECURITY_PROVENANCE_AUDIT.md](docs/SECURITY_PROVENANCE_AUDIT.md) | Threat model, evidence integrity, audit hash chain, human-in-the-loop, data-pack security. |
| [docs/DIAGNOSTICS_AND_LIMITATIONS.md](docs/DIAGNOSTICS_AND_LIMITATIONS.md) | Local diagnostics, known verification gaps, honest limitations. |
| [docs/CI_RELEASE.md](docs/CI_RELEASE.md) | CI workflow, release workflow, required secrets, SBOM and checksum assets. |
| [docs/TRACE_LAB.md](docs/TRACE_LAB.md) | Trace Lab / Behavior Trace: WinMET/MALVADA provenance and licence caveat, 84-feature `trace-behavior-v1` schema, label precedence, parser/folder bounds, `ws_trace_analyses` persistence and validation, `trace_extract`/`trace_train`/`trace_test`, offline dataset builder, limitations. |
| [docs/IOC_LAYER.md](docs/IOC_LAYER.md) | IOC Lab / offline IOC layer: boundaries, `ioc-store-v2` schema and migration, import formats/filters/digest idempotency, scan globs/toggles/bounds and match filters, `ioc-match-v1` reports, read-only `ioc-status-v1`/`ioc-query-v1` filters/sorts/pagination, sidecar jobs, one-shot Rust bridge, CLI, UI and verification. |

---

## Version and branding

- Display brand: **AI-Assisted Digital Forensic Investigation and Intelligent Case Management System** — `1.2.0beta.2`.
- Package versions: `1.2.0-beta.2` in `package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/Cargo.lock` and `src-tauri/tauri.conf.json`.
- Visual identity: dark detective / cyber / Mesopotamian theme — ziggurat,
  eight-pointed star and cuneiform/circuit motifs in bronze/gold (`#CFA55E`
  family) and cyan (`pulse`). Custom SVG/PNG/ICO assets live in
  `public/logo.svg`, `src-tauri/icons/` and `src/components/brand/`. The custom
  NSIS installer uses the same logo, ink/bronze/cyan palette and bundled
  Cinzel/Manrope/JetBrains Mono fonts (with OFL license texts installed under
  `licenses/`).

## Credits

- **[Abdullah Fadil Korjy](https://github.com/lllFreemanlll)** — creator · GitHub [@lllFreemanlll](https://github.com/lllFreemanlll)
- **[Mortada Abbas Fadil](https://github.com/mortdaabbas)** — contributor · GitHub [@mortdaabbas](https://github.com/mortdaabbas)

## Verification status

Verified locally on Windows (Python 3.15.2 build environment, Node, Rust stable
with MSVC, WebView2, PyInstaller 6.22.3):

- Frontend: `npm run typecheck`, `npm run test` (19 files / 112 tests) and
  `npm run build`; tests include the pure pre-flight assessment, the
  forced Administrator RuntimeGate / Access Denied screen, the "Starting
  engine..." progress state, the desktop Welcome gate (entry blocked while
  required checks fail or are still loading, Enter shortcut ignored,
  Volatility path re-probe and persistence), the update channel API/types,
  the update install progress dialog (real backend events, stages,
  metadata/changelog, speed/ETA, indeterminate downloads, honest failures),
  memory profile selection/catalog availability/result details,
  optional Sysmon EULA-gated confirmation/cancel/error/disabled-state flows,
  validation scope/warnings/policy notices, Log Changes, Discord presence
  route/job-phase mapping plus the default enabled setting, Trace Lab tests
  (no-model notice, preview read-only, library/save flow, family scoring gated
  on an active trace model), the fourth Behavior Trace engine and multiclass
  results in Training Studio, four Model Vault engine cards with family-only
  trace metrics/candidates, and IOC Lab tests (empty read-only preview,
  import/scan job flows, filter validation, read-only indicator/match queries,
  report export and cache invalidation) plus preview status/query API stubs and
  the `ioc_lab` Discord route token.
- Engine: `..\.venv\Scripts\python.exe -m unittest discover -s engine\tests`
  (257 tests, including UTF-8 protocol under a CP1252 host locale, curated
  memory plugin registry, profiles, 10/49/netscan feature formulas, isolated
  plugin runner failure/output-cap/timeout cleanup, Volatility heartbeat/timeout
  reporting, frozen-build `.py` handling, Trace Lab parser bounds/report
  markers, the 84-feature `trace-behavior-v1` schema and label precedence,
  `trace_extract`/`trace_train`/`trace_test` contracts, multiclass XGBoost
  training/OOF metrics, family-only scoring and the offline dataset builder,
  and IOC layer tests covering feed formats/import filters/digests/idempotency,
  the MalwareBazaar SHA-256 filter restriction, v1→v2 migration, scan globs/
  toggles/size bounds, match-filter suppression with retained observations,
  read-only status/query filters/sorts/pagination and missing-store behavior,
  and capability metadata).
  Root project tests: 66/66 (including `tests/test_ioc_tool_cli.py` for the
  root `scripts/ioc_tool.py import|scan|status|query` CLI).
- Trace dataset builder smoke test: `../scripts/build_trace_dataset.py` run
  against a real extracted MALVADA CAPE JSON sample (24 rows across 13
  families from 25 reports), verifying resume fast-path, JSONL and chunked
  `.csv.gz` output, and that the resulting store trains in `trace_train`.
- Behavior Trace activation: the reviewed candidate was explicitly promoted to
  model #23 (`xgboost_trace_model`, 301 families, 84 `trace-behavior-v1`
  features, `validated_oof`, 24,007 rows, model SHA-256
  `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`);
  model + manifest were copied byte-identically to `backend/app/models/` and
  `src-tauri/resources/models/`, registered in `data/cases.db` (with a
  `default` registry entry), and baked into the regenerated `seed.db` and
  `public/dev-data.json` (five active models overall, empty trace library).
  End-to-end `trace_test` on a seed-DB copy gave identical family-only output in
  repo mode and bundled-model-root mode (301 ranked probabilities summing to
  1.0, top-3 families, per-family contributions, `warnings: []`, no
  verdict/risk/threat/threshold keys). This is a plumbing check, not external
  validation.
- Trace Lab browser preview: the Vite dev server was checked against the
  regenerated static `public/dev-data.json` (version `1.2.0-beta.2` /
  `1.2.0beta.2`, active trace model #23, empty trace library) — Welcome shows
  `v1.2.0beta.2`; `/trace-lab` shows the active-model badge
  `#23 · xgboost_trace_model`, hash `3bf5370b8818…d5d958fe`, `0 saved` and
  disabled preview actions (extraction/saving/scoring/deletion); `/models`
  shows `4 of 4 engines active` with Behavior Trace `1 active`,
  `Active: #23 xgboost_trace_model`, `1 on record`, the Trace Lab link and the
  model row (`OOF validated`, hash verified, accuracy 73.5%, 301 families);
  `/training` offers the Behavior Trace fourth engine; Log Changes shows
  `1.2.0beta.2` / `2027-01-02` with eight beta.2 entries; no console errors.
- IOC Lab browser preview: the Vite dev server was checked at `/#/ioc-lab`
  against the regenerated static `public/dev-data.json` (version
  `1.2.0-beta.2` / `1.2.0beta.2`) — the sidebar exposes **Engine Room → IOC
  Lab**, the `ioc-preview-notice` reads "Browser preview shows an empty,
  read-only IOC Lab...", the store panel shows `not created yet` / "No local
  IOC store yet", the indicators and match-history browsers show honest empty
  read-only states with no fake hashes, all 39 inputs and every action button
  (Refresh, Import feed, Scan evidence, both Apply filters) are disabled, no
  IOC status/query requests are issued (only static Vite assets and
  `dev-data.json`), Log Changes lists eight beta.2 entries, and there are no
  console errors.
- Release/data-pack helper scripts: `python -m unittest discover -s
  scripts/tests` (21 tests, including stable/beta updater manifest channels,
  `1.2.0-beta.2` changelog/release expectations, committed
  `changelog.generated.nsh` sync and SBOM defaults) plus workflow YAML
  validation.
- Rust: `cargo test --lib` (44 tests, including lossy stream reading, UTF-8
  sidecar environment, Windows elevation check/argv quoting, Administrator
  command guard, capability cache/prewarm cancellation, updater channel
  selection and progress payload/formatting helpers, optional Sysmon
  Microsoft-signature/official-host/conservative-config/zip-extraction checks,
  Discord presence token allow-listing/copy checks, trace analysis
  save/delete validation, family-only enforcement, audit, bootstrap and
  workspace-engine allow-list checks, and IOC one-shot bridge output parsing/
  request wiring plus the `ioc_lab` Discord token). Release build and full
  `tauri build --bundles nsis --ci` using the production updater key patched
  in temporarily were verified for `1.1.2-beta.1` (the committed
  `tauri.conf.json` keeps the placeholder). The `v1.2.0-beta.1` release workflow
  built, signed and published the `1.2.0-beta.1` installer, Sync Data Pack,
  SBOM and updater manifests on GitHub Actions, and the same
  `.github/workflows/release.yml` pipeline builds and publishes the
  `v1.2.0-beta.2` assets from tag `v1.2.0-beta.2` (see
  [docs/CI_RELEASE.md](docs/CI_RELEASE.md)).
- Discord Rich Presence: local Discord desktop IPC handshake (connect, set
  activity with the `forensic_detective_logo` large-image asset, clear activity, close)
  verified against the running Discord desktop client with the committed
  public application ID.
- Frozen sidecar: PyInstaller one-folder build of
  `resources/engine/forensic-engine.exe` + `_internal/` and `--capabilities`
  probe with and without a configured Volatility 3 path (reports
  `xgboost_version` and `volatility_version`; with Volatility 3 Framework
  2.28.2 configured it reports 192 discovered plugins, curated Fast/Full
  profiles available, 12 optional and 2 gated plugins).
- Live memory-dump scoring: memory-only Machine Test runs against
  `D:\AsyncRAT_Win10.mem` with Volatility 3 Framework 2.28.2 in Fast (3
  required plugins succeeded; then-active model #5 returned `MALICIOUS`, risk
  99.92, with 5/10 features clamped) and Full + optional `windows.netscan` (all
  10 required plugins and netscan succeeded, 49 features computed; then-active
  model #4 returned `BENIGN`, risk 0.01 with 34/49 features clamped) profiles. Every per-plugin, `memory_features.json`
  and `scan_report.json` SHA-256 matched; both runs included the active models'
  `failed_test` warning and the full run reported netscan features separately.
  See [docs/DIAGNOSTICS_AND_LIMITATIONS.md](docs/DIAGNOSTICS_AND_LIMITATIONS.md).
- Rebuilt release EXE: launched elevated and verified through the WebView2
  runtime. A non-elevated launch shows the Access Denied screen; the elevated
  launch shows "Starting engine..." while the prewarmed sidecar probe runs,
  then all required checks ready and entry enabled; selecting the local
  Volatility 3 Framework 2.28.2 `vol.exe` persisted the preference, re-probed
  the sidecar and displayed the optional check as ready before entry.
- Rebuilt release EXE Machine Test: a command-line-only non-modifying scan ran
  end-to-end through the UI with the bundled sidecar, kept the protocol stream
  UTF-8/ASCII-safe under the Windows code page, wrote three SHA-256 recorded
  artefacts, saved the scan to Scan History and finished `SUCCEEDED`.
- Installer: custom dark NSIS installer/theme built from
  `src-tauri/installer/` (same logo, palette and fonts as the app; bundled OFL
  font licenses) plus updater `.sig`; the locally verified 1.0beta build's
  signature trusted comment bound the installer asset name and version
  `1.0.0-beta.1`, and the release workflow produces the same signed layout for
  `1.1.2-beta.1`. Interactive, passive (`/P`), silent (`/S`, `/S /NS /R`),
  `/UPDATE`, maintenance/reinstall, `/DELETEAPPDATA` uninstall and Per-Monitor
  V2 DPI awareness were verified locally, including the installed app's
  elevated launch.
- Update channels: stable and beta GitHub Release manifests are separate;
  Settings offers Auto/Stable/Beta, Auto defaults prerelease builds to beta.
  The production updater keypair is stored outside the repository and the
  three GitHub Actions signing secrets are configured. The rolling `beta`
  manifest advertises the current beta release (`1.2.0-beta.2`); earlier
  manifests remain attached to their immutable versioned prereleases.
- GitHub Actions workflows (`ci.yml`, `release.yml`) cover the frontend,
  Python engine/scripts and Rust backend jobs on `windows-latest`; CI passed on
  the latest `main` commit.

Still requiring a public release environment or an environment with the
optional tool (see
[docs/DIAGNOSTICS_AND_LIMITATIONS.md](docs/DIAGNOSTICS_AND_LIMITATIONS.md)):

- Real end-to-end installation of a newer auto-update: the signed beta
  `latest.json` feed publishes `1.2.0-beta.2` pointing at the immutable
  `v1.2.0-beta.2` prerelease (the earlier `v1.2.0-beta.1` and
  `v1.1.2-beta.1` prereleases keep their assets), and the installed
  `1.0.0-beta.1` build's automatic/manual update check was verified against the
  earlier manifest. Downloading and installing a newer signed build through the
  updater was not exercised locally (including `1.2.0-beta.1` →
  `1.2.0-beta.2`); the post-release VM checklist covers it.
- End-to-end Sysmon installation on a host: not executed locally because it
  requires accepting Microsoft's license terms and intentionally changing the
  host. The installed app's Sysmon status and EULA-gated confirmation flow were
  verified without confirming installation; installation remains an explicit
  analyst action.
- No Windows Authenticode certificate is provisioned for the app EXE/installer
  (SmartScreen may show "Unknown publisher").
- Reliable memory-dump scoring: both active memory models (#18 full, #19
  partial) remain `validation_status: failed_test`; grouped OOF ROC AUC is
  1.0000 on 58,611 real rows, but external Test1/Test2/Test4 previously scored
  BENIGN (0/3 parseable malicious captures; Test3 could not be parsed) and
  were not re-scored after the Dec 26 retrain. The recorded local
  `D:\AsyncRAT_Win10.mem` runs used the then-active models #4/#5 and returned
  `BENIGN` for the full model while the partial model returned `MALICIOUS`, so
  scores carry the validation warning and must not be treated as reliable.
  Retraining is deferred until a suitable labelled memory dataset is supplied;
  no validation result is fabricated.
- Behavior Trace external validation and beta.2 release checks: trace model #23
  (`xgboost_trace_model`) is explicitly activated in the bundled seed/preview
  and verified through `trace_test` on a seed DB copy, but its metrics are
  5-fold sample-grouped OOF only (24,007 labelled rows, 301 families, accuracy
  0.7350, macro F1 0.5609, weighted F1 0.7229, top-3 0.8862); there is no
  independent campaign holdout, class imbalance is 887:1 and rare families
  remain weak (31 families F1 = 0, 126 below 0.5). The raw dataset, feature store
  and `.7z` archives are not bundled; the reviewed candidate remains at
  `candidates/cand-trace-20270101T202317Z-16557f12/`. WinMET/MALVADA licence
  signals conflict (Zenodo metadata `gpl-3.0-or-later` vs MDPI paper CC BY-NC
  4.0); verify terms before use. The desktop-installer/frozen-sidecar run of
  beta.2 and auto-update from `1.2.0-beta.1` to `1.2.0-beta.2` remain
  post-release checks.
