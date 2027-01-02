# Build and Runtime

## Toolchain

| Tool | Version used by CI | Notes |
| --- | --- | --- |
| Node.js | 24 (LTS) | Local development verified on Node 26.13. `package-lock.json` is the source of npm dependency pins. |
| Python | 3.12+ | CI uses 3.12. Engine requirements are pinned in `engine/requirements.txt`; build-time pins in `engine/requirements-build.txt`. |
| Rust | stable, ≥ 1.94 | `Cargo.toml` declares `rust-version = "1.94"`. Windows MSVC linker required for `tauri build`. |
| WebView2 | Evergreen | Provided by Windows 10/11; required by Tauri. |
| PyInstaller | 6.22.3 | Only needed to freeze the engine sidecar. |
| Volatility 3 | optional | Only needed to score existing memory images during Machine Test (`vol` on `PATH`, `FORENSIC_VOLATILITY_BIN`, or an executable `.exe`/`.py` path selected in the Welcome pre-flight gate, Settings, or Machine Test). A `.py` entrypoint requires a real Python interpreter (`FORENSIC_VOLATILITY_PYTHON` in packaged builds). The capability probe runs `--help` to verify the executable, report its version and parse the installed plugin catalog; Machine Test only runs the curated allow-list (Fast 10-feature profile or Full 49-feature profile, plus separately selected optional deep plugins). |
| Windows host tools | optional | `wevtutil` (event logs) and PowerShell/CIM (command lines) shipped with Windows. |

No Python virtual environment is required for a packaged EXE (the frozen
sidecar is bundled), and no Rust toolchain is required on an analyst machine.

---

## Frontend development

```powershell
cd GUIWorkStation
npm ci
npm run dev          # Vite dev server, browser preview using public/dev-data.json
npm run typecheck    # tsc --noEmit
npm run test         # Vitest (19 files / 112 tests)
npm run build        # tsc --noEmit && vite build → dist/
```

`npm run dev` alone runs in a normal browser. It serves the clean static seed
snapshot and explicitly disables desktop-only actions (sync, workspace switch,
engine jobs, labelling, staging, updates, data-pack checks and installs,
optional Sysmon installation, Trace Lab extraction/saving/scoring/deletion,
and all IOC Lab imports/scans/queries/actions — Trace Lab and IOC Lab render
read-only preview states from the static snapshot, with IOC Lab explicitly
showing an empty, read-only notice and no IOC data).

### Startup pre-flight requirements

Before the Welcome pre-flight runs, the desktop startup gate
(`src/components/RuntimeGate.tsx`, `src/pages/AccessDenied.tsx`) calls
`get_runtime_status` and requires an elevated **Administrator** process token.
If the app was not started as Administrator (or the privilege check errors),
the only screen shown is **Access Denied** with *Restart as Administrator*
(Windows UAC via `ShellExecuteW("runas")`), *Recheck privileges* and *Exit*.
The same elevation rule is enforced by Rust command guards on bootstrap, engine
jobs, capability probes, sync, data packs, scans, labels, staging, reports,
updater actions and audit verification, returning an explicit `Access Denied`
error if invoked without elevation. Browser preview remains unaffected.

In the desktop EXE the Welcome screen is a gated pre-flight check
(`src/lib/preflight.ts`, `src/lib/requirements.ts`,
`src/components/RequirementsPanel.tsx`). The same panel is available in
Settings for reference. Nothing is simulated: the gate calls
`get_runtime_status`, `machine_capabilities` (bundled frozen sidecar or
development engine) and `get_bootstrap` (integrated SQLite database health).
The default capability probe is started in the background during Tauri setup
so its result is ready (or already in flight) when Welcome mounts, and
concurrent probe callers share one process. If the first request uses a
different capability key (for example a saved Volatility path), the unused
default warm-up process is cancelled so two sidecars never compete during
startup. While the required checks are
pending, Welcome/Requirements show a clear **"Starting engine..."** progress
state with elapsed seconds.

| Requirement | Level | Entry behavior |
| --- | --- | --- |
| Administrator privileges | Required | Startup gate shows Access Denied when not elevated; blocks until elevated |
| Bundled Python engine sidecar responds | Required | Blocks while probing, or when missing/unavailable/errored |
| XGBoost, pandas, numpy/scikit-learn runtime | Required | Blocks when unavailable or import probe fails |
| python-evtx parser | Required | Blocks when unavailable |
| Host safety guard (`read_only: true` engine capability) | Required | Blocks if not confirmed |
| SQLite `integrity_check` = `ok` | Required | Blocks on failure/unknown |
| Audit chain and foreign keys | Required data check | Warns (integrity must still be `ok`); review Audit & Health after entry |
| `wevtutil` (event log export) | Optional | Shown honestly; does not block |
| PowerShell/CIM (command-line scan) | Optional | Shown honestly; does not block |
| Volatility 3 (`vol.exe` / `vol.py`) | Optional | Shown honestly with version and curated plugin/profile availability; Browse/Use path/Clear lets the analyst select a local `.exe` or `.py` entrypoint |

While any required check is loading or failing, the Enter Workstation button is
disabled and the `Enter` key shortcut is ignored. Selecting a Volatility path
stores `volatilityPath` in local app preferences and re-runs the capability
probe with that path. The browser preview (`npm run dev`) is a static snapshot
and remains enterable with an explicit note that runtime checks run only in the
desktop EXE.

To run the real desktop app in development:

```powershell
# 1. Patch the updater public key (+ sidecar and model resources if built)
python ..\.github\scripts\patch_tauri_config.py ^
  --config src-tauri\tauri.conf.json ^
  --pubkey-file <path-to-tauri-pubkey> ^
  --engine-resource resources/engine ^
  --require-engine-file ^
  --models-resource resources/models ^
  --require-models-files

# 2. Run Tauri from an elevated (Administrator) terminal (requires Rust ≥ 1.94 + MSVC)
npx tauri dev
```

The updater public key is embedded at compile time by both the Tauri updater
plugin and `data_pack.rs` (`include_str!("../tauri.conf.json")`). It must be
the base64 text of a Tauri/minisign public key (the contents of
`~/.tauri/myapp.key.pub`). The repository copy of `tauri.conf.json` keeps a
placeholder (`REPLACE_WITH_TAURI_SIGNING_PUBLIC_KEY`) so no signing material is
committed; the release workflow patches it before building.

---

## Seed database and preview snapshot

```powershell
cd GUIWorkStation
..\.venv\Scripts\python.exe scripts\build_seed_db.py
```

This reads the clean project database `<repo>/data/cases.db` and writes:

- `src-tauri/resources/seed.db` — the bundled clean seed copied to the
  integrated database on first launch (`AppState::from_app`). It contains the
  clean schema, no removed-engine rows, no scan/label history, an empty audit
  chain and the active model registry (including trace model #23
  `xgboost_trace_model`, `validated_oof`, and its `default` registry entry;
  five active models overall).
- `public/dev-data.json` — metadata-only browser-preview payload (no raw
  evidence, training rows or model blobs); it carries the active-model
  summaries, including trace model #23, and an empty trace library.

Rebuild the seed whenever project metadata changes and commit both generated
files with the change.

---

## Freezing the Python engine sidecar

```powershell
cd GUIWorkStation
python -m pip install -r engine\requirements-build.txt
python scripts\build_sidecar.py
```

What `scripts/build_sidecar.py` does:

1. Verifies PyInstaller is importable.
2. Runs PyInstaller against `engine/forensic-engine.spec` (one-folder
   `forensic-engine.exe` + `_internal/`, `console=True`) inside a temporary
   directory (`--distpath`, `--workpath` and PyInstaller config dir all under
   `%TEMP%`, `PYTHONHASHSEED=0`) so no build directories pollute the repository.
3. Replaces `src-tauri/resources/engine/` (gitignored) with the complete
   one-folder output (`forensic-engine.exe` and `_internal/`) and prints the
   file count, total size, entrypoint size and SHA-256. One-folder packaging
   avoids self-extracting a large one-file bundle to a temp folder on every
   job or capability probe; combined with the background startup prewarm and
   probe cache this substantially reduces cold-start wait.
4. Smoke-tests the frozen binary with `--capabilities`, parses the JSON-lines
   response, and fails unless the sidecar reports `read_only: true`.

The Rust runtime (`jobs.rs`) looks for the frozen executable in bundled
resources first (`engine/forensic-engine.exe` / `engine/forensic-engine` under
the resource dir and executable dir; Tauri v2 bundles the directory recursively
with its `_internal/` folder), then falls back to running `engine/__main__.py`
with a development Python interpreter. The release workflow builds the sidecar
and adds the `resources/engine` folder to `bundle.resources` via
`patch_tauri_config.py`, which validates that the executable and `_internal/`
exist before building.

### Bundled model artifacts

`src-tauri/resources/models/` is a committed flat copy of the JSON artifacts
needed by active registry rows (the XGBoost model JSONs, the eventlog manifest
and the memory/eventlog feature-stat JSONs) from `backend/app/models/`. This
includes the activated Behavior Trace model #23 (`xgboost_trace_model.json`,
90,834,497 bytes, SHA-256
`3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`) and its
provenance manifest (301 families, 84 `trace-behavior-v1` features).
`scripts/tests/test_release_scripts.py` checks that each active model in
`src-tauri/resources/seed.db` has a bundled copy matching the registry SHA-256
and the source file, and that the manifest/stats files do not drift. The
original reviewed candidate remains committed under
`candidates/cand-trace-20270101T202317Z-16557f12/`; raw WinMET/MALVADA data is
not bundled.

`patch_tauri_config.py --models-resource resources/models
--require-models-files` adds the folder to `bundle.resources` and fails the
build if the directory has no model JSON files. At runtime the host resolves
the bundled model directory from the Tauri resource directory / executable
layout, passes it to the engine as `model_roots`, and `bootstrap.rs` uses the
same roots for Model Vault artifact existence checks. Model validation status
(`validated_oof`, `unvalidated`, `failed_test`) still comes from the registry;
bundling artifacts makes scoring available but does not upgrade validation
claims or hide warnings.

---

## Desktop build and release

The release pipeline (`.github/workflows/release.yml`) performs the complete
signed build; see [CI_RELEASE.md](CI_RELEASE.md). Locally the equivalent
critical steps are:

```powershell
cd GUIWorkStation
npm ci
npm run typecheck; npm run test; npm run build
python -m unittest discover -s engine\tests -v
python scripts\build_sidecar.py
python ..\.github\scripts\patch_tauri_config.py --config src-tauri\tauri.conf.json --pubkey "$env:TAURI_UPDATER_PUBKEY" --engine-resource resources/engine --require-engine-file --models-resource resources/models --require-models-files
# Optional development override: $env:FORENSIC_DISCORD_APPLICATION_ID = "<application ID>"
$env:TAURI_SIGNING_PRIVATE_KEY = "<base64 or path from tauri signer generate>"
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "<key password>"
cargo test --manifest-path src-tauri\Cargo.toml --lib
npx tauri build --bundles nsis --ci
```

Artifacts produced under `src-tauri/target/release/bundle/`:

- `nsis/AI-Assisted Digital Forensic Investigation and Intelligent Case Management System_1.2.0-beta.2_x64-setup.exe` and its updater
  signature `...-setup.exe.sig` for the version in this source tree
  (`1.2.0-beta.2`; Tauri signs the NSIS installer with the updater key because
  `createUpdaterArtifacts` is `true`).
- MSI is also declared as a target in `tauri.conf.json`, but the release
  pipeline builds NSIS only (`--bundles nsis`) because the updater artifact on
  Windows is the signed NSIS installer. The MSI target remains available for
  manual builds.

Note: `Cargo.lock` is committed and updated with Rust dependency changes; CI
and release builds consume it. Keep it in sync when adding or upgrading crates.

### Custom NSIS installer theme

The NSIS package is built from the repository template
`src-tauri/installer/installer.nsi` (selected via
`bundle.windows.nsis.template`) instead of stock Tauri defaults. It keeps the
functional Tauri NSIS workflow (install modes, update/uninstall handling,
shortcuts, registry, uninstaller) and layers the app's visual identity on top:

| Path | Purpose |
| --- | --- |
| `installer/installer.nsi` | Adapted Tauri v2 NSIS template; includes the brand/theme files, bundles sidebar bitmap, custom pages, and font licenses. |
| `installer/forensic_brand.nsh` | Palette matching `src/index.css` (ink/bronze/cyan), MUI copy, font extraction macro, GDI font/control helpers. |
| `installer/forensic_theme.nsh` | English LangString overrides for single-line header subtitles and per-page SHOW callbacks that colour and font each control. |
| `installer/pages/reinstall.nsh`, `uninstall-confirm.nsh` | Maintenance/reinstall and uninstall confirmation pages with dark-skinned controls. |
| `installer/assets/sidebar.bmp` | 164x314 branded welcome/finish sidebar (same logo/palette as the app). |
| `installer/fonts/` | Cinzel SemiBold, Manrope (Regular/Medium/SemiBold/Bold) and JetBrains Mono (Regular/Medium) TTFs. OFL license texts in `fonts/licenses/` are installed to `$INSTDIR\licenses` and removed by the uninstaller. |
| `installer/plugins/forensic_ui.dll` + `installer/source/forensic_ui.c` | Small NSIS x86-unicode branding plugin: loads embedded fonts, applies dark title bars, subclasses and paints buttons/toggles/progress bars/log panels/groups/edits. |

The plugin pins its DLL in memory while running so its subclasses and global
state survive NSIS plugin unload/reload cycles; `PBM_GETRANGE` low/high limits
are read with the correct `wParam` so the bronze progress fill tracks real
install progress. Static font families are registered with GDI names that do
not collide with Windows system fonts (`Cinzel SemiBold`, `Manrope`,
`Manrope Medium`, `Manrope SemiBold`, `Manrope Bold`, `JetBrains Mono`,
`JetBrains Mono Medium`).

The template does not change updater signing: `createUpdaterArtifacts: true`
still signs the final installer bytes and writes the `.sig`. The local build
recipe uses a patched `tauri.conf.json` (production public key + engine
resource) and restores the committed placeholder configuration afterward. If a
previous probe left `*-setup.exe`, `Un_A.exe` or the installed app running,
stop those processes before deleting or rebuilding bundle output.

---

### Discord Rich Presence application setup

Rich Presence needs one public **Application ID** from the Discord Developer
Portal (it is an identifier, not a secret):

1. Create an application at <https://discord.com/developers/applications>
   (for example, *Forensic Workstation*). No bot user, OAuth2 secret or server
   is required.
2. Copy the numeric **Application ID** from the General Information page.
3. The public application ID (`1585308553684586580`, application name
   *Forensic Workstation*) is committed in `src-tauri/src/discord.rs` as
   `BUILTIN_APPLICATION_ID` and compiled into every build; end users do not
   configure anything. `FORENSIC_DISCORD_APPLICATION_ID` can override it at
   build time or runtime for development.
4. Upload the detective/magnifier product logo
   (`src-tauri/icons/discord-logo.png`, a 1024x1024 PNG exported from
   `public/logo.svg`) under the application's **Rich Presence → Art Assets**
   page with the asset key `forensic_detective_logo`. `src-tauri/src/discord.rs`
   references that key as the activity's large image with the hover text
   *Forensic Workstation*. Discord caches asset keys aggressively, so if the
   artwork needs replacing, upload it under a new key and update
   `PRESENCE_LOGO_ASSET` instead of reusing the old key. If the asset is not
   yet present or propagated, Discord still shows the text activity.

The Discord desktop application must be running on the same Windows account
for presence to appear; the workstation retries quietly in the background
when it is absent. End users install the EXE and run Discord as usual; no
Discord login, bot, token or server is involved. An invalid development
override falls back to the committed application ID.

## Environment variables

| Variable | Where read | Meaning |
| --- | --- | --- |
| `FORENSIC_DISCORD_APPLICATION_ID` | Rust `discord.rs` (compile-time via `option_env!`; runtime env override for development) | Optional public Discord Developer Portal Application ID override (digits only, ≤ 32 digits). Overrides the committed built-in ID (`1585308553684586580`) when valid; otherwise the built-in ID is used. No bot/token/secret is used. |
| `FORENSIC_WORKSPACE` | Rust `state.rs` | Initial workspace root used when no workspace has been stored in `ws_meta` yet (must be an existing directory; once the app stores a workspace, that stored value wins). Also detects a project via ancestor search for `data/cases.db` / `cases.db`. |
| `FORENSIC_PYTHON` | Rust `jobs.rs` | Preferred Python interpreter path for the development sidecar fallback (used if the file exists). Otherwise `.venv` under the project/workspace/app-data dirs, then `python`/`python3` on `PATH`. |
| `FORENSIC_ENGINE_BIN` | Rust `jobs.rs` | Explicit path to a frozen engine binary. Used first if the file exists (overrides bundled resource discovery). |
| `FORENSIC_VOLATILITY_BIN` (or `VOLATILITY_BIN`) | Python `capabilities.py` / `machine_scan.py` | Explicit path to a Volatility `.exe` or `.py` entrypoint. Used if the file exists; otherwise searches `vol`, `vol.py`, `vol3`, `volatility3` on `PATH` and next to the Python interpreter. Selecting a local executable path in the Welcome pre-flight gate, Settings, or Machine Test stores it in preferences and passes it to the capability probe and scan as this setting. |
| `FORENSIC_VOLATILITY_PYTHON` | Python `capabilities.py` / `machine_scan.py` | Optional real Python interpreter used to launch a `.py` Volatility entrypoint (especially in packaged builds where the sidecar's embedded interpreter is not a general Python runtime). When unset, the engine tries the interpreter next to the `.py` file, the project `.venv`, and `python`/`python3` on `PATH`. |
| `SOURCE_DATE_EPOCH` | `.github/scripts/build_data_pack.py`, `.github/scripts/build_sbom.py` | Fixes generated timestamps (`created_at`, SBOM metadata timestamp) for deterministic/reproducible release outputs. CI sets it from the last commit time. |
| `PYTHONHASHSEED`, `PYINSTALLER_CONFIG_DIR` | `scripts/build_sidecar.py` | Set to `0` / a temp config directory for hash-stable, isolated PyInstaller builds. |

Release-only variables (`TAURI_SIGNING_PRIVATE_KEY`,
`TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, `TAURI_UPDATER_PUBKEY`) are configured
as GitHub secrets and documented in
[UPDATER_AND_SIGNING.md](UPDATER_AND_SIGNING.md).

---

## Runtime files and paths

| Path | Meaning |
| --- | --- |
| `<app_data>/workstation.db` | Integrated workstation database. `<app_data>` is Tauri's app data dir for `com.aiassistedforensic.workstation` (on Windows `%APPDATA%\com.aiassistedforensic.workstation`). |
| `<app_data>/logs/jobs/<job_id>.log` | Per-job streaming log file (engine events, errors and completion marker). |
| `<app_data>/sync/` | Temporary `VACUUM INTO` snapshots used by local sync (removed after commit/failure). |
| `<app_data>/data-packs/pack-<version>-<manifest-hash>/` | Verified, extracted Sync Data Pack workspace used as the synced database root. |
| Bundled `resources/seed.db` | Clean seed copied to `workstation.db` on first launch. |
| `<workspace>/evidence/machine_scans/<scan_id>/` | Machine Test evidence artefacts (`eventlog_features.json`, `cmdline_scored.json`, `memory_<plugin>.vol.json` per successful Volatility plugin, `memory_features.json`, `scan_report.json`, etc.) with recorded SHA-256. |
| `<workspace>/datasets/<engine>_staged_v<N>.csv` + `.manifest.json` | Immutable analyst-labelled dataset versions written with `create_new`. |
| `<workspace>/candidates/<candidate_id>/` | Candidate model and provenance manifest produced by Training Studio. Never active models. |
| Selected workspace root | Project folder containing `data/cases.db` (or a folder containing `cases.db`); the source database is opened during sync without modifying it. |

Job logs and audit records never contain raw evidence contents; logs contain
engine status lines, counts and messages emitted by the engine.

---

## Troubleshooting

| Symptom | Likely cause / resolution |
| --- | --- |
| Access Denied on startup | The EXE must run as Administrator. Click *Restart as Administrator* and confirm the UAC prompt; *Exit* closes the app. A cancelled UAC prompt leaves the Access Denied screen up and nothing runs. |
| Welcome shows "Starting engine..." for more than a few seconds | The one-folder sidecar is loading its Python packages and probing host tools (the first probe in a new install or after an antivirus scan can still take a little time; there is no one-file self-extraction step). Wait for the elapsed-time progress state, then click Recheck if it appears stalled. |
| Engine job fails with "Python engine runtime was not found" | Build the frozen one-folder sidecar (`scripts/build_sidecar.py`) or install `engine/requirements.txt` into the project `.venv`. Optionally set `FORENSIC_ENGINE_BIN` or `FORENSIC_PYTHON`. |
| Job fails with `xgboost is not installed` / `backend_available: false` | Install the pinned engine requirements for the interpreter the app uses (or rebuild the frozen sidecar). Machine Test will honestly report unavailable engines. |
| Welcome pre-flight blocks entry | One or more required checks failed (Administrator privileges, bundled Python engine sidecar, XGBoost, python-evtx, host safety guard, or SQLite `integrity_check` did not report `ok`). Fix the issue shown in the pre-flight panel and click Recheck; for a damaged installation, rebuild/reinstall the desktop app (probe commands are in [DIAGNOSTICS_AND_LIMITATIONS.md](DIAGNOSTICS_AND_LIMITATIONS.md)). |
| Welcome pre-flight shows optional tooling unavailable | `wevtutil`, PowerShell/CIM or Volatility 3 were not detected. These are optional and do not block entry; for memory scoring, use Browse in the pre-flight panel or Settings to select a local `vol.exe`/`vol.py`, or set `FORENSIC_VOLATILITY_BIN`. |
| Machine Test shows memory unavailable | Volatility 3 (`vol`) is not installed/detected at the selected path, the `.py` entrypoint needs a real Python interpreter (`FORENSIC_VOLATILITY_PYTHON`), a required curated plugin is missing from the installed Volatility build (the message names the exact plugin), or a required plugin failed/timed out/exceeded its output cap. Install/point to a complete Volatility 3 build, choose its `.exe`/`.py` path in the Welcome pre-flight gate, Settings, or Machine Test, or set `FORENSIC_VOLATILITY_BIN`; a missing dump is also reported as unavailable. |
| Memory profile says "missing plugins" or optional deep plugin is skipped | The selected Volatility build's `--help` catalog lacks one or more required plugins for that profile (missing names are listed). Optional deep plugins that are unavailable or fail are reported as warnings with incomplete coverage; the model vector for the selected profile is still produced only when all required profile plugins succeed. |
| Event channel fails with access denied | `wevtutil` cannot read the requested channel without rights even though the app itself requires an Administrator token (for example a channel protected by additional ACLs or a missing service). The source is listed in `unavailable_sources`; nothing is modified to gain access. A missing channel such as Sysmon is also listed honestly as unavailable; the separate optional `Install Sysmon` action in Machine Test is never triggered automatically. |
| Optional Sysmon installation fails | The dialog shows the exact failure (network/redirect/host check, archive bounds, Microsoft Authenticode signature check, installer exit or post-install service/driver/channel verification) and appends `sysmon_install_failed` to the audit log. No retry is silent, nothing is executed when signature verification fails, and an existing Sysmon installation is never overwritten. Declining keeps scans non-modifying and reports the channel as unavailable. |
| "The selected file is not a readable Sync Data Pack zip archive" | Wrong file selected or corrupt archive. Use the zip produced by the release pipeline / `build_data_pack.py package`. |
| Data pack check says verification is not configured (placeholder key) | This build was compiled with the placeholder updater pubkey. Rebuild after patching `tauri.conf.json` with the real public key. |
| Update check fails with a network/endpoint error | GitHub is unreachable, TLS/proxy failed, or the selected channel has no published `latest.json` (the signed beta manifest for `1.2.0-beta.2` is published on the rolling `beta` prerelease and versioned `v1.2.0-beta.2` prerelease; the earlier `v1.2.0-beta.1` and `v1.1.2-beta.1` prereleases keep their immutable assets, and the legacy `1.0beta` release keeps the earlier `1.0.0-beta.1` manifest at the stable endpoint). The failure is audited (`update_check_failed`); nothing is downloaded or installed. Use the Auto/Stable/Beta selector in Settings to pick a channel; Auto resolves to beta for prerelease builds such as `1.2.0-beta.2` and `1.2.0-beta.1`. |
| Update install progress window reports failure | The window reports the real failure from the updater event stream (for example manifest fetch failure, download interruption, signature verification failure or installer handoff failure) and never simulates progress. Nothing is installed when download or signature verification fails; check network access, channel selection and the release manifest, then retry. The window cannot be closed while an install is active. |
| `npm run dev` buttons are disabled | Browser preview is a static snapshot; run `npx tauri dev` / the installed EXE for runtime actions. |

---

## Local verification limitations

Verified locally on Windows (MSVC Rust toolchain, Node, Python 3.15.2 build
environment, PyInstaller 6.22.3, WebView2): the frontend (`npm run typecheck`,
Vitest 19 files / 112 tests, `npm run build`), engine suite (257 tests, 1
skipped), root project tests (66), release-script suite (21 tests), Rust
`cargo test --lib` (44 tests), the activated Behavior Trace model #23 end-to-end
`trace_test` check on a seed-DB copy (repo mode and bundled-model-root mode
identical), the Trace Lab and IOC Lab browser previews against the regenerated
static snapshot (`1.2.0-beta.2` with active model #23 and an empty read-only IOC
Lab) and the offline `scripts/build_trace_dataset.py` smoke test on a real
MALVADA sample. For the
earlier `1.1.2-beta.1` snapshot the following were also verified locally:
frozen one-folder sidecar build and `--capabilities` probe (including the
curated memory plugin catalog summary), release build and
`npx tauri build --bundles nsis --ci` with the production updater key patched
in temporarily, the rebuilt EXE's Welcome pre-flight flow (including selecting
a local Volatility 3 executable), and the custom NSIS installer/uninstaller in
interactive, passive, silent, `/UPDATE` and `/DELETEAPPDATA` modes (including
the real maintenance/reinstall page and progress fill). The `v1.2.0-beta.1`
release workflow built, signed and published the `1.2.0-beta.1` sidecar,
installer, Sync Data Pack, SBOM and updater manifests on GitHub Actions, and the
same pipeline publishes the `v1.2.0-beta.2` assets from tag `v1.2.0-beta.2`; a
local desktop-installer run of `1.2.0-beta.1` or `1.2.0-beta.2` is not
claimed.

The production updater keypair exists outside the repository and all three
GitHub Actions signing secrets are configured. Live memory-dump scoring was
exercised locally against `D:\AsyncRAT_Win10.mem` in fast and full profiles
with Volatility 3 Framework 2.28.2 (see
[DIAGNOSTICS_AND_LIMITATIONS.md](DIAGNOSTICS_AND_LIMITATIONS.md) for the
observed results and honest validation warnings). The following still require
a release environment or were not exercised end-to-end and are **not** claimed
as verified locally:

- Real end-to-end installation of a newer auto-update: the signed beta
  `latest.json` feed publishes `1.2.0-beta.2` from the immutable
  `v1.2.0-beta.2` prerelease (the earlier `v1.2.0-beta.1` and
  `v1.1.2-beta.1` prereleases keep their immutable assets), and the installed
  `1.0.0-beta.1` build's live update check was verified against the earlier
  manifest. Downloading and installing a newer signed build locally was not
  exercised (including `1.2.0-beta.1` → `1.2.0-beta.2`); the post-release VM
  checklist covers that path.
- End-to-end Sysmon installation on a host: intentionally not executed during
  local verification because it requires accepting Microsoft's license terms
  and changing the host. Rust/Vitest tests, schema validation of the bundled
  config, Authenticode validation against the official downloaded Sysmon
  15.31.0.0 executable and the installed app's pre-install status/dialog were
  verified; actual installation remains an explicit analyst action.
- Authenticode code signing of the EXE/installer (no certificate provisioned);
  Windows SmartScreen may report an unknown publisher even though the Tauri
  updater signature verifies the installer bytes.
- Behavior Trace external validation and beta.2 installed-build checks: trace
  model #23 (`xgboost_trace_model`, 301 families, 84 `trace-behavior-v1`
  features) is explicitly activated in `backend/app/models/`,
  `src-tauri/resources/models/`, `seed.db` and `public/dev-data.json`, and
  family scoring was verified end-to-end through `trace_test` on a seed-DB copy.
  Its metrics are 5-fold sample-grouped OOF only (24,007 labelled rows,
  accuracy 0.7350, macro F1 0.5609, weighted F1 0.7229, top-3 0.8862); there is
  no independent campaign holdout, class imbalance is 887:1 and rare families
  remain weak (31 families F1 = 0, 126 below 0.5). Raw WinMET/MALVADA reports,
  `.7z` archives and feature stores are not bundled (see
  [TRACE_LAB.md](TRACE_LAB.md)). The desktop-installer/frozen-sidecar run of
  `1.2.0-beta.2` remains a post-release check.

See [DIAGNOSTICS_AND_LIMITATIONS.md](DIAGNOSTICS_AND_LIMITATIONS.md) for the
operational limits of the app itself.
