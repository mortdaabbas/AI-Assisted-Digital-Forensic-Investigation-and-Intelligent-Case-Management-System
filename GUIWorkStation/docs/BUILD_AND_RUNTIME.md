# Build and Runtime

## Toolchain

| Tool | Version used by CI | Notes |
| --- | --- | --- |
| Node.js | 24 (LTS) | Local development verified on Node 26.13. `package-lock.json` is the source of npm dependency pins. |
| Python | 3.12+ | CI uses 3.12. Engine requirements are pinned in `engine/requirements.txt`; build-time pins in `engine/requirements-build.txt`. |
| Rust | stable, ≥ 1.94 | `Cargo.toml` declares `rust-version = "1.94"`. Windows MSVC linker required for `tauri build`. |
| WebView2 | Evergreen | Provided by Windows 10/11; required by Tauri. |
| PyInstaller | 6.22.3 | Only needed to freeze the engine sidecar. |
| Volatility 3 | optional | Only needed to score existing memory images during Machine Test (`vol` on `PATH`, `FORENSIC_VOLATILITY_BIN`, or the executable path selected in Machine Test). |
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
npm run test         # Vitest (5 files / 15 tests)
npm run build        # tsc --noEmit && vite build → dist/
```

`npm run dev` alone runs in a normal browser. It serves the clean static seed
snapshot and explicitly disables desktop-only actions (sync, workspace switch,
engine jobs, labelling, staging, updates, data-pack checks and installs).

To run the real desktop app in development:

```powershell
# 1. Patch the updater public key (+ sidecar resource if you built it)
python ..\.github\scripts\patch_tauri_config.py ^
  --config src-tauri\tauri.conf.json ^
  --pubkey-file <path-to-tauri-pubkey> ^
  --engine-resource resources/engine/forensic-engine.exe ^
  --require-engine-file

# 2. Run Tauri (requires Rust ≥ 1.94 + MSVC)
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
  clean schema, no removed-engine rows, no scan/label history and an empty
  audit chain.
- `public/dev-data.json` — metadata-only browser-preview payload (no raw
  evidence, training rows or model blobs).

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
2. Runs PyInstaller against `engine/forensic-engine.spec` (one-file, `console=True`)
   inside a temporary directory (`--distpath`, `--workpath` and PyInstaller
   config dir all under `%TEMP%`, `PYTHONHASHSEED=0`) so no build directories
   pollute the repository.
3. Copies the produced binary to `src-tauri/resources/engine/forensic-engine.exe`
   (gitignored) and prints its size and SHA-256.
4. Smoke-tests the frozen binary with `--capabilities`, parses the JSON-lines
   response, and fails unless the sidecar reports `read_only: true`.

The Rust runtime (`jobs.rs`) looks for a frozen binary in bundled resources
first (`engine/forensic-engine.exe` / `engine/forensic-engine` under the resource dir
and executable dir), then falls back to running `engine/__main__.py` with a
development Python interpreter. The release workflow builds the sidecar and
adds `resources/engine/forensic-engine.exe` to `bundle.resources` via
`patch_tauri_config.py`.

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
python ..\.github\scripts\patch_tauri_config.py --config src-tauri\tauri.conf.json --pubkey "$env:TAURI_UPDATER_PUBKEY" --engine-resource resources/engine/forensic-engine.exe --require-engine-file
$env:TAURI_SIGNING_PRIVATE_KEY = "<base64 or path from tauri signer generate>"
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "<key password>"
cargo test --manifest-path src-tauri\Cargo.toml --lib
npx tauri build --bundles nsis --ci
```

Artifacts produced under `src-tauri/target/release/bundle/`:

- `nsis/AI-Assisted Digital Forensic Investigation and Intelligent Case Management System_1.0.0-beta.1_x64-setup.exe` and its updater
  signature `...-setup.exe.sig` (generated because `createUpdaterArtifacts` is
  `true`; Tauri signs the NSIS installer with the updater key).
- MSI is also declared as a target in `tauri.conf.json`, but the release
  pipeline builds NSIS only (`--bundles nsis`) because the updater artifact on
  Windows is the signed NSIS installer. The MSI target remains available for
  manual builds.

Note: the workspace does not commit `Cargo.lock`; CI generates it on the
build machine. If you commit a lockfile later, update the CI cache settings
accordingly.

---

## Environment variables

| Variable | Where read | Meaning |
| --- | --- | --- |
| `FORENSIC_WORKSPACE` | Rust `state.rs` | Initial workspace root used when no workspace has been stored in `ws_meta` yet (must be an existing directory; once the app stores a workspace, that stored value wins). Also detects a project via ancestor search for `data/cases.db` / `cases.db`. |
| `FORENSIC_PYTHON` | Rust `jobs.rs` | Preferred Python interpreter path for the development sidecar fallback (used if the file exists). Otherwise `.venv` under the project/workspace/app-data dirs, then `python`/`python3` on `PATH`. |
| `FORENSIC_ENGINE_BIN` | Rust `jobs.rs` | Explicit path to a frozen engine binary. Used first if the file exists (overrides bundled resource discovery). |
| `FORENSIC_VOLATILITY_BIN` (or `VOLATILITY_BIN`) | Python `capabilities.py` / `machine_scan.py` | Explicit path to a Volatility binary or `.py` entrypoint. Used if the file exists; otherwise searches `vol`, `vol.py`, `vol3`, `volatility3` on `PATH` and next to the Python interpreter. Machine Test can save a local executable path in preferences and pass it to the capability probe and scan as this setting. |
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
| `<workspace>/evidence/machine_scans/<scan_id>/` | Read-only Machine Test evidence artefacts (`eventlog_features.json`, `cmdline_scored.json`, `scan_report.json`, etc.) with recorded SHA-256. |
| `<workspace>/datasets/<engine>_staged_v<N>.csv` + `.manifest.json` | Immutable analyst-labelled dataset versions written with `create_new`. |
| `<workspace>/candidates/<candidate_id>/` | Candidate model and provenance manifest produced by Training Studio. Never active models. |
| Selected workspace root | Project folder containing `data/cases.db` (or a folder containing `cases.db`); the source database is opened read-only during sync and is never modified. |

Job logs and audit records never contain raw evidence contents; logs contain
engine status lines, counts and messages emitted by the engine.

---

## Troubleshooting

| Symptom | Likely cause / resolution |
| --- | --- |
| Engine job fails with "Python engine runtime was not found" | Build the frozen sidecar (`scripts/build_sidecar.py`) or install `engine/requirements.txt` into the project `.venv`. Optionally set `FORENSIC_ENGINE_BIN` or `FORENSIC_PYTHON`. |
| Job fails with `xgboost is not installed` / `backend_available: false` | Install the pinned engine requirements for the interpreter the app uses (or rebuild the frozen sidecar). Machine Test will honestly report unavailable engines. |
| Machine Test shows memory unavailable | Volatility 3 (`vol`) is not installed/detected. Install it, choose its `vol.exe`/`vol.py` path in Machine Test, or set `FORENSIC_VOLATILITY_BIN`; a missing dump is also reported as unavailable. |
| Event channel fails with access denied | `wevtutil` cannot read the requested channel without rights. The source is listed in `unavailable_sources`; run with appropriate privileges if required. Nothing is modified to gain access. |
| "The selected file is not a readable Sync Data Pack zip archive" | Wrong file selected or corrupt archive. Use the zip produced by the release pipeline / `build_data_pack.py package`. |
| Data pack check says verification is not configured (placeholder key) | This build was compiled with the placeholder updater pubkey. Rebuild after patching `tauri.conf.json` with the real public key. |
| Update check fails with a network/endpoint error | GitHub is unreachable or no release exists. The failure is audited (`update_check_failed`); nothing is downloaded or installed. |
| `npm run dev` buttons are disabled | Browser preview is a read-only snapshot; run `npx tauri dev` / the installed EXE for runtime actions. |

---

## Local verification limitations

The following were **not** runnable on the development machine used to author
this folder and must be verified in CI or on a release machine:

- Rust compilation, `cargo test`, and `tauri build` (no local `cargo`,
  `rustc`, MSVC linker or `Cargo.lock` was available).
- PyInstaller freeze of the engine sidecar (PyInstaller not installed in the
  local Python environment).
- Live Volatility 3 memory scoring (`vol` not installed).
- Actual signed installer/updater execution and real Sync Data Pack
  installation with production keys (only format/unit tests with a temporary
  generated key were performed; the temporary private key was discarded and
  never committed).

See [DIAGNOSTICS_AND_LIMITATIONS.md](DIAGNOSTICS_AND_LIMITATIONS.md) for the
operational limits of the app itself.
