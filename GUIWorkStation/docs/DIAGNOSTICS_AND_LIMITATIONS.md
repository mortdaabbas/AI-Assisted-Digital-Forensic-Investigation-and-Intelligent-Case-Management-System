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
| Memory scoring | Requires Volatility 3 (`vol` on `PATH`, `FORENSIC_VOLATILITY_BIN`/`VOLATILITY_BIN`, or a local executable path selected in the Welcome pre-flight gate, Settings, or Machine Test). The capability probe runs `--help` to verify the executable is runnable and reports its version; without it memory is reported as an unavailable source. Volatility 3 Framework 2.28.2 was detected/validated at a local executable path during capability probing, but no full memory image was available, so live memory-dump scoring was exercised only through unit tests/mocks, not against a real dump. |
| Training | Produces candidate models and manifests only. Model promotion is not automatic and the Vault exposes query-only views. |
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
| Full Rust compile and `cargo test --lib` (including data-pack, optional Sysmon and Discord presence tests) | Executed locally (32 tests) | Local + `.github/workflows/ci.yml` (`rust` job) |
| Optional Sysmon install flow | Rust/Vitest tests cover Microsoft signature validation, official redirect-host allow-list, conservative config guardrails, bounded zip extraction, EULA-gated confirmation, cancel/error/disabled states and API argument wiring; the bundled config's event/field rules were checked against the Sysmon 4.91 schema; the PowerShell Authenticode verification script was checked against the downloaded official Sysmon 15.31.0.0 executable (Valid, Microsoft Windows Publisher); the installed app showed honest not-installed status and the EULA-gated confirmation dialog | Local + CI tests; end-to-end installation on the host is not executed locally because it requires accepting Microsoft's license terms and changing the host, and remains an explicit analyst action |
| `tauri build --bundles nsis --ci` and installer/updater artifact naming | Executed locally with the production updater key patched in temporarily; committed `tauri.conf.json` restored to placeholder | Local + `release.yml` |
| PyInstaller freeze (`scripts/build_sidecar.py`) and frozen `forensic-engine.exe` probe | Executed locally with PyInstaller 6.22.3; `--capabilities` verified without Volatility and with a configured local `vol.exe` (detected as Volatility 3 Framework 2.28.2) | Local + `ci.yml` (`engine` job), `release.yml` |
| Startup pre-flight gate | Unit/component tests pass; rebuilt release EXE verified elevated and non-elevated (Access Denied), showed the "Starting engine..." progress state with entry disabled, then all required checks ready and entry enabled, and accepted a local Volatility 3 path (optional check ready, version shown, preference persisted) | Local + CI frontend tests |
| Discord Rich Presence | Rust/Vitest tests cover allow-listed tokens, generic copy, logo asset serialization, route/job-phase mapping and the default/toggle setting; local IPC handshake (connect, set activity with the `forensic_detective_logo` large image, clear activity, close) verified against the running Discord desktop client using the committed public application ID | Local + CI tests |
| `Cargo.lock` and SBOM input | `Cargo.lock` is committed and updated with dependency changes; `build_sbom.py --require-cargo-lock` reads it after the build. | Local + `release.yml` |
| Live Volatility 3 memory-dump scoring | Capability detection verified against local `vol.exe` (2.28.2); no full memory image was available, so dump parsing/scoring was not executed | Requires a machine with Volatility 3 and a real memory image |
| End-to-end signed installer download/verify/install | Installer and updater `.sig` generated locally on the `1.0.0-beta.1` build (trusted comment binds asset name and version `1.0.0-beta.1`); the signed beta `latest.json` feed now advertises `1.1.0-beta.1` from the versioned `v1.1.0-beta.1` prerelease, while the legacy `1.0beta` release retains the earlier `1.0.0-beta.1` manifest, and the installed `1.0.0-beta.1` build's live update check was verified against that earlier manifest. Downloading and installing the newer signed `1.1.0-beta.1` build through auto-update remains a post-release VM verification | Post-release verification checklist after a version bump + `v<version>` workflow run |
| Real signed Sync Data Pack install with production keys | Format/verification logic tested (including a temporary Tauri-generated keypair); production-key release pack not built/published here | `release.yml` + manual install test |
| GitHub Actions workflows | YAML and helper logic validated locally; the public repository's hosted CI/release workflows execute on GitHub, but the versioned `v*` release publishing path has not been triggered | GitHub Actions |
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

# Engine + helper tests
..\.venv\Scripts\python.exe -m unittest discover -s engine\tests -v
..\.venv\Scripts\python.exe -m unittest discover -s scripts\tests -v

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
| `<workspace>/candidates/<candidate_id>/` | Trained candidate models + manifests. |

### Environment variables

| Variable | Effect |
| --- | --- |
| `FORENSIC_WORKSPACE` | Initial workspace root when none is stored yet (stored value wins afterwards). |
| `FORENSIC_PYTHON` | Preferred Python interpreter for the dev sidecar fallback. |
| `FORENSIC_ENGINE_BIN` | Explicit frozen engine binary path. |
| `FORENSIC_VOLATILITY_BIN` / `VOLATILITY_BIN` | Explicit Volatility 3 binary or `.py` entrypoint. |
| `SOURCE_DATE_EPOCH` | Fixes timestamps in data-pack and SBOM packaging. |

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
