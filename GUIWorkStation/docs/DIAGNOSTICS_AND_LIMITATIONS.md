# Diagnostics and Limitations

This document lists what the application deliberately does **not** do, what
the current environment could not verify, and how to gather local diagnostics.

---

## Deliberate product limitations

| Area | Limitation |
| --- | --- |
| Sync | Manual only (Settings/TopBar "Sync now" or workspace switch). No background/automatic sync loop, no remote polling. |
| Sync Data Packs | Imported from a **local file** selected by the analyst. The app does not fetch, poll or auto-update data packs from GitHub or any server. Only the format, verification and install path are implemented. |
| Engine uploads | None. Scans, labels, datasets, reports and workspace contents are never uploaded anywhere. |
| Machine Test host scope | Windows only for live acquisition. Reads event channels via `wevtutil`, optional command lines via PowerShell/CIM, and only an **existing** memory dump if Volatility 3 is installed. It does not capture memory, does not remediate, delete, quarantine or change host configuration. |
| Memory scoring | Requires Volatility 3 (`vol` on `PATH`, `FORENSIC_VOLATILITY_BIN`/`VOLATILITY_BIN`, or a local executable path selected in Machine Test). The capability probe runs `--help` to verify the executable is runnable and reports its version; without it memory is reported as an unavailable source. The local development environment had Volatility 3 Framework 2.28.2 for capability detection but no full memory image, so live memory-dump scoring was exercised only through unit tests/mocks, not against a real dump. |
| Training | Produces candidate models and manifests only. Model promotion is not automatic and the Vault is read-only. |
| 3D constellation | WebGL-dependent; falls back to a 2D representation and can be disabled in Settings (`disable3d`) or by OS reduced-motion. |
| Browser preview | `npm run dev` in a normal browser is a metadata-only snapshot. Desktop actions are disabled with explicit messages rather than simulated. |
| Audit log | Append-only and hash-chained within the database; SQLite triggers block `UPDATE`/`DELETE` through the app, but a user with raw file access to `workstation.db` can of course rewrite the file; the chain verifier will detect inconsistency against recomputation of stored rows but is not anchored to an external timestamp/ledger. |
| Engine sandboxing | The Python sidecar runs with the analyst's normal privileges. It is trusted application code, not a sandbox. |

---

## Not verifiable on the authoring machine (must be verified in CI / release environment)

The development environment used while writing this work had Windows 10
AMD64, Node 26.13, npm 11.20, Python 3.15 (`\.venv`), network access to
npm/PyPI/crates, but **no** `cargo`, `rustc`, `rustup`, MSVC linker/C
compiler, `makensis`, `bash`, `gh` or PyInstaller, and no signing
certificate/keys. Therefore:

| Item | Status | Where verified |
| --- | --- | --- |
| Full Rust compile and `cargo test --lib` (including data-pack tests) | Not executed locally | `.github/workflows/ci.yml` (`rust` job), `.github/workflows/release.yml` |
| `tauri build --bundles nsis --ci` and installer/updater artifact naming | Not executed locally | `release.yml` |
| PyInstaller freeze (`scripts/build_sidecar.py`) and frozen `forensic-engine.exe` probe | Script logic tested via unit tests with a fake PyInstaller; real freeze requires PyInstaller 6.22.3 | `ci.yml` (`engine` job), `release.yml` |
| `Cargo.lock` generation | Not present in repo (no local cargo); CI/release generates it. `build_sbom.py --require-cargo-lock` runs after the build so the lock exists. | `release.yml` |
| Live Volatility 3 memory-dump scoring | Not executed (no `vol`) | Requires a machine with Volatility 3 and a dump |
| End-to-end signed installer download/verify/install | Not executed (placeholder pubkey locally; real keys are secrets; no published release yet) | Post-release verification checklist |
| Real signed Sync Data Pack install with production keys | Format + Rust logic tested with a temporary Tauri-generated keypair (key discarded); full signing/install path runs in `release.yml` | `release.yml` + manual install test |
| GitHub Actions workflows | Validated by YAML parse and token checks locally; never executed on GitHub | First CI run and first tagged release |
| `gh release` publish path | Not executed locally (no `gh`/auth) | `release.yml` |
| Code signing certificate (Authenticode) for the EXE | Not configured in the repo; Tauri updater signatures (minisign) are used for updater trust. Authenticode signing would require an additional certificate secret and bundler config. | Out of scope until a certificate is provisioned |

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
- **Environment capabilities** are probed and displayed on the **Machine
  Test** page (`machine_capabilities` command, refreshable) so unavailable
  tools/sources are explained before a scan.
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
```

### Log and state locations

| Path | Contents |
| --- | --- |
| `<app_data>/workstation.db` | Integrated SQLite DB. Default app data dir on Windows: `%APPDATA%\com.aiassistedforensic.workstation\`. |
| `<app_data>/logs/jobs/<job_id>.log` | Job protocol log + stderr lines. |
| `<app_data>/sync/` | Temporary snapshots (removed on success/failure). |
| `<app_data>/data-packs/` | Extracted verified packs (permanent per installed pack). |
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
