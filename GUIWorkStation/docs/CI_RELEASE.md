# CI and Release Pipeline

Two GitHub Actions workflows live in `.github/workflows/`; deterministic
helper scripts live in `.github/scripts/`. Nothing is released automatically
from `main`; only pushed version tags `v*` trigger a release.

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `ci.yml` | `push` to `main`, `pull_request`, `workflow_dispatch` | Validate frontend, Python engine/scripts, sidecar freeze, and Rust backend on `windows-latest`. Uses repository read permissions only (`contents: read`). |
| `release.yml` | `push` tag `v*` | Build, sign, package and publish the Windows installer, Sync Data Pack, SBOM and checksums to a GitHub Release (`contents: write`). Prerelease versions publish to the **beta** channel; plain versions publish to **stable**. |

> Both workflows are checked by YAML parsing locally. CI runs on GitHub; the
> `rust` and `release` jobs set `CARGO_TARGET_DIR=D:/forensic-target` so Cargo and
> `link.exe` paths stay below the Windows 260-character `MAX_PATH` limit
> (GitHub's nested workspace path otherwise overflows it). The release job also
> stages a short `D:/fwbuild/GUIWorkStation` copy before NSIS bundling because
> `makensis` cannot open the frozen sidecar's deeper resource files from the
> nested workspace path.

---

## CI (`ci.yml`)

All jobs run on `windows-latest` with `shell: bash` defaults. Concurrency
cancels superseded runs per ref.

### `frontend`
- Node 24 + npm cache on `GUIWorkStation/package-lock.json`.
- `npm ci` → `npm run typecheck` → `npm run test` (Vitest) → `npm run build`.

### `engine`
- Python 3.12 + pip cache on `engine/requirements.txt` and
  `engine/requirements-build.txt`.
- Installs `requirements-build.txt` (which includes `requirements.txt` plus
  `pyinstaller==6.22.3`).
- `python -m unittest discover -s GUIWorkStation/engine/tests -v` (175 tests).
- `python -m unittest discover -s GUIWorkStation/scripts/tests -v` (release
  helper + data pack/sidecar tests).
- `python -m py_compile` on all `.github/scripts/*.py` and
  `GUIWorkStation/scripts/build_sidecar.py`.
- `python GUIWorkStation/scripts/build_sidecar.py` — freezes the one-folder
  sidecar (`forensic-engine.exe` + `_internal/`) in a temp dir, replaces
  `src-tauri/resources/engine/` with the full folder output, prints file
  count/size/SHA-256 and probes `--capabilities` requiring `read_only: true`
  and the curated memory plugin catalog summary.

### `rust`
- Node 24 builds the frontend (`npm ci && npm run build`) because Tauri's
  `build.rs` context expects `dist/`.
- `dtolnay/rust-toolchain@stable` + `Swatinem/rust-cache@v2` keyed on
  `GUIWorkStation/src-tauri -> ../../../../../forensic-target` (the relative path
  to `D:/forensic-target`).
- `cargo test --manifest-path GUIWorkStation/src-tauri/Cargo.toml --lib`
  (tests in `data_pack.rs` include a Tauri-generated minisign vector,
  tamper/allow-list/version-binding cases).

`Cargo.lock` is committed; CI and release builds consume it. Switching the
Rust build steps to `--locked` is a reasonable hardening follow-up.

---

## Release (`release.yml`)

### Trigger contract

- Tag must be `v<version>` where `<version>` equals `tauri.conf.json`
  `"version"` (currently `1.1.2-beta.1`, so tag `v1.1.2-beta.1`). A mismatch
  fails immediately.
- The workflow derives `RELEASE_CHANNEL` from the version: a semver prerelease
  (`-beta.N`, `-rc.N`, …) maps to `beta`; a plain `x.y.z` version maps to
  `stable`. The same rule is enforced again by `build_latest_json.py`.
- Updater clients fetch either channel's `latest.json` without
  authentication, so the repository/release assets must be publicly reachable.
  This repository is public. The versioned `v1.1.2-beta.1` prerelease holds the
  immutable `1.1.2-beta.1` installer, `.sig`, Sync Data Pack, SBOM, checksums
  and `latest.json`; the rolling `beta` prerelease serves the same signed
  `latest.json` for the beta channel. The legacy `1.0beta` release keeps the
  earlier `1.0.0-beta.1` assets and manifest.
- Required repository secrets (fail fast if missing/empty/placeholder):

| Secret | Purpose |
| --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | Tauri updater/data-pack minisign private key. Used by `tauri build` (signs installer updater artifact) and `tauri signer sign` (signs pack manifest). |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password for the private key. |
| `TAURI_UPDATER_PUBKEY` | Base64 text of the matching public key; validated to be base64 UTF-8 containing `untrusted comment:` and `minisign public key`. Patched into `tauri.conf.json` before building. |

`GH_TOKEN` uses the automatic `github.token` for publishing.

### Steps

1. Checkout (full history for `git log`/`SOURCE_DATE_EPOCH`), setup Node 24,
   Python 3.12, stable Rust + rust cache.
2. **Verify tag and signing configuration** (version/tag match, secrets
   present, pubkey valid base64 minisign text). Exports
   `RELEASE_VERSION`, `RELEASE_TAG`.
3. Install `engine/requirements-build.txt`; `npm ci`.
4. Frontend `typecheck` and `test`; engine + scripts unittests.
5. `python GUIWorkStation/scripts/build_sidecar.py` (one-folder sidecar
   copied into `src-tauri/resources/engine/` as `forensic-engine.exe` +
   `_internal/`).
6. `npm run build`.
7. `python .github/scripts/patch_tauri_config.py --config
   GUIWorkStation/src-tauri/tauri.conf.json --pubkey "$TAURI_UPDATER_PUBKEY"
   --engine-resource resources/engine --require-engine-file
   --models-resource resources/models --require-models-files`
   — replaces the placeholder pubkey, adds the sidecar and bundled model
   folders to `bundle.resources`, fails if the engine executable or `_internal/`
   is missing, the models folder has no JSON files, or the pubkey is a
   placeholder. Idempotent helper.
8. `cargo test --manifest-path GUIWorkStation/src-tauri/Cargo.toml --lib`
   (compiles the patched config so `include_str!("../tauri.conf.json")` in
   `data_pack.rs` embeds the real public key).
9. **Stage short build path for NSIS**: copies the patched `src-tauri/`
   tree (including frozen sidecar resources), frontend sources/config and
   `dist/` to `D:/fwbuild/GUIWorkStation`, links `node_modules`, and runs
   `npx tauri build --bundles nsis --ci` from that short directory with
   `TAURI_SIGNING_PRIVATE_KEY*` in the environment. This keeps the `makensis`
   resource file paths below Windows `MAX_PATH` (the nested workspace path
   otherwise fails while opening `_internal/api-ms-win-core-*.dll`). Produces
   the NSIS installer and `.exe.sig` updater artifact.
10. **Collect installer, signature and release notes**: requires exactly one
    `*-setup.exe` in `${CARGO_TARGET_DIR}/release/bundle/nsis/` (for example
    `D:/forensic-target/release/bundle/nsis/`) and a non-empty `.sig`; copies both
    to normalized names in the short `$RUNNER_TEMP/release-assets/` staging
    directory (the nested repository workspace plus the long branded asset
    names would otherwise exceed Windows `MAX_PATH`):
    - `AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe`
    - `AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe.sig`

    Validates the signature is base64; writes Markdown release notes
    (referencing commit, asset names, SBOM and checksum guidance).
11. **Prepare, sign and package the Sync Data Pack**:
    - `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)`.
    - `build_data_pack.py prepare` stages `payload/data/cases.db`,
      `payload/backend/app/models/*.json`, `payload/data/results/**/*.json`
      (filtered for removed engines and non-JSON) and writes `manifest.json`
      with per-file SHA-256/size and thresholds.
    - `npx tauri signer sign "$pack_dir/manifest.json" --app-version
      "$version"` writes `manifest.json.sig` (checked non-empty).
    - `build_data_pack.py package` re-verifies staged hashes, manifest paths
      and signature shape and writes deterministic zip
      `$RUNNER_TEMP/release-assets/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_sync_data_pack.zip`.
12. **Build CycloneDX SBOM**:
    `build_sbom.py --repo-root . --output $RUNNER_TEMP/release-assets/sbom.cdx.json
    --version <version> --require-cargo-lock`.
13. **Build `latest.json`** with `build_latest_json.py` (version, tag,
    `--channel "$RELEASE_CHANNEL"`, repository, normalized asset name, `.sig`
    contents, release notes). The script rejects a version/channel mismatch;
    asset URLs always point at the immutable versioned tag
    (`/releases/download/v<version>/<asset>`).
14. **Write checksums**: `build_checksums.py --dir $RUNNER_TEMP/release-assets` →
    `SHA256SUMS.txt` covering all assets in `$RUNNER_TEMP/release-assets/`.
15. **Publish GitHub Release** via `gh`, separated by channel:
    - **Stable (`X.Y.Z`):** create/update the versioned release, attach all
      assets and mark it `--latest` (not prerelease). This makes
      `https://github.com/<owner>/<repo>/releases/latest/download/latest.json`
      resolve to the release's `latest.json`.
    - **Beta (`X.Y.Z-beta.N`):** create/update the versioned release from the
      tag as `--prerelease` and **not** latest; all assets (installer + `.sig`,
      data pack, SBOM, `SHA256SUMS.txt`, `latest.json`) stay on that immutable
      prerelease. Then create/update a single rolling prerelease with tag
      `beta` (`--target $GITHUB_SHA`, `--prerelease`, not latest) and upload
      only the newest `latest.json` with `--clobber`. This makes
      `https://github.com/<owner>/<repo>/releases/download/beta/latest.json`
      resolve to the beta manifest while stable stays at
      `/releases/latest/download/latest.json`.

Published release assets (on the versioned release for both channels):

```
AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe
AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe.sig
AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_sync_data_pack.zip
sbom.cdx.json
latest.json
SHA256SUMS.txt
```

The rolling `beta` prerelease additionally contains `latest.json` for the
current beta build. Both channel manifests point their installer URL at the
immutable version tag of the release that produced them.

---

## Release helper scripts (`.github/scripts/`)

| Script | Function | Key validations |
| --- | --- | --- |
| `patch_tauri_config.py` | Patches `plugins.updater.pubkey`, adds engine resource to `bundle.resources`. | Rejects placeholder/empty pubkey; `--require-engine-file` requires the file to exist; idempotent. |
| `build_data_pack.py` | `prepare`: stage payload + manifest. `package`: verify + deterministic zip. | SQLite `integrity_check` + required tables; per-file ≤ 512 MiB, total ≤ 2 GiB; JSON-only model/result allow-list; duplicate/tamper/unsafe-path rejection; manifest + signature presence; fixed 1980 zip timestamps and sorted entry order; atomic write via `.tmp` + `os.replace`. Mirrors the Rust allow-list. |
| `build_latest_json.py` | Writes Tauri `latest.json` for the stable or beta channel (`--channel`). | Semver validation; version prerelease state must match the requested channel; channel-to-endpoint mapping; safe asset filename regex; base64 signature validation; `https://` URL from repository + tag + asset; `windows-x86_64` platform key. |
| `build_sbom.py` | Deterministic CycloneDX 1.5 JSON. | Versions/roots from lockfiles; npm from `GUIWorkStation/package-lock.json`; Cargo crates from `src-tauri/Cargo.lock` excluding workspace packages (entries without `source`); Python from pinned `requirements.txt` + `requirements-build.txt`; `--require-cargo-lock` fails if no lock; fixed UUID5 serial and `SOURCE_DATE_EPOCH`-driven timestamp. |
| `build_checksums.py` | Writes `SHA256SUMS.txt` (`<hex>  <name>`) sorted by filename. | Fails if the directory does not exist; skips the output file itself so re-runs stay stable. |

All helpers use only the Python standard library.

### Determinism

- `build_data_pack.py` and `build_sbom.py` honour `SOURCE_DATE_EPOCH`; the
  release workflow sets it to the tagged commit time.
- The data pack zip uses fixed timestamps, fixed external attributes and
  sorted entries, so identical inputs/timestamps produce identical archives.
  Note that `data/cases.db` is copied byte-for-byte, so determinism also
  depends on the source database file remaining unchanged.
- SBOM serial number is a fixed UUID5 and timestamps come from
  `SOURCE_DATE_EPOCH` (or current time if unset), making repeated runs
  byte-identical for identical lockfiles.

---

## Tests covering the pipeline

`GUIWorkStation/scripts/tests/test_release_scripts.py` (16 tests) exercises:

- data pack `prepare` (filters removed engines, non-JSON, enforces required
  `payload/data/cases.db`), deterministic `package`, tampered file, extra
  unlisted file, unsafe manifest paths, missing/empty signature, allow-list
  parity between Python and Rust;
- `build_latest_json.py` (validation errors, generated shape, separate
  beta/stable channels, endpoint mapping, and rejection of version/channel
  mismatches);
- `patch_tauri_config.py` (idempotence, placeholder rejection, missing engine
  resource);
- `build_checksums.py`;
- `build_sbom.py` (deterministic output, `--require-cargo-lock`, npm/cargo/
  python components);
- `scripts/build_sidecar.py` helpers.

Run them with:

```powershell
.venv\Scripts\python.exe -m unittest discover -s GUIWorkStation\scripts\tests -v
```

---

## Post-release checklist

1. Confirm the workflow succeeded and the channel layout is correct:
   - stable release is published as Latest (not prerelease) and
     `/releases/latest/download/latest.json` serves its manifest;
   - beta version release is a prerelease (not Latest) and the rolling `beta`
     prerelease serves the newest manifest at
     `/releases/download/beta/latest.json`.
   - the repository is public, otherwise unauthenticated updater endpoints
     return 404.
2. Download `SHA256SUMS.txt` through a separate channel and verify each asset
   (`Get-FileHash <asset> -Algorithm SHA256`).
3. Install the previous `1.1.1-beta.1` build on a clean Windows VM, select
   Auto/Stable/Beta in Settings (auto resolves to beta for that prerelease
   build), open the channel-specific install progress window for
   `1.1.2-beta.1`, verify its release metadata/changelog, progress/speed/ETA
   and stage log, confirm the update installs and relaunches, and confirm
   `Audit & Health` shows `update_verified` and `update_installed` with the
   selected channel and endpoint.
4. In Settings → Sync Data Pack, pick the released pack zip → verify
   succeeds offline → confirm install → check `data_pack_installed` audit entry
   and merged rows/counts.
5. Import the pack with a tampered byte or wrong key on a test machine and
   confirm it is rejected with no database change.
