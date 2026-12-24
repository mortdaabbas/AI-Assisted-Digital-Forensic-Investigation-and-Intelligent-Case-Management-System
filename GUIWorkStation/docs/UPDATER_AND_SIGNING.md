# Updater and Signing

AI-Assisted Digital Forensic Investigation and Intelligent Case Management System uses the **Tauri v2 updater plugin** for code/EXE
updates and the **same Ed25519/minisign publisher key** to sign Sync Data Pack
manifests. Application updates are split into two release channels that share
one trust root, plus the offline data channel:

| Channel | Updater endpoint | Published as |
| --- | --- | --- |
| Stable | `https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/latest/download/latest.json` | Latest non-prerelease GitHub Release (`v<stable version>`) |
| Beta | `https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/download/beta/latest.json` | Prerelease version tag (`v<version-with-prerelease>`) plus a rolling `beta` prerelease that carries only `latest.json` |
| Data / models / results | Offline zip | Sync Data Pack `manifest.json.sig` over `manifest.json` (plus per-file SHA-256) |

| Artifact | Signed object | Install mechanism |
| --- | --- | --- |
| Application code/EXE | NSIS installer `.exe` | Tauri updater signature file (`<asset>.sig`) + `latest.json` | Tauri updater downloads, verifies and (after confirmation) runs the installer |
| Data / models / results | Sync Data Pack `.zip` | `manifest.json.sig` over `manifest.json` (plus per-file SHA-256) | Offline verification in Rust, atomic DB merge |

No evidence is ever uploaded when checking for or installing either channel.

> **Public repository requirement:** both endpoints are plain unauthenticated
> GitHub Release asset URLs; the Tauri updater does not send a GitHub token.
> The repository and release assets are public. A missing manifest or network
> failure fails safely with an explicit audited error and never downloads or
> installs anything.

---

## Configuration (`src-tauri/tauri.conf.json`)

```json
"bundle": {
  "active": true,
  "targets": ["nsis", "msi"],
  "createUpdaterArtifacts": true
},
"plugins": {
  "updater": {
    "pubkey": "REPLACE_WITH_TAURI_SIGNING_PUBLIC_KEY",
    "endpoints": [
      "https://github.com/mortdaabbas/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System/releases/latest/download/latest.json"
    ],
    "windows": { "installMode": "passive" }
  }
}
```

- `pubkey` in the repository is a placeholder and must never be committed
  with a real key. The release workflow patches it with
  `.github/scripts/patch_tauri_config.py`.
- `data_pack.rs` embeds `tauri.conf.json` at compile time
  (`include_str!("../tauri.conf.json")`). A build made before patching will
  refuse both data-pack verification and signed updater installs. Patch
  **before** `cargo test` / `tauri build`.
- `updater.rs` selects the channel endpoint per check/install through
  `app.updater_builder().endpoints(vec![url])`; the `plugins.updater.endpoints`
  entry above remains the default stable URL for compatibility. Each channel
  manifest is fully signed by the same updater key, so the pubkey still
  verifies both stable and beta downloads.
- The release channel is derived from the semantic version: a prerelease
  version such as `1.0.0-beta.1` belongs to **beta**, a plain version such as
  `1.0.0` belongs to **stable**. `build_latest_json.py` and the release
  workflow reject a version/channel mismatch.
- `capabilities/default.json` grants `updater:default` (plus `dialog`,
  `opener`, `process` and `core:default`) to the `main` window only.

---

## Keys and secrets

Generate the Tauri signing keypair once (store the private key and password in
a secure vault; never commit them):

```powershell
npx tauri signer generate -w $HOME\.tauri\forensic-updater.key
# prompts for a password → produces forensic-updater.key and forensic-updater.key.pub
```

The production updater keypair was generated on 2026-12-20 and stored outside
the repository under `%USERPROFILE%\.tauri\` (`forensic-updater.key`,
`forensic-updater.key.password`, `forensic-updater.key.pub`). The earlier
development keypair was preserved as `forensic-updater.dev.key` /
`forensic-updater.dev.key.pub`. None of these files belong in the repository.

Repository secrets (Settings → Secrets and variables → Actions):

| Secret | Value |
| --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | The private key content (or a path available on the runner). The workflow exports it into the environment for `tauri build` / `tauri signer sign`; Tauri also accepts the raw key file path. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password protecting the private key. |
| `TAURI_UPDATER_PUBKEY` | The base64 public-key string from the `.pub` file (the value Tauri expects in `plugins.updater.pubkey`). It base64-decodes to UTF-8 minisign public-key text containing `untrusted comment:` and `minisign public key`. The workflow validates this shape and fails on empty/placeholder values. |

All three secrets are configured on the repository (verified through the
Actions secrets API on 2026-12-20; values are write-only once stored). The
release job declares them in the job `env`, then the "Verify tag and signing
configuration" step fails fast if any is missing or the public key is
malformed. It writes the patched public key into `tauri.conf.json` with:

```bash
python .github/scripts/patch_tauri_config.py \
  --config GUIWorkStation/src-tauri/tauri.conf.json \
  --pubkey "$TAURI_UPDATER_PUBKEY" \
  --engine-resource resources/engine \
  --require-engine-file
```

Do not put private keys, passwords or certificates in the repository,
`tauri.conf.json`, workflow files or build logs. Local release builds follow
the same patch-build-restore flow and keep the committed placeholder key.

---

## How Tauri signs Windows updater artifacts (CLI 2.13.1)

Verified against the `tauri-cli` 2.13.1 source:

- With `createUpdaterArtifacts: true` (v2 style, `v1_compatible == false`), on
  Windows the bundler does **not** create the legacy `.nsis.zip` updater
  bundle. That only happens for macOS or the legacy `"v1Compatible"` setting.
- `sign_updaters()` signs the built bundle artifacts (`Nsis`, `WindowsMsi`,
  etc.) with the updater signing key and writes `<artifact>.sig` next to each
  artifact. For NSIS this is:

  ```
  src-tauri/target/release/bundle/nsis/<productName>_<version>_<arch>-setup.exe
  src-tauri/target/release/bundle/nsis/<productName>_<version>_<arch>-setup.exe.sig
  ```

  `<productName>` is `AI-Assisted Digital Forensic Investigation and Intelligent Case Management System` (contains spaces). The `.sig`
  file contains the base64 minisign signature whose trusted comment is
  `timestamp:<unix>\tfile:<filename>\tversion:<app_version>`.

### Normalized release asset names

Because release asset names must be URL-safe and `latest.json` uses a stable
name, the workflow copies the single `*-setup.exe` and its `.sig` to:

```
AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe
AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_<version>_x64-setup.exe.sig
```

Renaming does not invalidate the updater signature: the signature covers the
file bytes and the URL in `latest.json` points at the normalized asset.
`build_latest_json.py` enforces `SAFE_ASSET_RE` (`[0-9A-Za-z._+-]+`) and
semver syntax, and validates the signature is a single base64 token.

The custom dark NSIS template (`src-tauri/installer/`) does not change this
signing flow: `createUpdaterArtifacts: true` still signs the final installer
bytes and writes the `.sig` next to the bundle. See
[BUILD_AND_RUNTIME.md](BUILD_AND_RUNTIME.md) for the installer theme details.

---

## `latest.json`

Generated by `.github/scripts/build_latest_json.py`:

```json
{
  "version": "1.0.0-beta.1",
  "notes": "…release notes…",
  "pub_date": "2026-12-18T00:00:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<base64 contents of the .exe.sig>",
      "url": "https://github.com/<owner>/<repo>/releases/download/v1.0.0-beta.1/AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_1.0.0-beta.1_x64-setup.exe"
    }
  }
}
```

- `version` is the Tauri app version; the tag must be `v<version>` (workflow
  enforces `GITHUB_REF_NAME == v$version` from `tauri.conf.json`).
- **Stable:** the release must be published (not draft, not prerelease) and
  marked `--latest` so `/releases/latest/download/latest.json` resolves to its
  manifest.
- **Beta:** the versioned release (`v1.0.0-beta.1`) is published as a
  **prerelease** and is not marked latest. The workflow also creates/updates a
  single rolling prerelease with tag `beta` that carries only the signed
  `latest.json`; `/releases/download/beta/latest.json` resolves there. The
  manifest's installer URL still points at the immutable versioned tag
  (`.../releases/download/v1.0.0-beta.1/...`), so a later beta never changes
  the bytes referenced by an earlier manifest.
- **Current manual `1.0beta` feed:** until a `v<version>` workflow release is
  published, the legacy `1.0beta` release also carries a signed `latest.json`
  for `1.0.0-beta.1` whose installer URL points at the replaced legacy
  `1.0beta` asset, plus `SHA256SUMS.txt` for the installer, `.sig` and
  `latest.json`. The rolling `beta` prerelease serves the same manifest at the
  beta endpoint, and `1.0beta` serves it at the stable endpoint while it is
  the latest non-prerelease release. Because the manifest and running build
  are both `1.0.0-beta.1`, update checks report up to date; the next version
  bump plus `v<version>` release workflow run switches both endpoints to the
  immutable versioned release layout described above.
- `build_latest_json.py --channel stable|beta` validates that the channel
  matches the version's prerelease state and exposes the endpoint mapping via
  `channel_endpoint()`.
- `notes` come from the generated release notes file; `pub_date` defaults to
  the current UTC time unless supplied.

---

## In-app update flow (`src-tauri/src/updater.rs`, `Settings.tsx`, `TopBar.tsx`)

0. **Channel preference.** Settings → *Signed app updates* offers
   **Auto | Stable | Beta**, stored in `localStorage` under
   `forensic-workstation-settings` (`updateChannel: "auto" | "stable" | "beta"`,
   default `auto`). `auto` resolves to `beta` when the running version contains
   a semver prerelease suffix (the current `1.0.0-beta.1` build) and `stable`
   for plain versions. Rust `UpdateChannel::resolve` accepts only
   `"" | auto | stable | beta` (case-insensitive) and rejects anything else;
   Settings shows the effective channel and resets cached results when it
   changes.
1. **Check.** The TopBar triggers one automatic `check_for_updates` per
   desktop session (using the stored channel preference); Settings also has a
   manual *Check for updates* button. The command resolves the selected channel
   to its endpoint, builds an updater via `updater_builder().endpoints(...)`,
   fetches that channel's `latest.json` and compares versions. Network I/O
   happens **without** holding `sync_lock`.
2. **Result.**
   - Update available: `update_available: true`, `latest_app_version` is set,
     a `update_available` audit entry records channel, endpoint, current/latest
     version, target, download URL, publish date and up to 1000 characters of
     notes.
   - Up to date: `update_checked` audit entry with `update_available: false`
     and `channel`/`endpoint`.
   - Failure (network/endpoint): audited as `update_check_failed` with the
     channel and endpoint; the error message names the channel and is returned
     to the UI; nothing is downloaded.
3. **Confirmation.** Clicking *Install update.* shows an explicit confirm
   dialog naming the effective channel and warning that the app will download
   the verified release and restart. Cancelling does nothing.
4. **Install.** `install_update` receives the same channel preference, re-runs
   `updater.check()` against that channel so the URL and signature always come
   from the freshly verified manifest, appends `update_install_started`
   (channel/endpoint), then calls `download_and_install`. The Tauri updater
   verifies the download against the configured public key before launching
   the Windows installer (`installMode: passive`). Success appends
   `update_installed` (`verified_signature: true`, channel/endpoint); failure
   appends `update_install_failed` and returns the error. The app exits for the
   installer to replace and relaunch it.
5. **Status merge.** Update results update `SyncStatus` (`update_available`,
   `latest_app_version`, `message`) under a short lock and emit
   `sync:status`, preserving sync state, timestamps, data hash and commit.

### Honest limits

- No update is ever downloaded or installed without explicit confirmation.
- Updates only come from the two fixed GitHub Releases endpoints (stable/beta).
  There is no arbitrary custom URL input in the UI.
- GitHub release endpoints require public read access and a published
  `latest.json` manifest. Both endpoints currently serve the signed
  `1.0.0-beta.1` manifest (legacy `1.0beta` + rolling `beta` prerelease), and
  the installed build's automatic and manual check were verified against them.
  A future version needs a version bump and `v<version>` release workflow run
  to publish its manifest and newer installer; nothing is downloaded by a
  check.
- If the configured key is the placeholder (development builds), update
  installation and data-pack verification fail closed with a clear message.
- Tauri updater signatures verify installer bytes, not the Windows publisher
  identity. No Authenticode certificate is provisioned, so Windows SmartScreen
  may show "Unknown publisher" for the installer.
- Real end-to-end installation of a *newer* signed auto-update has not been
  executed yet: the published manifest and running build are both
  `1.0.0-beta.1`, so the live check reports up to date. Local testing covered
  signed NSIS builds, updater signature generation, live check against the
  public manifest, channel/unit tests and installer/uninstaller UI and modes.
  Bumping the version and running the release workflow will exercise the
  download/verify/install path.

---

## Release verification checklist

Before tagging a release:

- [ ] Version bumped in `package.json`, `src-tauri/Cargo.toml` and
      `src-tauri/tauri.conf.json` (`1.0.0-beta.1` today, beta channel). Use a
      plain `x.y.z` version only when deliberately shipping stable; prerelease
      versions always target the beta channel.
- [ ] `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` and
      `TAURI_UPDATER_PUBKEY` secrets configured on the repository (done
      2026-12-20).
- [ ] Tag pushed as `v<version>` (e.g. `v1.0.0-beta.1`) — release workflow
      validates this and fails on mismatch, then derives the channel.
- [ ] CI green on the commit being tagged.
- [ ] Repository is public (or release assets are publicly readable) before
      expecting unauthenticated updater checks to succeed.
- [ ] After the workflow completes:
      - **Beta (`v1.0.0-beta.N`):** the versioned tag is a prerelease (not
        Latest) holding `latest.json`, installer + `.sig`, data pack, SBOM and
        `SHA256SUMS.txt`; the rolling `beta` prerelease holds only the newest
        `latest.json`. Verify
        `https://github.com/<owner>/<repo>/releases/download/beta/latest.json`.
      - **Stable (`vX.Y.Z`):** the tag is a published non-prerelease marked
        Latest holding the same assets. Verify
        `https://github.com/<owner>/<repo>/releases/latest/download/latest.json`.
      - Confirm `version` in the manifest, the installer URL's versioned tag,
        and the updater signature match.
- [ ] Download `SHA256SUMS.txt` out-of-band and verify assets:
      `Get-FileHash <asset> -Algorithm SHA256`.
- [ ] Install the previous signed build on a clean Windows VM, run an update
      check, confirm the channel prompt, install and verify the audit entry
      `update_installed` records the right channel/endpoint.

> The production updater keypair and repository secrets exist, and signed
> local builds were made with the production public key patched in temporarily
> (the committed `tauri.conf.json` keeps the placeholder). Public signed
> `latest.json` manifests for `1.0.0-beta.1` are published on the legacy
> `1.0beta` release and rolling `beta` prerelease, and the installed build's
> live update check was verified. Real versioned release publishing and
> end-to-end installation of a newer signed build were not executed because
> the version remains `1.0.0-beta.1`; Rust/unit tests use a Tauri-generated
> signature vector, and release-script tests cover channel/manifest validation.
