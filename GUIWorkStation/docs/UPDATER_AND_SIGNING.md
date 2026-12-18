# Updater and Signing

AI-Assisted Digital Forensic Investigation and Intelligent Case Management System uses the **Tauri v2 updater plugin** for code/EXE
updates and the **same Ed25519/minisign publisher key** to sign Sync Data Pack
manifests. Two separate channels, one trust root:

| Channel | Artifact | Signed object | Install mechanism |
| --- | --- | --- | --- |
| Application code/EXE | NSIS installer `.exe` | Tauri updater signature file (`<asset>.sig`) + `latest.json` | Tauri updater downloads, verifies and (after confirmation) runs the installer |
| Data / models / results | Sync Data Pack `.zip` | `manifest.json.sig` over `manifest.json` (plus per-file SHA-256) | Offline verification in Rust, atomic DB merge |

No evidence is ever uploaded when checking for or installing either channel.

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
- The endpoint points to GitHub Releases `latest/download/latest.json`, so the
  published release must be the latest non-draft, non-prerelease release
  (`gh release create --latest`).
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

Repository secrets (Settings → Secrets and variables → Actions):

| Secret | Value |
| --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | The private key content (or a path available on the runner). The workflow exports it into the environment for `tauri build` / `tauri signer sign`; Tauri also accepts the raw key file path. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Password protecting the private key. |
| `TAURI_UPDATER_PUBKEY` | The base64 public-key string from the `.pub` file (the value Tauri expects in `plugins.updater.pubkey`). It base64-decodes to UTF-8 minisign public-key text containing `untrusted comment:` and `minisign public key`. The workflow validates this shape and fails on empty/placeholder values. |

The release job declares the three secrets in the job `env`, then the "Verify
tag and signing configuration" step fails fast if any is missing or the
public key is malformed. It writes the patched public key into
`tauri.conf.json` with:

```bash
python .github/scripts/patch_tauri_config.py \
  --config GUIWorkStation/src-tauri/tauri.conf.json \
  --pubkey "$TAURI_UPDATER_PUBKEY" \
  --engine-resource resources/engine/forensic-engine.exe \
  --require-engine-file
```

Do not put private keys, passwords or certificates in the repository,
`tauri.conf.json`, workflow files or build logs.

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
- The release must be published (not draft, not prerelease) with `--latest` so
  the `/releases/latest/download/latest.json` endpoint resolves.
- `notes` come from the generated release notes file; `pub_date` defaults to
  the current UTC time unless supplied.

---

## In-app update flow (`src-tauri/src/updater.rs`, `Settings.tsx`, `TopBar.tsx`)

1. **Check.** The TopBar triggers one automatic `check_for_updates` per
   desktop session; Settings also has a manual *Check for updates* button.
   The Tauri updater fetches `latest.json` and compares versions. Network I/O
   happens **without** holding `sync_lock`.
2. **Result.**
   - Update available: `update_available: true`, `latest_app_version` is set,
     a `update_available` audit entry records current/latest version, target,
     download URL, publish date and up to 1000 characters of notes.
   - Up to date: `update_checked` audit entry with `update_available: false`.
   - Failure (network/endpoint): audited as `update_check_failed`; the error
     message is returned to the UI; nothing is downloaded.
3. **Confirmation.** Clicking *Install update.* shows an explicit confirm
   dialog warning that the app will download the verified release and restart.
   Cancelling does nothing.
4. **Install.** `install_update` re-runs `updater.check()` so the URL and
   signature always come from the freshly verified manifest, appends
   `update_install_started`, then calls `download_and_install`. The Tauri
   updater verifies the download against the configured public key before
   launching the Windows installer (`installMode: passive`). Success appends
   `update_installed` (`verified_signature: true`); failure appends
   `update_install_failed` and returns the error. The app exits for the
   installer to replace and relaunch it.
5. **Status merge.** Update results update `SyncStatus` (`update_available`,
   `latest_app_version`, `message`) under a short lock and emit
   `sync:status`, preserving sync state, timestamps, data hash and commit.

### Honest limits

- No update is ever downloaded or installed without explicit confirmation.
- Updates only come from the configured GitHub Releases endpoint. There is no
  arbitrary custom URL input in the UI.
- If the configured key is the placeholder (development builds), update
  installation and data-pack verification fail closed with a clear message.

---

## Release verification checklist

Before tagging a release:

- [ ] Version bumped in `package.json`, `src-tauri/Cargo.toml` and
      `src-tauri/tauri.conf.json` (`1.0.0-beta.1` today).
- [ ] `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` and
      `TAURI_UPDATER_PUBKEY` secrets configured on the repository.
- [ ] Tag pushed as `v<version>` (e.g. `v1.0.0-beta.1`) — release workflow
      validates this and fails on mismatch.
- [ ] CI green on the commit being tagged.
- [ ] After the workflow completes, verify `latest.json`, the normalized
      installer and `.sig`, the Sync Data Pack zip, `sbom.cdx.json` and
      `SHA256SUMS.txt` are attached to a published (latest) release.
- [ ] Download `SHA256SUMS.txt` out-of-band and verify assets:
      `Get-FileHash <asset> -Algorithm SHA256`.

> The production keypair and Windows release assets were not available on the
> development machine, so real updater installation was not executed locally.
> Format/signature behavior was validated with a temporary generated keypair
> (private key discarded) and Rust unit tests use a Tauri-generated signature
> vector.
