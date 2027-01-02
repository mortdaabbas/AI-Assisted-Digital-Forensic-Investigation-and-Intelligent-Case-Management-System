"""Tests for the workstation release helper scripts.

Run with:
    python -m unittest discover -s GUIWorkStation/scripts/tests -v

The tests only use the Python standard library and temporary directories.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def load_script(relative: str, name: str):
    path = ROOT / relative / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"release_script_test_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


data_pack = load_script(".github/scripts", "build_data_pack")
latest_json = load_script(".github/scripts", "build_latest_json")
patch_config = load_script(".github/scripts", "patch_tauri_config")
checksums = load_script(".github/scripts", "build_checksums")
sbom = load_script(".github/scripts", "build_sbom")
build_changelog = load_script(".github/scripts", "build_changelog")
sidecar = load_script("GUIWorkStation/scripts", "build_sidecar")


def make_source_database(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE cases (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE runs (id INTEGER PRIMARY KEY, case_id INTEGER, engine TEXT);
            CREATE TABLE models (id INTEGER PRIMARY KEY, engine TEXT, path TEXT);
            INSERT INTO cases (name) VALUES ('Synthetic test case');
            INSERT INTO runs (case_id, engine) VALUES (1, 'eventlog');
            INSERT INTO models (engine, path) VALUES ('eventlog', 'model.json');
            """
        )
        conn.commit()
    finally:
        conn.close()


def fake_signature(version: str = "1.0.0-beta.1") -> str:
    text = (
        "untrusted comment: signature from tauri secret key\n"
        "RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        f"trusted comment: timestamp:1797614270\tfile:manifest.json\tversion:{version}\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
    )
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def stage_pack(base: Path) -> Path:
    source_db = base / "cases.db"
    make_source_database(source_db)
    models = base / "models"
    models.mkdir()
    (models / "xgboost_eventlog_model.json").write_text('{"model": "eventlog"}', encoding="utf-8")
    (models / "xgboost_host_model.json").write_text('{"model": "removed"}', encoding="utf-8")
    (models / "notes.txt").write_text("not a model", encoding="utf-8")
    results = base / "results"
    (results / "run_a").mkdir(parents=True)
    (results / "run_a" / "result.json").write_text('{"verdict": "suspicious"}', encoding="utf-8")
    (results / "host_training_data").mkdir()
    (results / "host_training_data" / "result.json").write_text("{}", encoding="utf-8")
    out = base / "pack"
    data_pack.prepare_pack(
        source_db=source_db,
        models_dir=models,
        results_dir=results,
        out_dir=out,
        pack_version="1.0.0-beta.1",
        app_version="1.0.0-beta.1",
        source_commit="a" * 40,
        created_at="2026-12-18T00:00:00Z",
        notes="Synthetic test pack",
    )
    (out / "manifest.json.sig").write_text(fake_signature(), encoding="utf-8")
    return out


class DataPackTests(unittest.TestCase):
    def test_prepare_filters_removed_models_and_packages_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            pack_dir = stage_pack(base)
            manifest = json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8"))
            paths = [item["path"] for item in manifest["files"]]
            self.assertIn("payload/data/cases.db", paths)
            self.assertIn("payload/backend/app/models/xgboost_eventlog_model.json", paths)
            self.assertIn("payload/data/results/run_a/result.json", paths)
            self.assertNotIn("payload/backend/app/models/xgboost_host_model.json", paths)
            self.assertNotIn("payload/data/results/host_training_data/result.json", paths)
            self.assertEqual(manifest["thresholds"], {"malicious": 80, "suspicious_high": 65, "suspicious_low": 55})

            first = data_pack.package_pack(pack_dir, base / "pack_one.zip")
            second = data_pack.package_pack(pack_dir, base / "pack_two.zip")
            self.assertEqual(first["sha256"], second["sha256"])
            with zipfile.ZipFile(base / "pack_one.zip") as archive:
                names = sorted(archive.namelist())
            self.assertEqual(
                names,
                sorted(["manifest.json", "manifest.json.sig", *paths]),
            )

    def test_package_rejects_tampered_extra_or_unsafe_content(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            pack_dir = stage_pack(base)
            target = pack_dir / "payload" / "data" / "results" / "run_a" / "result.json"
            original = target.read_bytes()
            target.write_bytes(original + b"tampered")
            with self.assertRaises(data_pack.PackError):
                data_pack.package_pack(pack_dir, base / "tampered.zip")
            target.write_bytes(original)

            (pack_dir / "extra.txt").write_text("unexpected", encoding="utf-8")
            with self.assertRaises(data_pack.PackError):
                data_pack.package_pack(pack_dir, base / "extra.zip")
            (pack_dir / "extra.txt").unlink()

            manifest_path = pack_dir / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"].append(
                {"path": "payload/engine/evil.exe", "size": 1, "sha256": "0" * 64}
            )
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(data_pack.PackError):
                data_pack.package_pack(pack_dir, base / "unsafe.zip")

    def test_package_requires_signature(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            pack_dir = stage_pack(base)
            (pack_dir / "manifest.json.sig").unlink()
            with self.assertRaises(data_pack.PackError):
                data_pack.package_pack(pack_dir, base / "unsigned.zip")

    def test_safe_payload_path_matches_rust_allowlist(self) -> None:
        self.assertTrue(data_pack.safe_payload_path("payload/data/cases.db"))
        self.assertTrue(
            data_pack.safe_payload_path("payload/backend/app/models/xgboost_memory_model.json")
        )
        self.assertTrue(data_pack.safe_payload_path("payload/data/results/nested/result.json"))
        self.assertFalse(data_pack.safe_payload_path("payload/data/results/../../escape.json"))
        self.assertFalse(data_pack.safe_payload_path("payload/engine/forensic-engine.exe"))
        self.assertFalse(data_pack.safe_payload_path("payload/backend/app/models/nested/model.json"))
        self.assertFalse(data_pack.safe_payload_path("payload/backend/app/models/script.py"))
        self.assertFalse(data_pack.safe_payload_path("payload/data/results/windows\\evil.json"))
        self.assertFalse(data_pack.safe_payload_path("manifest.json"))


class LatestJsonTests(unittest.TestCase):
    def test_builds_windows_manifest(self) -> None:
        signature = base64.b64encode(b"signature bytes").decode("ascii")
        payload = latest_json.build_latest_json(
            version="v1.0.0-beta.1",
            tag="v1.0.0-beta.1",
            repository="owner/repo",
            asset_name="AI-Assisted-Digital-Forensic-Investigation-and-Intelligent-Case-Management-System_1.0.0-beta.1_x64-setup.exe",
            signature=signature,
            notes="Release notes",
            pub_date="2026-12-18T00:00:00Z",
        )
        self.assertEqual(payload["version"], "1.0.0-beta.1")
        self.assertEqual(payload["platforms"]["windows-x86_64"]["signature"], signature)
        self.assertIn("/releases/download/v1.0.0-beta.1/", payload["platforms"]["windows-x86_64"]["url"])
        self.assertEqual(payload["pub_date"], "2026-12-18T00:00:00Z")

    def test_rejects_invalid_inputs(self) -> None:
        signature = base64.b64encode(b"signature bytes").decode("ascii")
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.build_latest_json("not-semver", "v1", "owner/repo", "a.exe", signature, "")
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.build_latest_json("1.0.0", "v1", "owner/repo", "bad name.exe", signature, "")
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.build_latest_json("1.0.0", "v1", "owner/repo", "a.exe", "not base64", "")

    def test_separate_beta_and_stable_channels(self) -> None:
        signature = base64.b64encode(b"signature bytes").decode("ascii")
        self.assertEqual(latest_json.channel_for_version("1.0.0-beta.1"), "beta")
        self.assertEqual(latest_json.channel_for_version("1.0.0"), "stable")
        beta = latest_json.build_latest_json(
            version="1.0.0-beta.1",
            tag="v1.0.0-beta.1",
            repository="owner/repo",
            asset_name="app_1.0.0-beta.1_x64-setup.exe",
            signature=signature,
            notes="Beta notes",
            pub_date="2026-12-18T00:00:00Z",
            channel="beta",
        )
        stable = latest_json.build_latest_json(
            version="1.0.0",
            tag="v1.0.0",
            repository="owner/repo",
            asset_name="app_1.0.0_x64-setup.exe",
            signature=signature,
            notes="Stable notes",
            pub_date="2026-12-19T00:00:00Z",
            channel="stable",
        )
        self.assertEqual(beta["version"], "1.0.0-beta.1")
        self.assertEqual(stable["version"], "1.0.0")
        self.assertIn("/releases/download/v1.0.0/", stable["platforms"]["windows-x86_64"]["url"])
        self.assertEqual(
            latest_json.channel_endpoint("owner/repo", "stable"),
            "https://github.com/owner/repo/releases/latest/download/latest.json",
        )
        self.assertEqual(
            latest_json.channel_endpoint("owner/repo", "beta"),
            "https://github.com/owner/repo/releases/download/beta/latest.json",
        )
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.build_latest_json(
                "1.0.0-beta.1", "v1.0.0-beta.1", "owner/repo", "a.exe", signature, "", channel="stable"
            )
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.build_latest_json(
                "1.0.0", "v1.0.0", "owner/repo", "a.exe", signature, "", channel="beta"
            )
        with self.assertRaises(latest_json.LatestJsonError):
            latest_json.channel_endpoint("owner/repo", "nightly")


class ChangelogTests(unittest.TestCase):
    def write_changelog(self, base: Path, entries: list[dict]) -> Path:
        path = base / "changelog.json"
        path.write_text(json.dumps(entries), encoding="utf-8")
        return path

    def test_committed_changelog_and_rendered_outputs(self) -> None:
        releases = build_changelog.load_changelog()
        top = build_changelog.select_release(releases, "1.2.0-beta.2")
        self.assertEqual(top["version"], "1.2.0-beta.2")
        self.assertEqual(top["label"], "1.2.0beta.2")
        self.assertEqual(len(top["changes"]), 11)
        self.assertTrue(
            any("Behavior Trace" in change for change in top["changes"]),
            "top release must document the Behavior Trace engine",
        )
        self.assertTrue(
            any("model #23" in change for change in top["changes"]),
            "top release must document the activated trace model",
        )
        self.assertTrue(
            any("offline IOC layer" in change for change in top["changes"]),
            "top release must document the offline IOC layer",
        )
        self.assertTrue(
            any("IOC Lab page" in change for change in top["changes"]),
            "top release must document the IOC Lab page",
        )
        self.assertTrue(
            any("Appearance settings" in change and "system tray" not in change for change in top["changes"]),
            "top release must document the multi-theme appearance settings",
        )
        self.assertTrue(
            any("system tray service" in change for change in top["changes"]),
            "top release must document the system tray service",
        )
        self.assertTrue(
            any("manual re-download" in change for change in top["changes"]),
            "top release must tell existing 1.2.0-beta.2 installs to re-download",
        )

        updater_notes = build_changelog.render_updater_notes(top)
        self.assertTrue(updater_notes.startswith("- "))
        self.assertEqual(len(updater_notes.strip().splitlines()), len(top["changes"]))
        for change in top["changes"]:
            self.assertIn(f"- {change}", updater_notes)

        github_body = build_changelog.render_github_body(top)
        self.assertIn("# Forensic Workstation 1.2.0-beta.2", github_body)
        self.assertIn("**Release date:** 2027-01-02", github_body)
        self.assertIn("## What's changed in 1.2.0beta.2", github_body)
        self.assertNotIn("AI-Assisted Digital Forensic Investigation", github_body)
        self.assertNotIn("sbom.cdx.json", github_body)

        # The installer include is committed so plain `tauri build` (outside the
        # release workflow) also ships the top changelog.
        committed = (
            ROOT / "GUIWorkStation" / "src-tauri" / "installer" / "changelog.generated.nsh"
        ).read_text(encoding="utf-8")
        self.assertEqual(committed, build_changelog.render_nsis_include(top))

    def test_top_entry_must_match_release_version(self) -> None:
        with self.assertRaises(build_changelog.ChangelogError):
            build_changelog.select_release(
                build_changelog.load_changelog(), "9.9.9-beta.1"
            )
        # A leading "v" is accepted because git tags carry it.
        top = build_changelog.select_release(
            build_changelog.load_changelog(), "v1.2.0-beta.2"
        )
        self.assertEqual(top["version"], "1.2.0-beta.2")

    def test_cli_writes_requested_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            notes = base / "notes.txt"
            body = base / "body.md"
            nsis = base / "changelog.nsh"
            code = build_changelog.main(
                [
                    "--version",
                    "1.2.0-beta.2",
                    "--updater-notes-out",
                    str(notes),
                    "--github-body-out",
                    str(body),
                    "--nsis-out",
                    str(nsis),
                ]
            )
            self.assertEqual(code, 0)
            self.assertIn("- Activated the first real Behavior Trace model", notes.read_text(encoding="utf-8"))
            self.assertIn("## What's changed in 1.2.0beta.2", body.read_text(encoding="utf-8"))
            self.assertIn("!macro FUI_CHANGELOG_FILL EDIT", nsis.read_text(encoding="utf-8"))

    def test_rejects_bad_changelog_entries(self) -> None:
        valid = {
            "version": "1.0.0",
            "label": "1.0",
            "date": "2026-01-02",
            "changes": ["One change"],
        }
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            cases = [
                ("not a list", {"version": "x"}),
                ("missing entries", []),
                ("bad version", [{**valid, "version": "1.0"}]),
                ("bad date", [{**valid, "date": "2026/01/02"}]),
                ("empty label", [{**valid, "label": "  "}]),
                ("empty changes", [{**valid, "changes": []}]),
                ("blank change", [{**valid, "changes": [" "]}]),
                ("non-string change", [{**valid, "changes": [42]}]),
                ("newline change", [{**valid, "changes": ["one\ntwo"]}]),
                ("duplicate version", [valid, valid]),
            ]
            for label, payload in cases:
                with self.subTest(label):
                    path = base / f"{label}.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    with self.assertRaises(build_changelog.ChangelogError):
                        build_changelog.load_changelog(path)

    def test_nsis_include_escapes_and_chunks(self) -> None:
        release = {
            "version": "1.0.0",
            "label": "1.0",
            "date": "2026-01-02",
            "changes": ['First $change with "quotes"', "Second change"],
        }
        rendered = build_changelog.render_nsis_include(release)
        self.assertIn('!define FUI_CHANGELOG_VERSION "1.0.0"', rendered)
        self.assertIn('"STR:- First $$change with $\\"quotes$\\""', rendered)
        # The first bullet replaces the edit text; later bullets append after a
        # blank line using EM_SETSEL/EM_REPLACESEL, never a single giant string.
        self.assertEqual(rendered.count("${WM_SETTEXT}"), 1)
        self.assertEqual(rendered.count("${EM_REPLACESEL}"), 1)
        self.assertIn('"STR:$\\r$\\n$\\r$\\n- Second change"', rendered)

        # Typographic punctuation is folded to ASCII; unknown non-ASCII fails.
        folded = build_changelog.render_nsis_include(
            {**release, "changes": ["One \u2014 two \u201cquoted\u201d"]}
        )
        self.assertIn('"STR:- One - two $\\"quoted$\\""', folded)
        self.assertTrue(folded.isascii())
        with self.assertRaises(build_changelog.ChangelogError):
            build_changelog.render_nsis_include({**release, "changes": ["caf\u00e9"]})

        long_release = {**release, "changes": ["x" * 950]}
        with self.assertRaises(build_changelog.ChangelogError):
            build_changelog.render_nsis_include(long_release)


class ConfigPatchTests(unittest.TestCase):
    def test_patches_pubkey_and_bundled_resources_once(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            config_path = base / "tauri.conf.json"
            config_path.write_text(
                json.dumps({"bundle": {"resources": ["resources/seed.db"]}, "plugins": {"updater": {"pubkey": "REPLACE_WITH_KEY"}}}),
                encoding="utf-8",
            )
            engine_dir = base / "resources" / "engine"
            (engine_dir / "_internal").mkdir(parents=True)
            (engine_dir / "forensic-engine.exe").write_bytes(b"fake exe")
            (engine_dir / "_internal" / "base_library.zip").write_bytes(b"runtime")
            models_dir = base / "resources" / "models"
            models_dir.mkdir(parents=True)
            (models_dir / "xgboost_eventlog_model.json").write_text("{}", encoding="utf-8")
            pubkey = base64.b64encode(
                b"untrusted comment: minisign public key: TEST\nRWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            ).decode("ascii")
            for _ in range(2):
                patch_config.patch_config(
                    config_path,
                    pubkey,
                    engine_resource="resources/engine",
                    require_engine_file=True,
                    models_resource="resources/models",
                    require_models_files=True,
                )
            patched = json.loads(config_path.read_text(encoding="utf-8"))
            self.assertEqual(patched["plugins"]["updater"]["pubkey"], pubkey)
            self.assertEqual(
                patched["bundle"]["resources"],
                ["resources/seed.db", "resources/engine", "resources/models"],
            )

    def test_rejects_placeholder_and_missing_resources(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            config_path = base / "tauri.conf.json"
            config_path.write_text('{"plugins": {"updater": {"pubkey": "REPLACE_WITH_KEY"}}}', encoding="utf-8")
            with self.assertRaises(patch_config.ConfigPatchError):
                patch_config.patch_config(config_path, "REPLACE_WITH_KEY")
            pubkey = base64.b64encode(b"untrusted comment: minisign public key: TEST\nAAAA\n").decode("ascii")
            with self.assertRaises(patch_config.ConfigPatchError):
                patch_config.patch_config(
                    config_path,
                    pubkey,
                    engine_resource="resources/engine",
                    require_engine_file=True,
                )
            partial = base / "resources" / "engine"
            (partial / "_internal").mkdir(parents=True)
            (partial / "forensic-engine.exe").write_bytes(b"fake exe")
            (partial / "_internal").rmdir()
            with self.assertRaises(patch_config.ConfigPatchError):
                patch_config.patch_config(
                    config_path,
                    pubkey,
                    engine_resource="resources/engine",
                    require_engine_file=True,
                )
            with self.assertRaises(patch_config.ConfigPatchError):
                patch_config.patch_config(
                    config_path,
                    pubkey,
                    models_resource="resources/models",
                    require_models_files=True,
                )
            empty_models = base / "resources" / "models"
            empty_models.mkdir(parents=True)
            with self.assertRaises(patch_config.ConfigPatchError):
                patch_config.patch_config(
                    config_path,
                    pubkey,
                    models_resource="resources/models",
                    require_models_files=True,
                )


class BundledModelResourcesTests(unittest.TestCase):
    def test_active_model_resources_match_registry_and_source(self) -> None:
        resources = ROOT / "GUIWorkStation" / "src-tauri" / "resources" / "models"
        source = ROOT / "backend" / "app" / "models"
        seed_db = ROOT / "GUIWorkStation" / "src-tauri" / "resources" / "seed.db"
        connection = sqlite3.connect(f"file:{seed_db}?mode=ro", uri=True)
        try:
            rows = connection.execute(
                "SELECT m.id, m.path, m.manifest_path, m.sha256 FROM model_registry r "
                "JOIN models m ON m.id = r.model_id WHERE m.retired_at IS NULL ORDER BY m.id"
            ).fetchall()
        finally:
            connection.close()
        self.assertTrue(rows)
        self.assertEqual((resources / "memory_feature_stats.json").read_bytes(),
                         (source / "memory_feature_stats.json").read_bytes())
        self.assertEqual((resources / "memory_feature_stats_full.json").read_bytes(),
                         (source / "memory_feature_stats_full.json").read_bytes())
        for model_id, raw_path, manifest_path, expected_sha in rows:
            name = Path(raw_path).name
            bundled = resources / name
            self.assertTrue(bundled.is_file(), f"active model #{model_id} missing bundled {name}")
            self.assertEqual(
                hashlib.sha256(bundled.read_bytes()).hexdigest().lower(),
                str(expected_sha).lower(),
                f"active model #{model_id} bundled hash does not match seed registry",
            )
            self.assertEqual(
                bundled.read_bytes(),
                (source / name).read_bytes(),
                f"bundled {name} drifts from backend/app/models",
            )
            if manifest_path:
                manifest_name = Path(manifest_path).name
                bundled_manifest = resources / manifest_name
                self.assertTrue(bundled_manifest.is_file(), f"missing bundled {manifest_name}")
                self.assertEqual(
                    bundled_manifest.read_bytes(),
                    (source / manifest_name).read_bytes(),
                    f"bundled {manifest_name} drifts from backend/app/models",
                )


class ChecksumTests(unittest.TestCase):
    def test_writes_sorted_sha256sums_excluding_output(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            (base / "b.bin").write_bytes(b"bravo")
            (base / "a.bin").write_bytes(b"alpha")
            output = base / "SHA256SUMS.txt"
            count = checksums.write_checksums(base, output)
            self.assertEqual(count, 2)
            lines = output.read_text(encoding="utf-8").splitlines()
            self.assertEqual([line.split("  ")[1] for line in lines], ["a.bin", "b.bin"])
            self.assertTrue(all(len(line.split("  ")[0]) == 64 for line in lines))


class SbomTests(unittest.TestCase):
    def make_repo(self, base: Path) -> None:
        gui = base / "GUIWorkStation"
        (gui / "engine").mkdir(parents=True)
        (gui / "src-tauri").mkdir()
        (gui / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "gui-workstation"},
                        "node_modules/foo": {"version": "1.2.3"},
                        "node_modules/@scope/bar": {"version": "2.0.0"},
                        "node_modules/foo/node_modules/baz": {"version": "3.0.0"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (gui / "engine" / "requirements.txt").write_text("numpy==2.5.5\n", encoding="utf-8")
        (gui / "engine" / "requirements-build.txt").write_text(
            "-r requirements.txt\npyinstaller==6.22.3\n", encoding="utf-8"
        )
        (gui / "src-tauri" / "Cargo.lock").write_text(
            """
version = 4

[[package]]
name = "forensic-workstation"
version = "1.0.0-beta.1"

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
""".strip()
            + "\n",
            encoding="utf-8",
        )

    def test_builds_deterministic_cyclonedx(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            self.make_repo(base)
            first = base / "one.cdx.json"
            second = base / "two.cdx.json"
            for output in (first, second):
                code = sbom.main(
                    [
                        "--repo-root",
                        str(base),
                        "--output",
                        str(output),
                        "--version",
                        "1.0.0-beta.1",
                        "--timestamp",
                        "2026-12-18T00:00:00Z",
                        "--require-cargo-lock",
                    ]
                )
                self.assertEqual(code, 0)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            payload = json.loads(first.read_text(encoding="utf-8"))
            self.assertEqual(payload["bomFormat"], "CycloneDX")
            self.assertEqual(payload["specVersion"], "1.5")
            purls = {item["purl"] for item in payload["components"]}
            self.assertIn("pkg:npm/foo@1.2.3", purls)
            self.assertIn("pkg:npm/%40scope/bar@2.0.0", purls)
            self.assertIn("pkg:pypi/numpy@2.5.5", purls)
            self.assertIn("pkg:pypi/pyinstaller@6.22.3", purls)
            self.assertIn("pkg:cargo/serde@1.0.0", purls)
            self.assertNotIn("pkg:cargo/forensic-workstation@1.0.0-beta.1", purls)


class SidecarHelperTests(unittest.TestCase):
    def test_find_built_binary_prefers_expected_name(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            expected = base / ("forensic-engine.exe" if sidecar.os.name == "nt" else "forensic-engine")
            expected.write_bytes(b"binary")
            self.assertEqual(sidecar.find_built_binary(base), expected)

    def test_find_built_binary_locates_one_folder_output(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            executable = "forensic-engine.exe" if sidecar.os.name == "nt" else "forensic-engine"
            expected = base / "forensic-engine" / executable
            expected.parent.mkdir(parents=True)
            expected.write_bytes(b"binary")
            self.assertEqual(sidecar.find_built_binary(base), expected)

    def test_copy_sidecar_output_replaces_folder_with_internal_tree(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            source = base / "dist" / "forensic-engine"
            (source / "_internal").mkdir(parents=True)
            (source / "forensic-engine.exe").write_bytes(b"binary")
            (source / "_internal" / "base_library.zip").write_bytes(b"runtime")
            output = base / "resources" / "engine"
            output.mkdir(parents=True)
            (output / "stale.txt").write_text("old", encoding="utf-8")
            target = sidecar.copy_sidecar_output(source / "forensic-engine.exe", output)
            self.assertEqual(target, output / "forensic-engine.exe")
            self.assertTrue((output / "forensic-engine.exe").is_file())
            self.assertTrue((output / "_internal" / "base_library.zip").is_file())
            self.assertFalse((output / "stale.txt").exists())

    def test_find_built_binary_reports_missing_output(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaises(FileNotFoundError):
                sidecar.find_built_binary(Path(raw))


if __name__ == "__main__":
    unittest.main()
