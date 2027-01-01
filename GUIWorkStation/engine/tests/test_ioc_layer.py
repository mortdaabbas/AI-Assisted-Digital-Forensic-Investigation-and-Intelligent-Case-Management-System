"""Deterministic tests for the local-only IOC layer (no network, temp stores)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from support import *  # noqa: F401,F403  (puts the engine directory on sys.path)
import support

import ioc_layer
from ioc_layer import (
    IocError,
    extract_sha256_from_text,
    import_feed,
    render_ioc_markdown,
    scan_evidence,
    store_summary,
)

ENGINE_MAIN = support.ENGINE_DIR / "__main__.py"


def h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class IocFeedImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-layer-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"

    def tearDown(self):
        self.tmp.cleanup()

    def write_zip_feed(self, name: str, text: str) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("full_sha256.txt", text)
        return path

    def test_zip_sha256_import_is_counted_timestamped_and_idempotent(self):
        good = [h(f"sample-{i}") for i in range(4)]
        feed = self.write_zip_feed(
            "sha256_full.txt.zip",
            "# MalwareBazaar full dump\n"
            "# Last updated: 2027-01-01 16:40:15 UTC #\n"
            "################################\n"
            + "\r\n".join(good)
            + "\r\n"
            + "not-a-hash\r\n"
            + good[0].upper()
            + "\r\n",
        )
        first = import_feed(self.store, feed)
        self.assertEqual(first["schema"], "ioc-import-v1")
        self.assertTrue(first["local_only"])
        self.assertFalse(first["already_imported"])
        self.assertEqual(first["format"], "malwarebazaar_sha256")
        self.assertEqual(first["feed_timestamp"], "2027-01-01 16:40:15 UTC")
        self.assertEqual(first["rows_seen"], 6)
        self.assertEqual(first["rows_added"], 4)
        self.assertEqual(first["rows_updated"], 0)
        self.assertEqual(first["rows_skipped"], 2)
        self.assertEqual(first["store_counts"]["sha256"], 4)
        self.assertTrue(any("non-SHA-256" in warning for warning in first["warnings"]))

        second = import_feed(self.store, feed)
        self.assertTrue(second["already_imported"])
        self.assertEqual(second["rows_added"], 4)
        self.assertEqual(second["store_counts"]["sha256"], 4)

        summary = store_summary(self.store)
        self.assertEqual(summary["schema_version"], "ioc-store-v1")
        self.assertEqual(len(summary["feeds"]), 1)

    def test_recent_csv_enriches_existing_hashes(self):
        full_hash = h("full-member")
        recent_hash = h("recent-only")
        full_feed = self.write_zip_feed("sha256_full.txt.zip", full_hash + "\n")
        import_feed(self.store, full_feed)

        recent = self.root / "recent.csv"
        recent.write_text(
            "# MalwareBazaar recent malware samples (CSV)\n"
            "# Last updated: 2027-01-01 17:19:56 UTC #\n"
            "################################\n"
            f'"2027-01-01 17:15:39", "{full_hash}", "{h("md5")[:32]}", "{h("sha1")[:40]}", '
            '"anonymous", "sample.bin", "exe", "application/vnd.microsoft.portable-executable", '
            '"AgentTesla", "n/a", "", "d42595b695fc008ef2c56aabd8efd68e", '
            '"1572864:bPJ0z4", "T1DE1833077CA245BCC09BA"\n'
            f'"2027-01-01 17:15:40", "{recent_hash}", "{h("md5b")[:32]}", "{h("sha1b")[:40]}", '
            '"anonymous", "other.apk", "apk", "application/zip", "n/a", "n/a", "12", '
            '"", "", ""\n'
            '"2027-01-01 17:15:41", "bad-hash", "", "", "", "", "", "", "", "", "", "", "", ""\n',
            encoding="utf-8",
        )
        result = import_feed(self.store, recent)
        self.assertEqual(result["format"], "malwarebazaar_recent")
        self.assertEqual(result["rows_added"], 1)
        self.assertEqual(result["rows_updated"], 1)
        self.assertEqual(result["feed_timestamp"], "2027-01-01 17:19:56 UTC")
        self.assertEqual(result["store_counts"]["sha256"], 2)

        conn = sqlite3.connect(self.store)
        conn.row_factory = sqlite3.Row
        try:
            enriched = conn.execute(
                "SELECT * FROM ioc_indicators WHERE value = ?", (full_hash,)
            ).fetchone()
            self.assertEqual(enriched["malware_family"], "AgentTesla")
            self.assertEqual(enriched["file_type"], "exe")
            self.assertEqual(enriched["mime_type"], "application/vnd.microsoft.portable-executable")
            self.assertEqual(enriched["first_seen"], "2027-01-01 17:15:39")
            self.assertEqual(enriched["confidence"], None)
            extra = json.loads(enriched["extra_json"])
            self.assertEqual(extra["file_name"], "sample.bin")
            self.assertIn("imphash", extra)

            apk = conn.execute(
                "SELECT * FROM ioc_indicators WHERE value = ?", (recent_hash,)
            ).fetchone()
            self.assertIsNone(apk["malware_family"])
            self.assertEqual(apk["file_type"], "apk")
            self.assertEqual(apk["mime_type"], "application/zip")
            self.assertIsNone(apk["confidence"])
        finally:
            conn.close()

    def test_generic_csv_and_json_adapters(self):
        csv_hash = h("csv-sample")
        csv_path = self.root / "watchlist.csv"
        csv_path.write_text(
            "sha256,malware_family,tags,confidence,first_seen,file_type\n"
            f"{csv_hash},Qakbot,\"loader, banking\",88,2026-12-01,exe\n",
            encoding="utf-8",
        )
        csv_result = import_feed(self.store, csv_path)
        self.assertEqual(csv_result["format"], "generic_csv")
        self.assertEqual(csv_result["rows_added"], 1)

        json_hashes = [h("json-1"), h("json-2")]
        json_path = self.root / "export.json"
        json_path.write_text(
            json.dumps({
                "indicators": [
                    {"sha256_hash": json_hashes[0], "malware_printable": "Emotet", "confidence_level": 75, "tags": "dropper,banking"},
                    {"sha256": json_hashes[1]},
                    {"sha256": "invalid"},
                ]
            }),
            encoding="utf-8",
        )
        json_result = import_feed(self.store, json_path)
        self.assertEqual(json_result["format"], "generic_json")
        self.assertEqual(json_result["rows_added"], 2)
        self.assertEqual(json_result["rows_skipped"], 1)

        conn = sqlite3.connect(self.store)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT * FROM ioc_indicators WHERE value = ?", (json_hashes[0],)
            ).fetchone()
            self.assertEqual(row["malware_family"], "Emotet")
            self.assertEqual(row["confidence"], 75)
            self.assertEqual(json.loads(row["tags_json"]), ["dropper", "banking"])
        finally:
            conn.close()

    def test_missing_or_invalid_feed_fails_closed(self):
        with self.assertRaises(IocError):
            import_feed(self.store, self.root / "missing.zip")
        empty = self.root / "empty.txt"
        empty.write_text("# only comments\n", encoding="utf-8")
        with self.assertRaises(IocError):
            import_feed(self.store, empty)


class IocExtractionAndMatchingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-scan-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"

    def tearDown(self):
        self.tmp.cleanup()

    def make_store(self, hashes):
        feed = self.root / "feed.txt"
        feed.write_text("# Last updated: 2027-01-01 00:00:00 UTC #\n" + "\n".join(hashes) + "\n", encoding="utf-8")
        import_feed(self.store, feed)
        return feed

    def test_text_extraction_is_case_insensitive_unique_and_bounded(self):
        value = h("text")
        text = f"prefix {value.upper()} mid {value} suffix"
        self.assertEqual(extract_sha256_from_text(text), [value])
        self.assertEqual(extract_sha256_from_text("g" * 64), [])
        self.assertEqual(extract_sha256_from_text(value + "a"), [])

    def test_scan_matches_content_and_file_hash_and_reports_enrichment(self):
        content_hash = h("content-indicator")
        self.make_store([content_hash])
        self.make_store_active_family(content_hash)

        evidence_dir = self.root / "evidence"
        evidence_dir.mkdir()
        evidence = evidence_dir / "commands.txt"
        evidence.write_text(
            f"line one\npowershell -enc {content_hash.upper()}\nline three {h('unknown')}\n",
            encoding="utf-8",
        )
        report = scan_evidence(
            self.store, [evidence_dir], case_name="Case07", hash_artifacts=False
        )
        self.assertEqual(report["schema"], "ioc-match-v1")
        self.assertTrue(report["local_only"])
        self.assertEqual(report["network_calls"], 0)
        self.assertEqual(report["summary"]["files_scanned"], 1)
        self.assertEqual(report["summary"]["matched_hashes"], 1)
        self.assertEqual(report["summary"]["matched_observations"], 1)
        self.assertEqual(report["summary"]["unmatched_hashes"], 1)

        finding = report["findings"][0]
        self.assertEqual(finding["indicator"]["value"], content_hash)
        self.assertEqual(finding["indicator"]["malware_family"], "AgentTesla")
        self.assertEqual(finding["indicator"]["file_type"], "exe")
        obs = finding["observations"][0]
        self.assertEqual(obs["evidence_kind"], "content_sha256")
        self.assertEqual(obs["line_number"], 2)
        self.assertIn(content_hash.upper(), obs["context"])

        # Re-scanning the same evidence is idempotent in the store.
        scan_evidence(self.store, [evidence_dir], case_name="Case07", hash_artifacts=False)
        summary = store_summary(self.store)
        self.assertEqual(summary["counts"]["matches"], report["summary"]["matched_observations"])

        conn = sqlite3.connect(self.store)
        conn.row_factory = sqlite3.Row
        try:
            observation = conn.execute(
                "SELECT o.* FROM ioc_observations o JOIN ioc_matches m ON m.observation_id = o.id"
            ).fetchone()
            self.assertEqual(observation["case_name"], "Case07")
            self.assertEqual(observation["evidence_kind"], "content_sha256")
            match = conn.execute("SELECT * FROM ioc_matches").fetchone()
            self.assertEqual(match["match_value"], content_hash)
            self.assertEqual(match["malware_family"], "AgentTesla")
        finally:
            conn.close()

        markdown = render_ioc_markdown(report)
        self.assertIn("# IOC Match Report", markdown)
        self.assertIn(content_hash, markdown)
        self.assertIn("AgentTesla", markdown)

    def make_store_active_family(self, content_hash):
        recent = self.root / "recent.csv"
        recent.write_text(
            "# Last updated: 2027-01-01 17:19:56 UTC #\n"
            f'"2027-01-01 17:15:39", "{content_hash}", "", "", "reporter", "sample.bin", '
            '"exe", "application/octet-stream", "AgentTesla", "n/a", "50", "", "", ""\n',
            encoding="utf-8",
        )
        import_feed(self.store, recent)

    def test_scan_matches_exact_file_hash(self):
        evidence = self.root / "payload.bin"
        evidence.write_bytes(b"binary-payload-bytes")
        file_sha = hashlib.sha256(evidence.read_bytes()).hexdigest()
        self.make_store([file_sha])
        report = scan_evidence(self.store, [evidence])
        self.assertEqual(report["summary"]["matched_hashes"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["indicator"]["value"], file_sha)
        kinds = {obs["evidence_kind"] for obs in finding["observations"]}
        self.assertIn("file_sha256", kinds)

    def test_scan_detects_hash_across_chunk_boundary_once(self):
        value = h("boundary")
        self.make_store([value])
        boundary = 1024 * 1024
        evidence = self.root / "boundary.bin"
        evidence.write_bytes(b"Z" * (boundary - 30) + value.encode("ascii") + b"\n")
        report = scan_evidence(self.store, [evidence])
        self.assertEqual(report["findings"][0]["indicator"]["value"], value)
        observations = [
            obs
            for finding in report["findings"]
            for obs in finding["observations"]
            if obs["evidence_kind"] == "content_sha256"
        ]
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["byte_offset"], boundary - 30)
        self.assertEqual(observations[0]["line_number"], 1)

    def test_scan_requires_existing_store_and_existing_inputs(self):
        evidence = self.root / "e.txt"
        evidence.write_text(h("x"), encoding="utf-8")
        with self.assertRaises(IocError):
            scan_evidence(self.store, [evidence])
        self.make_store([h("x")])
        with self.assertRaises(IocError):
            scan_evidence(self.store, [self.root / "missing"])

    def test_sidecar_ioc_import_and_scan_round_trip(self):
        value = h("sidecar")
        feed = self.root / "feed.txt"
        feed.write_text(value + "\n", encoding="utf-8")
        evidence = self.root / "evidence.txt"
        evidence.write_text(f"observed {value}\n", encoding="utf-8")
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        def run_job(request):
            completed = subprocess.run(
                [sys.executable, str(ENGINE_MAIN)],
                input=json.dumps(request),
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=120, env=env, check=False,
            )
            events = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
            return completed, events

        imported, events = run_job({
            "job_id": "job-ioc-import",
            "kind": "ioc_import",
            "payload": {"source_path": str(feed), "store_path": str(self.store)},
            "workspace": str(self.root),
            "project_root": str(self.root),
        })
        self.assertEqual(imported.returncode, 0, imported.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["rows_added"], 1)
        self.assertTrue(events[-1]["ok"])

        scanned, events = run_job({
            "job_id": "job-ioc-scan",
            "kind": "ioc_scan",
            "payload": {
                "path": str(evidence), "case_name": "Case01",
                "store_path": str(self.store), "hash_artifacts": False,
            },
            "workspace": str(self.root),
            "project_root": str(self.root),
        })
        self.assertEqual(scanned.returncode, 0, scanned.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["summary"]["matched_hashes"], 1)
        self.assertIn("report_markdown", result)
        self.assertTrue(result["local_only"])
        self.assertTrue(events[-1]["ok"])


class IocStoreContractTests(unittest.TestCase):
    def test_store_has_canonical_tables_and_no_model_columns(self):
        with tempfile.TemporaryDirectory(prefix="ioc-contract-") as tmp:
            store = Path(tmp) / "ioc.db"
            ioc_layer.init_store(store)
            conn = sqlite3.connect(store)
            try:
                tables = {
                    row[0] for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
                self.assertTrue(
                    {"ioc_feeds", "ioc_indicators", "ioc_observations", "ioc_matches"} <= tables
                )
                columns = {
                    row[1] for row in conn.execute("PRAGMA table_info(ioc_indicators)")
                }
                self.assertNotIn("model", columns)
                self.assertNotIn("label", columns)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
