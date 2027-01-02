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
    DEFAULT_QUERY_LIMIT,
    IocError,
    MAX_QUERY_LIMIT,
    extract_sha256_from_text,
    import_feed,
    init_store,
    query_store,
    render_ioc_markdown,
    scan_evidence,
    store_summary,
)

ENGINE_MAIN = support.ENGINE_DIR / "__main__.py"


def h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def filter_digest(filters: dict) -> str:
    canonical = json.dumps(filters, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


V1_SCHEMA = """
CREATE TABLE ioc_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE ioc_feeds (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    source         TEXT NOT NULL,
    feed_format    TEXT NOT NULL,
    source_path    TEXT,
    source_sha256  TEXT,
    source_bytes   INTEGER,
    feed_timestamp TEXT,
    imported_at    TEXT NOT NULL,
    rows_seen      INTEGER NOT NULL DEFAULT 0,
    rows_added     INTEGER NOT NULL DEFAULT 0,
    rows_updated   INTEGER NOT NULL DEFAULT 0,
    rows_skipped   INTEGER NOT NULL DEFAULT 0,
    warnings_json  TEXT,
    metadata_json  TEXT,
    UNIQUE(source, feed_format, source_sha256)
);
CREATE TABLE ioc_indicators (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type  TEXT NOT NULL,
    value           TEXT NOT NULL,
    first_seen      TEXT,
    last_seen       TEXT,
    malware_family  TEXT,
    file_type       TEXT,
    mime_type       TEXT,
    tags_json       TEXT,
    reporter        TEXT,
    confidence      INTEGER,
    reference       TEXT,
    source_feed     TEXT NOT NULL,
    source_import_id INTEGER REFERENCES ioc_feeds(id) ON DELETE SET NULL,
    extra_json      TEXT,
    imported_at     TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE(indicator_type, value)
);
CREATE INDEX idx_ioc_indicators_type_family ON ioc_indicators(indicator_type, malware_family);
CREATE INDEX idx_ioc_indicators_family ON ioc_indicators(malware_family);
CREATE TABLE ioc_observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_name       TEXT NOT NULL DEFAULT '',
    evidence_path   TEXT NOT NULL,
    evidence_sha256 TEXT,
    evidence_kind   TEXT NOT NULL,
    artifact_name   TEXT NOT NULL DEFAULT '',
    value           TEXT NOT NULL,
    line_number     INTEGER NOT NULL DEFAULT -1,
    byte_offset     INTEGER NOT NULL DEFAULT 0,
    context         TEXT,
    observed_at     TEXT NOT NULL,
    metadata_json   TEXT,
    UNIQUE(case_name, evidence_path, evidence_kind, value, line_number, byte_offset)
);
CREATE INDEX idx_ioc_observations_value ON ioc_observations(value);
CREATE INDEX idx_ioc_observations_case ON ioc_observations(case_name);
CREATE INDEX idx_ioc_observations_evidence ON ioc_observations(evidence_path);
CREATE TABLE ioc_matches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    observation_id INTEGER NOT NULL REFERENCES ioc_observations(id) ON DELETE CASCADE,
    indicator_id   INTEGER NOT NULL REFERENCES ioc_indicators(id) ON DELETE CASCADE,
    match_type     TEXT NOT NULL DEFAULT 'sha256',
    match_value    TEXT NOT NULL,
    malware_family TEXT,
    file_type      TEXT,
    tags_json      TEXT,
    confidence     INTEGER,
    created_at     TEXT NOT NULL,
    UNIQUE(observation_id, indicator_id)
);
CREATE INDEX idx_ioc_matches_indicator ON ioc_matches(indicator_id);
CREATE INDEX idx_ioc_matches_value ON ioc_matches(match_value);
"""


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
        self.assertEqual(summary["schema_version"], "ioc-store-v2")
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


class IocImportFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-import-filter-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"
        self.hashes = [h(f"filter-{i}") for i in range(1, 7)]
        self.feed = self.root / "watchlist.csv"
        rows = [
            "sha256,malware_family,tags,confidence,first_seen,last_seen,file_type,reporter,reference",
            f'{self.hashes[0]},AgentTesla,"loader, banking",80,2027-01-01,2027-01-05,exe,alice,ref-1',
            f'{self.hashes[1]},Qakbot,"banking",90,2027-01-02,,dll,bob,ref-2',
            f'{self.hashes[2]},AgentTesla,"dropper",40,2026-12-01,2027-01-03,exe,carol,ref-3',
            f'{self.hashes[3]},Emotet,"banking, dropper",100,soon,2027-01-01,exe,dave,ref-4',
            f'{self.hashes[4]},AgentTesla,"loader",,2027-01-04,2027-01-06,exe,erin,ref-5',
            f'{self.hashes[5]},AgentTesla,"loader",70,not-a-date,not-a-date,exe,frank,ref-6',
            'bad-hash,AgentTesla,"loader",70,2027-01-01,2027-01-01,exe,ghost,ref-7',
        ]
        self.feed.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_import_filters_counts_canonical_digest_and_idempotency(self):
        filters = {
            "families": ["AgentTesla", "agenttesla"],
            "seen_since": "2027-01-01",
            "seen_until": "2027-01-31",
            "limit": 2,
        }
        first = import_feed(self.store, self.feed, filters=filters)
        expected = {
            "families": ["agenttesla"],
            "limit": 2,
            "seen_since": "2027-01-01T00:00:00",
            "seen_until": "2027-01-31T23:59:59",
        }
        self.assertFalse(first["already_imported"])
        self.assertEqual(first["filters"], expected)
        self.assertEqual(first["filter_sha256"], filter_digest(expected))
        self.assertEqual(len(first["filter_sha256"]), 64)
        self.assertEqual(first["rows_seen"], 7)
        self.assertEqual(first["rows_added"], 2)
        self.assertEqual(first["rows_filtered"], 4)
        self.assertEqual(first["rows_skipped"], 5)
        self.assertLessEqual(first["rows_filtered"], first["rows_skipped"])
        self.assertEqual(first["store_counts"]["sha256"], 2)

        conn = sqlite3.connect(self.store)
        try:
            row = conn.execute("SELECT * FROM ioc_feeds WHERE id = ?", (first["feed_id"],)).fetchone()
            filter_json = conn.execute(
                "SELECT filter_json FROM ioc_feeds WHERE id = ?", (first["feed_id"],)
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(filter_json, json.dumps(expected, separators=(",", ":"), sort_keys=True))
        self.assertEqual(row[12], 4)  # rows_filtered
        self.assertEqual(row[13], filter_json)  # filter_json
        self.assertEqual(row[14], first["filter_sha256"])  # filter_sha256

        repeated = import_feed(self.store, self.feed, filters=filters)
        self.assertTrue(repeated["already_imported"])
        self.assertEqual(repeated["feed_id"], first["feed_id"])
        self.assertEqual(repeated["rows_filtered"], 4)
        self.assertEqual(repeated["filters"], expected)

        # The same feed with different filters is a separate import (filter-aware idempotency).
        other = import_feed(self.store, self.feed, filters={"families": ["qakbot"]})
        self.assertFalse(other["already_imported"])
        self.assertNotEqual(other["feed_id"], first["feed_id"])
        self.assertNotEqual(other["filter_sha256"], first["filter_sha256"])
        self.assertEqual(other["filters"], {"families": ["qakbot"]})
        self.assertEqual(other["rows_added"], 1)
        self.assertEqual(other["rows_filtered"], 5)
        self.assertEqual(other["store_counts"]["sha256"], 3)

        # Unfiltered import uses canonical "{}" filters and digest.
        unfiltered = import_feed(self.store, self.feed)
        self.assertEqual(unfiltered["filters"], {})
        self.assertEqual(unfiltered["filter_sha256"], hashlib.sha256(b"{}").hexdigest())
        self.assertEqual(unfiltered["rows_filtered"], 0)
        self.assertEqual(unfiltered["rows_added"], 3)
        self.assertEqual(unfiltered["rows_updated"], 3)
        self.assertEqual(unfiltered["rows_skipped"], 1)
        self.assertEqual(unfiltered["store_counts"]["sha256"], 6)

        summary = store_summary(self.store)
        self.assertEqual(summary["schema_version"], "ioc-store-v2")
        self.assertEqual(len(summary["feeds"]), 3)
        feed_by_id = {feed["id"]: feed for feed in summary["feeds"]}
        self.assertEqual(feed_by_id[first["feed_id"]]["rows_filtered"], 4)
        self.assertEqual(feed_by_id[first["feed_id"]]["filters"], expected)
        self.assertEqual(feed_by_id[first["feed_id"]]["filter_sha256"], filter_digest(expected))
        self.assertEqual(feed_by_id[unfiltered["feed_id"]]["filters"], {})
        self.assertEqual(feed_by_id[unfiltered["feed_id"]]["rows_filtered"], 0)
        self.assertEqual(
            summary["facets"],
            {
                "families": ["AgentTesla", "Emotet", "Qakbot"],
                "tags": ["banking", "dropper", "loader"],
                "file_types": ["dll", "exe"],
                "source_feeds": ["local:watchlist"],
            },
        )

    def test_import_tag_file_type_and_timestamp_filters(self):
        tagged = import_feed(
            self.store, self.feed,
            filters={"tags": ["BANKING"], "file_types": ["EXE"], "min_confidence": 0},
        )
        self.assertEqual(tagged["filters"], {"tags": ["banking"], "file_types": ["exe"], "min_confidence": 0})
        self.assertEqual(tagged["rows_added"], 2)  # rows 1 and 4 (row 5 has no confidence)
        self.assertEqual(tagged["rows_filtered"], 4)
        self.assertEqual(tagged["rows_skipped"], 5)

        window = import_feed(
            self.store, self.feed,
            filters={"seen_since": "2027-01-02", "seen_until": "2027-01-05"},
        )
        # last_seen falls back to first_seen; date-only seen_until is inclusive to 23:59:59;
        # unparseable timestamps fail the filter.
        self.assertEqual(window["filters"], {
            "seen_since": "2027-01-02T00:00:00",
            "seen_until": "2027-01-05T23:59:59",
        })
        self.assertEqual(window["rows_seen"], 7)
        self.assertEqual(window["rows_added"], 2)  # rows 2 and 3; row 1 was kept by the tagged import
        self.assertEqual(window["rows_updated"], 1)
        self.assertEqual(window["rows_filtered"], 3)
        self.assertEqual(window["rows_skipped"], 4)  # 3 filtered + 1 invalid
        self.assertEqual(window["store_counts"]["sha256"], 4)

        wide = import_feed(
            self.store, self.feed,
            filters={"seen_since": "2027-01-05T00:00:00Z", "seen_until": "2027-01-05T23:59:59Z"},
        )
        self.assertEqual(wide["filters"], {
            "seen_since": "2027-01-05T00:00:00",
            "seen_until": "2027-01-05T23:59:59",
        })
        self.assertEqual(wide["rows_added"], 0)  # row 1 only, already present
        self.assertEqual(wide["rows_updated"], 1)
        self.assertEqual(wide["rows_filtered"], 5)
        self.assertEqual(wide["rows_skipped"], 6)

    def test_import_filter_validation_fails_closed(self):
        invalid_filters = [
            {"bogus": 1},
            {"min_confidence": 101},
            {"min_confidence": -1},
            {"min_confidence": "high"},
            {"limit": 0},
            {"limit": "many"},
            {"families": {"agenttesla": True}},
            {"seen_since": "yesterday"},
            {"seen_until": "2027-13-40"},
            {"seen_since": "2027-02-01", "seen_until": "2027-01-01"},
            {"filters": "not-a-mapping"},
        ]
        for filters in invalid_filters:
            with self.subTest(filters=filters):
                with self.assertRaises(IocError):
                    import_feed(self.store, self.feed, filters=filters)
        with self.assertRaises(IocError):
            import_feed(self.store, self.feed, filters="[1, 2]")
        self.assertFalse(self.store.exists())

    def test_hash_only_feed_rejects_metadata_filters_and_streams_limit(self):
        values = [h(f"hash-only-{i}") for i in range(5)]
        feed = self.root / "full.txt"
        feed.write_text(
            "# MalwareBazaar full dump\n" + "\n".join(values) + "\nnot-a-hash\n",
            encoding="utf-8",
        )
        for filters in (
            {"families": ["AgentTesla"]},
            {"tags": ["loader"]},
            {"file_types": ["exe"]},
            {"min_confidence": 50},
            {"seen_since": "2027-01-01"},
            {"seen_until": "2027-01-31"},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(IocError) as raised:
                    import_feed(self.store, feed, filters=filters)
                self.assertIn("only the limit filter is supported", str(raised.exception))
        self.assertFalse(self.store.exists())

        limited = import_feed(self.store, feed, filters={"limit": 2})
        self.assertEqual(limited["filters"], {"limit": 2})
        self.assertEqual(limited["rows_seen"], 6)
        self.assertEqual(limited["rows_added"], 2)
        self.assertEqual(limited["rows_filtered"], 3)
        self.assertEqual(limited["rows_skipped"], 4)  # 3 filtered + 1 invalid, never above skipped
        self.assertLessEqual(limited["rows_filtered"], limited["rows_skipped"])
        self.assertEqual(limited["store_counts"]["sha256"], 2)
        self.assertTrue(any("non-SHA-256" in warning for warning in limited["warnings"]))

        repeat = import_feed(self.store, feed, filters={"limit": 2})
        self.assertTrue(repeat["already_imported"])
        self.assertEqual(repeat["rows_filtered"], 3)

        wider = import_feed(self.store, feed, filters={"limit": 3})
        self.assertFalse(wider["already_imported"])
        self.assertEqual(wider["rows_added"], 1)
        self.assertEqual(wider["rows_filtered"], 2)
        self.assertEqual(wider["store_counts"]["sha256"], 3)


class IocStoreMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-migrate-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "legacy_ioc.db"

    def tearDown(self):
        self.tmp.cleanup()

    def build_v1_store(self):
        conn = sqlite3.connect(self.store)
        conn.executescript(V1_SCHEMA)
        conn.execute("INSERT INTO ioc_meta(key, value) VALUES ('schema_version', 'ioc-store-v1')")
        conn.execute(
            "INSERT INTO ioc_feeds(id, source, feed_format, source_path, source_sha256, source_bytes, "
            "feed_timestamp, imported_at, rows_seen, rows_added, rows_updated, rows_skipped, warnings_json, metadata_json) "
            "VALUES (7, 'legacy', 'generic_csv', 'legacy.csv', ?, 10, NULL, '2026-12-01T00:00:00Z', "
            "3, 2, 1, 0, '[]', '{\"source_name\":\"legacy\"}')",
            (h("legacy-feed"),),
        )
        indicator = h("legacy-indicator")
        conn.execute(
            "INSERT INTO ioc_indicators(id, indicator_type, value, first_seen, last_seen, malware_family, "
            "file_type, mime_type, tags_json, reporter, confidence, reference, source_feed, source_import_id, "
            "extra_json, imported_at, updated_at) VALUES (11, 'sha256', ?, '2027-01-01', '2027-01-02', "
            "'AgentTesla', 'exe', NULL, '[\"loader\"]', 'alice', 80, 'ref', 'legacy', 7, NULL, "
            "'2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            (indicator,),
        )
        conn.execute(
            "INSERT INTO ioc_observations(id, case_name, evidence_path, evidence_sha256, evidence_kind, "
            "artifact_name, value, line_number, byte_offset, context, observed_at, metadata_json) "
            "VALUES (21, 'CaseOld', 'C:/evidence/old.bin', NULL, 'file_sha256', 'old.bin', ?, -1, 0, "
            "'artifact sha256', '2026-12-02T00:00:00Z', NULL)",
            (indicator,),
        )
        conn.execute(
            "INSERT INTO ioc_matches(id, observation_id, indicator_id, match_type, match_value, "
            "malware_family, file_type, tags_json, confidence, created_at) VALUES (31, 21, 11, 'sha256', ?, "
            "'AgentTesla', 'exe', '[\"loader\"]', 80, '2026-12-02T00:00:00Z')",
            (indicator,),
        )
        conn.commit()
        conn.close()
        return indicator

    def test_v1_store_migrates_to_v2_preserving_rows(self):
        indicator = self.build_v1_store()
        summary = store_summary(self.store)
        self.assertEqual(summary["schema_version"], "ioc-store-v2")
        self.assertEqual(summary["counts"], {
            "indicators": 1, "sha256": 1, "families": 1, "observations": 1, "matches": 1,
        })
        self.assertEqual(len(summary["feeds"]), 1)
        feed = summary["feeds"][0]
        self.assertEqual(feed["id"], 7)
        self.assertEqual(feed["source"], "legacy")
        self.assertEqual(feed["rows_seen"], 3)
        self.assertEqual(feed["rows_added"], 2)
        self.assertEqual(feed["rows_skipped"], 0)
        self.assertEqual(feed["rows_filtered"], 0)
        self.assertEqual(feed["filters"], {})
        self.assertEqual(feed["filter_sha256"], filter_digest({}))
        self.assertEqual(feed["warnings"], [])
        self.assertEqual(feed["metadata"], {"source_name": "legacy"})

        conn = sqlite3.connect(self.store)
        conn.row_factory = sqlite3.Row
        try:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(ioc_feeds)")}
            self.assertTrue({"rows_filtered", "filter_json", "filter_sha256"} <= columns)
            self.assertEqual(
                dict(conn.execute("SELECT key, value FROM ioc_meta").fetchall()),
                {"schema_version": "ioc-store-v2"},
            )
            indexes = {
                row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
            }
            self.assertTrue({
                "idx_ioc_indicators_file_type", "idx_ioc_indicators_confidence",
                "idx_ioc_indicators_source_feed", "idx_ioc_indicators_last_seen",
                "idx_ioc_feeds_source_sha256", "idx_ioc_matches_family",
                "idx_ioc_matches_created_at", "idx_ioc_matches_confidence",
                "idx_ioc_observations_evidence_kind", "idx_ioc_observations_observed_at",
            } <= indexes)
            feed_row = conn.execute("SELECT * FROM ioc_feeds WHERE id = 7").fetchone()
            self.assertEqual(feed_row["filter_json"], "{}")
            self.assertEqual(feed_row["filter_sha256"], filter_digest({}))
            self.assertEqual(feed_row["rows_filtered"], 0)
            self.assertEqual(
                conn.execute("SELECT value FROM ioc_indicators WHERE id = 11").fetchone()[0], indicator
            )
            match = conn.execute("SELECT * FROM ioc_matches WHERE id = 31").fetchone()
            self.assertEqual(match["indicator_id"], 11)
            self.assertEqual(match["observation_id"], 21)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            conn.close()

        # A migrated v2 store is left untouched by subsequent reads.
        before = self.store.read_bytes()
        again = store_summary(self.store)
        self.assertEqual(again["schema_version"], "ioc-store-v2")
        self.assertEqual(self.store.read_bytes(), before)

        # New queries work against migrated data.
        matches = query_store(self.store, target="matches")
        self.assertEqual(matches["total"], 1)
        self.assertEqual(matches["items"][0]["case_name"], "CaseOld")

    def test_missing_or_foreign_store_fails_read_only(self):
        missing = self.root / "nested" / "absent.db"
        with self.assertRaises(IocError):
            ioc_layer.connect_store(missing, create=False)
        self.assertFalse(missing.exists())
        self.assertFalse(missing.parent.exists())

        foreign = self.root / "cases.db"
        conn = sqlite3.connect(foreign)
        conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        with self.assertRaises(IocError):
            store_summary(foreign)
        with self.assertRaises(IocError):
            query_store(foreign, target="indicators")


class IocScanFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-scan-filter-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.content_hash = h("content-loader")
        (self.evidence / "notes.txt").write_text(
            f"line one\nrun {self.content_hash}\n", encoding="utf-8"
        )
        (self.evidence / "payload_b.bin").write_bytes(b"payload-b-bytes")
        self.file_hash_b = hashlib.sha256(b"payload-b-bytes").hexdigest()
        nested = self.evidence / "nested"
        nested.mkdir()
        (nested / "payload_c.bin").write_bytes(b"payload-c-bytes")
        self.file_hash_c = hashlib.sha256(b"payload-c-bytes").hexdigest()
        notes_hash = hashlib.sha256((self.evidence / "notes.txt").read_bytes()).hexdigest()
        self.unmatched_note_hash = notes_hash

        feed = self.root / "watchlist.csv"
        feed.write_text(
            "sha256,malware_family,tags,confidence,file_type\n"
            f'{self.content_hash},AgentTesla,"loader",80,txt\n'
            f'{self.file_hash_b},Qakbot,"banking",40,dll\n'
            f'{self.file_hash_c},AgentTesla,"dropper",90,exe\n',
            encoding="utf-8",
        )
        self.imported = import_feed(self.store, feed)
        self.source_feed = self.imported["source"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_include_exclude_globs_filter_files_before_scanning(self):
        report = scan_evidence(self.store, [self.evidence], include_patterns=["*.bin"])
        self.assertEqual(report["summary"]["files_scanned"], 2)
        self.assertEqual(report["summary"]["files_filtered"], 1)
        self.assertEqual(report["summary"]["matched_hashes"], 2)
        self.assertEqual(report["summary"]["unmatched_hashes"], 0)
        self.assertEqual(
            [finding["indicator"]["value"] for finding in report["findings"]],
            sorted([self.file_hash_b, self.file_hash_c]),
        )
        self.assertEqual(report["filters"]["include_patterns"], ["*.bin"])
        self.assertEqual(report["filters"]["exclude_patterns"], [])

        # Exclude wins over include; patterns match file name and relative path (case-insensitive).
        excluded = scan_evidence(
            self.store, [self.evidence],
            include_patterns=["*.BIN", "nested/*"], exclude_patterns=["NESTED/*"],
        )
        self.assertEqual(excluded["summary"]["files_scanned"], 1)
        self.assertEqual(excluded["summary"]["files_filtered"], 2)
        self.assertEqual(excluded["summary"]["matched_hashes"], 1)
        self.assertEqual(excluded["findings"][0]["indicator"]["value"], self.file_hash_b)

        relative_only = scan_evidence(
            self.store, [self.evidence], include_patterns=["NESTED/PAYLOAD_*.BIN"]
        )
        self.assertEqual(relative_only["summary"]["files_scanned"], 1)
        self.assertEqual(relative_only["summary"]["files_filtered"], 2)
        self.assertEqual(relative_only["findings"][0]["indicator"]["value"], self.file_hash_c)

        excluded_txt = scan_evidence(self.store, [self.evidence], exclude_patterns=["*.txt"])
        self.assertEqual(excluded_txt["summary"]["files_scanned"], 2)
        self.assertEqual(excluded_txt["summary"]["files_filtered"], 1)

        markdown = render_ioc_markdown(report)
        self.assertIn("- Files filtered by glob: 1", markdown)
        self.assertIn("- Include patterns: *.bin", markdown)
        self.assertIn("- Exclude patterns: (none)", markdown)

    def test_scan_content_toggle_and_size_warning(self):
        notes = self.evidence / "notes.txt"
        with_content = scan_evidence(self.store, [notes], hash_artifacts=False)
        self.assertEqual(with_content["summary"]["files_scanned"], 1)
        self.assertEqual(with_content["summary"]["hashes_observed"], 1)
        self.assertEqual(with_content["summary"]["matched_hashes"], 1)
        self.assertEqual(with_content["summary"]["files_filtered"], 0)
        self.assertTrue(with_content["filters"]["scan_content"])
        self.assertFalse(with_content["filters"]["hash_artifacts"])
        self.assertEqual(with_content["findings"][0]["observations"][0]["evidence_kind"], "content_sha256")

        without_content = scan_evidence(
            self.store, [notes], hash_artifacts=False, scan_content=False
        )
        self.assertEqual(without_content["summary"]["files_scanned"], 1)
        self.assertEqual(without_content["summary"]["files_hashed"], 0)
        self.assertEqual(without_content["summary"]["hashes_observed"], 0)
        self.assertEqual(without_content["summary"]["matched_hashes"], 0)
        self.assertEqual(without_content["findings"], [])
        self.assertEqual(without_content["unmatched_hashes"], [])
        self.assertFalse(without_content["filters"]["scan_content"])
        markdown = render_ioc_markdown(without_content)
        self.assertIn("- Content scan: off", markdown)
        self.assertIn("- Filtered hashes (suppressed): 0", markdown)

        # Scan content off skips content extraction and its size warning.
        off_large = scan_evidence(
            self.store, [notes], hash_artifacts=False, scan_content=False, max_text_scan_bytes=4
        )
        self.assertFalse(any("skipped content scan" in warning for warning in off_large["warnings"]))
        self.assertEqual(off_large["summary"]["hashes_observed"], 0)

        on_large = scan_evidence(
            self.store, [notes], hash_artifacts=False, scan_content=True, max_text_scan_bytes=4
        )
        self.assertTrue(any("skipped content scan" in warning for warning in on_large["warnings"]))
        self.assertEqual(on_large["summary"]["hashes_observed"], 0)

    def test_match_filters_suppress_matches_but_record_observations(self):
        filters = {"families": ["AgentTesla"], "min_confidence": 50}
        report = scan_evidence(
            self.store, [self.evidence], case_name="CaseFiltered", filters=filters
        )
        summary = report["summary"]
        self.assertEqual(summary["files_scanned"], 3)
        self.assertEqual(summary["hashes_observed"], 4)
        self.assertEqual(summary["matched_hashes"], 2)
        self.assertEqual(summary["matched_observations"], 2)
        self.assertEqual(summary["filtered_hashes"], 1)  # Qakbot file hash suppressed
        self.assertEqual(summary["filtered_observations"], 1)
        self.assertEqual(summary["unmatched_hashes"], 1)  # notes.txt file hash
        self.assertEqual(
            [finding["indicator"]["value"] for finding in report["findings"]],
            sorted([self.content_hash, self.file_hash_c]),
        )
        self.assertEqual(report["unmatched_hashes"], [self.unmatched_note_hash])
        self.assertNotIn(self.file_hash_b, report["unmatched_hashes"])
        self.assertEqual(report["filters"], {
            "include_patterns": [],
            "exclude_patterns": [],
            "hash_artifacts": True,
            "scan_content": True,
            "max_files": 20_000,
            "families": ["agenttesla"],
            "tags": [],
            "file_types": [],
            "min_confidence": 50,
            "source_feed": [],
        })
        self.assertNotIn(self.file_hash_b, json.dumps(report["findings"]))

        conn = sqlite3.connect(self.store)
        conn.row_factory = sqlite3.Row
        try:
            observations = conn.execute(
                "SELECT value FROM ioc_observations WHERE case_name = 'CaseFiltered'"
            ).fetchall()
            observed_values = {row["value"] for row in observations}
            self.assertIn(self.file_hash_b, observed_values)
            self.assertEqual(len(observed_values), 4)
            matches = conn.execute(
                "SELECT match_value FROM ioc_matches m JOIN ioc_observations o "
                "ON o.id = m.observation_id WHERE o.case_name = 'CaseFiltered'"
            ).fetchall()
            match_values = {row["match_value"] for row in matches}
            self.assertEqual(match_values, {self.content_hash, self.file_hash_c})
            self.assertNotIn(self.file_hash_b, match_values)
        finally:
            conn.close()

        markdown = render_ioc_markdown(report)
        self.assertIn("- Filtered hashes (suppressed): 1", markdown)
        self.assertIn("- Match filters: families=agenttesla; min_confidence=50", markdown)

        # A suppressed hash is not permanently lost: an unfiltered re-scan records its match.
        unsuppressed = scan_evidence(
            self.store, [self.evidence], case_name="CaseFiltered", hash_artifacts=True,
            include_patterns=["payload_b.bin"], scan_content=False,
        )
        self.assertEqual(unsuppressed["summary"]["matched_hashes"], 1)
        self.assertEqual(unsuppressed["summary"]["filtered_hashes"], 0)
        self.assertEqual(unsuppressed["findings"][0]["indicator"]["value"], self.file_hash_b)
        conn = sqlite3.connect(self.store)
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM ioc_matches m JOIN ioc_observations o "
                "ON o.id = m.observation_id WHERE o.case_name = 'CaseFiltered' AND m.match_value = ?",
                (self.file_hash_b,),
            ).fetchone()[0]
            self.assertEqual(count, 1)
        finally:
            conn.close()

    def test_tag_file_type_and_source_feed_filters(self):
        notes = self.evidence / "notes.txt"
        tagged = scan_evidence(
            self.store, [notes], case_name="CaseTag", hash_artifacts=False,
            filters={"tags": ["LOADER"], "file_types": ["TXT"]},
        )
        self.assertEqual(tagged["summary"]["matched_hashes"], 1)
        self.assertEqual(tagged["filters"]["tags"], ["loader"])
        self.assertEqual(tagged["filters"]["file_types"], ["txt"])

        other_source = scan_evidence(
            self.store, [notes], case_name="CaseSource", hash_artifacts=False,
            filters={"source_feed": ["other-feed"]},
        )
        self.assertEqual(other_source["summary"]["hashes_observed"], 1)
        self.assertEqual(other_source["summary"]["matched_hashes"], 0)
        self.assertEqual(other_source["summary"]["filtered_hashes"], 1)
        self.assertEqual(other_source["summary"]["filtered_observations"], 1)
        self.assertEqual(other_source["summary"]["unmatched_hashes"], 0)
        self.assertEqual(other_source["findings"], [])
        self.assertEqual(other_source["unmatched_hashes"], [])
        self.assertEqual(other_source["filters"]["source_feed"], ["other-feed"])

        matching_source = scan_evidence(
            self.store, [notes], case_name="CaseSource", hash_artifacts=False,
            filters={"source_feed": [self.source_feed.upper()]},
        )
        self.assertEqual(matching_source["summary"]["matched_hashes"], 1)
        self.assertEqual(matching_source["filters"]["source_feed"], [self.source_feed.lower()])

        conn = sqlite3.connect(self.store)
        try:
            observed = conn.execute(
                "SELECT COUNT(*) FROM ioc_observations WHERE case_name = 'CaseSource'"
            ).fetchone()[0]
            matches = conn.execute(
                "SELECT COUNT(*) FROM ioc_matches m JOIN ioc_observations o "
                "ON o.id = m.observation_id WHERE o.case_name = 'CaseSource'"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(observed, 1)  # suppressed observation still recorded
        self.assertEqual(matches, 1)  # only the allowed source produced a match

    def test_invalid_scan_filters_and_patterns_fail_closed(self):
        for kwargs in (
            {"filters": {"bogus": 1}},
            {"filters": {"min_confidence": 101}},
            {"filters": {"families": {"AgentTesla": True}}},
            {"families": ["AgentTesla"], "min_confidence": 101},
            {"include_patterns": 123},
            {"exclude_patterns": {"x": 1}},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(IocError):
                    scan_evidence(self.store, [self.evidence], **kwargs)
        self.assertEqual(store_summary(self.store)["counts"]["observations"], 0)


class IocQueryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-query-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"
        self.a_hash = hashlib.sha256(b"query-payload-a").hexdigest()
        self.b_hash = h("query-content-b")
        self.c_hash = hashlib.sha256(b"query-payload-c").hexdigest()
        self.d_hash = h("query-d")

        feed = self.root / "watchlist.csv"
        feed.write_text(
            "sha256,malware_family,tags,confidence,first_seen,last_seen,file_type,reporter,reference\n"
            f'{self.a_hash},AgentTesla,"Loader, Banking",80,2027-01-01,2027-01-10,exe,alice,ref-a\n'
            f'{self.b_hash},Qakbot,"banking",40,2027-01-02,2027-01-08,dll,bob,ref-b\n'
            f'{self.c_hash},AgentTesla,"dropper",95,2027-01-03,2027-01-12,exe,carol,ref-c\n'
            f'{self.d_hash},Emotet,"banking, dropper",,2027-01-04,2027-01-11,pdf,dave,ref-d\n',
            encoding="utf-8",
        )
        self.imported = import_feed(self.store, feed)

        case_a = self.root / "caseA"
        case_a.mkdir()
        (case_a / "file_a.bin").write_bytes(b"query-payload-a")
        (case_a / "notes.txt").write_text(f"marker\n{self.b_hash}\n", encoding="utf-8")
        case_b = self.root / "caseB"
        (case_b / "sub").mkdir(parents=True)
        (case_b / "sub" / "file_c.exe").write_bytes(b"query-payload-c")
        scan_evidence(self.store, [case_a], case_name="CaseAlpha")
        scan_evidence(self.store, [case_b], case_name="CaseBeta")

        conn = sqlite3.connect(self.store)
        try:
            conn.execute(
                "UPDATE ioc_matches SET created_at = ? WHERE match_value = ?",
                ("2027-01-05T10:00:00Z", self.a_hash),
            )
            conn.execute(
                "UPDATE ioc_matches SET created_at = ? WHERE match_value = ?",
                ("2027-01-06T10:00:00Z", self.b_hash),
            )
            conn.execute(
                "UPDATE ioc_matches SET created_at = ? WHERE match_value = ?",
                ("2027-01-07T10:00:00Z", self.c_hash),
            )
            conn.commit()
        finally:
            conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def indicator_values(self, **kwargs):
        result = query_store(self.store, target="indicators", **kwargs)
        return result, [item["value"] for item in result["items"]]

    def match_values(self, **kwargs):
        result = query_store(self.store, target="matches", **kwargs)
        return result, [item["match_value"] for item in result["items"]]

    def test_missing_store_query_is_empty_and_creates_nothing(self):
        missing = self.root / "absent" / "ioc_store.db"
        for target, expected_sort in (("indicators", "hash"), ("matches", "newest")):
            result = query_store(missing, target=target)
            self.assertEqual(result["schema"], "ioc-query-v1")
            self.assertTrue(result["local_only"])
            self.assertEqual(result["network_calls"], 0)
            self.assertTrue(result["read_only"])
            self.assertEqual(result["target"], target)
            self.assertEqual(result["store_path"], str(missing.resolve()))
            self.assertFalse(result["store_exists"])
            self.assertEqual(result["total"], 0)
            self.assertEqual(result["count"], 0)
            self.assertEqual(result["limit"], DEFAULT_QUERY_LIMIT)
            self.assertEqual(result["offset"], 0)
            self.assertEqual(result["sort"], expected_sort)
            self.assertEqual(result["filters"], {})
            self.assertEqual(result["items"], [])
        self.assertFalse(missing.exists())
        self.assertFalse(missing.parent.exists())

        # An initialized but empty store is reported honestly as existing with zero rows.
        empty_store = self.root / "empty_store.db"
        init_store(empty_store)
        empty = query_store(empty_store, target="matches")
        self.assertTrue(empty["store_exists"])
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["items"], [])

    def test_indicator_query_filters_sorting_and_pagination(self):
        result, values = self.indicator_values()
        self.assertTrue(result["store_exists"])
        self.assertTrue(result["read_only"])
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["count"], 4)
        self.assertEqual(result["limit"], DEFAULT_QUERY_LIMIT)
        self.assertEqual(result["sort"], "hash")
        self.assertEqual(result["filters"], {})
        self.assertEqual(values, sorted([self.a_hash, self.b_hash, self.c_hash, self.d_hash]))
        row = next(item for item in result["items"] if item["value"] == self.a_hash)
        self.assertEqual(row["type"], "sha256")
        self.assertEqual(row["malware_family"], "AgentTesla")
        self.assertEqual(row["signature"], "AgentTesla")
        self.assertEqual(row["file_type"], "exe")
        self.assertEqual(row["tags"], ["Loader", "Banking"])
        self.assertEqual(row["confidence"], 80)
        self.assertEqual(row["first_seen"], "2027-01-01")
        self.assertEqual(row["last_seen"], "2027-01-10")
        self.assertEqual(row["source_feed"], "local:watchlist")
        self.assertEqual(row["reference"], "ref-a")
        self.assertEqual(row["reporter"], "alice")
        self.assertIsInstance(row["id"], int)
        self.assertTrue(row["imported_at"])
        self.assertTrue(row["updated_at"])

        _, values = self.indicator_values(filters={"hash_prefix": self.a_hash[:12].upper()})
        self.assertEqual(values, [self.a_hash])
        _, values = self.indicator_values(filters={"family": "agenttesla"})
        self.assertEqual(values, sorted([self.a_hash, self.c_hash]))
        _, values = self.indicator_values(filters={"tag": "banking"})
        self.assertEqual(values, sorted([self.a_hash, self.b_hash, self.d_hash]))
        _, values = self.indicator_values(filters={"tag": "Loader"})
        self.assertEqual(values, [self.a_hash])
        _, values = self.indicator_values(filters={"tag": "bank"})  # no substring tag matches
        self.assertEqual(values, [])
        _, values = self.indicator_values(filters={"tag": "banking_x"})
        self.assertEqual(values, [])
        _, values = self.indicator_values(filters={"file_type": "EXE"})
        self.assertEqual(values, sorted([self.a_hash, self.c_hash]))
        _, values = self.indicator_values(filters={"source_feed": "LOCAL:WATCHLIST"})
        self.assertEqual(len(values), 4)
        _, values = self.indicator_values(filters={"source_feed": "other"})
        self.assertEqual(values, [])
        _, values = self.indicator_values(filters={"min_confidence": 80})
        self.assertEqual(values, sorted([self.a_hash, self.c_hash]))  # NULL confidence excluded
        _, values = self.indicator_values(
            filters={"family": "AgentTesla", "min_confidence": 90}
        )
        self.assertEqual(values, [self.c_hash])

        _, values = self.indicator_values(sort="confidence_desc")
        self.assertEqual(values, [self.c_hash, self.a_hash, self.b_hash, self.d_hash])
        _, values = self.indicator_values(sort="confidence")
        self.assertEqual(values, [self.b_hash, self.a_hash, self.c_hash, self.d_hash])
        _, values = self.indicator_values(sort="family")
        self.assertEqual(values[0:2], sorted([self.a_hash, self.c_hash]))
        self.assertEqual(values[2], self.d_hash)
        self.assertEqual(values[3], self.b_hash)
        _, values = self.indicator_values(sort="family_desc")
        self.assertEqual(values[0], self.b_hash)
        self.assertEqual(values[1], self.d_hash)
        _, values = self.indicator_values(sort="last_seen_desc")
        self.assertEqual(values, [self.c_hash, self.d_hash, self.a_hash, self.b_hash])
        _, values = self.indicator_values(sort="first_seen")
        self.assertEqual(values, [self.a_hash, self.b_hash, self.c_hash, self.d_hash])
        _, values = self.indicator_values(sort="file_type_desc")
        self.assertEqual(values[0], self.d_hash)  # pdf > exe > dll descending
        self.assertEqual(values[-1], self.b_hash)
        _, values = self.indicator_values(sort="HASH_DESC")
        self.assertEqual(values, sorted([self.a_hash, self.b_hash, self.c_hash, self.d_hash], reverse=True))
        for sort_name in ("updated_at_desc", "updated_at", "source_feed_desc", "source_feed"):
            page, page_values = self.indicator_values(sort=sort_name)
            self.assertEqual(len(page_values), 4)
            self.assertEqual(page["sort"], sort_name)

        page = query_store(self.store, target="indicators", limit=2, offset=1, sort="first_seen")
        self.assertEqual(page["total"], 4)
        self.assertEqual(page["count"], 2)
        self.assertEqual(page["limit"], 2)
        self.assertEqual(page["offset"], 1)
        self.assertEqual([item["value"] for item in page["items"]], [self.b_hash, self.c_hash])
        page = query_store(self.store, target="indicators", offset=10)
        self.assertEqual(page["total"], 4)
        self.assertEqual(page["count"], 0)
        self.assertEqual(page["items"], [])

        clamped = query_store(self.store, target="indicators", limit=10_000)
        self.assertEqual(clamped["limit"], MAX_QUERY_LIMIT)
        self.assertEqual(clamped["count"], 4)

        echoed, _ = self.indicator_values(
            filters={"hash_prefix": self.a_hash[:8].upper(), "family": "AgentTesla", "tag": "BANKING"}
        )
        self.assertEqual(echoed["filters"], {
            "hash_prefix": self.a_hash[:8], "family": "AgentTesla", "tag": "banking",
        })

    def test_match_query_filters_sorting_and_pagination(self):
        result, values = self.match_values()
        self.assertTrue(result["read_only"])
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["sort"], "newest")
        self.assertEqual(values, [self.c_hash, self.b_hash, self.a_hash])
        newest = result["items"][0]
        self.assertEqual(newest["match_value"], self.c_hash)
        self.assertEqual(newest["match_id"], newest["id"])
        self.assertEqual(newest["match_type"], "sha256")
        self.assertEqual(newest["malware_family"], "AgentTesla")
        self.assertEqual(newest["file_type"], "exe")
        self.assertEqual(newest["tags"], ["dropper"])
        self.assertEqual(newest["confidence"], 95)
        self.assertEqual(newest["created_at"], "2027-01-07T10:00:00Z")
        self.assertEqual(newest["case_name"], "CaseBeta")
        self.assertEqual(newest["evidence_kind"], "file_sha256")
        self.assertIn("file_c.exe", newest["evidence_path"])
        self.assertEqual(newest["artifact_name"], "file_c.exe")
        self.assertIsNone(newest["line_number"])
        self.assertEqual(newest["byte_offset"], 0)
        self.assertTrue(newest["context"])
        self.assertTrue(newest["observed_at"])
        self.assertEqual(newest["source_feed"], "local:watchlist")
        self.assertEqual(newest["reference"], "ref-c")
        self.assertIsInstance(newest["observation_id"], int)
        self.assertIsInstance(newest["indicator_id"], int)
        self.assertTrue(newest["evidence_sha256"])

        content = next(item for item in result["items"] if item["match_value"] == self.b_hash)
        self.assertEqual(content["evidence_kind"], "content_sha256")
        self.assertEqual(content["artifact_name"], "notes.txt")
        self.assertEqual(content["line_number"], 2)
        self.assertIsInstance(content["byte_offset"], int)

        _, values = self.match_values(sort="oldest")
        self.assertEqual(values, [self.a_hash, self.b_hash, self.c_hash])
        _, values = self.match_values(filters={"case_name": "alpha"})
        self.assertEqual(values, [self.b_hash, self.a_hash])
        _, values = self.match_values(filters={"case_name": "CASE"})
        self.assertEqual(len(values), 3)
        _, values = self.match_values(filters={"hash_prefix": self.a_hash[:10]})
        self.assertEqual(values, [self.a_hash])
        _, values = self.match_values(filters={"family": "agenttesla"})
        self.assertEqual(values, [self.c_hash, self.a_hash])
        _, values = self.match_values(filters={"tag": "banking"})
        self.assertEqual(values, [self.b_hash, self.a_hash])  # row A also carries the Banking tag
        _, values = self.match_values(filters={"tag": "loader"})
        self.assertEqual(values, [self.a_hash])
        _, values = self.match_values(filters={"file_type": "EXE"})
        self.assertEqual(values, [self.c_hash, self.a_hash])
        _, values = self.match_values(filters={"min_confidence": 90})
        self.assertEqual(values, [self.c_hash])
        _, values = self.match_values(filters={"evidence_kind": "content_sha256"})
        self.assertEqual(values, [self.b_hash])
        _, values = self.match_values(filters={"evidence_kind": "file_sha256"})
        self.assertEqual(values, [self.c_hash, self.a_hash])
        _, values = self.match_values(filters={"evidence_path": "caseb"})
        self.assertEqual(values, [self.c_hash])
        _, values = self.match_values(filters={"evidence_path": "notes.TXT"})
        self.assertEqual(values, [self.b_hash])
        _, values = self.match_values(filters={"created_from": "2027-01-06", "created_to": "2027-01-06"})
        self.assertEqual(values, [self.b_hash])
        _, values = self.match_values(filters={"created_from": "2027-01-06T10:00:00Z"})
        self.assertEqual(values, [self.c_hash, self.b_hash])
        _, values = self.match_values(filters={"created_to": "2027-01-05T23:59:59Z"})
        self.assertEqual(values, [self.a_hash])
        _, values = self.match_values(filters={"created_from": "2027-01-07"})
        self.assertEqual(values, [self.c_hash])

        _, values = self.match_values(sort="hash")
        self.assertEqual(values, sorted([self.a_hash, self.b_hash, self.c_hash]))
        _, values = self.match_values(sort="hash_desc")
        self.assertEqual(values, sorted([self.a_hash, self.b_hash, self.c_hash], reverse=True))
        _, values = self.match_values(sort="confidence_desc")
        self.assertEqual(values, [self.c_hash, self.a_hash, self.b_hash])
        _, values = self.match_values(sort="family")
        self.assertEqual(values, sorted([self.a_hash, self.c_hash]) + [self.b_hash])
        _, values = self.match_values(sort="case_name")
        self.assertEqual(values, [self.a_hash, self.b_hash, self.c_hash])
        _, values = self.match_values(sort="case_name_desc")
        self.assertEqual(values, [self.c_hash, self.a_hash, self.b_hash])

        page = query_store(self.store, target="matches", limit=1, offset=1, sort="newest")
        self.assertEqual(page["total"], 3)
        self.assertEqual(page["count"], 1)
        self.assertEqual([item["match_value"] for item in page["items"]], [self.b_hash])

        echoed, _ = self.match_values(
            filters={"case_name": " alpha ", "evidence_kind": "CONTENT_SHA256", "created_to": "2027-01-06"}
        )
        self.assertEqual(echoed["filters"], {
            "case_name": "alpha", "evidence_kind": "content_sha256", "created_to": "2027-01-06T23:59:59",
        })

    def test_query_validation_rejects_bad_arguments(self):
        bad_calls = [
            {"target": "feeds"},
            {"target": "indicators", "limit": 0},
            {"target": "indicators", "limit": -5},
            {"target": "indicators", "limit": "abc"},
            {"target": "indicators", "offset": -1},
            {"target": "indicators", "offset": "x"},
            {"target": "indicators", "sort": "nonsense"},
            {"target": "indicators", "filters": {"bogus": 1}},
            {"target": "indicators", "filters": {"hash_prefix": "xyz"}},
            {"target": "indicators", "filters": {"hash_prefix": "a" * 65}},
            {"target": "indicators", "filters": {"min_confidence": 101}},
            {"target": "indicators", "filters": {"case_name": "x"}},
            {"target": "matches", "sort": "nonsense"},
            {"target": "matches", "filters": {"bogus": 1}},
            {"target": "matches", "filters": {"source_feed": "x"}},
            {"target": "matches", "filters": {"evidence_kind": "registry"}},
            {"target": "matches", "filters": {"created_from": "soon"}},
            {"target": "matches", "filters": {"created_from": "2027-02-01", "created_to": "2027-01-01"}},
            {"target": "matches", "filters": {"min_confidence": -1}},
        ]
        for call in bad_calls:
            with self.subTest(call=call):
                with self.assertRaises(IocError):
                    query_store(self.store, **call)
        before = store_summary(self.store)["counts"]
        query_store(self.store, target="indicators")
        query_store(self.store, target="matches")
        self.assertEqual(store_summary(self.store)["counts"], before)

    def test_sidecar_oneshot_status_and_query_round_trip(self):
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

        workspace = {"workspace": str(self.root), "project_root": str(self.root)}

        status, events = run_job({
            "job_id": "oneshot-status-1", "kind": "ioc_status",
            "payload": {"store_path": str(self.store)}, **workspace,
        })
        self.assertEqual(status.returncode, 0, status.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["schema"], "ioc-status-v1")
        self.assertTrue(result["local_only"])
        self.assertEqual(result["network_calls"], 0)
        self.assertTrue(result["read_only"])
        self.assertTrue(result["exists"])
        self.assertEqual(result["schema_version"], "ioc-store-v2")
        self.assertEqual(result["counts"]["sha256"], 4)
        self.assertEqual(result["counts"]["matches"], 3)
        self.assertEqual(result["facets"]["families"], ["AgentTesla", "Emotet", "Qakbot"])
        self.assertEqual(len(result["feeds"]), 1)
        self.assertEqual(result["feeds"][0]["filters"], {})
        self.assertEqual(result["feeds"][0]["filter_sha256"], filter_digest({}))
        self.assertEqual(result["feeds"][0]["rows_filtered"], 0)
        self.assertTrue(events[-1]["ok"])

        missing_store = self.root / "never_created" / "ioc_store.db"
        missing, events = run_job({
            "job_id": "oneshot-status-2", "kind": "ioc_status",
            "payload": {"store_path": str(missing_store)}, **workspace,
        })
        self.assertEqual(missing.returncode, 0, missing.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertFalse(result["exists"])
        self.assertEqual(result["counts"]["indicators"], 0)
        self.assertFalse(missing_store.exists())
        self.assertFalse(missing_store.parent.exists())

        queried, events = run_job({
            "job_id": "oneshot-query-1", "kind": "ioc_query",
            "payload": {
                "store_path": str(self.store), "target": "indicators",
                "filters": {"min_confidence": 50}, "family": "AgentTesla",
                "sort": "confidence_desc", "limit": 1, "offset": 0,
            },
            **workspace,
        })
        self.assertEqual(queried.returncode, 0, queried.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["schema"], "ioc-query-v1")
        self.assertTrue(result["read_only"])
        self.assertEqual(result["target"], "indicators")
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["filters"], {"min_confidence": 50, "family": "AgentTesla"})
        self.assertEqual(result["items"][0]["value"], self.c_hash)
        self.assertTrue(events[-1]["ok"])

        matches, events = run_job({
            "job_id": "oneshot-query-2", "kind": "ioc_query",
            "payload": {
                "store_path": str(self.store), "target": "matches",
                "filters": {"case_name": "beta"}, "sort": "oldest", "limit": 10,
            },
            **workspace,
        })
        self.assertEqual(matches.returncode, 0, matches.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["target"], "matches")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["items"][0]["match_value"], self.c_hash)
        self.assertEqual(result["sort"], "oldest")

        failed, events = run_job({
            "job_id": "oneshot-query-3", "kind": "ioc_query",
            "payload": {"store_path": str(self.store), "target": "indicators", "filters": {"bogus": 1}},
            **workspace,
        })
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(events[-1]["type"], "done")
        self.assertFalse(events[-1]["ok"])
        self.assertTrue(any(event["type"] == "error" for event in events))


class IocSidecarJobFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-sidecar-filter-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"
        self.env = os.environ.copy()
        self.env["PYTHONUTF8"] = "1"
        self.env["PYTHONIOENCODING"] = "utf-8"

    def tearDown(self):
        self.tmp.cleanup()

    def run_job(self, kind, payload):
        request = {
            "job_id": f"job-{kind}", "kind": kind, "payload": payload,
            "workspace": str(self.root), "project_root": str(self.root),
        }
        completed = subprocess.run(
            [sys.executable, str(ENGINE_MAIN)],
            input=json.dumps(request),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120, env=self.env, check=False,
        )
        events = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
        return completed, events

    def test_ioc_import_and_scan_jobs_accept_top_level_filters(self):
        keep = h("sidecar-keep")
        drop = h("sidecar-drop")
        feed = self.root / "watchlist.csv"
        feed.write_text(
            "sha256,malware_family,tags,confidence,file_type\n"
            f'{keep},AgentTesla,"loader",80,exe\n'
            f'{drop},Qakbot,"banking",20,dll\n',
            encoding="utf-8",
        )
        imported, events = self.run_job("ioc_import", {
            "source_path": str(feed), "store_path": str(self.store),
            "filters": {"tags": ["LOADER"]}, "min_confidence": 50,
        })
        self.assertEqual(imported.returncode, 0, imported.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["filters"], {"min_confidence": 50, "tags": ["loader"]})
        self.assertEqual(result["rows_added"], 1)
        self.assertEqual(result["rows_filtered"], 1)
        self.assertEqual(result["filter_sha256"], filter_digest({"min_confidence": 50, "tags": ["loader"]}))
        logs = [event.get("message", "") for event in events if event["type"] == "log"]
        self.assertTrue(any("filtered=1" in message for message in logs))

        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "content.txt").write_text(keep, encoding="utf-8")
        (evidence / "other.bin").write_bytes(b"no matching hash here")
        scanned, events = self.run_job("ioc_scan", {
            "path": str(evidence), "case_name": "CaseSidecar", "store_path": str(self.store),
            "include_patterns": ["*.txt"], "exclude_patterns": ["skip-*"],
            "hash_artifacts": False, "scan_content": True,
            "filters": {"families": ["agenttesla"], "min_confidence": 50},
        })
        self.assertEqual(scanned.returncode, 0, scanned.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["summary"]["files_scanned"], 1)
        self.assertEqual(result["summary"]["files_filtered"], 1)
        self.assertEqual(result["summary"]["matched_hashes"], 1)
        self.assertEqual(result["filters"]["include_patterns"], ["*.txt"])
        self.assertEqual(result["filters"]["exclude_patterns"], ["skip-*"])
        self.assertEqual(result["filters"]["families"], ["agenttesla"])
        self.assertFalse(result["filters"]["hash_artifacts"])
        self.assertTrue(result["filters"]["scan_content"])
        self.assertIn("report_markdown", result)

        suppressed, events = self.run_job("ioc_scan", {
            "path": str(evidence), "case_name": "CaseSidecar", "store_path": str(self.store),
            "include_patterns": ["*.txt"], "hash_artifacts": False, "scan_content": True,
            "filters": {"families": ["qakbot"]}, "min_confidence": 50,
        })
        self.assertEqual(suppressed.returncode, 0, suppressed.stderr)
        result = next(event["data"] for event in events if event["type"] == "result")
        self.assertEqual(result["summary"]["matched_hashes"], 0)
        self.assertEqual(result["summary"]["filtered_hashes"], 1)
        self.assertEqual(result["summary"]["unmatched_hashes"], 0)

        invalid, events = self.run_job("ioc_scan", {
            "path": str(evidence), "store_path": str(self.store), "max_files": 0,
        })
        self.assertNotEqual(invalid.returncode, 0)
        self.assertFalse(events[-1]["ok"])


class IocCapabilityTests(unittest.TestCase):
    def test_capabilities_describe_ioc_v2_filters_and_query(self):
        import capabilities

        caps = capabilities.probe_capabilities(run_probes=False)
        ioc = caps["ioc"]
        self.assertEqual(ioc["store_schema"], "ioc-store-v2")
        self.assertEqual(ioc["query_schema"], "ioc-query-v1")
        self.assertTrue(ioc["local_only"])
        self.assertEqual(ioc["network_calls"], 0)
        self.assertTrue(ioc["deterministic"])
        self.assertFalse(ioc["trains_models"])
        self.assertFalse(ioc["writes_integrated_db"])
        self.assertEqual(ioc["indicator_types"], ["sha256"])
        self.assertEqual(
            ioc["import_filters"],
            ["families", "tags", "file_types", "min_confidence", "seen_since", "seen_until", "limit"],
        )
        self.assertEqual(
            ioc["scan_filters"],
            [
                "include_patterns", "exclude_patterns", "scan_content", "hash_artifacts",
                "max_files", "families", "tags", "file_types", "min_confidence", "source_feed",
            ],
        )
        self.assertEqual(ioc["query_targets"], ["indicators", "matches"])
        self.assertEqual(ioc["read_only_actions"], ["ioc_status", "ioc_query"])


if __name__ == "__main__":
    unittest.main()
