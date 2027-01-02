"""CLI smoke tests for scripts/ioc_tool.py filter and query flags (temp stores only)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOL = PROJECT_ROOT / "scripts" / "ioc_tool.py"


def h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class IocToolCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ioc-tool-cli-")
        self.root = Path(self.tmp.name)
        self.store = self.root / "ioc_store.db"
        self.keep_hash = h("cli-content-keep")
        self.drop_hash = h("cli-content-drop")
        self.feed = self.root / "watchlist.csv"
        self.feed.write_text(
            "sha256,malware_family,tags,confidence,first_seen,last_seen,file_type\n"
            f'{self.keep_hash},AgentTesla,"loader",80,2027-01-01,2027-01-05,exe\n'
            f'{self.drop_hash},Qakbot,"banking",30,2027-01-02,2027-01-06,dll\n'
            f'{h("cli-third")},AgentTesla,"dropper",90,2027-01-03,2027-01-07,exe\n',
            encoding="utf-8",
        )
        self.env = os.environ.copy()
        self.env["PYTHONUTF8"] = "1"
        self.env["PYTHONIOENCODING"] = "utf-8"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120, env=self.env, check=False,
        )

    def test_import_scan_and_query_filters(self):
        imported = self.run_cli(
            "import", str(self.feed), "--store", str(self.store),
            "--family", "AgentTesla", "--min-confidence", "85",
        )
        self.assertEqual(imported.returncode, 0, imported.stderr)
        result = json.loads(imported.stdout)
        self.assertEqual(result["filters"], {"families": ["agenttesla"], "min_confidence": 85})
        self.assertEqual(result["rows_added"], 1)
        self.assertEqual(result["rows_filtered"], 2)
        self.assertEqual(result["store_counts"]["sha256"], 1)

        # A second filtered import with only the limit flag keeps one more row (idempotent per filter set).
        unfiltered = self.run_cli(
            "import", str(self.feed), "--store", str(self.store), "--limit", "2",
        )
        self.assertEqual(unfiltered.returncode, 0, unfiltered.stderr)
        result = json.loads(unfiltered.stdout)
        self.assertEqual(result["filters"], {"limit": 2})
        self.assertEqual(result["rows_filtered"], 1)
        self.assertEqual(result["store_counts"]["sha256"], 3)

        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "hit.txt").write_text(f"observed {self.keep_hash}\n", encoding="utf-8")
        (evidence / "other.bin").write_bytes(b"qakbot-marker")
        report_path = self.root / "out" / "report.md"
        json_path = self.root / "out" / "report.json"
        scanned = self.run_cli(
            "scan", str(evidence), "--store", str(self.store), "--case", "CliCase",
            "--no-file-hashes", "--include", "*.txt", "--exclude", "skip*",
            "--family", "AgentTesla", "--min-confidence", "50",
            "--report", str(report_path), "--json-out", str(json_path),
        )
        self.assertEqual(scanned.returncode, 0, scanned.stderr)
        self.assertIn("Include patterns: *.txt", scanned.stdout)
        self.assertIn("Exclude patterns: skip*", scanned.stdout)
        self.assertIn("Match filters: families=agenttesla; min_confidence=50", scanned.stdout)
        report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["files_scanned"], 1)
        self.assertEqual(report["summary"]["files_filtered"], 1)
        self.assertEqual(report["summary"]["matched_hashes"], 1)
        self.assertEqual(report["summary"]["unmatched_hashes"], 0)
        self.assertEqual(report["findings"][0]["indicator"]["value"], self.keep_hash)
        self.assertTrue(report_path.is_file())

        indicators = self.run_cli(
            "query", "indicators", "--store", str(self.store),
            "--family", "AgentTesla", "--sort", "confidence_desc", "--limit", "10",
        )
        self.assertEqual(indicators.returncode, 0, indicators.stderr)
        page = json.loads(indicators.stdout)
        self.assertEqual(page["schema"], "ioc-query-v1")
        self.assertTrue(page["read_only"])
        self.assertEqual(page["total"], 2)
        self.assertEqual(page["filters"], {"family": "AgentTesla"})
        self.assertEqual(
            [item["value"] for item in page["items"]],
            [h("cli-third"), self.keep_hash],
        )

        matches = self.run_cli(
            "query", "matches", "--store", str(self.store), "--case", "CLI",
            "--evidence-kind", "content_sha256", "--sort", "oldest",
        )
        self.assertEqual(matches.returncode, 0, matches.stderr)
        page = json.loads(matches.stdout)
        self.assertEqual(page["target"], "matches")
        self.assertEqual(page["total"], 1)
        self.assertEqual(page["filters"], {"case_name": "CLI", "evidence_kind": "content_sha256"})
        self.assertEqual(page["items"][0]["case_name"], "CliCase")
        self.assertEqual(page["items"][0]["match_value"], self.keep_hash)

        missing = self.run_cli(
            "query", "indicators", "--store", str(self.root / "missing.db"),
        )
        self.assertEqual(missing.returncode, 0, missing.stderr)
        empty = json.loads(missing.stdout)
        self.assertFalse(empty["store_exists"])
        self.assertEqual(empty["items"], [])
        self.assertFalse((self.root / "missing.db").exists())

    def test_cli_reports_filter_errors(self):
        tag_only = self.run_cli(
            "import", str(self.feed), "--store", str(self.store), "--tag", "loader",
        )
        self.assertEqual(tag_only.returncode, 0, tag_only.stderr)
        bad = self.run_cli(
            "query", "indicators", "--store", str(self.store), "--sort", "nonsense",
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("Unsupported indicators sort", bad.stderr)
        bad_import = self.run_cli(
            "import", str(self.feed), "--store", str(self.root / "never.db"), "--min-confidence", "101",
        )
        self.assertEqual(bad_import.returncode, 2)
        self.assertIn("min_confidence", bad_import.stderr)
        self.assertFalse((self.root / "never.db").exists())


if __name__ == "__main__":
    unittest.main()
