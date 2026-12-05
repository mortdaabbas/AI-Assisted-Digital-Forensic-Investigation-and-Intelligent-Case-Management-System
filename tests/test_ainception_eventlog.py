"""Tests for the AInception ECS -> event-log training adapter.

Run with::

    python -m unittest tests.test_ainception_eventlog -v
"""
from __future__ import annotations

import io
import sys
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_ainception_eventlog_data as adapter  # noqa: E402


def records() -> bytes:
    lines = [
        # variant 7 starts with host
        '{"host":{"name":"hq01.office.bnhq7.rotso"},"winlog":'
        '{"channel":"Security","event_id":"4688"},"@timestamp":'
        '"2024-11-01T10:00:00Z","malicious":"0"}',
        # variant 10 starts with @timestamp, labelled malicious
        '{"@timestamp":"2024-11-01T10:01:00Z","winlog":'
        '{"channel":"Microsoft-Windows-PowerShell/Operational",'
        '"event_id":"4104"},"malicious":"1"}',
        # variant 10 attack files can start with winlog
        '{"winlog":{"channel":"Security","event_id":"1102"},"@timestamp":'
        '"2024-11-01T10:02:00Z","malicious":"1"}',
        # truncated record glued to an intact one: the intact record must survive
        '{"host":{"name":"hq01"},"winlog":{"channel":"Security","event_id":"46'
        '{"@timestamp":"2024-11-01T10:03:00Z","winlog":'
        '{"channel":"Security","event_id":"4625"},"malicious":"0"}',
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


class AnchorTests(unittest.TestCase):
    def test_next_anchor_handles_all_record_starts(self) -> None:
        text = '{"message":"x"}\n{"@timestamp":"y"}\n{"host":{}}\n{"winlog":{}}'
        first = adapter.next_anchor(text)
        self.assertEqual(first, 0)
        second = adapter.next_anchor(text, 1)
        self.assertTrue(text[second:].startswith('{"@timestamp":'))


class ParseMemberTests(unittest.TestCase):
    def setUp(self) -> None:
        self.buffer = io.BytesIO()
        with zipfile.ZipFile(self.buffer, "w") as archive:
            archive.writestr(
                "variant7/labelled_logs/bnhq7/benign/hq01.ecslogs", records()
            )
        self.archive = zipfile.ZipFile(self.buffer)
        self.info = self.archive.getinfo(
            "variant7/labelled_logs/bnhq7/benign/hq01.ecslogs"
        )
        self.windows: dict = {}
        self.stats = {
            "lines": 0,
            "kept_events": 0,
            "malicious_events": 0,
            "skipped_lines": 0,
        }

    def tearDown(self) -> None:
        self.archive.close()

    def test_recovers_all_record_shapes_and_skips_truncated_record(self) -> None:
        adapter.parse_member(
            self.archive,
            self.info,
            "ainception-sl300-v7",
            4,
            self.windows,
            self.stats,
        )
        self.assertEqual(self.stats["kept_events"], 4)
        self.assertEqual(self.stats["malicious_events"], 2)
        # One bad chunk (the truncated 4688) is counted, the intact 4625 survives.
        self.assertEqual(self.stats["skipped_lines"], 1)
        self.assertEqual(len(self.windows), 1)
        key = next(iter(self.windows))
        self.assertEqual(key, ("ainception-sl300-v7/hq01", key[1]))
        entry = self.windows[key]
        self.assertEqual(entry["total_events"], 4)
        self.assertEqual(entry["label"], 1)
        self.assertEqual(entry["process"], 1)      # 4688
        self.assertEqual(entry["antiforensics"], 1)  # 1102
        self.assertEqual(entry["auth"], 1)           # 4625
        self.assertEqual(entry["script_block"], 1)   # 4104


class VariantTests(unittest.TestCase):
    def test_variant_number_from_archive_name(self) -> None:
        self.assertEqual(
            adapter.variant_number(Path("SL300_variant_10.zip")), 10
        )
        self.assertIsNone(adapter.variant_number(Path("other.zip")))


if __name__ == "__main__":
    unittest.main()
