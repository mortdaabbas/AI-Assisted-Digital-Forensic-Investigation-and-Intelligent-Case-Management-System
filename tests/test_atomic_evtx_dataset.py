"""Tests for the Atomic-EVTX ZIP event-log training adapter.

Run with::

    python -m unittest tests.test_atomic_evtx_dataset -v
"""
from __future__ import annotations

import csv
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_atomic_evtx_main_dataset as builder  # noqa: E402
import process_eventlog_dataset as process  # noqa: E402
from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS  # noqa: E402


class AtomicEvtxBuilderTests(unittest.TestCase):
    def test_empty_counts_covers_families_and_signals(self) -> None:
        counts = builder.empty_counts()
        for family in FAMILIES:
            self.assertEqual(counts[family], 0)
        for signal in SIGNALS:
            self.assertEqual(counts[signal], 0)
        self.assertEqual(counts["total_events"], 0)

    def test_window_start_aligns_to_four_hours(self) -> None:
        ts = datetime(2024, 10, 25, 10, 3, 14, tzinfo=timezone.utc)
        self.assertEqual(
            builder.window_start(ts, 4.0),
            datetime(2024, 10, 25, 8, 0, tzinfo=timezone.utc),
        )
        ts = datetime(2024, 10, 25, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(
            builder.window_start(ts, 4.0),
            datetime(2024, 10, 25, 12, 0, tzinfo=timezone.utc),
        )

    def test_capture_members_groups_only_ttp_evtx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mini.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "atomic-evtx-main/ttp_evtx/T1003-1/T1003-1_Security.evtx",
                    b"",
                )
                archive.writestr(
                    "atomic-evtx-main/ttp_evtx/T1003-1/T1003-1_System.evtx",
                    b"",
                )
                archive.writestr(
                    "atomic-evtx-main/ttp_evtx/T1003-1/T1003-1.txt",
                    b"",
                )
                archive.writestr(
                    "atomic-evtx-main/attacks_by_category_unfiltered/x/y.evtx",
                    b"",
                )
            with zipfile.ZipFile(path) as archive:
                captures = builder.capture_members(archive)
            self.assertEqual(list(captures), ["T1003-1"])
            self.assertEqual(len(captures["T1003-1"]), 2)


class ProcessLoaderTests(unittest.TestCase):
    def test_loader_reads_atomic_evtx_csv_with_host_and_source(self) -> None:
        fields = [
            "host", "window_start", "window_minutes",
            *builder.FAMILIES, "label", "total_events", *builder.SIGNALS,
            "baseline_total_events", "baseline_minutes",
            *[f"baseline_{family}" for family in builder.FAMILIES],
            *[f"baseline_{signal}" for signal in builder.SIGNALS],
            "source",
        ]
        row = {
            "host": "atomic-evtx-main/Server002",
            "window_start": "2024-10-25T10:03:02+00:00",
            "window_minutes": "1.5",
            **{family: 0 for family in builder.FAMILIES},
            "label": 1,
            "total_events": 10,
            **{signal: 0 for signal in builder.SIGNALS},
            "baseline_total_events": 0,
            "baseline_minutes": "1.5",
            **{f"baseline_{family}": 0 for family in builder.FAMILIES},
            **{f"baseline_{signal}": 0 for signal in builder.SIGNALS},
            "source": "atomic-evtx-main",
        }
        row["process"] = 4
        row["script_block"] = 2
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.csv"
            with open(path, "w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                writer.writerow(row)
            loaded = process.load_atomic_rows(path, source="atomic-evtx-main")
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["host"], "atomic-evtx-main/Server002")
        self.assertEqual(loaded[0]["source"], "atomic-evtx-main")
        self.assertEqual(loaded[0]["label"], 1)
        self.assertEqual(loaded[0]["process"], 4)
        self.assertEqual(loaded[0]["script_block"], 2)
        self.assertEqual(loaded[0]["total_events"], 10)


if __name__ == "__main__":
    unittest.main()
