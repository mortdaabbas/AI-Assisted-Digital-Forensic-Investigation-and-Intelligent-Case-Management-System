"""Tests for the Splunk attack_data ZIP event-log training adapter.

Run with::

    python -m unittest tests.test_splunk_attack_data_eventlog -v
"""
from __future__ import annotations

import csv
import io
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_splunk_attack_data_eventlog as builder  # noqa: E402
import process_eventlog_dataset as process  # noqa: E402
from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS  # noqa: E402

PREFIX = "attack_data-master/datasets/"


def xml_event(
    timestamp: str,
    event_id: int,
    channel: str = "Microsoft-Windows-Sysmon/Operational",
    computer: str = "HOST1",
) -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        f"<EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='{timestamp}'/>"
        f"<Channel>{channel}</Channel>"
        f"<Computer>{computer}</Computer>"
        "</System><EventData><Data Name='x'>y</Data></EventData></Event>\n"
    )


def kv_event(
    timestamp: str,
    event_code: int,
    log_name: str = "Security",
    computer: str = "HOST1",
) -> str:
    return (
        f"{timestamp}\r\n"
        f"LogName={log_name}\r\n"
        "SourceName=Microsoft Windows security auditing.\r\n"
        f"EventCode={event_code}\r\n"
        f"ComputerName={computer}\r\n"
        "Message=test\r\n\r\n"
    )


class FormatTests(unittest.TestCase):
    def test_detect_format_and_parse_each_supported_encoding(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("x.xml", xml_event("2024-01-01T10:00:00.0000000Z", 1))
            archive.writestr("x.kv", kv_event("01/02/2024 10:00:00 AM", 4688))
            archive.writestr(
                "x.json",
                '{"EventTime":"2024-01-01 10:00:00","Hostname":"H1",'
                '"EventID":4104,"Channel":"Microsoft-Windows-PowerShell/Operational"}\n',
            )
            archive.writestr("x.other", "hello world\n")
        buffer.seek(0)
        with zipfile.ZipFile(buffer) as archive:
            self.assertEqual(builder.detect_format(archive, "x.xml"), "xml")
            self.assertEqual(builder.detect_format(archive, "x.kv"), "kv")
            self.assertEqual(builder.detect_format(archive, "x.json"), "jsonl")
            self.assertEqual(builder.detect_format(archive, "x.other"), "other")

            stats = {"events_scanned": 0, "unparsed_timestamps": 0, "unparsed_records": 0}
            xml_events = list(builder.iter_member_events(archive, "x.xml", "xml", stats))
            kv_events = list(builder.iter_member_events(archive, "x.kv", "kv", stats))
            json_events = list(builder.iter_member_events(
                archive, "x.json", "jsonl", stats
            ))

        self.assertEqual(len(xml_events), 1)
        self.assertEqual(xml_events[0][1], 1)
        self.assertEqual(xml_events[0][2], "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(xml_events[0][3], "HOST1")

        self.assertEqual(len(kv_events), 1)
        self.assertEqual(kv_events[0][0], datetime(2024, 1, 2, 10, 0, tzinfo=timezone.utc))
        self.assertEqual(kv_events[0][1], 4688)
        self.assertEqual(kv_events[0][2], "Security")

        self.assertEqual(len(json_events), 1)
        self.assertEqual(json_events[0][1], 4104)
        self.assertEqual(json_events[0][3], "H1")

    def test_linux_channel_is_not_windows(self) -> None:
        self.assertTrue(builder.is_windows_channel("Security"))
        self.assertTrue(
            builder.is_windows_channel("Microsoft-Windows-Sysmon/Operational")
        )
        self.assertFalse(builder.is_windows_channel("Linux-Sysmon/Operational"))
        self.assertFalse(builder.is_windows_channel(""))

    def test_xml_multiline_event_is_reassembled(self) -> None:
        buffer = io.BytesIO()
        multi = (
            "<Event xmlns='x'>\n<System>\n"
            "<EventID>4688</EventID>\n"
            "<TimeCreated SystemTime='2024-01-01T10:00:00Z'/>\n"
            "<Channel>Security</Channel>\n<Computer>DC01</Computer>\n"
            "</System>\n</Event>\n"
        )
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("m.xml", multi)
        buffer.seek(0)
        stats = {"events_scanned": 0, "unparsed_timestamps": 0, "unparsed_records": 0}
        with zipfile.ZipFile(buffer) as archive:
            events = list(builder.iter_member_events(archive, "m.xml", "xml", stats))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1], 4688)
        self.assertEqual(events[0][3], "DC01")


class ArchiveBuildTests(unittest.TestCase):
    def _archive(self) -> zipfile.ZipFile:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            capture = f"{PREFIX}attack_techniques/T1059.001/demo/"
            yml = (
                "description: demo attack\n"
                "datasets:\n"
                "  - name: windows-sysmon_positive\n"
                f"    path: /datasets/attack_techniques/T1059.001/demo/windows-sysmon.log\n"
                "    sourcetype: XmlWinEventLog\n"
                "  - name: windows-sysmon_negative\n"
                f"    path: /datasets/attack_techniques/T1059.001/demo/windows-sysmon_negative.log\n"
                "    sourcetype: XmlWinEventLog\n"
            )
            archive.writestr(capture + "demo.yml", yml)
            archive.writestr(
                capture + "windows-sysmon.log",
                xml_event("2024-01-01T10:00:00.0000000Z", 1, computer="HOST1")
                + xml_event("2024-01-01T10:01:00.0000000Z", 8, computer="HOST1")
                + xml_event("2024-01-01T10:00:30.0000000Z", 3, computer="HOST2"),
            )
            # Explicit negative-control file: must not contribute events.
            archive.writestr(
                capture + "windows-sysmon_negative.log",
                xml_event("2024-01-01T10:00:00.0000000Z", 1, computer="HOST1"),
            )
            # Legacy kv PowerShell and Security events for the same capture.
            archive.writestr(
                capture + "windows-security.log",
                kv_event("01/01/2024 10:00:00 AM", 4688, "Security", "HOST1")
                + kv_event("01/01/2024 10:02:00 AM", 1102, "Security", "HOST1"),
            )
            archive.writestr(
                capture + "windows-powershell.log",
                kv_event(
                    "01/01/2024 10:00:30 AM", 4104,
                    "Microsoft-Windows-PowerShell/Operational", "HOST1",
                ),
            )
            # JSONL Windows events for another host.
            archive.writestr(
                capture + "attack_data.json",
                '{"EventTime":"2024-01-01 10:00:00","Hostname":"HOST3",'
                '"EventID":3,"Channel":"Microsoft-Windows-Sysmon/Operational"}\n'
                '{"EventTime":"2024-01-01 10:00:00","Hostname":"HOST3",'
                '"event_id":"0000","action":"Blocked","datetime":"2024-01-01"}\n',
            )
            # Linux-only capture: yields no rows.
            linux = f"{PREFIX}attack_techniques/T1059.001/linux_only/"
            archive.writestr(
                linux + "linux-sysmon.log",
                xml_event(
                    "2024-01-01T10:00:00Z", 1, "Linux-Sysmon/Operational", "AR-LINUX"
                ),
            )
            # Non-candidate category: ignored entirely.
            archive.writestr(
                f"{PREFIX}suspicious_behaviour/other/x.log",
                xml_event("2024-01-01T10:00:00Z", 1, computer="HOST1"),
            )
            archive.writestr(f"{PREFIX}attack_techniques/T1059.001/demo/README.txt", "x")
        buffer.seek(0)
        return zipfile.ZipFile(buffer)

    def test_build_groups_by_capture_and_host_and_excludes_control(self) -> None:
        stats: dict = {
            "candidate_files": 0, "candidate_folders": 0, "files_by_format": {},
            "skipped_negative_files": 0, "skipped_negative_details": [],
            "skipped_unrecognized_files": 0, "skipped_unrecognized_details": [],
            "events_scanned": 0, "windows_events": 0, "non_windows_events": 0,
            "unparsed_timestamps": 0, "unparsed_records": 0,
            "failed_members": 0, "failed_details": [], "folders_with_events": 0,
        }
        with self._archive() as archive:
            rows = builder.build_rows(archive, stats)
        self.assertEqual(stats["candidate_files"], 6)
        self.assertEqual(stats["skipped_negative_files"], 1)
        self.assertEqual(stats["non_windows_events"], 2)
        self.assertEqual(stats["folders_with_events"], 1)

        by_host = {row["host"]: row for row in rows}
        self.assertEqual(set(by_host), {
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST1",
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST2",
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST3",
        })

        host1 = by_host[
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST1"
        ]
        # HOST1: sysmon 1 (process), sysmon 8 (process + injection),
        # security 4688 (process), security 1102 (antiforensics + log_clear),
        # powershell 4104 (scripting + script_block). No negative-control event.
        self.assertEqual(host1["label"], 1)
        self.assertEqual(host1["source"], "splunk-attack-data")
        self.assertEqual(host1["total_events"], 5)
        self.assertEqual(host1["process"], 3)
        self.assertEqual(host1["antiforensics"], 1)
        self.assertEqual(host1["scripting"], 1)
        self.assertEqual(host1["injection"], 1)
        self.assertEqual(host1["log_clear"], 1)
        self.assertEqual(host1["script_block"], 1)
        self.assertEqual(host1["baseline_total_events"], 0)
        self.assertEqual(host1["baseline_process"], 0)
        self.assertEqual(host1["window_start"], "2024-01-01T10:00:00+00:00")
        self.assertEqual(host1["window_minutes"], 2.0)

        host2 = by_host[
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST2"
        ]
        self.assertEqual(host2["total_events"], 1)
        self.assertEqual(host2["lateral"], 1)  # Sysmon 3 network connection

        host3 = by_host[
            "splunk-attack-data/attack_techniques/T1059.001/demo/HOST3"
        ]
        self.assertEqual(host3["total_events"], 1)
        self.assertEqual(host3["lateral"], 1)
        for row in rows:
            for field in builder.OUTPUT_FIELDS:
                self.assertIn(field, row)
            for family in FAMILIES:
                self.assertIn(family, row)
            for signal in SIGNALS:
                self.assertIn(signal, row)

    def test_negative_regex_does_not_drop_normal_attack_captures(self) -> None:
        for name in (
            "attack_techniques/T1059.001/encoded_powershell/windows-sysmon.log",
            "malware/domain_controller_dump/windows-security.log",
            "attack_techniques/T1134.004/spoolsv/windows-sysmon.log",
        ):
            self.assertIsNone(builder.NEGATIVE_RE.search(name.rsplit("/", 1)[-1]))
        self.assertIsNotNone(
            builder.NEGATIVE_RE.search("windows-sysmon_spoolsv_negative.log")
        )


class ProcessLoaderTests(unittest.TestCase):
    def test_loader_reads_splunk_csv_with_host_source_and_counts(self) -> None:
        row = {
            "host": "splunk-attack-data/attack_techniques/T1059/demo/HOST1",
            "window_start": "2024-01-01T10:00:00+00:00",
            "window_minutes": "1.5",
            **{family: 0 for family in FAMILIES},
            "label": 1,
            "total_events": 12,
            **{signal: 0 for signal in SIGNALS},
            "baseline_total_events": 0,
            "baseline_minutes": "1.5",
            **{f"baseline_{family}": 0 for family in FAMILIES},
            **{f"baseline_{signal}": 0 for signal in SIGNALS},
            "source": "splunk-attack-data",
        }
        row["process"] = 5
        row["script_block"] = 2
        wrong_source = dict(row, host="wrong", source="other-source")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.csv"
            with open(path, "w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=builder.OUTPUT_FIELDS)
                writer.writeheader()
                writer.writerow(row)
                writer.writerow(wrong_source)
            loaded = process.load_splunk_rows(path)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(
            loaded[0]["host"],
            "splunk-attack-data/attack_techniques/T1059/demo/HOST1",
        )
        self.assertEqual(loaded[0]["source"], "splunk-attack-data")
        self.assertEqual(loaded[0]["label"], 1)
        self.assertEqual(loaded[0]["process"], 5)
        self.assertEqual(loaded[0]["script_block"], 2)
        self.assertEqual(loaded[0]["total_events"], 12)


if __name__ == "__main__":
    unittest.main()
