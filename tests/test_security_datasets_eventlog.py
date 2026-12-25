"""Tests for the OTRF Security-Datasets event-log training adapter.

Run with::

    python -m unittest tests.test_security_datasets_eventlog -v
"""
from __future__ import annotations

import csv
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_security_datasets_eventlog as builder  # noqa: E402
import process_eventlog_dataset as process  # noqa: E402
from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS  # noqa: E402

PREFIX = "Security-Datasets-master/datasets/"


def record(
    timestamp: str,
    event_id: int,
    host: str = "HOST1",
    channel: str = "Microsoft-Windows-Sysmon/Operational",
) -> str:
    return json.dumps({
        "EventTime": timestamp,
        "EventID": event_id,
        "Channel": channel,
        "Hostname": host,
    })


def zip_bytes(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def tar_gz_bytes(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, content in files.items():
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    return buffer.getvalue()


def fresh_stats() -> dict:
    return {
        "candidate_archives": 0,
        "archives_seen": 0,
        "captures_with_events": 0,
        "duplicate_archives_skipped": 0,
        "duplicate_events_skipped": 0,
        "duplicate_details": [],
        "empty_archives": 0,
        "archives_by_kind": {},
        "skipped_nonlog_members": 0,
        "skipped_macos_members": 0,
        "events_scanned": 0,
        "windows_events": 0,
        "non_windows_events": 0,
        "unparsed_timestamps": 0,
        "unparsed_records": 0,
        "failed_members": 0,
        "failed_details": [],
    }


class CandidateFilterTests(unittest.TestCase):
    def test_windows_candidates_are_selected(self) -> None:
        selected = {
            f"{PREFIX}atomic/windows/credential_access/host/demo.zip":
                "atomic-windows",
            f"{PREFIX}atomic/windows/persistence/host/demo.tar.gz":
                "atomic-windows",
            f"{PREFIX}compound/apt29/day1/apt29_evals_day1_manual.zip":
                "compound-apt29",
            f"{PREFIX}compound/apt29/day2/apt29_evals_day2_manual.zip":
                "compound-apt29",
            f"{PREFIX}compound/windows/apt3/empire_apt3.tar.gz":
                "compound-apt3",
            f"{PREFIX}compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip":
                "compound-lsass",
            f"{PREFIX}compound/Log4Shell/sysmon_log4shell_cve2021_44228_jndi.zip":
                "compound-log4shell-windows",
            f"{PREFIX}compound/Log4Shell/securityauditing_log4shell_cve2021_44228_jndi.zip":
                "compound-log4shell-windows",
            f"{PREFIX}compound/GoldenSAMLADFSMailAccess/WindowsEvents.Zip":
                "compound-goldensaml-windows",
        }
        for member, expected in selected.items():
            self.assertEqual(builder.candidate_kind(member), expected, member)

    def test_non_windows_and_non_candidates_are_ignored(self) -> None:
        ignored = [
            f"{PREFIX}atomic/aws/collection/ec2_proxy_s3_exfiltration.zip",
            f"{PREFIX}atomic/linux/discovery/host/sh_arp_cache.zip",
            f"{PREFIX}compound/apt29/day1/pcaps/apt29_day1.zip",
            f"{PREFIX}compound/LSASS_campaign_01/metasploit_lsass_pcapng.zip",
            f"{PREFIX}compound/GoldenSAMLADFSMailAccess/AADAuditEvents.Zip",
            f"{PREFIX}compound/GoldenSAMLADFSMailAccess/OfficeActivityEvents.Zip",
            f"{PREFIX}compound/Log4Shell/syslog_sysmon_log4shell.zip",
            f"{PREFIX}atomic/windows/credential_access/host/readme.txt",
        ]
        for member in ignored:
            self.assertIsNone(builder.candidate_kind(member), member)

    def test_non_windows_channels_are_ignored(self) -> None:
        self.assertTrue(builder.is_windows_channel("Security"))
        self.assertTrue(
            builder.is_windows_channel("Microsoft-Windows-Sysmon/Operational")
        )
        self.assertFalse(builder.is_windows_channel("Linux-Sysmon/Operational"))
        self.assertFalse(builder.is_windows_channel("linux-sysmon"))
        self.assertFalse(builder.is_windows_channel(""))


class ArchiveBuildTests(unittest.TestCase):
    def _archive(self) -> zipfile.ZipFile:
        buffer = io.BytesIO()
        log1 = (
            record("2024-01-01 10:00:00", 1, "HOST1")
            + "\n"
            + record("2024-01-01 10:02:00", 8, "HOST1")
            + "\n"
            + record("2024-01-01 10:01:00", 3, "HOST2")
            + "\n"
        )
        with zipfile.ZipFile(buffer, "w") as archive:
            # Candidate 1: nested host ZIP with two hosts and a macOS member.
            archive.writestr(
                f"{PREFIX}atomic/windows/credential_access/host/a_demo.zip",
                zip_bytes({
                    "demo_2020.json": log1,
                    "__MACOSX/._demo_2020.json": "junk",
                    "notes.txt": "ignored non-log member",
                }),
            )
            # Candidate 2: duplicate inner content under another path.
            archive.writestr(
                f"{PREFIX}atomic/windows/lateral_movement/host/b_dup.zip",
                zip_bytes({"copy_2020.json": log1}),
            )
            # Candidate 3: nested tar.gz capture with another host.
            archive.writestr(
                f"{PREFIX}atomic/windows/persistence/host/tar_demo.tar.gz",
                tar_gz_bytes({
                    "tar_demo.json": (
                        record("2024-01-01 11:00:00", 1, "HOST3")
                        + "\n"
                        + record(
                            "2024-01-01 11:05:00", 4688, "HOST3",
                            "Security",
                        )
                        + "\n"
                        + record(
                            "2024-01-01 11:01:00", 1, "LINUXHOST",
                            "Linux-Sysmon/Operational",
                        )
                        + "\n"
                    ),
                }),
            )
            # Candidate 4: compound APT29 archive with one host.
            archive.writestr(
                f"{PREFIX}compound/apt29/day1/apt29_evals_day1_manual.zip",
                zip_bytes({
                    "apt29.json": record("2024-01-01 12:00:00", 1102, "DC01", "Security"),
                }),
            )
            # Non-candidate Linux archive: must not contribute rows.
            archive.writestr(
                f"{PREFIX}atomic/linux/discovery/host/sh_arp_cache.zip",
                zip_bytes({"linux.log": record("2024-01-01 12:00:00", 1, "NOPE")}),
            )
        buffer.seek(0)
        return zipfile.ZipFile(buffer)

    def test_build_groups_by_capture_and_host_and_deduplicates(self) -> None:
        stats = fresh_stats()
        with self._archive() as archive:
            rows = builder.build_rows(archive, stats)

        self.assertEqual(stats["candidate_archives"], 4)
        self.assertEqual(stats["captures_with_events"], 3)
        self.assertEqual(stats["duplicate_archives_skipped"], 1)
        self.assertEqual(stats["duplicate_events_skipped"], 3)
        self.assertEqual(stats["skipped_macos_members"], 1)
        self.assertEqual(stats["skipped_nonlog_members"], 1)
        self.assertEqual(stats["non_windows_events"], 1)
        self.assertEqual(stats["windows_events"], 6)

        by_host = {row["host"]: row for row in rows}
        self.assertEqual(set(by_host), {
            "security-datasets/atomic/windows/credential_access/host/a_demo/HOST1",
            "security-datasets/atomic/windows/credential_access/host/a_demo/HOST2",
            "security-datasets/atomic/windows/persistence/host/tar_demo/HOST3",
            "security-datasets/compound/apt29/day1/apt29_evals_day1_manual/DC01",
        })

        host1 = by_host[
            "security-datasets/atomic/windows/credential_access/host/a_demo/HOST1"
        ]
        self.assertEqual(host1["label"], 1)
        self.assertEqual(host1["source"], "security-datasets")
        self.assertEqual(host1["total_events"], 2)
        self.assertEqual(host1["process"], 2)
        self.assertEqual(host1["injection"], 1)
        self.assertEqual(host1["baseline_total_events"], 0)
        self.assertEqual(host1["baseline_minutes"], host1["window_minutes"])
        self.assertEqual(host1["window_start"], "2024-01-01T10:00:00+00:00")
        self.assertEqual(host1["window_minutes"], 2.0)
        for field in builder.OUTPUT_FIELDS:
            self.assertIn(field, host1)
        for family in FAMILIES:
            self.assertEqual(host1[f"baseline_{family}"], 0)
        for signal in SIGNALS:
            self.assertEqual(host1[f"baseline_{signal}"], 0)

        host2 = by_host[
            "security-datasets/atomic/windows/credential_access/host/a_demo/HOST2"
        ]
        self.assertEqual(host2["total_events"], 1)
        self.assertEqual(host2["lateral"], 1)

        host3 = by_host[
            "security-datasets/atomic/windows/persistence/host/tar_demo/HOST3"
        ]
        self.assertEqual(host3["total_events"], 2)
        self.assertEqual(host3["process"], 2)
        self.assertEqual(host3["window_minutes"], 5.0)

        dc01 = by_host[
            "security-datasets/compound/apt29/day1/apt29_evals_day1_manual/DC01"
        ]
        self.assertEqual(dc01["total_events"], 1)
        self.assertEqual(dc01["antiforensics"], 1)
        self.assertEqual(dc01["log_clear"], 1)


class ProcessLoaderTests(unittest.TestCase):
    def test_loader_reads_security_csv_with_host_source_and_counts(self) -> None:
        row = {
            "host": "security-datasets/atomic/windows/demo/HOST1",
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
            "source": "security-datasets",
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
            loaded = process.load_security_rows(path)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(
            loaded[0]["host"],
            "security-datasets/atomic/windows/demo/HOST1",
        )
        self.assertEqual(loaded[0]["source"], "security-datasets")
        self.assertEqual(loaded[0]["label"], 1)
        self.assertEqual(loaded[0]["process"], 5)
        self.assertEqual(loaded[0]["script_block"], 2)
        self.assertEqual(loaded[0]["total_events"], 12)


if __name__ == "__main__":
    unittest.main()
