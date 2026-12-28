"""Capabilities probe, stdio protocol, Emitter and JobContext contract tests."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from support import (
    ENGINE_DIR,
    captured_stdout,
    cmdline_training_frame,
    make_ctx,
    parse_protocol_lines,
    train_synthetic_model,
    write_csv,
)

import capabilities
from capabilities import (
    _module_available,
    _volatility_binary,
    _volatility_version,
    _which,
    probe_capabilities,
)
from context import Emitter, JobContext, JobError, compact_utc, sha256_file, utc_now

ENGINE_MAIN = ENGINE_DIR / "__main__.py"


def run_sidecar(args: list[str] | None = None, *, raw: str | None = None, timeout: int = 120):
    environment = os.environ.copy()
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(ENGINE_MAIN), *(args or [])],
        input=raw if raw is not None else "",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=environment,
        check=False,
    )


class CapabilityProbeTests(unittest.TestCase):
    def test_live_probe_reports_honest_shape(self):
        result = probe_capabilities(run_probes=False)
        expected_keys = {
            "platform",
            "python_version",
            "backend_available",
            "xgboost_available",
            "evtx_available",
            "volatility_available",
            "memory_plugins",
            "wevtutil_available",
            "powershell_available",
            "memory_requires_volatility",
            "read_only",
            "reasons",
            "tools",
        }
        self.assertTrue(expected_keys.issubset(result))
        self.assertEqual(set(result["tools"]), {"wevtutil", "powershell", "volatility", "volatility_prefix"})
        self.assertIn("profiles", result["memory_plugins"])
        self.assertIn("optional_plugins", result["memory_plugins"])
        self.assertIn("gated_plugins", result["memory_plugins"])
        self.assertIn("error", result["memory_plugins"])
        if not result["volatility_available"]:
            self.assertTrue(result["memory_plugins"]["error"])
            self.assertEqual(result["memory_plugins"]["discovered_count"], 0)
        self.assertEqual(result["python_version"], platform.python_version())
        self.assertIn(platform.system(), result["platform"])
        self.assertIn(platform.machine(), result["platform"])
        self.assertTrue(result["read_only"])
        self.assertTrue(result["memory_requires_volatility"])
        self.assertTrue(result["xgboost_available"])
        self.assertTrue(result["backend_available"])
        self.assertIsInstance(result["reasons"], list)
        self.assertTrue(all(isinstance(reason, str) for reason in result["reasons"]))
        self.assertNotIn("xgboost_version", result)
        self.assertIsInstance(result["tools"]["volatility_prefix"], list)

    def test_probe_with_runtime_probes_reports_xgboost_version(self):
        result = probe_capabilities(run_probes=True)
        self.assertTrue(result["xgboost_available"])
        self.assertIsInstance(result.get("xgboost_version"), str)
        self.assertTrue(result["xgboost_version"].strip())

    def test_all_dependencies_and_tools_missing_on_windows(self):
        module_map = {
            "xgboost": False,
            "pandas": False,
            "numpy": False,
            "sklearn": False,
            "evtx": False,
        }
        with (
            mock.patch.object(capabilities.os, "name", "nt"),
            mock.patch.object(capabilities, "_module_available", side_effect=lambda name: module_map.get(name, False)),
            mock.patch.object(capabilities.shutil, "which", return_value=None),
            mock.patch.object(capabilities, "_volatility_binary", return_value=(None, [])),
        ):
            result = probe_capabilities(run_probes=True)
        self.assertFalse(result["xgboost_available"])
        self.assertFalse(result["backend_available"])
        self.assertFalse(result["evtx_available"])
        self.assertFalse(result["volatility_available"])
        self.assertFalse(result["wevtutil_available"])
        self.assertFalse(result["powershell_available"])
        self.assertEqual(result["tools"], {
            "wevtutil": None,
            "powershell": None,
            "volatility": None,
            "volatility_prefix": [],
        })
        joined = " ".join(result["reasons"])
        self.assertIn("xgboost is not installed", joined)
        self.assertIn("numpy/pandas are required", joined)
        self.assertIn("scikit-learn is required", joined)
        self.assertIn("python-evtx is not installed", joined)
        self.assertIn("wevtutil is not on PATH", joined)
        self.assertIn("PowerShell is not on PATH", joined)
        self.assertIn("Volatility 3 (vol) is not installed", joined)
        self.assertNotIn("Live Windows event/command-line acquisition", joined)
        self.assertNotIn("xgboost_version", result)

    def test_non_windows_reports_platform_limitations_honestly(self):
        with (
            mock.patch.object(capabilities.os, "name", "posix"),
            mock.patch.object(capabilities, "_module_available", return_value=True),
            mock.patch.object(capabilities.shutil, "which", return_value=None),
            mock.patch.object(capabilities, "_volatility_binary", return_value=(None, [])),
        ):
            result = probe_capabilities(run_probes=False)
        self.assertTrue(result["backend_available"])
        self.assertTrue(result["xgboost_available"])
        self.assertFalse(result["wevtutil_available"])
        self.assertFalse(result["powershell_available"])
        self.assertFalse(result["volatility_available"])
        joined = " ".join(result["reasons"])
        self.assertIn("Live Windows event/command-line acquisition is only available on Windows.", joined)
        self.assertIn("Volatility 3 (vol) is not installed", joined)
        self.assertNotIn("wevtutil is not on PATH", joined)
        self.assertNotIn("PowerShell is not on PATH", joined)
        self.assertNotIn("xgboost is not installed", joined)

    def test_volatility_binary_prefers_explicit_override(self):
        with tempfile.TemporaryDirectory() as directory:
            primary = Path(directory) / "vol-custom.exe"
            primary.write_bytes(b"MZ")
            secondary = Path(directory) / "vol-secondary.exe"
            secondary.write_bytes(b"MZ")
            with mock.patch.dict(
                os.environ,
                {"FORENSIC_VOLATILITY_BIN": str(primary), "VOLATILITY_BIN": ""},
                clear=False,
            ):
                self.assertEqual(_volatility_binary(), (str(primary), []))
            with mock.patch.dict(
                os.environ,
                {"FORENSIC_VOLATILITY_BIN": "", "VOLATILITY_BIN": str(secondary)},
                clear=False,
            ):
                self.assertEqual(_volatility_binary(), (str(secondary), []))
            missing = str(Path(directory) / "missing.exe")
            with (
                mock.patch.dict(
                    os.environ,
                    {"FORENSIC_VOLATILITY_BIN": missing, "VOLATILITY_BIN": ""},
                    clear=False,
                ),
                mock.patch.object(capabilities, "_which", return_value=None),
            ):
                self.assertEqual(_volatility_binary(), (None, []))

    def test_volatility_binary_wraps_python_scripts(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "vol.py"
            script.write_text("print('volatility')\n", encoding="utf-8")
            with (
                mock.patch.dict(os.environ, {"FORENSIC_VOLATILITY_BIN": "", "VOLATILITY_BIN": ""}, clear=False),
                mock.patch.object(capabilities, "_which", return_value=None),
            ):
                self.assertEqual(_volatility_binary(str(script)), (sys.executable, [str(script)]))
        with (
            mock.patch.dict(os.environ, {"FORENSIC_VOLATILITY_BIN": "", "VOLATILITY_BIN": ""}, clear=False),
            mock.patch.object(capabilities, "_which", return_value=r"C:\tools\vol.py"),
        ):
            self.assertEqual(_volatility_binary(), (sys.executable, [r"C:\tools\vol.py"]))
        with (
            mock.patch.dict(os.environ, {"FORENSIC_VOLATILITY_BIN": "", "VOLATILITY_BIN": ""}, clear=False),
            mock.patch.object(capabilities, "_which", return_value=r"C:\tools\vol.exe"),
        ):
            self.assertEqual(_volatility_binary(), (r"C:\tools\vol.exe", []))
        with (
            mock.patch.dict(os.environ, {"FORENSIC_VOLATILITY_BIN": "", "VOLATILITY_BIN": ""}, clear=False),
            mock.patch.object(capabilities, "_which", return_value=None),
        ):
            self.assertEqual(_volatility_binary(), (None, []))

    def test_volatility_python_script_in_frozen_sidecar_needs_real_interpreter(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "vol.py"
            script.write_text("print('volatility')\n", encoding="utf-8")
            base_env = {
                "FORENSIC_VOLATILITY_BIN": str(script),
                "VOLATILITY_BIN": "",
                "FORENSIC_VOLATILITY_PYTHON": "",
                "VOLATILITY_PYTHON": "",
                "FORENSIC_PYTHON": "",
            }
            with (
                mock.patch.dict(os.environ, base_env, clear=False),
                mock.patch.object(capabilities, "_which", return_value=None),
                mock.patch.object(capabilities.sys, "frozen", True, create=True),
            ):
                with self.assertRaises(RuntimeError) as context:
                    _volatility_binary()
                self.assertIn("requires a real Python interpreter", str(context.exception))

            python = Path(directory) / "python.exe"
            python.write_bytes(b"MZ")
            with (
                mock.patch.dict(os.environ, base_env, clear=False),
                mock.patch.object(capabilities, "_which", return_value=None),
                mock.patch.object(capabilities.sys, "frozen", True, create=True),
            ):
                self.assertEqual(_volatility_binary(), (str(python), [str(script)]))

        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "vol.py"
            script.write_text("print('volatility')\n", encoding="utf-8")
            external = Path(directory) / "tools" / "python.exe"
            external.parent.mkdir(parents=True)
            external.write_bytes(b"MZ")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "FORENSIC_VOLATILITY_BIN": str(script),
                        "VOLATILITY_BIN": "",
                        "FORENSIC_VOLATILITY_PYTHON": str(external),
                        "VOLATILITY_PYTHON": "",
                        "FORENSIC_PYTHON": "",
                    },
                    clear=False,
                ),
                mock.patch.object(capabilities, "_which", return_value=None),
                mock.patch.object(capabilities.sys, "frozen", True, create=True),
            ):
                self.assertEqual(_volatility_binary(), (str(external), [str(script)]))

    def test_volatility_version_probe_checks_a_real_runnable_tool(self):
        ok = mock.Mock(returncode=0, stdout=b"Volatility 3 Framework 2.28.2\nusage: vol.exe", stderr=b"")
        with mock.patch.object(capabilities.subprocess, "run", return_value=ok) as run:
            self.assertEqual(_volatility_version(r"C:\tools\vol.exe", []), "Volatility 3 Framework 2.28.2")
        self.assertEqual(run.call_args.args[0], [r"C:\tools\vol.exe", "--help"])
        failing = mock.Mock(returncode=2, stdout=b"", stderr=b"not volatility")
        with mock.patch.object(capabilities.subprocess, "run", return_value=failing):
            with self.assertRaises(RuntimeError):
                _volatility_version(r"C:\tools\fake.exe", [])
        not_vol = mock.Mock(returncode=0, stdout=b"python help", stderr=b"")
        with mock.patch.object(capabilities.subprocess, "run", return_value=not_vol):
            with self.assertRaises(RuntimeError):
                _volatility_version(r"C:\tools\python.exe", [])

    def test_probe_reports_unrunnable_volatility_instead_of_claiming_available(self):
        module_map = {"xgboost": False, "pandas": True, "numpy": True, "sklearn": True, "evtx": True}
        with (
            mock.patch.object(capabilities, "_module_available", side_effect=lambda name: module_map.get(name, False)),
            mock.patch.object(capabilities, "_volatility_binary", return_value=(r"C:\tools\vol.exe", [])),
            mock.patch.object(capabilities, "_volatility_probe", side_effect=RuntimeError("not a real vol")),
        ):
            result = probe_capabilities(run_probes=True)
        self.assertFalse(result["volatility_available"])
        self.assertIsNone(result["volatility_version"])
        self.assertIsNone(result["tools"]["volatility"])
        joined = " ".join(result["reasons"])
        self.assertIn("could not be started", joined)
        self.assertIn("not a real vol", joined)
        self.assertFalse(result["memory_plugins"]["discovered"])
        self.assertEqual(result["memory_plugins"]["discovered_count"], 0)
        self.assertIn("not a real vol", result["memory_plugins"]["error"])

    def test_probe_reports_curated_plugin_catalog_availability(self):
        module_map = {"xgboost": False, "pandas": True, "numpy": True, "sklearn": True, "evtx": True}
        with (
            mock.patch.object(capabilities, "_module_available", side_effect=lambda name: module_map.get(name, False)),
            mock.patch.object(capabilities, "_volatility_binary", return_value=(r"C:\tools\vol.exe", [])),
            mock.patch.object(
                capabilities,
                "_volatility_probe",
                return_value=(
                    "Volatility 3 Framework 2.28.2",
                    ["windows.info", "windows.pslist", "windows.malfind"],
                ),
            ),
        ):
            result = probe_capabilities(run_probes=True)
        self.assertTrue(result["volatility_available"])
        summary = result["memory_plugins"]
        self.assertTrue(summary["discovered"])
        self.assertEqual(summary["discovered_count"], 3)
        self.assertIsNone(summary["error"])
        self.assertTrue(summary["profiles"]["fast"]["available"])
        self.assertEqual(summary["profiles"]["fast"]["missing_plugins"], [])
        self.assertFalse(summary["profiles"]["full"]["available"])
        self.assertIn("windows.dlllist", summary["profiles"]["full"]["missing_plugins"])
        optional = {item["name"]: item for item in summary["optional_plugins"]}
        self.assertTrue(optional["windows.psscan"]["available"] is False)
        self.assertTrue(optional["windows.psscan"]["selectable"])
        gated = {item["name"]: item for item in summary["gated_plugins"]}
        self.assertFalse(gated["windows.yarascan"]["selectable"])
        self.assertTrue(gated["windows.yarascan"]["requires_config"])

    def test_which_and_module_availability_helpers(self):
        with mock.patch.object(capabilities.shutil, "which", return_value="/usr/bin/example"):
            self.assertEqual(_which("example"), "/usr/bin/example")
        with mock.patch.object(capabilities.shutil, "which", return_value=None):
            # Real filesystem Scripts dir will not contain this unique fake name.
            self.assertIsNone(_which("forensic-definitely-missing-tool-xyz"))
        self.assertTrue(_module_available("json"))
        self.assertFalse(_module_available("forensic_definitely_missing_module_xyz"))


class EmitterTests(unittest.TestCase):
    def test_emitter_writes_job_scoped_json_lines_and_clamps_progress(self):
        emitter = Emitter("job-emitter-1")
        with captured_stdout() as buffer:
            emitter.phase("validate", "Validating schema", 0.23456)
            emitter.phase("validate", "No progress")
            emitter.phase("clamped-high", "Too high", 7.5)
            emitter.phase("clamped-low", "Too low", -3)
            emitter.progress(0.5, "Halfway")
            emitter.progress(1.5)
            emitter.progress(-0.25, "Negative")
            emitter.log("hello", "warn")
            emitter.log("plain")
            emitter.result({"engine": "eventlog", "note": "café"})
            emitter.error("boom")
            emitter.done()
            emitter.done(False)
            raw_output = buffer.getvalue()
        self.assertTrue(raw_output.isascii())
        events = parse_protocol_lines(raw_output)
        self.assertEqual(len(events), 13)
        self.assertTrue(all(event["type"] and event["job_id"] == "job-emitter-1" for event in events))
        self.assertEqual(
            events[0],
            {
                "type": "phase",
                "job_id": "job-emitter-1",
                "phase": "validate",
                "label": "Validating schema",
                "progress": 0.2346,
            },
        )
        self.assertEqual(
            events[1],
            {"type": "phase", "job_id": "job-emitter-1", "phase": "validate", "label": "No progress"},
        )
        self.assertEqual(events[2]["progress"], 1.0)
        self.assertEqual(events[3]["progress"], 0.0)
        self.assertEqual(
            events[4],
            {"type": "progress", "job_id": "job-emitter-1", "progress": 0.5, "label": "Halfway"},
        )
        self.assertEqual(events[5], {"type": "progress", "job_id": "job-emitter-1", "progress": 1.0})
        self.assertEqual(events[6]["progress"], 0.0)
        self.assertEqual(
            events[7],
            {"type": "log", "job_id": "job-emitter-1", "level": "warn", "message": "hello"},
        )
        self.assertEqual(events[8]["level"], "info")
        self.assertEqual(events[9]["data"], {"engine": "eventlog", "note": "café"})
        self.assertEqual(events[10], {"type": "error", "job_id": "job-emitter-1", "message": "boom"})
        self.assertEqual(events[11], {"type": "done", "job_id": "job-emitter-1", "ok": True})
        self.assertEqual(events[12], {"type": "done", "job_id": "job-emitter-1", "ok": False})

    def test_emitter_coerces_job_id_to_string(self):
        emitter = Emitter(42)  # type: ignore[arg-type]
        with captured_stdout() as buffer:
            emitter.done(True)
        self.assertEqual(
            parse_protocol_lines(buffer.getvalue()),
            [{"type": "done", "job_id": "42", "ok": True}],
        )


class ProtocolSubprocessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name).resolve() / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)

    def assert_protocol(self, completed, job_id: str) -> list[dict]:
        stdout = completed.stdout.strip()
        self.assertTrue(stdout, f"expected protocol output; stderr={completed.stderr!r}")
        events = parse_protocol_lines(stdout)
        self.assertTrue(events)
        for event in events:
            self.assertIn("type", event)
            self.assertEqual(event.get("job_id"), job_id)
        self.assertEqual(events[-1]["type"], "done")
        return events

    def test_capabilities_flag_emits_result_and_done(self):
        completed = run_sidecar(["--capabilities"])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        events = self.assert_protocol(completed, "capabilities")
        self.assertEqual([event["type"] for event in events], ["result", "done"])
        data = events[0]["data"]
        self.assertTrue(data["read_only"])
        self.assertTrue(data["memory_requires_volatility"])
        self.assertIn("tools", data)
        self.assertIn("reasons", data)
        self.assertTrue(data["backend_available"])
        self.assertIn("xgboost_version", data)
        self.assertTrue(events[1]["ok"])

    def test_capabilities_action_uses_request_job_id(self):
        request = {"job_id": "job-cap-action", "action": "capabilities"}
        completed = run_sidecar(raw=json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        events = self.assert_protocol(completed, "job-cap-action")
        self.assertEqual([event["type"] for event in events], ["result", "done"])
        self.assertTrue(events[1]["ok"])

    def test_sidecar_protocol_is_utf8_even_with_cp1252_host_encoding(self):
        environment = os.environ.copy()
        environment["PYTHONIOENCODING"] = "cp1252"
        environment["PYTHONUTF8"] = "0"
        request = {"job_id": "job-caf\u00e9-\u2192", "kind": "host", "payload": {}}
        raw_request = (json.dumps(request, ensure_ascii=False) + "\n").encode("utf-8")
        completed = subprocess.run(
            [sys.executable, str(ENGINE_MAIN)],
            input=raw_request,
            capture_output=True,
            timeout=60,
            env=environment,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        stdout = completed.stdout.decode("utf-8", errors="strict")
        self.assertTrue(completed.stdout.isascii())
        events = parse_protocol_lines(stdout)
        self.assertEqual([event["type"] for event in events], ["error", "done"])
        self.assertEqual(events[0]["job_id"], "job-caf\u00e9-\u2192")
        self.assertIn("Unsupported job kind: 'host'", events[0]["message"])
        self.assertFalse(events[1]["ok"])
        self.assertNotIn("UnicodeEncodeError", completed.stderr.decode("utf-8", errors="replace"))

    def test_empty_and_whitespace_stdin_exit_two(self):
        for raw in ("", "\n", "   \n"):
            with self.subTest(raw=raw):
                completed = run_sidecar(raw=raw)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout.strip(), "")
                self.assertIn("expected one JSON request line", completed.stderr)

    def test_invalid_json_exit_two(self):
        completed = run_sidecar(raw="{not valid json\n")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout.strip(), "")
        self.assertIn("invalid JSON request", completed.stderr)

    def test_non_object_request_exit_two(self):
        for raw in ("[1, 2, 3]\n", "42\n", '"text"\n', "null\n"):
            with self.subTest(raw=raw):
                completed = run_sidecar(raw=raw)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout.strip(), "")
                self.assertIn("request must be a JSON object", completed.stderr)

    def test_unsupported_kind_emits_error_and_done_false_exit_two(self):
        request = {"job_id": "job-unsupported", "kind": "host", "payload": {}}
        completed = run_sidecar(raw=json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 2)
        events = self.assert_protocol(completed, "job-unsupported")
        self.assertEqual([event["type"] for event in events], ["error", "done"])
        self.assertIn("Unsupported job kind: 'host'", events[0]["message"])
        self.assertFalse(events[1]["ok"])

        missing_kind = run_sidecar(raw=json.dumps({"job_id": "job-empty"}) + "\n")
        self.assertEqual(missing_kind.returncode, 2)
        events = self.assert_protocol(missing_kind, "job-empty")
        self.assertIn("Unsupported job kind: ''", events[0]["message"])

    def test_job_error_emits_error_done_false_exit_one(self):
        request = {
            "job_id": "job-job-error",
            "kind": "train",
            "payload": {"engine": "cmdline"},
            "workspace": str(self.workspace),
            "project_root": str(self.workspace),
        }
        completed = run_sidecar(raw=json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 1)
        events = self.assert_protocol(completed, "job-job-error")
        self.assertEqual([event["type"] for event in events], ["error", "done"])
        self.assertEqual(events[0]["message"], "No dataset_path was provided to the training job.")
        self.assertFalse(events[1]["ok"])
        self.assertNotIn("Traceback", completed.stderr)

    def test_unexpected_exception_is_reported_without_corrupting_stdout(self):
        request = {
            "job_id": "job-crash",
            "kind": "train",
            "payload": ["not", "a", "mapping"],
            "workspace": str(self.workspace),
            "project_root": str(self.workspace),
        }
        completed = run_sidecar(raw=json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 1)
        events = self.assert_protocol(completed, "job-crash")
        self.assertEqual([event["type"] for event in events], ["error", "done"])
        self.assertIn("AttributeError", events[0]["message"])
        self.assertFalse(events[1]["ok"])
        self.assertIn("Traceback", completed.stderr)

    def test_train_job_round_trip(self):
        dataset = write_csv(self.workspace / "datasets" / "cmdline.csv", cmdline_training_frame())
        request = {
            "job_id": "proto-train-1",
            "kind": "train",
            "payload": {
                "engine": "cmdline",
                "dataset_path": str(dataset),
                "params": {"n_estimators": 10, "max_depth": 2, "learning_rate": 0.3, "seed": 7},
            },
            "workspace": str(self.workspace),
            "project_root": str(self.workspace),
            "db_path": str(self.workspace / "unused.db"),
            "code_commit": "abc1234",
        }
        completed = run_sidecar(raw=json.dumps(request) + "\n")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        events = self.assert_protocol(completed, "proto-train-1")
        types = [event["type"] for event in events]
        self.assertIn("phase", types)
        self.assertIn("progress", types)
        self.assertIn("log", types)
        self.assertEqual(types.count("result"), 1)
        self.assertNotIn("error", types)
        self.assertTrue(events[-1]["ok"])
        result_events = [event for event in events if event["type"] == "result"]
        self.assertEqual(len(result_events), 1)
        result = result_events[0]["data"]
        self.assertTrue(result["candidate_only"])
        self.assertEqual(result["engine"], "cmdline")
        self.assertEqual(result["rows"], 24)
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertRegex(result["candidate_id"], r"^cand-cmdline-\d{8}T\d{6}Z-[0-9a-f]{8}$")
        self.assertEqual(result["manifest"]["code_commit"], "abc1234")
        self.assertEqual(result["dataset_sha256"], sha256_file(dataset))
        model_path = Path(result["model_path"])
        manifest_path = Path(result["manifest_path"])
        self.assertTrue(model_path.is_file())
        self.assertTrue(manifest_path.is_file())
        self.assertTrue(str(model_path).startswith(str((self.workspace / "candidates").resolve())))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["model"]["sha256"], sha256_file(model_path))
        self.assertEqual(manifest["model"]["path"], str(model_path))


class JobContextTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # Resolve the temp root so expectations match JobContext, which
        # resolves its workspace/project roots (Windows runners expose
        # short 8.3 paths such as RUNNER~1 in TEMP).
        self.root = Path(self._tmp.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "project"
        self.project.mkdir(parents=True, exist_ok=True)

    def test_workspace_and_project_roots_are_resolved(self):
        ctx = make_ctx(self.workspace, project_root=self.project)
        self.assertEqual(ctx.workspace, self.workspace.resolve())
        self.assertEqual(ctx.project_root, self.project.resolve())

    def test_db_path_resolution_and_defaults(self):
        ctx = make_ctx(self.workspace, project_root=self.project)
        self.assertEqual(ctx.db_path, self.workspace / "data" / "cases.db")

        (self.workspace / "workspace.db").write_bytes(b"db")
        ctx = make_ctx(self.workspace)
        self.assertEqual(ctx.db_path, self.workspace / "workspace.db")

        (self.workspace / "cases.db").write_bytes(b"db")
        ctx = make_ctx(self.workspace)
        self.assertEqual(ctx.db_path, self.workspace / "cases.db")

        data_dir = self.workspace / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "cases.db").write_bytes(b"db")
        ctx = make_ctx(self.workspace)
        self.assertEqual(ctx.db_path, data_dir / "cases.db")

        relative = make_ctx(self.workspace, db_path="relative/cases.db")
        self.assertEqual(relative.db_path, self.workspace / "relative" / "cases.db")
        absolute = make_ctx(self.workspace, db_path=data_dir / "cases.db")
        self.assertEqual(absolute.db_path.resolve(), (data_dir / "cases.db").resolve())

    def test_resolve_path_searches_workspace_models_and_backend(self):
        ctx = make_ctx(self.workspace, project_root=self.project)
        self.assertIsNone(ctx.resolve_path(None))
        self.assertIsNone(ctx.resolve_path(""))

        dataset = self.workspace / "datasets" / "train.csv"
        dataset.parent.mkdir(parents=True, exist_ok=True)
        dataset.write_text("a,b\n", encoding="utf-8")
        self.assertEqual(ctx.resolve_path("datasets/train.csv"), dataset)
        self.assertEqual(ctx.resolve_path(str(dataset)), dataset)

        synced = self.workspace / "models" / "synced.json"
        synced.parent.mkdir(parents=True, exist_ok=True)
        synced.write_text("{}", encoding="utf-8")
        self.assertEqual(ctx.resolve_path("synced.json"), synced)
        self.assertEqual(ctx.resolve_path("synced.json"), synced)
        self.assertEqual(
            ctx.resolve_path(str(self.root / "elsewhere" / "synced.json")),
            synced,
        )

        backend_model = self.project / "backend" / "app" / "models" / "backend.json"
        backend_model.parent.mkdir(parents=True, exist_ok=True)
        backend_model.write_text("{}", encoding="utf-8")
        self.assertEqual(ctx.resolve_path("backend.json"), backend_model)

        missing_relative = ctx.resolve_path("nope/missing.csv")
        self.assertEqual(missing_relative, self.workspace / "nope" / "missing.csv")
        missing_absolute = self.root / "absolute" / "missing.json"
        self.assertEqual(ctx.resolve_path(str(missing_absolute)), missing_absolute)

    def test_resolve_path_searches_bundled_model_roots_for_empty_workspace(self):
        appdata = self.root / "appdata"
        appdata.mkdir()
        bundled = self.root / "installed" / "resources" / "models"
        bundled.mkdir(parents=True)
        model = bundled / "bundled_only_eventlog_model.json"
        model.write_text("{}", encoding="utf-8")
        ctx = make_ctx(
            appdata,
            project_root=appdata,
            extra={"model_roots": [str(bundled)]},
        )
        self.assertEqual(
            ctx.resolve_path("backend/app/models/bundled_only_eventlog_model.json"),
            model,
        )
        self.assertEqual(ctx.resolve_path("bundled_only_eventlog_model.json"), model)

    def test_connect_requires_existing_database_and_is_query_only(self):
        ctx = make_ctx(self.workspace, db_path=self.workspace / "missing.db")
        with self.assertRaises(JobError) as error:
            ctx.connect()
        self.assertIn("Workstation database not found", str(error.exception))

        db_path = self.workspace / "cases.db"
        import sqlite3

        connection = sqlite3.connect(str(db_path))
        try:
            connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            connection.execute("INSERT INTO items(id, name) VALUES (1, 'alpha')")
            connection.commit()
        finally:
            connection.close()
        ctx = make_ctx(self.workspace, db_path=db_path)
        connection = ctx.connect()
        try:
            row = connection.execute("SELECT * FROM items WHERE id = 1").fetchone()
            self.assertEqual(row["name"], "alpha")
            self.assertIsInstance(row, sqlite3.Row)
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("INSERT INTO items(id, name) VALUES (2, 'beta')")
        finally:
            connection.close()

    def test_load_model_loads_feature_names_caches_and_reports_errors(self):
        feature_names = ["alpha", "beta", "gamma"]
        model_path = train_synthetic_model(
            self.workspace / "models" / "cached_model.json", feature_names
        )
        ctx = make_ctx(self.workspace)
        digest = sha256_file(model_path)
        model = {
            "id": 7,
            "engine": "cmdline",
            "path": str(model_path),
            "sha256": digest.upper(),
        }
        booster, features, resolved = ctx.load_model(model)
        self.assertEqual(features, feature_names)
        self.assertEqual(resolved.resolve(), model_path.resolve())
        boosted_again, features_again, resolved_again = ctx.load_model(model)
        self.assertIs(boosted_again, booster)
        self.assertEqual(features_again, feature_names)
        self.assertEqual(resolved_again, resolved)
        self.assertEqual(len(ctx._model_cache), 1)

        with self.assertRaises(JobError) as error:
            ctx.load_model({
                "id": 10,
                "engine": "cmdline",
                "path": str(model_path),
                "sha256": "0" * 64,
            })
        self.assertIn("integrity check failed", str(error.exception))
        self.assertIn("cmdline model #10", str(error.exception))

        with self.assertRaises(JobError) as error:
            ctx.load_model({"id": 8, "engine": "cmdline", "path": "missing-model.json"})
        message = str(error.exception)
        self.assertIn("Active model artifact is missing for cmdline model #8", message)
        self.assertIn("missing-model.json", message)

        corrupt = self.workspace / "models" / "corrupt_model.json"
        corrupt.write_text("this is not an xgboost model", encoding="utf-8")
        with self.assertRaises(JobError) as error:
            ctx.load_model({"id": 9, "engine": "cmdline", "path": str(corrupt)})
        self.assertIn("Could not load model artifact corrupt_model.json", str(error.exception))

    def test_load_model_scores_from_bundled_resources_in_appdata_workspace(self):
        appdata = self.root / "appdata-empty"
        appdata.mkdir()
        bundled = self.root / "installed" / "resources" / "models"
        bundled.mkdir(parents=True)
        feature_names = ["alpha", "beta", "gamma"]
        model_path = train_synthetic_model(
            self.workspace / "models" / "eventlog_bundle.json", feature_names
        )
        bundled_model = bundled / "bundled_only_eventlog_model.json"
        bundled_model.write_bytes(model_path.read_bytes())
        ctx = make_ctx(
            appdata,
            project_root=appdata,
            extra={"model_roots": [str(bundled)]},
        )
        model = {
            "id": 10,
            "engine": "eventlog",
            "path": "backend/app/models/bundled_only_eventlog_model.json",
            "sha256": sha256_file(bundled_model),
        }
        booster, features, resolved = ctx.load_model(model)
        self.assertEqual(features, feature_names)
        self.assertEqual(resolved, bundled_model)
        self.assertIsNotNone(booster)

    def test_validation_warnings_and_model_metadata(self):
        ctx = make_ctx(self.workspace)
        self.assertEqual(ctx.validation_warnings({"validation_status": "validated_oof"}), [])
        self.assertEqual(ctx.validation_warnings({"validation_status": "holdout_independent"}), [])
        unvalidated = ctx.validation_warnings({"validation_status": "failed_test", "validation_note": "Note."})
        self.assertEqual(len(unvalidated), 1)
        self.assertIn("failed its held-out validation", unvalidated[0])
        self.assertIn("Note.", unvalidated[0])
        prefixed = ctx.validation_warnings(
            {"validation_status": "unvalidated", "validation_note": "Review."}, prefix="Warning: "
        )
        self.assertTrue(prefixed[0].startswith("Warning: "))
        self.assertIn("not out-of-fold validated", prefixed[0])
        metadata = ctx.model_metadata(
            {
                "id": 3,
                "engine": "eventlog",
                "version": "v1",
                "path": "models/x.json",
                "validation_status": "validated_oof",
                "validation_note": None,
                "feature_schema_version": "eventlog-derived-v2",
                "metrics_json": '{"roc_auc": 0.91}',
            }
        )
        self.assertEqual(metadata["id"], 3)
        self.assertEqual(metadata["metrics"], {"roc_auc": 0.91})
        broken_metrics = ctx.model_metadata({"metrics_json": "not-json"})
        self.assertIsNone(broken_metrics["metrics"])

    def test_utility_timestamps_and_sha256(self):
        now = utc_now()
        self.assertTrue(now.endswith("Z"))
        self.assertRegex(now, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        compact = compact_utc()
        self.assertRegex(compact, r"^\d{8}T\d{6}Z$")
        sample = self.root / "abc.bin"
        sample.write_bytes(b"abc")
        self.assertEqual(
            sha256_file(sample),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            hashlib.sha256(b"abc").hexdigest(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )


if __name__ == "__main__":
    unittest.main()
