"""Curated Volatility plugin registry, profiles and memory feature formulas."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from support import BACKEND_ROOT

from context import (
    MEMORY_FULL_FEATURES,
    MEMORY_FULL_SCHEMA,
    MEMORY_PARTIAL_FEATURES,
    MEMORY_PARTIAL_SCHEMA,
)
from memory_plugins import (
    ALL_CURATED_PLUGIN_NAMES,
    FULL_FEATURE_NAMES,
    MEMORY_PLUGIN_CATALOG,
    MEMORY_PLUGIN_PROFILES,
    NETSCAN_FEATURE_NAMES,
    OPTIONAL_PLUGIN_NAMES,
    PARTIAL_FEATURE_NAMES,
    compute_full_features,
    compute_netscan_features,
    compute_partial_features,
    normalize_optional_plugins,
    normalize_plugin_profile,
    parse_volatility_plugins,
    plugin_catalog_summary,
    plugin_spec,
    selected_plugin_names,
)

SCORING_PLUGINS = (
    "windows.pslist",
    "windows.malfind",
    "windows.dlllist",
    "windows.handles",
    "windows.ldrmodules",
    "windows.psxview",
    "windows.modules",
    "windows.svcscan",
    "windows.callbacks",
)
FAST_PLUGINS = ("windows.info", "windows.pslist", "windows.malfind")
FULL_PLUGINS = ("windows.info", *SCORING_PLUGINS)


class PluginCatalogTests(unittest.TestCase):
    def test_catalog_is_allow_listed_and_never_includes_dumping_or_bypass_plugins(self):
        names = set(ALL_CURATED_PLUGIN_NAMES)
        self.assertEqual(len(names), len(ALL_CURATED_PLUGIN_NAMES))
        self.assertTrue(
            {
                "windows.info",
                "windows.pslist",
                "windows.malfind",
                "windows.dlllist",
                "windows.handles",
                "windows.ldrmodules",
                "windows.psxview",
                "windows.modules",
                "windows.svcscan",
                "windows.callbacks",
            }.issubset(names)
        )
        for dangerous in (
            "windows.dumpfiles",
            "windows.hashdump",
            "windows.lsadump",
            "windows.cachedump",
            "windows.registry.dumpkeys",
            "windows.registry.printkey",
            "windows.strings",
        ):
            self.assertNotIn(dangerous, names)
        self.assertEqual(plugin_spec("WINDOWS.PSLIST").name, "windows.pslist")
        self.assertEqual(
            set(MEMORY_PLUGIN_CATALOG), names
        )

    def test_profiles_drive_exact_plugin_tiers_and_model_schemas(self):
        self.assertEqual(MEMORY_PLUGIN_PROFILES["fast"]["plugins"], FAST_PLUGINS)
        self.assertEqual(MEMORY_PLUGIN_PROFILES["full"]["plugins"], FULL_PLUGINS)
        self.assertEqual(MEMORY_PLUGIN_PROFILES["fast"]["schema"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(MEMORY_PLUGIN_PROFILES["full"]["schema"], MEMORY_FULL_SCHEMA)
        self.assertEqual(MEMORY_PLUGIN_PROFILES["fast"]["feature_count"], 10)
        self.assertEqual(MEMORY_PLUGIN_PROFILES["full"]["feature_count"], 49)
        self.assertEqual(set(MEMORY_PLUGIN_PROFILES), {"fast", "full"})
        self.assertEqual(tuple(FULL_FEATURE_NAMES), tuple(MEMORY_FULL_FEATURES))
        self.assertEqual(tuple(PARTIAL_FEATURE_NAMES), tuple(MEMORY_PARTIAL_FEATURES))
        self.assertEqual(len(FULL_FEATURE_NAMES), 49)
        self.assertEqual(len(PARTIAL_FEATURE_NAMES), 10)
        self.assertTrue(set(NETSCAN_FEATURE_NAMES).isdisjoint(FULL_FEATURE_NAMES))
        self.assertEqual(
            selected_plugin_names("fast"), FAST_PLUGINS
        )
        self.assertEqual(
            selected_plugin_names("full", ("windows.psscan",)),
            (*FULL_PLUGINS, "windows.psscan"),
        )

    def test_model_feature_families_cover_the_nine_scoring_plugins(self):
        features_by_plugin = {
            spec.name: spec.model_features
            for spec in MEMORY_PLUGIN_CATALOG.values()
            if spec.model_features
        }
        self.assertEqual(set(features_by_plugin), set(SCORING_PLUGINS))
        self.assertEqual(
            {name: len(features) for name, features in features_by_plugin.items()},
            {
                "windows.pslist": 5,
                "windows.malfind": 4,
                "windows.dlllist": 2,
                "windows.handles": 13,
                "windows.ldrmodules": 6,
                "windows.psxview": 8,
                "windows.modules": 1,
                "windows.svcscan": 7,
                "windows.callbacks": 3,
            },
        )
        flattened = [name for features in features_by_plugin.values() for name in features]
        self.assertEqual(len(flattened), 49)
        self.assertEqual(set(flattened), set(FULL_FEATURE_NAMES))
        self.assertTrue(MEMORY_PLUGIN_CATALOG["windows.info"].model_features == ())
        self.assertTrue(MEMORY_PLUGIN_CATALOG["windows.netscan"].model_features == ())

    def test_optional_and_gated_plugins_are_separated(self):
        self.assertEqual(len(OPTIONAL_PLUGIN_NAMES), 12)
        self.assertIn("windows.netscan", OPTIONAL_PLUGIN_NAMES)
        self.assertIn("windows.psscan", OPTIONAL_PLUGIN_NAMES)
        for name in OPTIONAL_PLUGIN_NAMES:
            spec = MEMORY_PLUGIN_CATALOG[name]
            self.assertEqual(spec.tier, "optional")
            self.assertNotIn(name, FAST_PLUGINS)
            self.assertNotIn(name, FULL_PLUGINS)
            self.assertTrue(spec.selectable)
        gated = [
            spec for spec in MEMORY_PLUGIN_CATALOG.values() if spec.tier == "gated"
        ]
        self.assertEqual(
            {spec.name for spec in gated}, {"windows.yarascan", "windows.vadyarascan"}
        )
        self.assertTrue(all(not spec.selectable for spec in gated))
        self.assertTrue(all(spec.requires_config for spec in gated))
        self.assertTrue(all(spec.name not in OPTIONAL_PLUGIN_NAMES for spec in gated))

    def test_parse_volatility_plugins_from_help_output(self):
        help_text = """\
Volatility 3 Framework 2.28.2
usage: vol.exe [-h] [-f FILE] PLUGIN ...

Plugins:
  For plugin specific options, run 'vol.exe <plugin> --help'

  PLUGIN
    banners.Banners     Attempts to identify potential linux banners in an
                        image
    linux.pslist.PsList
                        Lists processes
    windows.info.Info   Show OS & kernel details of the memory sample being
                        analyzed
    windows.pslist.PsList
    windows.PsXView.PsXView     Cross-view process checks
    windows.dumpfiles.DumpFiles
                        Dumps files from memory
    windows.yarascan.YaraScan
"""
        parsed = parse_volatility_plugins(help_text)
        self.assertEqual(
            parsed,
            [
                "banners",
                "linux.pslist",
                "windows.dumpfiles",
                "windows.info",
                "windows.pslist",
                "windows.psxview",
                "windows.yarascan",
            ],
        )
        self.assertEqual(parse_volatility_plugins("not volatility help"), [])

    def test_parse_ignores_dotted_prose_in_descriptions(self):
        help_text = """\
Volatility 3 Framework 2.28.2

Plugins:
  For plugin specific options, run 'vol.exe <plugin> --help'

  PLUGIN
    banners.Banners     Attempts to identify potential linux banners in an
                        image (e.g. Linux/Windows), vol.exe friendly.
    windows.pslist.PsList
                        Lists processes using e.g. active list.
"""
        self.assertEqual(parse_volatility_plugins(help_text), ["banners", "windows.pslist"])

    def test_parse_real_volatility_help_fixture_when_available(self):
        fixture = Path(r"C:\Users\SSD\AppData\Local\Temp\opencode\vol_help.txt")
        if not fixture.is_file():
            self.skipTest("saved vol --help fixture is not present")
        parsed = parse_volatility_plugins(fixture.read_text(encoding="utf-8", errors="replace"))
        self.assertIn("windows.info", parsed)
        self.assertIn("windows.pslist", parsed)
        self.assertIn("windows.malfind", parsed)
        self.assertIn("windows.psxview", parsed)
        self.assertIn("windows.netscan", parsed)
        self.assertNotIn("windows.info.info", parsed)
        self.assertEqual(len(parsed), 192)

    def test_catalog_summary_reports_profile_and_optional_availability(self):
        summary = plugin_catalog_summary(
            ["windows.info", "windows.pslist", "windows.malfind", "windows.psscan"]
        )
        self.assertTrue(summary["discovered"])
        self.assertTrue(summary["catalog_parsed"])
        self.assertEqual(summary["discovered_count"], 4)
        self.assertIsNone(summary["error"])
        self.assertEqual(set(summary["profiles"]), {"fast", "full"})
        fast = summary["profiles"]["fast"]
        self.assertTrue(fast["available"])
        self.assertEqual(fast["missing_plugins"], [])
        self.assertEqual(fast["schema"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(fast["feature_count"], 10)
        self.assertEqual([p["name"] for p in fast["plugins"]], list(FAST_PLUGINS))
        self.assertTrue(all(p["available"] and p["required"] for p in fast["plugins"]))
        full = summary["profiles"]["full"]
        self.assertFalse(full["available"])
        self.assertEqual(
            full["missing_plugins"], [name for name in FULL_PLUGINS if name not in {"windows.info", "windows.pslist", "windows.malfind"}]
        )
        self.assertEqual(full["schema"], MEMORY_FULL_SCHEMA)
        self.assertEqual(full["feature_count"], 49)
        optional = {item["name"]: item for item in summary["optional_plugins"]}
        self.assertEqual(tuple(optional), OPTIONAL_PLUGIN_NAMES)
        self.assertTrue(optional["windows.psscan"]["available"])
        self.assertFalse(optional["windows.psscan"]["required"])
        self.assertFalse(optional["windows.netscan"]["available"])
        gated = {item["name"]: item for item in summary["gated_plugins"]}
        self.assertEqual(set(gated), {"windows.yarascan", "windows.vadyarascan"})
        self.assertTrue(all(not item["selectable"] and item["requires_config"] for item in gated.values()))

        empty = plugin_catalog_summary([], error="vol missing")
        self.assertFalse(empty["discovered"])
        self.assertEqual(empty["discovered_count"], 0)
        self.assertEqual(empty["error"], "vol missing")
        self.assertFalse(empty["profiles"]["fast"]["available"])
        self.assertEqual(empty["profiles"]["fast"]["missing_plugins"], list(FAST_PLUGINS))
        self.assertTrue(all(not item["available"] for item in empty["optional_plugins"]))


class PluginValidationTests(unittest.TestCase):
    def test_normalize_plugin_profile(self):
        self.assertEqual(normalize_plugin_profile(None), "fast")
        self.assertEqual(normalize_plugin_profile(""), "fast")
        self.assertEqual(normalize_plugin_profile("  "), "fast")
        self.assertEqual(normalize_plugin_profile("FAST"), "fast")
        self.assertEqual(normalize_plugin_profile(" full "), "full")
        with self.assertRaises(ValueError) as context:
            normalize_plugin_profile("deep")
        self.assertIn("Unsupported memory plugin profile", str(context.exception))
        self.assertIn("fast, full", str(context.exception))

    def test_normalize_optional_plugins(self):
        self.assertEqual(normalize_optional_plugins(None), ())
        self.assertEqual(normalize_optional_plugins([]), ())
        self.assertEqual(
            normalize_optional_plugins(
                ["Windows.Netscan", "windows.psscan", "windows.netscan", "", "  "]
            ),
            ("windows.netscan", "windows.psscan"),
        )
        for value in ("windows.netscan", 42, {"windows.netscan"}, {"name": "x"}):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as context:
                    normalize_optional_plugins(value)
                self.assertIn("must be a JSON list", str(context.exception))
        for value in (
            ["windows.pslist"],
            ["windows.info"],
            ["windows.yarascan"],
            ["windows.not_a_plugin"],
            ["windows.psscan", "windows.bogus"],
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as context:
                    normalize_optional_plugins(value)
                self.assertIn("Unsupported optional memory plugin", str(context.exception))
                self.assertIn("Allowed:", str(context.exception))


class MemoryFeatureFormulaTests(unittest.TestCase):
    def test_compute_partial_features_aliases_numeric_and_empty(self):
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
        features = compute_partial_features(pslist, malfind)
        self.assertEqual(list(features), list(PARTIAL_FEATURE_NAMES))
        self.assertEqual(features, {
            "pslist.nproc": 3.0,
            "pslist.nppid": 2.0,
            "pslist.avg_threads": 40.0 / 3.0,
            "pslist.avg_handlers": 100.0,
            "handles.nhandles": 300.0,
            "handles.avg_handles_per_proc": 100.0,
            "malfind.ninjections": 3.0,
            "malfind.commitCharge": 7168.0,
            "malfind.protection": 2.0,
            "malfind.uniqueInjections": 2.0,
        })
        self.assertTrue(all(isinstance(value, float) for value in features.values()))

        empty = compute_partial_features([], [])
        self.assertEqual(list(empty), list(PARTIAL_FEATURE_NAMES))
        self.assertTrue(all(value == 0.0 for value in empty.values()))

        messy = compute_partial_features(
            [{"pid": 1, "Ppid": "4", "Threads": "nan", "Handles": "inf"}],
            [{"pid": 1, "CommitCharge": "bad", "Protection": None}],
        )
        self.assertEqual(messy["pslist.nproc"], 1.0)
        self.assertEqual(messy["pslist.nppid"], 1.0)
        self.assertEqual(messy["pslist.avg_threads"], 0.0)
        self.assertEqual(messy["pslist.avg_handlers"], 0.0)
        self.assertEqual(messy["handles.nhandles"], 0.0)
        self.assertEqual(messy["malfind.commitCharge"], 0.0)
        self.assertEqual(messy["malfind.protection"], 0.0)
        self.assertEqual(messy["malfind.uniqueInjections"], 1.0)

    def test_compute_full_features_covers_all_49_names_and_formulas(self):
        artifacts = {
            "windows.pslist": [
                {"PID": 4, "PPID": 0, "Threads": 4, "Handles": 10, "Wow64": False},
                {"PID": 100, "PPID": 4, "Threads": 8, "Handles": 20, "Wow64": "true"},
            ],
            "windows.dlllist": [
                {"PID": 4, "Name": "ntdll.dll"},
                {"PID": 4, "Name": "kernel32.dll"},
                {"PID": 100, "Name": "ntdll.dll"},
            ],
            "windows.handles": [
                {"PID": 4, "Type": "File"},
                {"PID": 4, "Type": "File"},
                {"PID": 100, "Type": "Mutant"},
                {"PID": 100, "Type": "Event"},
                {"PID": 100, "Type": "Thread"},
                {"PID": 100, "Type": "Key"},
                {"PID": 100, "Type": "ALPC Port"},
                {"PID": 100, "Type": "Section"},
                {"PID": 100, "Type": "Directory"},
            ],
            "windows.ldrmodules": [
                {"PID": 4, "InLoad": True, "InInit": True, "InMem": False},
                {"PID": 100, "InLoad": False, "InInit": False, "InMem": True},
            ],
            "windows.malfind": [
                {"PID": 100, "CommitCharge": 2048, "Protection": "PAGE_EXECUTE_READWRITE"},
                {"PID": 100, "CommitCharge": 1024, "Protection": "PAGE_EXECUTE_READ"},
            ],
            "windows.psxview": [
                {"PID": 4, "pslist": True, "psscan": True, "thrdscan": True, "csrss": True},
                {"PID": 100, "pslist": True, "psscan": False, "thrdscan": False, "csrss": False},
            ],
            "windows.modules": [{"Name": name} for name in ("ntoskrnl", "hal", "win32k", "tcpip", "ntfs")],
            "windows.svcscan": [
                {"Type": "SERVICE_KERNEL_DRIVER", "State": "SERVICE_RUNNING"},
                {"Type": "SERVICE_FILE_SYSTEM_DRIVER", "State": "SERVICE_STOPPED"},
                {"Type": "SERVICE_WIN32_OWN_PROCESS", "State": "SERVICE_RUNNING"},
                {"Type": "SERVICE_WIN32_SHARE_PROCESS", "State": "SERVICE_RUNNING"},
                {"Type": "SERVICE_WIN32_OWN_PROCESS | SERVICE_INTERACTIVE_PROCESS", "State": "SERVICE_STOPPED"},
            ],
            "windows.callbacks": [
                {"Module": "ntoskrnl.exe", "Type": "GenericKernelCallback"},
                {"Module": None, "Type": "ObjectCallback"},
            ],
        }
        features = compute_full_features(artifacts)
        self.assertEqual(list(features), list(FULL_FEATURE_NAMES))
        self.assertEqual(len(features), 49)
        expected = {
            "pslist.nproc": 2.0,
            "pslist.nppid": 2.0,
            "pslist.avg_threads": 6.0,
            "pslist.nprocs64bit": 1.0,
            "pslist.avg_handlers": 15.0,
            "dlllist.ndlls": 3.0,
            "dlllist.avg_dlls_per_proc": 1.5,
            "handles.nhandles": 9.0,
            "handles.avg_handles_per_proc": 4.5,
            "handles.nport": 1.0,
            "handles.nfile": 2.0,
            "handles.nevent": 1.0,
            "handles.ndesktop": 0.0,
            "handles.nkey": 1.0,
            "handles.nthread": 1.0,
            "handles.ndirectory": 1.0,
            "handles.nsemaphore": 0.0,
            "handles.ntimer": 0.0,
            "handles.nsection": 1.0,
            "handles.nmutant": 1.0,
            "ldrmodules.not_in_load": 1.0,
            "ldrmodules.not_in_init": 1.0,
            "ldrmodules.not_in_mem": 1.0,
            "ldrmodules.not_in_load_avg": 0.5,
            "ldrmodules.not_in_init_avg": 0.5,
            "ldrmodules.not_in_mem_avg": 0.5,
            "malfind.ninjections": 2.0,
            "malfind.commitCharge": 3072.0,
            "malfind.protection": 1.0,
            "malfind.uniqueInjections": 1.0,
            "psxview.not_in_pslist": 0.0,
            "psxview.not_in_eprocess_pool": 1.0,
            "psxview.not_in_ethread_pool": 1.0,
            "psxview.not_in_csrss_handles": 1.0,
            "psxview.not_in_pslist_false_avg": 0.0,
            "psxview.not_in_eprocess_pool_false_avg": 0.5,
            "psxview.not_in_ethread_pool_false_avg": 0.5,
            "psxview.not_in_csrss_handles_false_avg": 0.5,
            "modules.nmodules": 5.0,
            "svcscan.nservices": 5.0,
            "svcscan.kernel_drivers": 1.0,
            "svcscan.fs_drivers": 1.0,
            "svcscan.process_services": 2.0,
            "svcscan.shared_process_services": 1.0,
            "svcscan.interactive_process_services": 1.0,
            "svcscan.nactive": 3.0,
            "callbacks.ncallbacks": 2.0,
            "callbacks.nanonymous": 1.0,
            "callbacks.ngeneric": 1.0,
        }
        self.assertEqual(set(expected), set(FULL_FEATURE_NAMES))
        for name in FULL_FEATURE_NAMES:
            self.assertAlmostEqual(features[name], expected[name], msg=name)
        self.assertTrue(all(isinstance(value, float) for value in features.values()))

        empty = compute_full_features({})
        self.assertEqual(list(empty), list(FULL_FEATURE_NAMES))
        self.assertTrue(all(value == 0.0 for value in empty.values()))

        no_processes = compute_full_features({
            "windows.ldrmodules": [{"InLoad": False, "InInit": False, "InMem": False}],
            "windows.psxview": [{"PID": 1, "pslist": False}],
        })
        self.assertEqual(no_processes["ldrmodules.not_in_load"], 1.0)
        self.assertEqual(no_processes["ldrmodules.not_in_load_avg"], 0.0)
        self.assertEqual(no_processes["psxview.not_in_pslist"], 0.0)
        self.assertEqual(no_processes["psxview.not_in_pslist_false_avg"], 0.0)

    def test_compute_netscan_features_is_informative_and_separate(self):
        netscan = [
            {"Proto": "TCP", "State": "ESTABLISHED", "ForeignPort": 4444, "PID": 100},
            {"Proto": "TCPv4", "State": "LISTEN", "ForeignPort": 0, "PID": 4},
            {"Proto": "UDPv6", "State": "", "ForeignPort": 53, "PID": 200},
            {"Proto": "TCP", "State": "ESTABLISHED", "ForeignPort": "1337", "PID": 100},
            {"Proto": "TCP", "State": "CLOSED", "ForeignPort": None, "PID": 100},
        ]
        features = compute_netscan_features(netscan, process_count=3)
        self.assertEqual(list(features), list(NETSCAN_FEATURE_NAMES))
        self.assertEqual(features, {
            "netscan.nconns": 5.0,
            "netscan.nconns_tcp": 4.0,
            "netscan.nconns_udp": 1.0,
            "netscan.nconns_listening": 1.0,
            "netscan.nconns_established": 2.0,
            "netscan.unique_remote_ports": 4.0,
            "netscan.suspicious_ports": 2.0,
            "netscan.avg_conns_per_proc": 5.0 / 3.0,
        })
        no_processes = compute_netscan_features(netscan, process_count=0)
        self.assertEqual(no_processes["netscan.avg_conns_per_proc"], 0.0)
        self.assertEqual(
            compute_netscan_features([]),
            {name: 0.0 for name in NETSCAN_FEATURE_NAMES},
        )

    def test_parity_with_backend_memory_parser(self):
        parser_path = BACKEND_ROOT / "app" / "parsers" / "memory_parser.py"
        if not parser_path.is_file():
            self.skipTest("backend memory parser is not present")
        try:
            import pandas  # noqa: F401
        except ImportError:
            self.skipTest("pandas is not installed")
        spec = importlib.util.spec_from_file_location("backend_memory_parser", parser_path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        self.assertEqual(list(module.MODEL_FULL_FEATURE_NAMES), list(FULL_FEATURE_NAMES))
        self.assertEqual(list(module.PARTIAL_FEATURE_NAMES), list(PARTIAL_FEATURE_NAMES))

        plugin_rows = {
            "pslist": [
                {"PID": 4, "PPID": 0, "Threads": 4, "Handles": 10, "Wow64": False},
                {"PID": 100, "PPID": 4, "Threads": 8, "Handles": 20, "Wow64": "true"},
            ],
            "dlllist": [{"PID": 4, "Name": "ntdll.dll"}, {"PID": 100, "Name": "ntdll.dll"}],
            "handles": [
                {"PID": 4, "Type": "File"},
                {"PID": 100, "Type": "ALPC Port"},
                {"PID": 100, "Type": "Mutant"},
            ],
            "ldrmodules": [
                {"PID": 4, "InLoad": True, "InInit": True, "InMem": False},
                {"PID": 100, "InLoad": False, "InInit": True, "InMem": True},
            ],
            "malfind": [
                {"PID": 100, "CommitCharge": "2048", "Protection": "PAGE_EXECUTE_READWRITE"},
                {"Pid": 100, "CommitCharge": 1024, "Protection": "PAGE_EXECUTE_READ"},
            ],
            "psxview": [
                {"PID": 4, "pslist": True, "psscan": True, "thrdscan": True, "csrss": True},
                {"PID": 100, "pslist": True, "psscan": False, "thrdscan": False, "csrss": False},
            ],
            "modules": [{"Name": "ntoskrnl"}],
            "svcscan": [
                {"Type": "SERVICE_KERNEL_DRIVER", "State": "SERVICE_RUNNING"},
                {"Type": "SERVICE_WIN32_SHARE_PROCESS", "State": "SERVICE_STOPPED"},
            ],
            "callbacks": [{"Module": "", "Type": "GenericKernelCallback"}],
            "netscan": [
                {"Proto": "TCP", "State": "ESTABLISHED", "ForeignPort": 4444},
                {"Proto": "UDP", "State": "", "ForeignPort": 53},
            ],
        }
        canonical = {f"windows.{name}": rows for name, rows in plugin_rows.items()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, rows in plugin_rows.items():
                (root / f"{name}.json").write_text(json.dumps(rows), encoding="utf-8")
            parser = module.MemoryParser(root)
            artifacts = parser.load_artifacts()
            frame = parser.build_full_feature_vector(artifacts)
        backend_row = frame.iloc[0].to_dict()
        engine_row = compute_full_features(canonical)
        for name in FULL_FEATURE_NAMES:
            self.assertAlmostEqual(float(backend_row[name]), engine_row[name], msg=name)
        engine_netscan = compute_netscan_features(plugin_rows["netscan"], process_count=2)
        for name in NETSCAN_FEATURE_NAMES:
            self.assertAlmostEqual(float(backend_row[name]), engine_netscan[name], msg=name)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pslist.json").write_text(json.dumps(plugin_rows["pslist"]), encoding="utf-8")
            (root / "malfind.json").write_text(json.dumps(plugin_rows["malfind"]), encoding="utf-8")
            parser = module.MemoryParser(root)
            artifacts = parser.load_artifacts()
            frame = parser.build_full_feature_vector(artifacts)
            partial_frame = parser.partial_view(frame)
        partial_row = partial_frame.iloc[0].to_dict()
        engine_partial = compute_partial_features(plugin_rows["pslist"], plugin_rows["malfind"])
        for name in PARTIAL_FEATURE_NAMES:
            self.assertAlmostEqual(float(partial_row[name]), engine_partial[name], msg=name)


if __name__ == "__main__":
    unittest.main()
