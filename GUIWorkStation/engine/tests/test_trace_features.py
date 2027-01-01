"""Unit tests for the pure-stdlib trace-behavior-v1 feature extractor."""
from __future__ import annotations

import math
import unittest

from support import *  # noqa: F401,F403  (puts the engine directory on sys.path)
import support

import trace_features
from trace_features import (
    API_BUCKETS,
    SUMMARY_LISTS,
    TRACE_FEATURE_COUNT,
    TRACE_FEATURE_NAMES,
    TRACE_FEATURE_SCHEMA,
    api_bucket_for,
    feature_vector,
    features_from_summary,
)


class TraceFeatureContractTests(unittest.TestCase):
    def test_schema_and_feature_vector_are_locked(self):
        self.assertEqual(TRACE_FEATURE_SCHEMA, "trace-behavior-v1")
        self.assertEqual(TRACE_FEATURE_COUNT, 84)
        self.assertEqual(len(TRACE_FEATURE_NAMES), 84)
        self.assertEqual(len(set(TRACE_FEATURE_NAMES)), 84)
        self.assertEqual(len(API_BUCKETS), 15)
        self.assertEqual(len(set(API_BUCKETS)), 15)
        self.assertEqual(len(SUMMARY_LISTS), 13)
        self.assertEqual(TRACE_FEATURE_NAMES.count("api_share.misc"), 1)
        for bucket in API_BUCKETS:
            self.assertIn(f"api_share.{bucket}", TRACE_FEATURE_NAMES)
        for name in SUMMARY_LISTS:
            self.assertIn(f"summary.{name}_log", TRACE_FEATURE_NAMES)
        self.assertEqual(TRACE_FEATURE_NAMES[0], "proc.count")
        self.assertEqual(TRACE_FEATURE_NAMES[-1], "pe.dotnet_present")

    def test_trace_modules_stay_import_light(self):
        # The parser/features modules must not pull in the ML stack.
        source = (support.ENGINE_DIR / "trace_features.py").read_text(encoding="utf-8")
        self.assertNotIn("import xgboost", source)
        self.assertNotIn("import pandas", source)
        self.assertNotIn("import numpy", source)
        self.assertNotIn("from context", source)
        self.assertIn("import math", source)


class ApiBucketTests(unittest.TestCase):
    def test_known_apis_route_semantically(self):
        cases = {
            ("RegSetValueExW", "registry"): "registry",
            ("NtQueryValueKey", "system"): "registry",
            ("VirtualAlloc", "system"): "memory",
            ("VirtualProtectEx", "memory"): "memory",
            ("NtAllocateVirtualMemory", "system"): "memory",
            ("CreateFileW", "filesystem"): "filesystem",
            ("NtCreateFile", "system"): "filesystem",
            ("WriteFile", "filesystem"): "filesystem",
            ("kernel32.dll.CreateFileW", "misc"): "filesystem",
            ("CreateRemoteThread", "threading"): "threading",
            ("NtCreateThreadEx", "system"): "threading",
            ("CreateMutexW", "synchronization"): "synchronization",
            ("WaitForSingleObject", "synchronization"): "synchronization",
            ("WSAConnect", "network"): "network",
            ("InternetOpenUrlA", "network"): "network",
            ("HttpSendRequestA", "network"): "network",
            ("CoCreateInstance", "com"): "com",
            ("CoInitializeEx", "com"): "com",
            ("OpenSCManagerW", "services"): "services",
            ("CreateServiceW", "services"): "services",
            ("CryptEncrypt", "crypto"): "crypto",
            ("BCryptEncrypt", "crypto"): "crypto",
            ("DeviceIoControl", "device"): "device",
            ("SetWindowsHookExW", "hooking"): "hooking",
            ("MessageBoxW", "windows"): "windows",
            ("FindWindowW", "windows"): "windows",
            ("__notification__.func", "__notification__"): "notification",
        }
        for (api, category), expected in cases.items():
            with self.subTest(api=api, category=category):
                self.assertEqual(api_bucket_for(api, category), expected)

    def test_category_is_fallback_and_unknown_is_misc(self):
        self.assertEqual(api_bucket_for("SomeUnknownApi", "network"), "network")
        self.assertEqual(api_bucket_for("SomeUnknownApi", "Registry"), "registry")
        self.assertEqual(api_bucket_for("SomeUnknownApi", "system"), "misc")
        self.assertEqual(api_bucket_for("SomeUnknownApi", "totally-unknown"), "misc")
        self.assertEqual(api_bucket_for("", ""), "misc")
        self.assertEqual(api_bucket_for("__notification__", "misc"), "notification")

    def test_api_matching_is_case_insensitive_and_cached(self):
        first = api_bucket_for("RegOpenKeyExW", "registry")
        second = api_bucket_for("REGOPENKEYEXW", "registry")
        third = api_bucket_for("regopenkeyexw", "misc")
        self.assertEqual(first, "registry")
        self.assertEqual(second, "registry")
        self.assertEqual(third, "registry")
        cache = trace_features._api_bucket_cached.cache_info()
        self.assertGreaterEqual(cache.hits + cache.misses, 1)

    def test_all_buckets_are_reachable(self):
        sample_apis = {
            "filesystem": ("CreateFileW", "filesystem"),
            "registry": ("RegOpenKeyExW", "registry"),
            "process": ("CreateProcessW", "process"),
            "threading": ("CreateThread", "threading"),
            "synchronization": ("CreateEventW", "synchronization"),
            "memory": ("VirtualAlloc", "memory"),
            "crypto": ("CryptHashData", "crypto"),
            "network": ("Send", "network"),
            "services": ("StartServiceW", "services"),
            "windows": ("ShowWindow", "windows"),
            "com": ("CoTaskMemAlloc", "com"),
            "device": ("DeviceIoControl", "device"),
            "hooking": ("SetWindowsHookExW", "hooking"),
            "notification": ("__notification__.x", "__notification__"),
            "misc": ("DefinitelyUnknownApi", "system"),
        }
        for bucket, (api, category) in sample_apis.items():
            with self.subTest(bucket=bucket):
                self.assertEqual(api_bucket_for(api, category), bucket)


def _summary_with_overrides(**sections):
    base = {
        "processes": {
            "count": 3,
            "root_count": 1,
            "max_depth": 3,
            "max_children": 2,
            "avg_calls_per_proc": 4.5,
            "max_calls_per_proc": 9,
            "empty_call_share": 0.25,
            "distinct_name_count": 2,
            "system_path_share": 0.5,
            "user_writable_path_share": 0.5,
        },
        "calls": {
            "total": 9,
            "distinct_api_count": 4,
            "distinct_category_count": 3,
            "failed_share": 1.0 / 9.0,
            "repeated_share": 2.0 / 9.0,
            "distinct_thread_count": 2,
            "distinct_caller_count": 3,
            "max_api_share": 4.0 / 9.0,
            "top10_api_share": 1.0,
            "api_entropy_norm": 0.75,
            "bucket_shares": {bucket: 0.0 for bucket in API_BUCKETS},
        },
        "summary_lists": {name: 0 for name in SUMMARY_LISTS},
        "summary_write_delete_share": 0.0,
        "summary_command_share": 0.0,
        "path": {"temp": 2, "public": 1, "system": 5, "user_profile": 3, "unc_url": 1},
        "registry": {"hkcu_share": 0.6, "hklm_share": 0.4, "autorun_hits": 2},
        "command": {
            "count": 2,
            "max_len": 120,
            "powershell_share": 0.5,
            "cmd_share": 0.5,
            "encoded_share": 0.5,
            "download_share": 0.0,
        },
        "behavior": {"anomaly": 3, "enhanced": 1, "encryptedbuffers": 0},
        "args": {"avg_per_call": 2.0, "empty_call_share": 0.25, "long_string_call_share": 0.5},
        "pe": {
            "present": 1,
            "section_count": 3,
            "max_section_entropy": 7.4,
            "mean_section_entropy": 6.2,
            "high_entropy_section_share": 1.0 / 3.0,
            "executable_section_share": 0.5,
            "write_exec_section_share": 1.0 / 3.0,
            "import_dll_count": 2,
            "import_function_count": 11,
            "digital_signer_present": 0,
            "has_overlay": 1,
            "resource_count": 3,
            "export_count": 0,
            "dotnet_present": 0,
        },
    }
    for key, value in sections.items():
        if isinstance(value, dict):
            base[key].update(value)
        else:
            base[key] = value
    return base


class FeatureProjectionTests(unittest.TestCase):
    def test_summary_projects_to_the_locked_feature_order(self):
        summary = _summary_with_overrides()
        summary["calls"]["bucket_shares"]["registry"] = 0.5
        summary["calls"]["bucket_shares"]["misc"] = 0.25
        summary["summary_lists"]["files"] = 3
        summary["summary_lists"]["executed_commands"] = 1
        summary["summary_write_delete_share"] = 0.4
        summary["summary_command_share"] = 0.2

        features = features_from_summary(summary)
        self.assertEqual(list(features.keys()), list(TRACE_FEATURE_NAMES))
        self.assertEqual(len(features), 84)
        self.assertAlmostEqual(features["calls.total_log"], math.log1p(9), places=6)
        self.assertAlmostEqual(features["calls.distinct_api_log"], math.log1p(4), places=6)
        self.assertAlmostEqual(features["summary.files_log"], math.log1p(3), places=6)
        self.assertAlmostEqual(features["path.temp_hits_log"], math.log1p(2), places=6)
        self.assertAlmostEqual(features["registry.autorun_hits_log"], math.log1p(2), places=6)
        self.assertAlmostEqual(features["cmd.max_len_log"], math.log1p(120), places=6)
        self.assertAlmostEqual(features["pe.import_function_log"], math.log1p(11), places=6)
        self.assertAlmostEqual(features["api_share.registry"], 0.5, places=6)
        self.assertAlmostEqual(features["api_share.misc"], 0.25, places=6)
        self.assertEqual(features["pe.present"], 1.0)
        self.assertEqual(features["pe.has_overlay"], 1.0)
        self.assertEqual(features["pe.dotnet_present"], 0.0)
        self.assertAlmostEqual(features["summary.write_delete_share"], 0.4, places=6)
        self.assertAlmostEqual(features["summary.command_share"], 0.2, places=6)
        vector = feature_vector(summary)
        self.assertEqual(vector, [features[name] for name in TRACE_FEATURE_NAMES])
        self.assertTrue(all(isinstance(value, float) for value in vector))

    def test_missing_and_non_finite_values_default_to_zero_and_shares_clamp(self):
        summary = _summary_with_overrides()
        summary["calls"]["bucket_shares"]["network"] = 1.7
        summary["calls"]["bucket_shares"]["crypto"] = -0.4
        summary["calls"]["bucket_shares"]["filesystem"] = float("nan")
        summary["path"]["temp"] = "not-a-number"
        summary["pe"]["present"] = 0
        summary["pe"]["max_section_entropy"] = float("inf")
        features = features_from_summary(summary)
        self.assertEqual(features["api_share.network"], 1.0)
        self.assertEqual(features["api_share.crypto"], 0.0)
        self.assertEqual(features["api_share.filesystem"], 0.0)
        self.assertEqual(features["path.temp_hits_log"], 0.0)
        self.assertEqual(features["pe.max_section_entropy"], 0.0)
        for name, value in features.items():
            with self.subTest(name=name):
                self.assertTrue(math.isfinite(value))

    def test_empty_summary_produces_finite_zero_vector(self):
        features = features_from_summary({})
        self.assertEqual(len(features), 84)
        self.assertTrue(all(value == 0.0 for value in features.values()))


if __name__ == "__main__":
    unittest.main()
