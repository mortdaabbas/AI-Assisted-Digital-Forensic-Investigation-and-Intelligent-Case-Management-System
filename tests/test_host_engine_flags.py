"""Tests for the Host engine flag analysis and the SMOTE helper.

Run with::

    python -m unittest tests.test_host_engine_flags -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.engines.host_engine import HOST_FEATURES, HostAnomalyEngine  # noqa: E402
from smote_utils import smote  # noqa: E402


def host_features(**overrides) -> dict:
    base = {name: 0.0 for name in HOST_FEATURES}
    base.update({
        "evtx_count": 100,
        "prefetch_count": 200,
        "registry_count": 30,
        "total_files": 1000,
        "total_size_mb": 500.0,
        "scheduled_tasks_count": 250,
    })
    base.update(overrides)
    return base


class HostFlagAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = HostAnomalyEngine()

    def test_result_is_aggregate_only_and_never_corroborated(self) -> None:
        result = self.engine.score(host_features())
        self.assertFalse(result["corroborated"])
        self.assertEqual(result["corroboration_reasons"], [])
        self.assertEqual(result["flag_analysis"]["strong_flags"], [])
        self.assertIn("aggregate-only", result["note"])

    def test_all_features_and_top_drivers_are_reported(self) -> None:
        analysis = self.engine.score(host_features())["flag_analysis"]
        self.assertEqual(set(analysis["indicators"]), set(HOST_FEATURES))
        self.assertTrue(analysis["top_drivers"])
        for driver in analysis["top_drivers"]:
            self.assertIn("gain_share", driver)
            self.assertIn("position", driver)

    def test_value_above_training_p99_is_flagged(self) -> None:
        analysis = self.engine.score(
            host_features(powershell_evtx_size_mb=9999.0)
        )["flag_analysis"]
        self.assertIn("powershell_evtx_size_mb", analysis["out_of_distribution"]["above_p99"])
        labels = [flag["feature"] for flag in analysis["weak_flags"]]
        self.assertIn("powershell_evtx_size_mb", labels)
        self.assertIn("cannot corroborate", analysis["summary"])

    def test_lolbin_prefetch_is_named(self) -> None:
        analysis = self.engine.score(
            host_features(lolbin_prefetch_count=4)
        )["flag_analysis"]
        labels = [flag["feature"] for flag in analysis["weak_flags"]]
        self.assertIn("lolbin_prefetch_count", labels)

    def test_configuration_only_verdict_is_capped_at_suspicious(self) -> None:
        # A vector close to the malicious Atomic rows: high probability, but the
        # engine must never call a configuration snapshot MALICIOUS.
        result = self.engine.score(host_features(
            evtx_count=138,
            prefetch_count=293,
            registry_count=30,
            browser_count=13,
            total_files=1236,
            total_size_mb=1120.74,
            lolbin_prefetch_count=8,
            evtx_total_size_mb=106.66,
            security_evtx_size_mb=17.07,
            powershell_evtx_size_mb=15.0,
            scheduled_tasks_count=257,
            lnk_jumplist_count=52,
            srum_size_mb=4.44,
            amcache_size_mb=2.25,
        ))
        self.assertTrue(result["aggregate_only"])
        self.assertEqual(result["verdict_cap"], "SUSPICIOUS")
        self.assertNotEqual(result["verdict"], "MALICIOUS")
        self.assertEqual(result["configuration_risk_score"], result["risk_score"])
        if result["raw_verdict"] == "MALICIOUS":
            self.assertEqual(result["verdict"], "SUSPICIOUS")
            self.assertEqual(result["threat_level"], "HIGH")


class SmoteTests(unittest.TestCase):
    def test_balances_minority_and_preserves_majority(self) -> None:
        X = np.array([[0.0, 1.0], [1.0, 2.0], [10.0, 10.0],
                      [11.0, 11.0], [12.0, 12.0], [13.0, 13.0]])
        y = np.array([0, 0, 1, 1, 1, 1])
        X_out, y_out, synthetic = smote(X, y, seed=42, k_neighbors=1)
        self.assertEqual(synthetic, 2)
        self.assertEqual(len(X_out), len(X) + 2)
        self.assertEqual(int((y_out == 0).sum()), int((y_out == 1).sum()))

    def test_single_class_and_tiny_minority_are_safe(self) -> None:
        X = np.array([[0.0], [1.0], [2.0]])
        y = np.array([1, 1, 1])
        X_out, y_out, synthetic = smote(X, y, seed=42)
        self.assertEqual(synthetic, 0)
        self.assertEqual(len(X_out), 3)

        X2 = np.array([[0.0], [1.0], [2.0], [3.0]])
        y2 = np.array([0, 1, 1, 1])
        # One minority row cannot be interpolated; the helper returns it intact.
        _, _, synthetic2 = smote(X2, y2, seed=42)
        self.assertEqual(synthetic2, 0)


if __name__ == "__main__":
    unittest.main()
