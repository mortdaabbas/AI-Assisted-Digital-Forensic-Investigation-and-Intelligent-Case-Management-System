"""Tests for the Event Log engine's user-visible flag analysis.

Run with::

    python -m unittest tests.test_eventlog_flags -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.eventlog_engine import flag_analysis  # noqa: E402
from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS  # noqa: E402


def payload(**overrides) -> dict:
    base = {
        "total_events": 200,
        "window_minutes": 10.0,
        "family_totals": {family: 0 for family in FAMILIES},
        "signals": {signal: 0 for signal in SIGNALS},
        "baseline_total_events": 200,
        "baseline_minutes": 10.0,
        "baseline_family_totals": {family: 0 for family in FAMILIES},
        "baseline_signals": {signal: 0 for signal in SIGNALS},
    }
    for key, value in overrides.items():
        if key in {"family_totals", "signals", "baseline_family_totals", "baseline_signals"}:
            base[key].update(value)
        else:
            base[key] = value
    return base


class FlagAnalysisTests(unittest.TestCase):
    def test_injection_and_dense_script_blocks_are_strong_flags(self) -> None:
        analysis = flag_analysis(payload(
            signals={"injection": 1, "script_block": 60},
            family_totals={"scripting": 60},
        ))
        labels = [flag["label"] for flag in analysis["strong_flags"]]
        self.assertIn("Sysmon process injection (8/10/25)", labels)
        self.assertTrue(any("PowerShell" in label for label in labels))
        self.assertTrue(analysis["flagged"])
        self.assertIn("Concrete indicators", analysis["summary"])
        self.assertEqual(analysis["indicators"]["injection"]["severity"], "strong")
        self.assertEqual(analysis["indicators"]["injection"]["count"], 1)

    def test_routine_service_install_is_weak_only(self) -> None:
        analysis = flag_analysis(payload(
            signals={"service_install": 1},
            family_totals={"persistence": 1},
        ))
        self.assertEqual(analysis["strong_flags"], [])
        self.assertEqual(len(analysis["weak_flags"]), 1)
        self.assertIn("no concrete artefact", analysis["summary"])
        self.assertEqual(analysis["indicators"]["service_install"]["severity"], "weak")

    def test_no_signals_reports_not_flagged(self) -> None:
        analysis = flag_analysis(payload())
        self.assertFalse(analysis["flagged"])
        self.assertEqual(analysis["strong_flags"], [])
        self.assertEqual(analysis["weak_flags"], [])
        self.assertIn("No high-signal indicator", analysis["summary"])

    def test_rate_spike_is_reported_with_ratio(self) -> None:
        analysis = flag_analysis(payload(
            total_events=2000,
            baseline_total_events=100,
        ))
        labels = [flag["label"] for flag in analysis["strong_flags"]]
        self.assertIn("event-rate spike", labels)
        self.assertTrue(analysis["activity"]["flagged"])
        self.assertGreater(analysis["activity"]["rate_ratio"], 2.0)

    def test_family_shift_reported_against_baseline(self) -> None:
        analysis = flag_analysis(payload(
            total_events=100,
            family_totals={"scripting": 90},
            baseline_family_totals={"scripting": 10},
        ))
        shifts = {shift["family"]: shift for shift in analysis["family_shifts"]}
        self.assertIn("scripting", shifts)
        self.assertGreater(shifts["scripting"]["delta"], 0.5)


if __name__ == "__main__":
    unittest.main()
