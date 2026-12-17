"""Tests for the case corroboration policy.

An aggregate-only high score is not enough to call a case malicious: one
suspicious engine without concrete corroboration stays BENIGN, while two
suspicious engines or a corroborated engine lift the case.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.policy import CONTEXT_ONLY_ENGINES, assess_case  # noqa: E402


def result(verdict: str, corroborated: bool = False, reasons=None) -> dict:
    return {
        "available": True,
        "verdict": verdict,
        "threat_level": "HIGH",
        "corroborated": corroborated,
        "corroboration_reasons": reasons or [],
    }


class CasePolicyTests(unittest.TestCase):
    def test_no_engine_is_context_only(self) -> None:
        self.assertEqual(CONTEXT_ONLY_ENGINES, frozenset())

    def test_corroborated_eventlog_still_lifts_case_to_critical(self) -> None:
        assessment = assess_case({
            "eventlog": result(
                "MALICIOUS", corroborated=True,
                reasons=["Sysmon injection events=1"],
            ),
            "memory": result("SUSPICIOUS"),
        })
        self.assertEqual(assessment["verdict"], "MALICIOUS")
        self.assertEqual(assessment["threat_level"], "CRITICAL")
        self.assertIn("Sysmon injection", assessment["reason"])

    def test_two_corroborating_suspicious_engines_still_lift(self) -> None:
        assessment = assess_case({
            "eventlog": result("SUSPICIOUS"),
            "memory": result("SUSPICIOUS"),
        })
        self.assertEqual(assessment["verdict"], "SUSPICIOUS")
        self.assertEqual(assessment["threat_level"], "HIGH")

    def test_one_corroborating_suspicious_engine_does_not_lift(self) -> None:
        assessment = assess_case({
            "eventlog": result("SUSPICIOUS"),
            "memory": result("BENIGN"),
        })
        self.assertEqual(assessment["verdict"], "BENIGN")


if __name__ == "__main__":
    unittest.main()
