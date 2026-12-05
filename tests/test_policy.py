"""Tests for the case corroboration policy.

The Host engine is context-only: it cannot corroborate and cannot combine with
another engine to lift a case. These tests pin that behaviour so a configuration
snapshot cannot recreate the TestBenign false positive.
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


class HostContextOnlyTests(unittest.TestCase):
    def test_host_is_registered_as_context_only(self) -> None:
        self.assertIn("host", CONTEXT_ONLY_ENGINES)

    def test_host_alone_cannot_make_a_case_suspicious(self) -> None:
        assessment = assess_case({"host": result("MALICIOUS")})
        self.assertEqual(assessment["verdict"], "BENIGN")
        self.assertEqual(assessment["context_only"], {"host": "MALICIOUS"})

    def test_eventlog_suspicious_plus_host_malicious_stays_benign(self) -> None:
        # This is the TestBenign shape: aggregate Event Log suspicion and a
        # configuration-only Host match, no concrete artefact.
        assessment = assess_case({
            "eventlog": result("SUSPICIOUS"),
            "host": result("MALICIOUS"),
        })
        self.assertEqual(assessment["verdict"], "BENIGN")
        self.assertEqual(assessment["threat_level"], "LOW")

    def test_corroborated_eventlog_still_lifts_case_to_critical(self) -> None:
        assessment = assess_case({
            "eventlog": result(
                "MALICIOUS", corroborated=True,
                reasons=["Sysmon injection events=1"],
            ),
            "host": result("SUSPICIOUS"),
        })
        self.assertEqual(assessment["verdict"], "MALICIOUS")
        self.assertEqual(assessment["threat_level"], "CRITICAL")
        self.assertIn("Sysmon injection", assessment["reason"])

    def test_two_corroborating_suspicious_engines_still_lift(self) -> None:
        assessment = assess_case({
            "eventlog": result("SUSPICIOUS"),
            "memory": result("SUSPICIOUS"),
            "host": result("BENIGN"),
        })
        self.assertEqual(assessment["verdict"], "SUSPICIOUS")
        self.assertEqual(assessment["threat_level"], "HIGH")

    def test_one_corroborating_suspicious_engine_does_not_lift(self) -> None:
        assessment = assess_case({
            "eventlog": result("SUSPICIOUS"),
            "memory": result("BENIGN"),
            "host": result("SUSPICIOUS"),
        })
        self.assertEqual(assessment["verdict"], "BENIGN")


if __name__ == "__main__":
    unittest.main()
