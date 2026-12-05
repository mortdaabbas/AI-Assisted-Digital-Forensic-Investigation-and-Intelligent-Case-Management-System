"""Corroboration policy shared by the eventlog engine and case scorer.

An aggregate probability is not, on its own, enough to call a capture
``MALICIOUS/CRITICAL``. A high score can come from a busy but benign window
(logon bursts, installers, normal PowerShell). The policy therefore downgrades
uncorroborated high scores to ``SUSPICIOUS/HIGH`` and requires at least one
concrete artefact before restoring ``MALICIOUS/CRITICAL``.

Strong eventlog artefacts are deliberately narrow:

* any Sysmon process-injection event (8/10/25),
* any audit-log clear (Security 1102 / System 104),
* any Defender detection (1116-1119); configuration events (5001/5007/5010)
  are modelled but are not treated as corroboration because they occur during
  routine protection changes,
* dense PowerShell script-block logging (>= 1 event/minute), which is typical
  of scripted execution but not of a normal interactive session.

A lone service install, task registration, process-access event or log clear is
not enough on its own because Windows and security products do all of these
during routine operation.
"""
from __future__ import annotations

from typing import Any, Mapping

from app.parsers.eventlog_features import derive_model_features

SCRIPT_BLOCK_PER_MINUTE = 1.0

# Engines that produce configuration context but cannot corroborate and cannot
# distinguish an attack window from normal use of the same machine. Their
# verdicts are reported for the analyst but never escalate a case. The Host
# engine's 15 features are lifetime counts (file sizes, task counts, log sizes),
# which are identical before and after an intrusion, so treating them as
# independent "suspicious" evidence double-counts a machine that simply looks
# like the malicious training hosts.
CONTEXT_ONLY_ENGINES = frozenset({"host"})


def _count(payload: Mapping[str, Any], name: str) -> int:
    nested = payload.get("signals")
    source = nested if isinstance(nested, Mapping) else payload
    try:
        return int(float(source.get(name, 0) or 0))
    except (TypeError, ValueError):
        return 0


def eventlog_corroboration(payload: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Return (is_corroborated, human-readable reasons)."""
    derived = derive_model_features(payload)
    minutes = 0.0
    try:
        minutes = float(payload.get("window_minutes", 0) or 0)
    except (TypeError, ValueError):
        minutes = 0.0

    reasons: list[str] = []
    if _count(payload, "injection") > 0:
        reasons.append(f"Sysmon injection events={_count(payload, 'injection')}")
    if _count(payload, "log_clear") > 0:
        reasons.append(f"audit log cleared events={_count(payload, 'log_clear')}")
    if _count(payload, "defender") > 0:
        reasons.append(f"Defender detection/config events={_count(payload, 'defender')}")

    script_blocks = _count(payload, "script_block")
    if script_blocks and minutes > 0:
        rate = script_blocks / minutes
        if rate >= SCRIPT_BLOCK_PER_MINUTE:
            reasons.append(
                f"PowerShell script blocks={script_blocks} "
                f"({rate:.1f}/min)"
            )

    if derived.get("baseline_available") and derived.get("rate_log_ratio", 0.0) >= 1.0:
        reasons.append(
            f"event rate {pow(2.718281828, derived['rate_log_ratio']):.1f}x baseline"
        )

    return bool(reasons), reasons


def assess_case(engines: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Combine per-engine results into one corroborated case verdict.

    ``engines`` maps engine name to its result dict. A result may expose
    ``corroborated``/``corroboration_reasons`` (eventlog, memory) or just a
    verdict (host). Context-only engines (see ``CONTEXT_ONLY_ENGINES``) are
    reported but excluded from the decision: they cannot corroborate and cannot
    combine with each other to lift a case. The 80/65/55 thresholds themselves
    are unchanged.
    """
    available = {
        name: result
        for name, result in engines.items()
        if result.get("available", True)
    }
    context = {
        name: result.get("verdict")
        for name, result in available.items()
        if name in CONTEXT_ONLY_ENGINES
    }
    decisive = {
        name: result
        for name, result in available.items()
        if name not in CONTEXT_ONLY_ENGINES
    }
    malicious = [
        name for name, result in decisive.items()
        if result.get("verdict") == "MALICIOUS"
    ]
    suspicious = [
        name for name, result in decisive.items()
        if result.get("verdict") == "SUSPICIOUS"
    ]
    corroborated = [
        name for name in malicious
        if decisive[name].get("corroborated")
    ]

    if malicious and corroborated:
        return {
            "verdict": "MALICIOUS",
            "threat_level": "CRITICAL",
            "reason": (
                "corroborated by "
                + ", ".join(
                    f"{name}: {'; '.join(decisive[name].get('corroboration_reasons', []))}"
                    for name in corroborated
                )
            ),
            "context_only": context,
        }
    if malicious or len(suspicious) >= 2:
        return {
            "verdict": "SUSPICIOUS",
            "threat_level": "HIGH",
            "reason": (
                "aggregate model(s) flagged the capture but no concrete artefact "
                f"corroborated it (malicious={malicious or 'none'}, "
                f"suspicious={suspicious or 'none'})"
            ),
            "context_only": context,
        }
    return {
        "verdict": "BENIGN",
        "threat_level": "LOW",
        "reason": (
            "no corroborating engine flagged the capture"
            if context
            else "no engine flagged the capture"
        ),
        "context_only": context,
    }
