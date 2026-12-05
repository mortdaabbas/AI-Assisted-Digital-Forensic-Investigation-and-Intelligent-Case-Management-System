"""Standalone Windows & Event Log forensic pipeline.

Completely separate from the memory pipeline. Call it independently:

    python scripts\run_eventlog_pipeline.py --case Lab2

Reads data/parsed_json/<case>/eventlogs/eventlog_features.json,
scores it with the XGBoost event log model, and writes
data/parsed_json/<case>/eventlogs/eventlog_investigation_case_summary.json.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.eventlog_engine import EventLogAnomalyEngine  # noqa: E402


def run_eventlog_pipeline(case: str) -> dict:
    case_dir = PROJECT_ROOT / "data" / "parsed_json" / case
    features_path = case_dir / "eventlogs" / "eventlog_features.json"
    if not features_path.exists():
        raise FileNotFoundError(
            f"Event log features not found: {features_path}\n"
            f"Run first: python scripts\\build_eventlog_features.py --case {case} "
            f"--evtx-dir <path-to-evtx>"
        )

    payload = json.loads(features_path.read_text(encoding="utf-8-sig"))
    family_totals = payload.get("family_totals", {})

    engine = EventLogAnomalyEngine()
    result = engine.score(payload)

    # Build per-category detail for the report
    category_detail = {}
    for family, total in family_totals.items():
        category_detail[family] = {
            "count": total,
            "contribution_pct": round((total / max(payload["total_events"], 1)) * 100, 2),
        }

    verdict = result["verdict"]
    level = result["threat_level"]

    report = {
        "case": case,
        "verdict": verdict,
        "threat_level": level,
        "risk_score": result["risk_score"],
        "eventlog_probability": result["eventlog_probability"],
        "total_events": payload["total_events"],
        "events_scanned": payload.get("events_scanned"),
        "windowed": payload.get("windowed", False),
        "window_start": payload.get("window_start"),
        "window_end": payload.get("window_end"),
        "window_minutes": payload.get("window_minutes"),
        "signals": payload.get("signals", {}),
        "baseline_start": payload.get("baseline_start"),
        "baseline_end": payload.get("baseline_end"),
        "baseline_total_events": payload.get("baseline_total_events"),
        "baseline_family_totals": payload.get("baseline_family_totals", {}),
        "baseline_signals": payload.get("baseline_signals", {}),
        "corroborated": result.get("corroborated"),
        "corroboration_reasons": result.get("corroboration_reasons", []),
        "flag_analysis": result.get("flag_analysis"),
        "raw_verdict": result.get("raw_verdict"),
        "policy_adjustment": result.get("policy_adjustment"),
        "decision_thresholds": result.get("decision_thresholds", {}),
        "coverage": payload["coverage"],
        "missing_families": payload.get("missing_families", []),
        "model_used": result["model_used"],
        "categories": category_detail,
        "generated_at": payload.get("generated_at"),
    }

    output_path = case_dir / "eventlogs" / "eventlog_investigation_case_summary.json"
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=" * 80)
    print("Windows & Event Log Forensic Pipeline (standalone)")
    print(f"Case: {case} | Total events: {payload['total_events']} | Coverage: {payload['coverage']}")
    print(f"Window: {payload.get('window_start')} .. {payload.get('window_end')} "
          f"({payload.get('events_scanned', payload['total_events'])} records scanned)")
    print(f"Model: {result['model_used']} | Features scored: {result['features_scored']}")
    print("-" * 80)
    print(f"Verdict: {verdict} ({level}) | Risk score: {result['risk_score']}")
    print("-" * 80)
    flags = result.get("flag_analysis") or {}
    print(f"Why flagged: {flags.get('summary', 'n/a')}")
    for flag in flags.get("strong_flags", []):
        print(f"  [STRONG] {flag['reason']}")
    for flag in flags.get("weak_flags", []):
        print(f"  [weak]   {flag['reason']}")
    for shift in flags.get("family_shifts", []):
        print(f"  [shift]  {shift['reason']}")
    print("-" * 80)
    for family, detail in category_detail.items():
        marker = "  * " if detail["count"] > 0 else "    "
        print(f"{marker}{family:<30} {detail['count']:>5} events ({detail['contribution_pct']:>5.1f}%)")
    print("=" * 80)
    print(f"Saved report to {output_path}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Windows & Event Log pipeline.")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    args = parser.parse_args()

    try:
        run_eventlog_pipeline(args.case)
    except Exception as error:  # noqa: BLE001 - surface clearly from CLI
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1) from error
