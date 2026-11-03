"""End-to-end DFIR correlation pipeline; no filename-specific verdict rules."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.cmdline_engine import CommandLineEngine
from app.engines.memory_engine import MemoryAnomalyEngine, verdict_for
from app.parsers.memory_parser import MemoryParser


def composite_score(memory_score: float, command_probability: float) -> float:
    """Bounded noisy-OR fusion: either independently strong source can alert.

    Each engine is already calibrated on its own 0-1 scale, so the sources are
    combined without exponents: two moderate findings reinforce each other, one
    weak finding stays weak, and no single source is artificially discounted.
    """
    memory = min(1.0, max(0.0, memory_score / 100.0))
    command = min(1.0, max(0.0, command_probability))
    return round(100.0 * (1.0 - (1.0 - memory) * (1.0 - command)), 2)


def run_full_forensic_pipeline(case: str | None = None) -> list[dict]:
    parsed_dir = PROJECT_ROOT / "data" / "parsed_json"
    if case:
        parsed_dir = parsed_dir / case
    if not parsed_dir.exists():
        raise FileNotFoundError(f"Case directory not found: {parsed_dir}")
    parser = MemoryParser(parsed_dir)
    dump_features, process_records, malfind_by_pid = parser.parse()
    if process_records.empty:
        raise RuntimeError("No usable process records were parsed from pslist.json.")
    command_engine = CommandLineEngine()
    memory_engine = MemoryAnomalyEngine()
    all_malfind = [entry for entries in malfind_by_pid.values() for entry in entries]
    memory_engine.index_malfind_templates(all_malfind)
    dump_probability = memory_engine.evaluate_dump(dump_features)
    memory_engine.fit_process_baseline(process_records)
    diagnostics = memory_engine.dump_diagnostics

    alerts: list[dict] = []
    print("=" * 108)
    print("AI-Assisted Digital Forensic Investigation Pipeline")
    print(f"Case: {parsed_dir.name} | Processes: {len(process_records)} | "
          f"Dump-level XGBoost probability: {dump_probability:.2%}")
    print(f"Feature coverage: {diagnostics.get('feature_coverage')} | "
          f"Model: {diagnostics.get('model_used')}")
    if diagnostics.get("missing_features"):
        print(f"Missing features: {', '.join(diagnostics['missing_features'])}")
    if diagnostics.get("clamped_features"):
        print(f"Winsorised (outside p01-p99 of training data): {', '.join(diagnostics['clamped_features'])}")
    absent = [name for name, present in parser.availability.items() if not present]
    if absent:
        print(f"Artifacts absent from this case: {', '.join(absent)}")
    if parser.handle_source != "windows.handles":
        print(f"handles.* derived from {parser.handle_source}")
    print("=" * 108)
    print(f"{'PID':>6}  {'Process':<20} {'Command':>8} {'Memory':>8} {'Composite':>10}  Verdict")
    print("-" * 108)

    for record in process_records.to_dict(orient="records"):
        command = command_engine.analyze_command(record["cmdline"])
        memory = memory_engine.correlate_process(
            record, dump_probability, malfind_by_pid.get(int(record["pid"]), [])
        )
        score = composite_score(memory["risk_score"], command["malicious_probability"])
        verdict, severity = verdict_for(score)
        print(
            f"{record['pid']:>6}  {record['process_name']:<20} "
            f"{command['confidence_score']:>7.1f}% {memory['risk_score']:>7.1f}% "
            f"{score:>9.1f}%  {verdict}"
        )
        if verdict == "BENIGN":
            continue
        alerts.append({
            "PID": int(record["pid"]), "Process": record["process_name"],
            "PPID": int(record["ppid"]), "ParentProcess": record["parent_name"],
            "ThreatScore": f"{score:.1f}/100", "Verdict": verdict, "Severity": severity,
            "CommandAnalysis": command, "MemoryAnalysis": memory,
            "CommandLine": record["cmdline"],
            "EvidenceModel": {
                "formula": "1 - (1 - memory_risk) * (1 - command_probability)",
                "dump_xgboost_probability": round(dump_probability, 4),
                "dump_diagnostics": diagnostics,
                "memory_contributions": memory["evidence_contributions"],
            },
        })
    output = parsed_dir / "investigation_case_summary.json"
    output.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    print("-" * 108)
    print(f"Saved {len(alerts)} alerts to {output}")
    return alerts


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser(description="Run the memory forensic pipeline.")
    argument_parser.add_argument("--case", help="case directory under data/parsed_json "
                                  "(default: the root data/parsed_json)")
    arguments = argument_parser.parse_args()
    run_full_forensic_pipeline(arguments.case)
