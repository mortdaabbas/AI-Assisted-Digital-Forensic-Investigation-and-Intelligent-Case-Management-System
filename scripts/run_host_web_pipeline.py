"""Host & Web forensic pipeline (standalone).

Usage:
    python scripts\\run_host_web_pipeline.py --case Lab4

Reads data/parsed_json/<case>/host_web/host_web_features.json,
scores it with the Host & Web engine, and writes
data/parsed_json/<case>/host_web/host_web_investigation_case_summary.json.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.host_web_engine import HostWebAnomalyEngine  # noqa: E402


def run_host_web_pipeline(case: str) -> dict:
    case_dir = PROJECT_ROOT / "data" / "parsed_json" / case
    features_path = case_dir / "host_web" / "host_web_features.json"
    if not features_path.exists():
        raise FileNotFoundError(
            f"Host & Web features not found: {features_path}\n"
            f"Run first: python scripts\\build_host_web_features.py --case {case}"
        )

    payload = json.loads(features_path.read_text(encoding="utf-8-sig"))
    features_dict = payload.get("features", {})

    # Build one-row DataFrame with all expected feature keys
    import pandas as pd  # noqa: E402
    feature_frame = pd.DataFrame([features_dict])

    engine = HostWebAnomalyEngine()
    result = engine.correlate_case(feature_frame)

    report = {
        "case": case,
        "verdict": result["verdict"],
        "threat_level": result["threat_level"],
        "risk_score": result["risk_score"],
        "xgb_probability": result["xgb_probability"],
        "isolation_outlier_score": result["isolation_outlier_score"],
        "model_used": result["diagnostics"].get("model_used"),
        "feature_completeness": payload.get("feature_completeness"),
        "feature_coverage": result["diagnostics"].get("feature_coverage"),
        "missing_features": result["diagnostics"].get("missing_features"),
        "clamped_features": result["diagnostics"].get("clamped_features"),
        "out_of_distribution_features": result["diagnostics"].get(
            "out_of_distribution_features"
        ),
        "evidence_contributions": result["evidence_contributions"],
        "rule_reasons": result["rule_reasons"],
        "raw_features": features_dict,
        "generated_at": payload.get("generated_at"),
    }

    output_path = case_dir / "host_web" / "host_web_investigation_case_summary.json"
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=" * 80)
    print("Host & Web Forensic Pipeline (standalone)")
    print(f"Case: {case}")
    print(f"Model: {result['diagnostics'].get('model_used')}")
    print("-" * 80)
    print(f"Verdict: {result['verdict']} ({result['threat_level']})")
    print(f"Risk score: {result['risk_score']}")
    print(f"XGBoost probability: {result['xgb_probability']}%")
    print(f"Isolation outlier score: {result['isolation_outlier_score']}%")
    print("-" * 80)
    print("Evidence contributions:")
    for k, v in result["evidence_contributions"].items():
        print(f"  {k:<20} {v}")
    if result["rule_reasons"]:
        print("-" * 80)
        print("Rule reasons:")
        for r in result["rule_reasons"]:
            print(f"  * {r}")
    print("=" * 80)
    print(f"Saved report to {output_path}")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Host & Web pipeline.")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    args = parser.parse_args()

    try:
        run_host_web_pipeline(args.case)
    except Exception as error:  # noqa: BLE001
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1) from error
