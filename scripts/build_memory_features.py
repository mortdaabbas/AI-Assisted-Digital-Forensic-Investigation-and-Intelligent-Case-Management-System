"""Build the 55-value VolMemLyzer feature vector for one memory-dump case.

Reads the Volatility JSON already sitting in ``data/parsed_json/<case>`` and writes
``memory_features.json`` next to it, so the dump-level evidence for a case is a
single, inspectable artefact instead of being recomputed on every run.

Features that no Volatility 3 plugin can produce stay ``null`` and are listed
under ``unavailable_features``; nothing is imputed or invented.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.memory_parser import MemoryParser  # noqa: E402


def build(case: str) -> dict:
    case_dir = PROJECT_ROOT / "data" / "parsed_json" / case
    if not case_dir.is_dir():
        raise FileNotFoundError(f"Case directory not found: {case_dir}")

    parser = MemoryParser(case_dir)
    artifacts = parser.load_artifacts()
    if not artifacts["pslist"]:
        raise RuntimeError(
            f"{case_dir / 'pslist.json'} is missing or empty; run "
            f"scripts/run_volatility.py first."
        )
    frame = parser.build_full_feature_vector(artifacts)
    row = frame.iloc[0]

    values: dict[str, float | None] = {}
    for name in MemoryParser.FULL_FEATURE_NAMES:
        value = row[name]
        values[name] = None if value != value else float(value)  # NaN -> null

    present = [name for name in MemoryParser.FULL_FEATURE_NAMES if values[name] is not None]
    return {
        "case": case,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": f"data/parsed_json/{case}",
        "feature_schema": f"VolMemLyzer-{len(MemoryParser.FULL_FEATURE_NAMES)}",
        "feature_order": MemoryParser.FULL_FEATURE_NAMES,
        "features": values,
        "feature_coverage": f"{len(present)}/{len(MemoryParser.FULL_FEATURE_NAMES)}",
        "modeled_features": len(MemoryParser.MODEL_FULL_FEATURE_NAMES),
        "missing_features": parser.missing_features,
        "unavailable_features": [
            name for name in MemoryParser.UNAVAILABLE_FULL_FEATURES
            if name in parser.missing_features
        ],
        "artifact_availability": parser.availability,
        "provenance": parser.provenance(),
    }


def main() -> None:
    argument_parser = argparse.ArgumentParser(description="Write memory_features.json for a case.")
    argument_parser.add_argument("--case", required=True,
                                 help="case directory under data/parsed_json")
    arguments = argument_parser.parse_args()

    payload = build(arguments.case)
    target = PROJECT_ROOT / "data" / "parsed_json" / arguments.case / "memory_features.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    missing = payload["missing_features"]
    print(f"Wrote {target}")
    print(f"Coverage : {payload['feature_coverage']} "
          f"({payload['modeled_features']} features entered the model)")
    if missing:
        print(f"Null     : {', '.join(missing)}")
    unavailable = payload["unavailable_features"]
    if unavailable:
        print(f"Not producible by Volatility 3: {', '.join(unavailable)}")


if __name__ == "__main__":
    main()
