"""Build eventlog_features.json for one case from its .evtx files.

Usage:
    python scripts\\build_eventlog_features.py --case Lab2 --evtx-dir path\\to\\evtx

Writes: data/parsed_json/<case>/eventlogs/eventlog_features.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import build_features  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Build event log features for a case.")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    parser.add_argument(
        "--evtx-dir", required=True, help="directory containing .evtx files for this case"
    )
    args = parser.parse_args()

    case_dir = PROJECT_ROOT / "data" / "parsed_json" / args.case
    out_dir = case_dir / "eventlogs"
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = build_features(Path(args.evtx_dir))
    target = out_dir / "eventlog_features.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Wrote {target}")
    print(f"Total events: {payload['total_events']}")
    print(f"Coverage: {payload['coverage']}")
    if payload["missing_families"]:
        print(f"No events for: {', '.join(payload['missing_families'])}")


if __name__ == "__main__":
    main()
