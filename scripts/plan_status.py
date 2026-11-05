"""Read-only view of the project pre-plan state.

Usage:
    python scripts/plan_status.py
    python scripts/plan_status.py --json
    python scripts/plan_status.py --stage G4
    python scripts/plan_status.py --next

The source of truth is plan/STATUS.json. This script never modifies it.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATUS_PATH = PROJECT_ROOT / "plan" / "STATUS.json"

LABELS = {
    "done": "[DONE ]",
    "in_progress": "[WORK ]",
    "waiting": "[WAIT ]",
    "blocked": "[BLOCK]",
    "not_started": "[TODO ]",
    "skipped": "[SKIP ]",
}


def load_status() -> dict:
    if not STATUS_PATH.exists():
        raise SystemExit(f"Missing plan state: {STATUS_PATH}")
    return json.loads(STATUS_PATH.read_text(encoding="utf-8"))


def print_summary(data: dict) -> None:
    print("AI-Assisted Digital Forensics - Pre-Plan Status")
    print("=" * 62)
    print(f"Updated : {data.get('updated', '?')}")
    print(f"Mode    : {data.get('mode', '?')}")
    print(f"Current : {data.get('current_stage', '?')} ({data.get('current_state', '?')})")
    print()
    print(f"{'Gate':<5} {'Stage':<34} {'State':<8} Estimate")
    print("-" * 62)
    for stage in data.get("stages", []):
        state = stage.get("state", "not_started")
        mark = LABELS.get(state, "[???? ]")
        print(
            f"{stage.get('id', '?'):<5} {stage.get('name', '?')[:34]:<34} "
            f"{mark} {stage.get('estimate', '')}"
        )
    print()
    blockers = data.get("blockers") or []
    if blockers:
        print("Blockers:")
        for item in blockers:
            print(f"  - {item}")
        print()
    print(f"Next action: {data.get('next_action', 'none')}")


def print_stage(data: dict, stage_id: str) -> None:
    match = next(
        (s for s in data.get("stages", []) if s.get("id", "").lower() == stage_id.lower()),
        None,
    )
    if not match:
        raise SystemExit(f"Unknown stage: {stage_id}")
    for key in (
        "id",
        "name",
        "diagram",
        "state",
        "estimate",
        "gate",
        "command",
        "blocked_by",
    ):
        value = match.get(key)
        if isinstance(value, list):
            value = ", ".join(value) if value else "-"
        if value in (None, ""):
            value = "-"
        print(f"{key:<10}: {value}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Show the project pre-plan state.")
    parser.add_argument("--json", action="store_true", help="dump raw state as JSON")
    parser.add_argument("--stage", help="show one gate, e.g. G4")
    parser.add_argument("--next", action="store_true", help="print only the next action")
    args = parser.parse_args()

    data = load_status()

    if args.json:
        json.dump(data, sys.stdout, indent=2)
        print()
        return
    if args.next:
        print(data.get("next_action", "none"))
        return
    if args.stage:
        print_stage(data, args.stage)
        return

    print_summary(data)


if __name__ == "__main__":
    main()
