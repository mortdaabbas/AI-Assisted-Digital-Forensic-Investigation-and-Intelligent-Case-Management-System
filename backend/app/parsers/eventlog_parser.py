"""Parse Windows Event Log (.evtx) files into the 7 forensic categories.

Categories (from your diagram):
1. Auth & Credential Activity
2. Process & Command Execution
3. Account & Group Manipulation
4. Persistence Mechanisms
5. Scripting, Living-off-the-Land & WMI
6. Lateral Movement & Network Activity
7. Anti-Forensics & Defense Evasion

Requires: pip install python-evtx  (installed separately, not in backend/requirements.txt)
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from Evtx.Evtx import Evtx
    from Evtx.Views import evtx_file_xml_view
except ImportError as error:  # pragma: no cover - raised only at runtime if missing
    raise ImportError(
        "python-evtx is required for event log parsing. Install it separately: pip install python-evtx"
    ) from error

import xml.etree.ElementTree as ET

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Event ID -> category family mapping
EVENT_TO_FAMILY = {
    # 1. Auth & Credential Activity
    4624: "auth",   # Logon success
    4625: "auth",   # Logon failed
    4648: "auth",   # Explicit credentials
    4672: "auth",   # Privilege assigned
    4740: "auth",   # Account locked
    4776: "auth",   # NTLM
    # 2. Process & Command Execution
    4688: "process",  # Process created
    1: "process",     # Sysmon Event 1 (process creation)
    # 3. Account & Group Manipulation
    4720: "account",  # User created
    4722: "account",  # User enabled
    4732: "account",  # Group member added
    4756: "account",  # Group member added (security group)
    # 4. Persistence Mechanisms
    7045: "persistence",    # Service installed
    106: "persistence",     # Task registered
    140: "persistence",     # Task updated
    200: "persistence",     # Task executed
    # 5. Scripting, LOLBAS & WMI
    4104: "scripting",  # PowerShell script block
    4103: "scripting",  # PowerShell
    5861: "scripting",  # WMI activity
    # 6. Lateral Movement & Network Activity
    5156: "lateral",    # Firewall allowed
    5157: "lateral",    # Firewall blocked
    # 7. Anti-Forensics & Defense Evasion
    1102: "antiforensics",  # Log cleared
    1100: "antiforensics",  # Log stopped
    1107: "antiforensics",  # Audit changed
}

FAMILIES = ["auth", "process", "account", "persistence", "scripting", "lateral", "antiforensics"]


def _extract_event_id(xml: str) -> int:
    """Pull the Event ID from an EVTX XML record."""
    try:
        root = ET.fromstring(xml)
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        system = root.find("e:System", ns)
        if system is None:
            return -1
        event_id = system.find("e:EventID", ns)
        if event_id is None:
            return -1
        return int(event_id.text)
    except Exception:
        return -1


def parse_evtx_file(evtx_path: Path) -> list[dict[str, Any]]:
    """Parse a single .evtx file into normalized records."""
    records: list[dict[str, Any]] = []
    with Evtx(evtx_path) as evtx:
        for xml in evtx_file_xml_view(evtx):
            event_id = _extract_event_id(xml)
            category = EVENT_TO_FAMILY.get(event_id, "other")
            records.append({
                "event_id": event_id,
                "category": category,
                "source_file": evtx_path.name,
            })
    return records


def build_features(evtx_dir: Path) -> dict[str, Any]:
    """Scan all .evtx files in a directory and return per-category counts."""
    counts: dict[str, int] = {fam: 0 for fam in FAMILIES}
    counts["other"] = 0

    evtx_files = sorted(evtx_dir.glob("*.evtx"))
    total_events = 0
    for evtx_file in evtx_files:
        try:
            records = parse_evtx_file(evtx_file)
        except Exception:
            continue
        for record in records:
            total_events += 1
            cat = record["category"]
            if cat in counts:
                counts[cat] += 1
            else:
                counts["other"] += 1

    # Return the 7 family totals matching the training feature names
    family_totals = {fam: counts[fam] for fam in FAMILIES}

    return {
        "case": evtx_dir.name,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": str(evtx_dir),
        "total_events": total_events,
        "evtx_files": [f.name for f in evtx_files],
        "family_totals": family_totals,
        "coverage": f"{len(FAMILIES)}/7",
        "missing_families": [
            fam for fam, total in family_totals.items() if total == 0
        ],
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Build event log features from .evtx files.")
    parser.add_argument("--evtx-dir", required=True, help="directory containing .evtx files")
    parser.add_argument("--output", required=True, help="output JSON path")
    args = parser.parse_args()

    payload = build_features(Path(args.evtx_dir))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")
    print(f"Total events: {payload['total_events']}")
    print(f"Coverage: {payload['coverage']}")
    if payload["missing_families"]:
        print(f"No events for: {', '.join(payload['missing_families'])}")
