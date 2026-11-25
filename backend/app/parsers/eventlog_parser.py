"""Parse Windows Event Log (.evtx) files into the 7 forensic categories.

Categories (from your diagram):
1. Auth & Credential Activity
2. Process & Command Execution
3. Account & Group Manipulation
4. Persistence Mechanisms
5. Scripting, Living-off-the-Land & WMI
6. Lateral Movement & Network Activity
7. Anti-Forensics & Defense Evasion

Event IDs are resolved per channel first (Sysmon, Defender, Firewall, BITS,
WMI-Activity, WinRM, TaskScheduler, PowerShell, TerminalServices) and then via a
generic fallback for Security/System/Application events. This keeps the training
and inference feature definitions identical: both count the same event IDs into
the same seven families.

Requires: pip install evtx  (pyevtx-rs Rust bindings; see backend/requirements.txt)
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from evtx import PyEvtxParser
except ImportError as error:  # pragma: no cover - raised only at runtime if missing
    raise ImportError(
        "evtx (pyevtx-rs) is required for event log parsing. "
        "Install it with: pip install evtx"
    ) from error

PROJECT_ROOT = Path(__file__).resolve().parent.parent

FAMILIES = ["auth", "process", "account", "persistence", "scripting", "lateral", "antiforensics"]

# Generic fallback used when the channel does not have a specific override or
# the channel field is missing. Only unambiguous event IDs belong here.
EVENT_TO_FAMILY = {
    # 1. Auth & Credential Activity
    4624: "auth",   # Logon success
    4625: "auth",   # Logon failed
    4648: "auth",   # Explicit credentials
    4672: "auth",   # Special privileges assigned
    4740: "auth",   # Account locked
    4776: "auth",   # NTLM authentication
    4771: "auth",   # Kerberos pre-auth failed
    # 2. Process & Command Execution
    4688: "process",  # Process created
    # 3. Account & Group Manipulation
    4720: "account",  # User created
    4722: "account",  # User enabled
    4724: "account",  # Password reset
    4726: "account",  # User deleted
    4728: "account",  # Member added to global group
    4732: "account",  # Member added to local group
    4738: "account",  # User changed
    4756: "account",  # Member added to universal group
    # 4. Persistence Mechanisms
    4697: "persistence",   # Service installed (Security)
    4698: "persistence",   # Scheduled task created
    4702: "persistence",   # Scheduled task updated
    7045: "persistence",   # Service installed (System)
    # 6. Lateral Movement & Network Activity
    5140: "lateral",   # Network share accessed
    5145: "lateral",   # Network share object checked
    5156: "lateral",   # Firewall allowed connection
    5157: "lateral",   # Firewall blocked connection
    # 7. Anti-Forensics & Defense Evasion
    1102: "antiforensics",  # Audit log cleared
    1100: "antiforensics",  # Event logging service shut down
    1107: "antiforensics",  # Audit policy changed
}

# Channel-specific overrides. Short event IDs such as Sysmon 1/3/11 are only
# meaningful inside their own channel, so they must never be applied globally.
CHANNEL_EVENT_TO_FAMILY: dict[str, dict[int, str]] = {
    "sysmon": {
        1: "process",         # Process creation
        2: "antiforensics",   # File creation time changed (timestomping)
        3: "lateral",         # Network connection
        7: "process",         # Image loaded (DLL hijack/injection)
        8: "process",         # CreateRemoteThread (injection)
        10: "process",        # ProcessAccess (LSASS access)
        11: "antiforensics",  # FileCreate (payload/dropper)
        12: "persistence",    # Registry object added/deleted
        13: "persistence",    # Registry value set
        14: "persistence",    # Registry key/value renamed
        15: "antiforensics",  # FileCreateStreamHash (ADS / Mark-of-the-Web)
        19: "persistence",    # WMI event filter registered
        20: "persistence",    # WMI event consumer registered
        21: "persistence",    # WMI consumer-to-filter binding
        22: "lateral",        # DNS query
        23: "antiforensics",  # FileDelete (archived)
        25: "process",        # ProcessTampering (hollowing)
        26: "antiforensics",  # FileDeleteDetected
    },
    "defender": {
        1116: "antiforensics",  # Malware detected
        1117: "antiforensics",  # Malware action taken
        1118: "antiforensics",  # Malware action failed
        1119: "antiforensics",  # Malware remediation failed
        5001: "antiforensics",  # Real-time protection disabled
        5007: "antiforensics",  # Configuration changed
        5010: "antiforensics",  # Scanning disabled
    },
    "firewall": {
        2003: "antiforensics",  # Firewall setting changed
        2004: "antiforensics",  # Firewall rule added
        2006: "antiforensics",  # Firewall rule deleted
    },
    "bits": {
        3: "lateral",   # BITS job created
        4: "lateral",   # BITS job transferred
        59: "lateral",  # BITS job completed
        60: "lateral",  # BITS job modified
    },
    "wmi": {
        5857: "scripting",  # WMI provider started
        5858: "scripting",  # WMI operation
        5859: "scripting",  # WMI provider operation
        5860: "scripting",  # WMI temporary subscription
        5861: "scripting",  # WMI permanent subscription
    },
    "winrm": {
        6: "lateral",    # WinRM session created
        91: "lateral",   # WinRM session terminated
        169: "lateral",  # WinRM operation
    },
    "taskscheduler": {
        106: "persistence",  # Task registered
        140: "persistence",  # Task updated
        200: "persistence",  # Task executed
    },
    "powershell": {
        4103: "scripting",  # Module logging
        4104: "scripting",  # Script block logging
    },
    "rdp": {
        1149: "lateral",  # RDP authentication succeeded
    },
    "security": {
        1102: "antiforensics",
        1100: "antiforensics",
        1107: "antiforensics",
        4657: "persistence",  # Registry value modified (autostart)
        4670: "antiforensics",  # Permissions on object changed
    },
    "system": {
        104: "antiforensics",   # Event log cleared
        1074: "antiforensics",  # Shutdown/restart initiated
        7036: "antiforensics",  # Service entered stopped state
        7040: "persistence",    # Service start type changed
    },
    "application": {
        325: "antiforensics",   # Volume shadow copy deleted
        326: "antiforensics",   # Volume shadow copy created
        524: "antiforensics",   # VSS writer operation
        1033: "antiforensics",  # MsiInstaller install
        11707: "antiforensics",  # MsiInstaller install completed
    },
}

CHANNEL_MARKERS = (
    ("sysmon", "sysmon"),
    ("defender", "defender"),
    ("firewall", "firewall"),
    ("bits-client", "bits"),
    ("bits", "bits"),
    ("wmi-activity", "wmi"),
    ("winrm", "winrm"),
    ("taskscheduler", "taskscheduler"),
    ("task scheduler", "taskscheduler"),
    ("powershell", "powershell"),
    ("terminalservices-remoteconnectionmanager", "rdp"),
    ("security", "security"),
    ("system", "system"),
    ("application", "application"),
)

# EvtxExport uses short file names; KAPE keeps the full channel names.
FILE_CHANNEL_HINTS = {
    "sysmon-operational.evtx": "Microsoft-Windows-Sysmon/Operational",
    "defender-operational.evtx": "Microsoft-Windows-Windows Defender/Operational",
    "powershell-operational.evtx": "Microsoft-Windows-PowerShell/Operational",
    "taskscheduler-operational.evtx": "Microsoft-Windows-TaskScheduler/Operational",
    "security.evtx": "Security",
    "system.evtx": "System",
    "application.evtx": "Application",
}


def channel_key(channel: str | None) -> str | None:
    """Map a channel name to the override bucket key."""
    text = (channel or "").strip().lower()
    if not text:
        return None
    for marker, key in CHANNEL_MARKERS:
        if marker in text:
            return key
    return None


def channel_for_file(name: str) -> str:
    """Best-effort channel name for a bare .evtx file name."""
    return FILE_CHANNEL_HINTS.get(name.strip().lower(), name)


def event_to_family(event_id: int, channel: str | None = None) -> str:
    """Resolve one event ID (and optional channel) to a forensic family."""
    key = channel_key(channel)
    if key is not None:
        override = CHANNEL_EVENT_TO_FAMILY.get(key, {}).get(event_id)
        if override is not None:
            return override
    return EVENT_TO_FAMILY.get(event_id, "other")


def parse_event_time(value: Any) -> datetime | None:
    """Parse a pyevtx-rs timestamp such as ``2026-11-23T19:05:06.3151065Z UTC``."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.upper().endswith(" UTC"):
            text = text[:-4].rstrip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_window_bound(value: Any, name: str) -> datetime | None:
    if value is None or value == "":
        return None
    parsed = parse_event_time(value)
    if parsed is None:
        raise ValueError(f"Invalid {name}: {value!r}")
    return parsed


def _record_fields(xml_json: dict[str, Any]) -> tuple[int, str]:
    """Extract (event_id, channel) from a PyEvtxParser JSON record."""
    system = xml_json.get("Event", {}).get("System", {}) or {}
    raw_id = system.get("EventID")
    if isinstance(raw_id, dict):
        raw_id = raw_id.get("#text")
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError):
        event_id = -1
    channel = system.get("Channel", "")
    if not isinstance(channel, str):
        channel = ""
    return event_id, channel


def parse_evtx_file(evtx_path: Path) -> list[dict[str, Any]]:
    """Parse a single .evtx file into normalized records."""
    records: list[dict[str, Any]] = []
    fallback_channel = channel_for_file(evtx_path.name)
    parser = PyEvtxParser(str(evtx_path))
    for record in parser.records_json():
        try:
            payload = json.loads(record["data"])
        except (KeyError, TypeError, json.JSONDecodeError):
            continue
        event_id, channel = _record_fields(payload)
        records.append({
            "event_id": event_id,
            "category": event_to_family(event_id, channel or fallback_channel),
            "channel": channel,
            "source_file": evtx_path.name,
        })
    return records


def build_features_from_files(
    evtx_files: list[Path],
    case_label: str,
    source: str,
    start_utc: Any = None,
    end_utc: Any = None,
) -> dict[str, Any]:
    """Count the 7 families across an explicit list of .evtx files.

    ``start_utc``/``end_utc`` restrict the count to the capture window. Exported
    EVTX files normally contain months of history, so counting every record
    measures log age rather than the activity being investigated.
    """
    start = normalize_window_bound(start_utc, "start_utc")
    end = normalize_window_bound(end_utc, "end_utc")
    if start and end and start > end:
        raise ValueError(f"start_utc ({start}) is after end_utc ({end})")
    windowed = start is not None or end is not None

    counts: dict[str, int] = {fam: 0 for fam in FAMILIES}
    counts["other"] = 0

    total_events = 0
    events_scanned = 0
    unparsed_timestamps = 0
    failed_files: list[str] = []
    for evtx_file in sorted(evtx_files):
        fallback_channel = channel_for_file(evtx_file.name)
        try:
            parser = PyEvtxParser(str(evtx_file))
            for record in parser.records_json():
                events_scanned += 1
                if windowed:
                    timestamp = parse_event_time(record.get("timestamp"))
                    if timestamp is None:
                        unparsed_timestamps += 1
                        continue
                    if start is not None and timestamp < start:
                        continue
                    if end is not None and timestamp > end:
                        continue
                try:
                    payload = json.loads(record["data"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    continue
                total_events += 1
                event_id, channel = _record_fields(payload)
                cat = event_to_family(event_id, channel or fallback_channel)
                counts[cat if cat in counts else "other"] += 1
        except Exception:
            failed_files.append(evtx_file.name)

    family_totals = {fam: counts[fam] for fam in FAMILIES}

    return {
        "case": case_label,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "window_start": start.isoformat() if start else None,
        "window_end": end.isoformat() if end else None,
        "windowed": windowed,
        "events_scanned": events_scanned,
        "unparsed_timestamps": unparsed_timestamps,
        "total_events": total_events,
        "evtx_files": [f.name for f in sorted(evtx_files)],
        "failed_files": failed_files,
        "family_totals": family_totals,
        "coverage": f"{sum(1 for total in family_totals.values() if total > 0)}/7",
        "missing_families": [
            fam for fam, total in family_totals.items() if total == 0
        ],
    }


def build_features(
    evtx_dir: Path,
    start_utc: Any = None,
    end_utc: Any = None,
    case_label: str | None = None,
) -> dict[str, Any]:
    """Scan all .evtx files in a directory and return per-category counts."""
    return build_features_from_files(
        sorted(evtx_dir.glob("*.evtx")),
        case_label or evtx_dir.name,
        str(evtx_dir),
        start_utc=start_utc,
        end_utc=end_utc,
    )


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
