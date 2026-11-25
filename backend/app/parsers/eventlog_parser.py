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

# High-signal event IDs used by the corroboration policy. These are deliberately
# narrow: each one is a specific, rarely-benign artefact rather than a broad
# family. The model also receives their counts, but the policy uses them to
# decide whether an aggregate score is strong enough to call CRITICAL.
SIGNAL_EVENT_IDS: dict[str, dict[str, set[int]]] = {
    "injection": {"sysmon": {8, 25}},
    "process_access": {"sysmon": {10}},
    "script_block": {"powershell": {4103, 4104}},
    "service_install": {"security": {4697}, "system": {7045, 7040}},
    "task_register": {
        "security": {4698, 4702},
        "taskscheduler": {106, 140, 141, 200, 201},
    },
    "defender": {"defender": {1116, 1117, 1118, 1119}},
    "defender_config": {"defender": {5001, 5007, 5010}},
    "wmi": {
        "wmi": {5857, 5858, 5859, 5860, 5861},
        "sysmon": {19, 20, 21},
    },
    "log_clear": {"security": {1102}, "system": {104}},
}
SIGNALS = list(SIGNAL_EVENT_IDS)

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


def event_signals(event_id: int, channel: str | None = None) -> list[str]:
    """Return the high-signal buckets an event belongs to (usually none)."""
    key = channel_key(channel)
    if key is None:
        return []
    hits = []
    for name, rules in SIGNAL_EVENT_IDS.items():
        if event_id in rules.get(key, ()):
            hits.append(name)
    return hits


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
    baseline_start_utc: Any = None,
    baseline_end_utc: Any = None,
    derive_baseline: bool = True,
) -> dict[str, Any]:
    """Count the 7 families and high-signal events across .evtx files.

    ``start_utc``/``end_utc`` restrict the count to the capture window. Exported
    EVTX files normally contain months of history, so counting every record
    measures log age rather than the activity being investigated.

    When a window is supplied, an equal-length pre-window baseline is also
    counted (unless ``derive_baseline`` is false or explicit baseline bounds are
    given). The model uses the delta between the two windows so that a host's
    normal logon rate does not look like credential abuse.
    """
    start = normalize_window_bound(start_utc, "start_utc")
    end = normalize_window_bound(end_utc, "end_utc")
    if start and end and start > end:
        raise ValueError(f"start_utc ({start}) is after end_utc ({end})")
    windowed = start is not None or end is not None

    baseline_start = normalize_window_bound(baseline_start_utc, "baseline_start_utc")
    baseline_end = normalize_window_bound(baseline_end_utc, "baseline_end_utc")
    if (
        windowed
        and derive_baseline
        and baseline_start is None
        and baseline_end is None
        and start is not None
        and end is not None
    ):
        duration = end - start
        baseline_start, baseline_end = start - duration, start
    baseline_windowed = windowed and (
        baseline_start is not None or baseline_end is not None
    )
    if baseline_start and baseline_end and baseline_start > baseline_end:
        raise ValueError(
            f"baseline_start_utc ({baseline_start}) is after "
            f"baseline_end_utc ({baseline_end})"
        )

    counts: dict[str, int] = {fam: 0 for fam in FAMILIES}
    counts["other"] = 0
    signals = {name: 0 for name in SIGNALS}
    baseline_counts: dict[str, int] = {fam: 0 for fam in FAMILIES}
    baseline_signals = {name: 0 for name in SIGNALS}

    total_events = 0
    baseline_total_events = 0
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
                    in_window = (
                        (start is None or timestamp >= start)
                        and (end is None or timestamp <= end)
                    )
                    in_baseline = baseline_windowed and (
                        (baseline_start is None or timestamp >= baseline_start)
                        and (baseline_end is None or timestamp <= baseline_end)
                    )
                    if not in_window and not in_baseline:
                        continue
                    in_baseline = not in_window
                else:
                    in_window, in_baseline = True, False
                try:
                    payload = json.loads(record["data"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    continue
                event_id, channel = _record_fields(payload)
                channel = channel or fallback_channel
                cat = event_to_family(event_id, channel)
                hits = event_signals(event_id, channel)
                if in_window:
                    total_events += 1
                    counts[cat if cat in counts else "other"] += 1
                    for name in hits:
                        signals[name] += 1
                else:
                    baseline_total_events += 1
                    bucket = cat if cat in baseline_counts else "other"
                    if bucket in baseline_counts:
                        baseline_counts[bucket] += 1
                    for name in hits:
                        baseline_signals[name] += 1
        except Exception:
            failed_files.append(evtx_file.name)

    family_totals = {fam: counts[fam] for fam in FAMILIES}
    baseline_family_totals = {fam: baseline_counts[fam] for fam in FAMILIES}
    window_minutes = None
    baseline_minutes = None
    if start is not None and end is not None:
        window_minutes = round((end - start).total_seconds() / 60.0, 3)
    if baseline_start is not None and baseline_end is not None:
        baseline_minutes = round(
            (baseline_end - baseline_start).total_seconds() / 60.0, 3
        )

    return {
        "case": case_label,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "window_start": start.isoformat() if start else None,
        "window_end": end.isoformat() if end else None,
        "window_minutes": window_minutes,
        "windowed": windowed,
        "events_scanned": events_scanned,
        "unparsed_timestamps": unparsed_timestamps,
        "total_events": total_events,
        "evtx_files": [f.name for f in sorted(evtx_files)],
        "failed_files": failed_files,
        "family_totals": family_totals,
        "signals": signals,
        "baseline_start": baseline_start.isoformat() if baseline_start else None,
        "baseline_end": baseline_end.isoformat() if baseline_end else None,
        "baseline_minutes": baseline_minutes,
        "baseline_total_events": baseline_total_events,
        "baseline_family_totals": baseline_family_totals,
        "baseline_signals": baseline_signals,
        "baseline_available": baseline_total_events > 0,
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
    derive_baseline: bool = True,
) -> dict[str, Any]:
    """Scan all .evtx files in a directory and return per-category counts."""
    return build_features_from_files(
        sorted(evtx_dir.glob("*.evtx")),
        case_label or evtx_dir.name,
        str(evtx_dir),
        start_utc=start_utc,
        end_utc=end_utc,
        derive_baseline=derive_baseline,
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
