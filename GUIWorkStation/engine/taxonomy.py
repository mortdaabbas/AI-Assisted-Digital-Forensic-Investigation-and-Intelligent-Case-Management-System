"""Self-contained Windows event-log taxonomy used by Machine Test.

Mirrors the mapping tables in ``backend/app/parsers/eventlog_parser.py`` and
``eventlog_taxonomy.py`` so live captures are counted into the exact same 7
families and 9 high-signal buckets as the training pipeline. It deliberately has
no third-party imports.
"""
from __future__ import annotations

FAMILIES = [
    "auth",
    "process",
    "account",
    "persistence",
    "scripting",
    "lateral",
    "antiforensics",
]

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

EVENT_TO_FAMILY: dict[int, str] = {
    4624: "auth",
    4625: "auth",
    4648: "auth",
    4672: "auth",
    4740: "auth",
    4776: "auth",
    4771: "auth",
    4688: "process",
    4720: "account",
    4722: "account",
    4724: "account",
    4726: "account",
    4728: "account",
    4732: "account",
    4738: "account",
    4756: "account",
    4697: "persistence",
    4698: "persistence",
    4702: "persistence",
    7045: "persistence",
    5140: "lateral",
    5145: "lateral",
    5156: "lateral",
    5157: "lateral",
    1102: "antiforensics",
    1100: "antiforensics",
    1107: "antiforensics",
}

CHANNEL_EVENT_TO_FAMILY: dict[str, dict[int, str]] = {
    "sysmon": {
        1: "process", 2: "antiforensics", 3: "lateral", 7: "process",
        8: "process", 10: "process", 11: "antiforensics", 12: "persistence",
        13: "persistence", 14: "persistence", 15: "antiforensics",
        19: "persistence", 20: "persistence", 21: "persistence",
        22: "lateral", 23: "antiforensics", 25: "process", 26: "antiforensics",
    },
    "defender": {
        1116: "antiforensics", 1117: "antiforensics", 1118: "antiforensics",
        1119: "antiforensics", 5001: "antiforensics", 5007: "antiforensics",
        5010: "antiforensics",
    },
    "firewall": {2003: "antiforensics", 2004: "antiforensics", 2006: "antiforensics"},
    "bits": {3: "lateral", 4: "lateral", 59: "lateral", 60: "lateral"},
    "wmi": {
        5857: "scripting", 5858: "scripting", 5859: "scripting",
        5860: "scripting", 5861: "scripting",
    },
    "winrm": {6: "lateral", 91: "lateral", 169: "lateral"},
    "taskscheduler": {106: "persistence", 140: "persistence", 200: "persistence"},
    "powershell": {4103: "scripting", 4104: "scripting"},
    "rdp": {1149: "lateral"},
    "security": {
        1102: "antiforensics", 1100: "antiforensics", 1107: "antiforensics",
        4657: "persistence", 4670: "antiforensics",
    },
    "system": {
        104: "antiforensics", 1074: "antiforensics", 7036: "antiforensics",
        7040: "persistence",
    },
    "application": {
        325: "antiforensics", 326: "antiforensics", 524: "antiforensics",
        1033: "antiforensics", 11707: "antiforensics",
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


def channel_key(channel: str | None) -> str | None:
    text = (channel or "").strip().lower()
    if not text:
        return None
    for marker, key in CHANNEL_MARKERS:
        if marker in text:
            return key
    return None


def event_to_family(event_id: int, channel: str | None = None) -> str:
    key = channel_key(channel)
    if key is not None:
        override = CHANNEL_EVENT_TO_FAMILY.get(key, {}).get(event_id)
        if override is not None:
            return override
    return EVENT_TO_FAMILY.get(event_id, "other")


def event_signals(event_id: int, channel: str | None = None) -> list[str]:
    key = channel_key(channel)
    if key is None:
        return []
    return [
        name for name, rules in SIGNAL_EVENT_IDS.items()
        if event_id in rules.get(key, ())
    ]
