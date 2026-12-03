"""Shared event-log taxonomy constants.

This module deliberately has no parser or third-party dependencies. The DB
importer and the feature derivation need the family/signal names without
requiring the ``evtx`` package that raw parsing uses.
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
