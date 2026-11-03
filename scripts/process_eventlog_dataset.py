"""Process Windows-APT 2025 dataset into per-host-per-window feature vectors.

Aggregates events by host + time window (4 hours), computes 7 category counts,
labels each window as malicious if it contains any MITRE-tagged events.

Output:
  backend/app/models/eventlog_training_data.csv  - per-window aggregated features + label
"""
from __future__ import annotations

import ast
import csv
from datetime import datetime, timedelta
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

INPUT_CSV = PROJECT_ROOT / "dataset" / "windows-apt-2025" / "Windows-APT 2025 A Dataset for APT-Inspired Attack" / "combined.csv"
OUTPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"

# 7 forensic categories from your diagram
CATEGORIES = [
    "auth",                          # 1. Auth & Credential Activity
    "process",                       # 2. Process & Command Execution
    "account",                       # 3. Account & Group Manipulation
    "persistence",                   # 4. Persistence Mechanisms
    "scripting",                     # 5. Scripting, LOLBAS & WMI
    "lateral",                       # 6. Lateral Movement & Network Activity
    "antiforensics",                 # 7. Anti-Forensics & Defense Evasion
]

# MITRE tactic -> category mapping
TACTIC_TO_CATEGORY = {
    "Credential Access": "auth",
    "Initial Access": "auth",
    "Execution": "process",
    "Persistence": "persistence",
    "Lateral Movement": "lateral",
    "Command and Control": "lateral",
    "Discovery": "lateral",
    "Collection": "lateral",
    "Exfiltration": "lateral",
    "Defense Evasion": "antiforensics",
    "Impact": "antiforensics",
}

# Technique-level overrides
TECHNIQUE_TO_CATEGORY = {
    "T1098": "account",       # Account Manipulation
    "T1136": "account",       # Create Account
    "T1136.001": "account",
    "T1136.002": "account",
    "T1059": "scripting",     # Command and Scripting Interpreter
    "T1059.001": "scripting", # PowerShell
    "T1059.003": "scripting", # Windows Command Shell
    "T1059.005": "scripting", # Visual Basic
    "T1059.007": "scripting", # JavaScript
    "T1047": "scripting",     # Windows Management Instrumentation
    "T1059.006": "scripting", # Python
    "T1059.004": "scripting", # Unix Shell
}

WINDOW_HOURS = 4  # aggregation window size


def parse_mitre_list(value: str) -> list[str]:
    """Parse a MITRE list stored as JSON array string."""
    if not value or value.strip() in ("", "[]", "nan", "None"):
        return []
    try:
        parsed = ast.literal_eval(value)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except (ValueError, SyntaxError):
        pass
    return [x.strip().strip('"').strip("'") for x in value.split(",") if x.strip()]


def parse_timestamp(ts_str: str) -> datetime | None:
    """Parse timestamp like 'Nov 30, 2024 @ 20:30:08.057'."""
    if not ts_str or not ts_str.strip():
        return None
    ts_str = ts_str.strip()
    for fmt in (
        "%b %d, %Y @ %H:%M:%S.%f",
        "%b %d, %Y @ %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    return None


def categorize_event(tactic_list: list[str], technique_list: list[str]) -> str | None:
    """Return the category for an event based on MITRE tactic/technique."""
    for tech in technique_list:
        tech_clean = tech.replace('"', '').strip()
        if tech_clean in TECHNIQUE_TO_CATEGORY:
            return TECHNIQUE_TO_CATEGORY[tech_clean]
    for tactic in tactic_list:
        tactic_clean = tactic.replace('"', '').strip()
        if tactic_clean in TACTIC_TO_CATEGORY:
            return TACTIC_TO_CATEGORY[tactic_clean]
    return None


def process(input_csv: Path, output_csv: Path):
    """Process combined.csv into per-host-per-window aggregated training data."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)

    # First pass: collect all events with timestamps and categories
    # Key: (host, window_start_datetime) -> {cat: count, is_malicious: bool}
    windows: dict[tuple[str, datetime], dict] = {}
    total_events = 0
    events_with_ts = 0
    malicious_events = 0

    with open(input_csv, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_events += 1

            ts_str = row.get("_source.@timestamp", "") or ""
            ts = parse_timestamp(ts_str)
            if ts is None:
                continue
            events_with_ts += 1

            # Round timestamp down to nearest window
            window_start = ts.replace(
                minute=0, second=0, microsecond=0
            ) - timedelta(
                hours=(ts.hour % WINDOW_HOURS),
                minutes=ts.minute,
                seconds=ts.second,
                microseconds=ts.microsecond,
            )

            tactic_raw = row.get("_source.rule.mitre.tactic", "") or ""
            technique_raw = row.get("_source.rule.mitre.technique", "") or ""

            tactics = parse_mitre_list(tactic_raw)
            techniques = parse_mitre_list(technique_raw)

            is_malicious = len(tactics) > 0 or len(techniques) > 0
            if is_malicious:
                malicious_events += 1

            category = categorize_event(tactics, techniques)

            host = (
                row.get("_source.agent.name", "")
                or row.get("_source.data.win.system.computer", "")
                or "unknown"
            ).strip()

            key = (host, window_start)
            if key not in windows:
                windows[key] = {cat: 0 for cat in CATEGORIES}
                windows[key]["is_malicious"] = False
                windows[key]["total_events"] = 0

            if category:
                windows[key][category] += 1
            windows[key]["total_events"] += 1
            if is_malicious:
                windows[key]["is_malicious"] = True

            if total_events % 50000 == 0:
                print(f"  Processed {total_events:,} events, {len(windows):,} windows...")

    # Write aggregated per-window CSV
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CATEGORIES + ["label", "total_events"])
        writer.writeheader()
        for (host, window_start), data in sorted(windows.items()):
            row_out = {cat: data[cat] for cat in CATEGORIES}
            row_out["label"] = 1 if data["is_malicious"] else 0
            row_out["total_events"] = data["total_events"]
            writer.writerow(row_out)

    malicious_windows = sum(1 for d in windows.values() if d["is_malicious"])
    benign_windows = len(windows) - malicious_windows

    print(f"\n=== Processing Complete ===")
    print(f"Total events: {total_events:,}")
    print(f"Events with valid timestamp: {events_with_ts:,}")
    print(f"Malicious events: {malicious_events:,} ({malicious_events/total_events*100:.1f}%)")
    print(f"Total windows: {len(windows):,}")
    print(f"Malicious windows: {malicious_windows:,} ({malicious_windows/len(windows)*100:.1f}%)")
    print(f"Benign windows: {benign_windows:,}")
    print(f"\nOutput written to: {output_csv}")


if __name__ == "__main__":
    process(INPUT_CSV, OUTPUT_CSV)
