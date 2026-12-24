"""Build event-log training rows from the Atomic-EVTX archive (in place).

Source archive: ``E:\\AI-dataset\\atomic-evtx-main.zip``.

The archive contains 1,064 Atomic Red Team attack captures under
``atomic-evtx-main/ttp_evtx/<technique>-<test>/`` (five EVTX channels each,
around one minute of activity), plus five long benign EVTX logs under
``atomic-evtx-main/benign_activity_logs/``. Every member is read directly from
the ZIP with ``PyEvtxParser``; nothing is extracted to disk.

Rows use the same 7 family / high-signal contract and column layout as
``eventlog_training_data.csv``. Malicious captures are one row per test, with
the capture window taken from the parsed EVTX timestamps (earliest..latest).
The logs were cleared before each test, so there is no pre-window baseline and
``baseline_total_events`` is 0. Benign logs are aggregated into fixed 4-hour
windows per host, with the immediately preceding 4-hour window as baseline,
matching the AInception / Windows-APT convention.

Usage:
    python scripts\\build_atomic_evtx_main_dataset.py
    python scripts\\build_atomic_evtx_main_dataset.py ^
        --zip "E:\\AI-dataset\\atomic-evtx-main.zip"
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import warnings
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    _record_fields,
    channel_for_file,
    event_signals,
    event_to_family,
    parse_event_time,
)
from evtx import PyEvtxParser  # noqa: E402

DEFAULT_ZIP = Path(r"E:\AI-dataset\atomic-evtx-main.zip")
DEFAULT_OUTPUT = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_atomic_evtx_main_data.csv"
)
ARCHIVE_ROOT = "atomic-evtx-main"
HOST_PREFIX = "atomic-evtx-main"
SOURCE = "atomic-evtx-main"
OUTPUT_FIELDS = [
    "host",
    "window_start",
    "window_minutes",
    *FAMILIES,
    "label",
    "total_events",
    *SIGNALS,
    "baseline_total_events",
    "baseline_minutes",
    *[f"baseline_{family}" for family in FAMILIES],
    *[f"baseline_{signal}" for signal in SIGNALS],
    "source",
]


def empty_counts() -> dict:
    return {
        **{family: 0 for family in FAMILIES},
        **{signal: 0 for signal in SIGNALS},
        "total_events": 0,
    }


def iter_member_events(archive: zipfile.ZipFile, member: str, stats: dict):
    """Yield ``(timestamp, event_id, channel)`` for one EVTX member in memory."""
    name = member.rsplit("/", 1)[-1]
    fallback_channel = channel_for_file(name)
    raw = archive.read(member)
    parser = PyEvtxParser(io.BytesIO(raw), skip_errors=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for record in parser.records_json():
            stats["events_scanned"] += 1
            timestamp = parse_event_time(record.get("timestamp"))
            if timestamp is None:
                stats["unparsed_timestamps"] += 1
                continue
            try:
                payload = json.loads(record["data"])
            except (KeyError, TypeError, json.JSONDecodeError):
                stats["unparsed_payloads"] += 1
                continue
            event_id, channel = _record_fields(payload)
            yield timestamp, event_id, channel or fallback_channel


def add_event(counts: dict, event_id: int, channel: str) -> None:
    family = event_to_family(event_id, channel)
    if family in counts:
        counts[family] += 1
    for signal in event_signals(event_id, channel):
        counts[signal] += 1
    counts["total_events"] += 1


def window_start(ts: datetime, hours: float) -> datetime:
    seconds = int(round(hours * 3600))
    midnight = ts.replace(hour=0, minute=0, second=0, microsecond=0)
    offset = int((ts - midnight).total_seconds()) // seconds * seconds
    return midnight + timedelta(seconds=offset)


def capture_members(archive: zipfile.ZipFile) -> dict[str, list[str]]:
    captures: dict[str, list[str]] = {}
    prefix = f"{ARCHIVE_ROOT}/ttp_evtx/"
    for name in archive.namelist():
        if not name.startswith(prefix) or not name.lower().endswith(".evtx"):
            continue
        parts = name[len(prefix):].split("/")
        if len(parts) != 2:
            continue
        captures.setdefault(parts[0], []).append(name)
    return {key: sorted(value) for key, value in sorted(captures.items())}


def build_attack_rows(
    archive: zipfile.ZipFile, stats: dict
) -> list[dict]:
    rows = []
    captures = capture_members(archive)
    stats["attack_captures"] = len(captures)
    for index, (capture, members) in enumerate(captures.items(), start=1):
        counts = empty_counts()
        event_stats = {"events_scanned": 0, "unparsed_timestamps": 0,
                       "unparsed_payloads": 0}
        first_ts = last_ts = None
        failed = []
        for member in members:
            try:
                for timestamp, event_id, channel in iter_member_events(
                    archive, member, event_stats
                ):
                    add_event(counts, event_id, channel)
                    if first_ts is None or timestamp < first_ts:
                        first_ts = timestamp
                    if last_ts is None or timestamp > last_ts:
                        last_ts = timestamp
            except Exception as error:
                failed.append(f"{member.rsplit('/', 1)[-1]}: {str(error)[:120]}")
                stats["attack_failed_members"] += 1
        stats["attack_events_scanned"] += event_stats["events_scanned"]
        stats["attack_unparsed_timestamps"] += event_stats["unparsed_timestamps"]
        stats["attack_unparsed_payloads"] += event_stats["unparsed_payloads"]
        if failed:
            stats["attack_failed_details"].extend(
                f"{capture}/{item}" for item in failed
            )
        if first_ts is None or last_ts is None or counts["total_events"] <= 0:
            stats["attack_skipped_captures"] += 1
            continue
        span_minutes = (last_ts - first_ts).total_seconds() / 60.0
        window_minutes = round(max(span_minutes, 0.0001), 4)
        rows.append({
            "host": f"{HOST_PREFIX}/Server002",
            "window_start": first_ts.isoformat(),
            "window_minutes": window_minutes,
            **{family: counts[family] for family in FAMILIES},
            "label": 1,
            "total_events": counts["total_events"],
            **{signal: counts[signal] for signal in SIGNALS},
            "baseline_total_events": 0,
            "baseline_minutes": window_minutes,
            **{f"baseline_{family}": 0 for family in FAMILIES},
            **{f"baseline_{signal}": 0 for signal in SIGNALS},
            "source": SOURCE,
        })
        stats["attack_rows"] += 1
        if index % 100 == 0 or index == len(captures):
            print(f"  attack captures {index}/{len(captures)} "
                  f"({stats['attack_rows']} rows, "
                  f"{stats['attack_events_scanned']:,} events scanned)")
    return rows


def build_benign_rows(
    archive: zipfile.ZipFile, hours: float, stats: dict
) -> list[dict]:
    prefix = f"{ARCHIVE_ROOT}/benign_activity_logs/"
    members = sorted(
        name for name in archive.namelist()
        if name.startswith(prefix)
        and "/" not in name[len(prefix):]
        and name.lower().endswith(".evtx")
    )
    stats["benign_files"] = len(members)
    windows: dict[tuple[str, datetime], dict] = {}
    host = f"{HOST_PREFIX}/Server002"
    for member in members:
        event_stats = {"events_scanned": 0, "unparsed_timestamps": 0,
                       "unparsed_payloads": 0}
        failed = False
        try:
            for timestamp, event_id, channel in iter_member_events(
                archive, member, event_stats
            ):
                start = window_start(timestamp, hours)
                key = (host, start)
                entry = windows.get(key)
                if entry is None:
                    entry = empty_counts()
                    windows[key] = entry
                add_event(entry, event_id, channel)
        except Exception as error:
            failed = True
            stats["benign_failed_members"] += 1
            print(f"  warning: {member.rsplit('/', 1)[-1]}: {str(error)[:200]}")
        stats["benign_events_scanned"] += event_stats["events_scanned"]
        stats["benign_unparsed_timestamps"] += event_stats["unparsed_timestamps"]
        stats["benign_unparsed_payloads"] += event_stats["unparsed_payloads"]
        print(f"  benign {member.rsplit('/', 1)[-1]}: "
              f"{event_stats['events_scanned']:,} events"
              f"{' (failed)' if failed else ''}")

    minutes = hours * 60.0
    rows = []
    for (window_host, start), entry in sorted(windows.items()):
        if entry["total_events"] <= 0:
            continue
        previous = windows.get((window_host, start - timedelta(hours=hours)))
        baseline = previous or empty_counts()
        rows.append({
            "host": window_host,
            "window_start": start.isoformat(timespec="seconds"),
            "window_minutes": minutes,
            **{family: entry[family] for family in FAMILIES},
            "label": 0,
            "total_events": entry["total_events"],
            **{signal: entry[signal] for signal in SIGNALS},
            "baseline_total_events": baseline["total_events"],
            "baseline_minutes": minutes if previous else 0.0,
            **{f"baseline_{family}": baseline[family] for family in FAMILIES},
            **{f"baseline_{signal}": baseline[signal] for signal in SIGNALS},
            "source": SOURCE,
        })
    stats["benign_rows"] = len(rows)
    return rows


def build(zip_path: Path, output: Path, benign_window_hours: float) -> dict:
    stats = {
        "archive": str(zip_path),
        "attack_captures": 0,
        "attack_rows": 0,
        "attack_skipped_captures": 0,
        "attack_events_scanned": 0,
        "attack_unparsed_timestamps": 0,
        "attack_unparsed_payloads": 0,
        "attack_failed_members": 0,
        "attack_failed_details": [],
        "benign_files": 0,
        "benign_rows": 0,
        "benign_events_scanned": 0,
        "benign_unparsed_timestamps": 0,
        "benign_unparsed_payloads": 0,
        "benign_failed_members": 0,
    }
    with zipfile.ZipFile(zip_path) as archive:
        print(f"Reading {zip_path} in place ...")
        attack_rows = build_attack_rows(archive, stats)
        benign_rows = build_benign_rows(archive, benign_window_hours, stats)

    rows = attack_rows + benign_rows
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    total = len(rows)
    malicious = sum(1 for row in rows if row["label"] == 1)
    stats["rows"] = total
    stats["malicious_rows"] = malicious
    stats["benign_rows_total"] = total - malicious
    stats["output"] = str(output)
    print("\n=== Atomic-EVTX training rows ===")
    print(f"Attack captures    : {stats['attack_captures']:,} "
          f"(rows={stats['attack_rows']:,}, skipped={stats['attack_skipped_captures']})")
    print(f"Attack events      : {stats['attack_events_scanned']:,} scanned, "
          f"{stats['attack_unparsed_timestamps']:,} unparsed timestamps, "
          f"{stats['attack_failed_members']} failed members")
    print(f"Benign files       : {stats['benign_files']} "
          f"(rows={stats['benign_rows']:,}, events={stats['benign_events_scanned']:,})")
    print(f"Total rows         : {total:,} "
          f"(label=1: {malicious:,}, label=0: {total - malicious:,})")
    print(f"Output             : {output}")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build Atomic-EVTX ZIP event-log training rows in place."
    )
    parser.add_argument("--zip", default=str(DEFAULT_ZIP))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--benign-window-hours", type=float, default=4.0)
    args = parser.parse_args()
    build(Path(args.zip), Path(args.output), args.benign_window_hours)


if __name__ == "__main__":
    main()
