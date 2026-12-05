"""Build event-log training rows from the AInception SL300 .ecslogs archives.

The SL300 archives ship OpenSearch/winlogbeat JSON (``.ecslogs``), not raw
``.evtx``. Each line is one Windows event with ``winlog.channel``,
``winlog.event_id``, ``@timestamp``, ``host.name`` and a coarse ``malicious``
label. This module streams the ZIP members directly (nothing is extracted to
disk) and counts the same seven families and high-signal buckets that
``app.parsers.eventlog_parser`` uses for .evtx, so the rows are compatible with
``eventlog_training_data.csv``.

Windows are fixed-length (default 4 h, the existing contract). The baseline for
a window is the immediately preceding window for the same host, exactly like
``scripts/process_eventlog_dataset.py``. A window is labelled malicious if any
event inside it carries ``malicious == 1``; attack-day windows with no malicious
events stay benign.

Usage:
    python scripts\\build_ainception_eventlog_data.py ^
        --zip "E:\\AI-dataset\\SL300_variant_7.zip" ^
        --zip "E:\\AI-dataset\\SL300_variant_10.zip"
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    event_signals,
    event_to_family,
)

DEFAULT_OUTPUT = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_ainception_data.csv"
)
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
VARIANT_RE = re.compile(r"SL300_variant_(\d+)", re.IGNORECASE)
MAX_CHANNEL_LEN = 120
MAX_BUFFER = 2 * 1024 * 1024
# Top-level keys that can start a record: field order differs per export
# (variant 7 starts with host, variant 10 with @timestamp, winlog or message).
RECORD_ANCHORS = (
    '{"@timestamp":',
    '{"host":',
    '{"winlog":',
    '{"message":',
)


def next_anchor(text: str, start: int = 0) -> int:
    positions = [text.find(anchor, start) for anchor in RECORD_ANCHORS]
    positions = [position for position in positions if position >= 0]
    return min(positions) if positions else -1


def parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def window_start(ts: datetime, hours: int) -> datetime:
    return ts.replace(
        hour=ts.hour - ts.hour % hours, minute=0, second=0, microsecond=0
    )


def variant_number(path: Path) -> int | None:
    match = VARIANT_RE.search(path.name)
    return int(match.group(1)) if match else None


def is_winlogbeat_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bool:
    """Peek at the first records so NetFlow/filebeat members are never streamed."""
    with archive.open(info) as handle:
        for _ in range(10):
            raw = handle.readline()
            if not raw:
                break
            try:
                event = json.loads(raw)
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(event.get("winlog"), dict):
                return False
            agent = event.get("agent")
            return isinstance(agent, dict) and agent.get("type") == "winlogbeat"
    return False


def iter_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Return the labelled benign/attack winlogbeat .ecslogs members only."""
    members = []
    skipped = []
    for info in archive.infolist():
        name = info.filename
        if not name.endswith(".ecslogs"):
            continue
        if "/labelled_logs/" not in name:
            continue
        if "/benign/" not in name and "/attack/" not in name:
            continue
        if is_winlogbeat_member(archive, info):
            members.append(info)
        else:
            skipped.append(name)
    if skipped:
        print(f"  skipped {len(skipped)} non-winlogbeat members "
              f"(e.g. {', '.join(Path(name).name for name in skipped[:4])})")
    return sorted(members, key=lambda item: item.filename)


def _consume_event(
    event: object,
    source: str,
    host: str,
    hours: int,
    windows: dict[tuple[str, datetime], dict],
    stats: dict,
) -> bool:
    """Count one decoded event; return False when it is not a usable record."""
    if not isinstance(event, dict):
        return False
    winlog = event.get("winlog")
    if not isinstance(winlog, dict):
        return False
    channel = winlog.get("channel")
    if not isinstance(channel, str) or not channel or len(channel) > MAX_CHANNEL_LEN:
        return False
    try:
        event_id = int(winlog.get("event_id"))
    except (TypeError, ValueError):
        return False
    if not (0 <= event_id <= 99999):
        return False
    ts = parse_timestamp(event.get("@timestamp"))
    if ts is None:
        return False

    start = window_start(ts, hours)
    key = (f"{source}/{host}", start)
    entry = windows.get(key)
    if entry is None:
        entry = {
            **{family: 0 for family in FAMILIES},
            **{signal: 0 for signal in SIGNALS},
            "label": 0,
            "total_events": 0,
        }
        windows[key] = entry

    family = event_to_family(event_id, channel)
    if family in entry:
        entry[family] += 1
    for signal in event_signals(event_id, channel):
        entry[signal] += 1
    if str(event.get("malicious", "")).strip() in ("1", "True", "true"):
        entry["label"] = 1
        stats["malicious_events"] += 1
    entry["total_events"] += 1
    stats["kept_events"] += 1
    return True


def parse_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    source: str,
    hours: int,
    windows: dict[tuple[str, datetime], dict],
    stats: dict,
) -> None:
    host = Path(info.filename).stem
    decoder = json.JSONDecoder(strict=False)
    skipped = 0
    buffer = ""
    with archive.open(info) as raw_handle:
        for raw in raw_handle:
            stats["lines"] += 1
            buffer += raw.decode("utf-8", "replace")
            while True:
                start = next_anchor(buffer)
                if start < 0:
                    if len(buffer) > 32:
                        buffer = buffer[-32:]
                    break
                if start:
                    buffer = buffer[start:]
                try:
                    event, end = decoder.raw_decode(buffer)
                except json.JSONDecodeError as error:
                    # A complete-looking line that still fails is corrupt
                    # (the published files contain truncated records glued to
                    # the next one). Resynchronise at the next record.
                    if error.pos < len(buffer) - 2:
                        next_start = next_anchor(buffer, 1)
                        if next_start > 0:
                            skipped += 1
                            buffer = buffer[next_start:]
                            continue
                    if len(buffer) >= MAX_BUFFER:
                        next_start = next_anchor(buffer, 1)
                        skipped += 1
                        buffer = buffer[next_start:] if next_start > 0 else ""
                        continue
                    break  # record not fully buffered yet
                if not _consume_event(event, source, host, hours, windows, stats):
                    skipped += 1
                buffer = buffer[end:]
                if not buffer.strip():
                    buffer = ""
                    break
    if buffer.strip():
        skipped += 1
    if skipped:
        stats["skipped_lines"] += skipped


def build_rows(
    zips: list[Path], hours: int
) -> tuple[list[dict], dict]:
    windows: dict[tuple[str, datetime], dict] = {}
    stats = {
        "lines": 0,
        "kept_events": 0,
        "malicious_events": 0,
        "skipped_lines": 0,
        "members": 0,
    }
    for path in zips:
        variant = variant_number(path)
        if variant is None:
            raise SystemExit(f"Cannot infer SL300 variant from {path.name}")
        source = f"ainception-sl300-v{variant}"
        print(f"[{source}] reading {path} ...")
        with zipfile.ZipFile(path) as archive:
            members = iter_members(archive)
            stats["members"] += len(members)
            print(f"[{source}] {len(members)} labelled .ecslogs members")
            for index, info in enumerate(members, start=1):
                parse_member(archive, info, source, hours, windows, stats)
                if index % 10 == 0 or index == len(members):
                    print(f"  {index}/{len(members)} files, {stats['kept_events']:,} events")

    empty = {
        **{family: 0 for family in FAMILIES},
        **{signal: 0 for signal in SIGNALS},
        "total_events": 0,
    }
    by_host: dict[str, dict[datetime, dict]] = {}
    for (host, start), entry in windows.items():
        by_host.setdefault(host, {})[start] = entry

    rows = []
    for (host, start), entry in sorted(windows.items()):
        previous = by_host[host].get(start - timedelta(hours=hours))
        baseline = previous or empty
        source = host.split("/", 1)[0]
        rows.append({
            "host": host,
            "window_start": start.isoformat(timespec="seconds"),
            "window_minutes": hours * 60,
            **{family: entry[family] for family in FAMILIES},
            "label": entry["label"],
            "total_events": entry["total_events"],
            **{signal: entry[signal] for signal in SIGNALS},
            "baseline_total_events": baseline["total_events"],
            "baseline_minutes": hours * 60 if previous else 0,
            **{f"baseline_{family}": baseline[family] for family in FAMILIES},
            **{
                f"baseline_{signal}": baseline[signal]
                for signal in SIGNALS
            },
            "source": source,
        })
    return rows, stats


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build event-log training rows from AInception SL300 .ecslogs."
    )
    parser.add_argument(
        "--zip",
        action="append",
        required=True,
        dest="zips",
        help="SL300_variant_N.zip (repeat for multiple variants)",
    )
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--hours", type=int, default=4)
    args = parser.parse_args()

    zips = [Path(value) for value in args.zips]
    for path in zips:
        if not path.is_file():
            raise SystemExit(f"Archive not found: {path}")

    rows, stats = build_rows(zips, args.hours)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    labels = Counter(row["label"] for row in rows)
    sources = Counter(row["source"] for row in rows)
    print("\n=== AInception event-log training data ===")
    print(f"Archives           : {', '.join(path.name for path in zips)}")
    print(f"Members            : {stats['members']:,}")
    print(f"Events parsed      : {stats['kept_events']:,} kept "
          f"({stats['malicious_events']:,} malicious), "
          f"{stats['skipped_lines']:,} skipped")
    print(f"Rows               : {len(rows):,} "
          f"(label=1: {labels.get(1, 0):,}, label=0: {labels.get(0, 0):,})")
    print(f"Rows per source    : {dict(sources)}")
    print(f"Output             : {output}")


if __name__ == "__main__":
    main()
