"""Build event-log training rows from Splunk's ``attack_data`` archive (in place).

Source archive: ``E:\\AI-dataset\\attack_data-master.zip`` (splanik/attack_data).
Nothing is extracted to disk: ZIP members are streamed and parsed in memory.

Scope
-----
Only the Windows Event Log capture categories are used:

* ``datasets/attack_techniques``
* ``datasets/apt_simulations``
* ``datasets/malware``

Each capture folder (for example
``attack_techniques/T1027/atomic_red_team``) is one attack scenario.  Every
Windows event in that folder is counted with the same 7-family / high-signal
contract used at inference (``app/parsers/eventlog_parser.py``).  Rows are
emitted per (capture folder, host) so different machines and clocks are never
merged into one window, while the host key keeps the capture path
(``splunk-attack-data/<capture>/<host>``) so grouped splits cannot leak a
capture across folds.

Supported Windows log encodings found in the archive:

* XML ``<Event>`` logs (``windows-*.log``, ``XmlWinEventLog`` sourcetype)
* legacy Splunk key=value blocks (``LogName=... EventCode=...``)
* JSON Lines Windows events (``Channel`` + ``EventID`` + ``EventTime``)

Non-Windows channels (``Linux-Sysmon/Operational``, cloud audit logs, EDR JSON,
SSA JSON, etc.) are ignored.  YAML dataset entries explicitly named as
negative controls / benign baselines and files whose names mark them likewise
are excluded from the label=1 attack rows.  Splunk ``attack_data`` contains
attack telemetry only; it supplies no benign rows, so label=0 still comes from
the existing Windows-APT / AInception / Atomic-EVTX benign sources.

Malicious captures have no pre-window baseline in the archive, so
``baseline_total_events`` is 0 and the baseline block is zero, matching
``build_atomic_evtx_main_dataset.py``.  ``window_minutes`` is the observed
first-to-last event span per host (floored at 0.0001 minutes).

Usage:
    python scripts\\build_splunk_attack_data_eventlog.py
    python scripts\\build_splunk_attack_data_eventlog.py ^
        --zip "E:\\AI-dataset\\attack_data-master.zip"
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    event_signals,
    event_to_family,
    parse_event_time,
)

DEFAULT_ZIP = Path(r"E:\AI-dataset\attack_data-master.zip")
DEFAULT_OUTPUT = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_splunk_attack_data.csv"
)
ARCHIVE_ROOT = "attack_data-master"
DATASETS_PREFIX = f"{ARCHIVE_ROOT}/datasets/"
CATEGORIES = ("attack_techniques", "apt_simulations", "malware")
LOG_SUFFIXES = (".log", ".json", ".ndjson")
HOST_PREFIX = "splunk-attack-data"
SOURCE = "splunk-attack-data"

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

# Dataset/file names that explicitly mark a capture as a negative control.
NEGATIVE_RE = re.compile(
    r"(?:^|[_\-\s/])"
    r"(negative|benign|baseline|clean|normal|harmless|goodware|"
    r"false[_-]?positive)"
    r"(?:$|[_\-\s/.])",
    re.IGNORECASE,
)

KV_TS_RE = re.compile(
    r"^\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:\s*[AP]M)?$"
)
KV_TIME_FORMATS = (
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %I:%M:%S.%f %p",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f",
)

XML_EVENT_ID_RE = re.compile(
    r"<EventID(?:\s[^>]*)?>\s*(-?\d+)\s*</EventID>"
)
XML_CHANNEL_RE = re.compile(r"<Channel>([^<]*)</Channel>")
XML_TIME_RE = re.compile(
    r"<TimeCreated\b[^>]*\bSystemTime\s*=\s*['\"]([^'\"]+)['\"]"
)
XML_COMPUTER_RE = re.compile(r"<Computer>([^<]*)</Computer>")


def empty_counts() -> dict:
    return {
        **{family: 0 for family in FAMILIES},
        **{signal: 0 for signal in SIGNALS},
        "total_events": 0,
    }


def is_windows_channel(channel: str | None) -> bool:
    """True for Windows Event Log channels, false for Linux/cloud/other."""
    text = (channel or "").strip().lower()
    if not text:
        return False
    if text.startswith("linux") or "linux-sysmon" in text:
        return False
    return True


def add_event(counts: dict, event_id: int, channel: str) -> None:
    family = event_to_family(event_id, channel)
    if family in counts:
        counts[family] += 1
    for signal in event_signals(event_id, channel):
        counts[signal] += 1
    counts["total_events"] += 1


def _decode_head(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def detect_format(archive: zipfile.ZipFile, member: str) -> str:
    """Classify one ZIP member as xml / kv / jsonl / other."""
    with archive.open(member) as handle:
        head = _decode_head(handle.read(512))
    text = head.lstrip("\ufeff \t\r\n")
    if not text:
        return "other"
    if text.startswith("<Event") or text.startswith("<?xml"):
        return "xml"
    if text.startswith("{"):
        return "jsonl"
    first_line = text.splitlines()[0].strip()
    if KV_TS_RE.match(first_line):
        return "kv"
    return "other"


def _open_text(archive: zipfile.ZipFile, member: str):
    raw = archive.open(member)
    return io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="")


def _parse_xml_event(block: str) -> tuple[datetime, int, str, str] | None:
    time_match = XML_TIME_RE.search(block)
    if time_match is None:
        return None
    timestamp = parse_event_time(time_match.group(1))
    if timestamp is None:
        return None
    id_match = XML_EVENT_ID_RE.search(block)
    try:
        event_id = int(id_match.group(1)) if id_match else -1
    except ValueError:
        event_id = -1
    channel_match = XML_CHANNEL_RE.search(block)
    channel = channel_match.group(1).strip() if channel_match else ""
    computer_match = XML_COMPUTER_RE.search(block)
    computer = computer_match.group(1).strip() if computer_match else ""
    return timestamp, event_id, channel, computer or "unknown"


def iter_xml_events(
    archive: zipfile.ZipFile, member: str, stats: dict
) -> Iterator[tuple[datetime, int, str, str]]:
    """Yield events from a line-delimited XML ``<Event>`` log."""
    with _open_text(archive, member) as stream:
        buffer = ""
        for line in stream:
            text = line.strip()
            if not text:
                continue
            buffer += text
            while "</Event>" in buffer:
                end = buffer.index("</Event>") + len("</Event>")
                block = buffer[:end]
                buffer = buffer[end:]
                start = block.find("<Event")
                if start == -1:
                    continue
                stats["events_scanned"] += 1
                parsed = _parse_xml_event(block[start:])
                if parsed is None:
                    stats["unparsed_timestamps"] += 1
                    continue
                yield parsed


def parse_kv_time(value: str) -> datetime | None:
    text = " ".join(value.strip().split())
    for fmt in KV_TIME_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=timezone.utc)
    return None


def iter_kv_events(
    archive: zipfile.ZipFile, member: str, stats: dict
) -> Iterator[tuple[datetime, int, str, str]]:
    """Yield events from legacy Splunk key=value Windows blocks."""
    current_time: str | None = None
    fields: dict[str, str] = {}

    def finalize(time_text: str | None, block: dict[str, str]):
        if not time_text:
            return None
        stats["events_scanned"] += 1
        timestamp = parse_kv_time(time_text)
        if timestamp is None:
            stats["unparsed_timestamps"] += 1
            return None
        raw_id = block.get("EventCode", "").strip()
        try:
            event_id = int(raw_id)
        except ValueError:
            event_id = -1
        channel = block.get("LogName", "").strip()
        computer = block.get("ComputerName", "").strip() or "unknown"
        return timestamp, event_id, channel, computer

    with _open_text(archive, member) as stream:
        for raw_line in stream:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if KV_TS_RE.match(stripped):
                event = finalize(current_time, fields)
                if event is not None:
                    yield event
                current_time = stripped
                fields = {}
                continue
            if current_time is None:
                continue
            if line.startswith("LogName="):
                fields["LogName"] = line[len("LogName="):].strip()
            elif line.startswith("EventCode="):
                fields["EventCode"] = line[len("EventCode="):].strip()
            elif line.startswith("ComputerName="):
                fields["ComputerName"] = line[len("ComputerName="):].strip()
        event = finalize(current_time, fields)
        if event is not None:
            yield event


def _json_first(mapping: dict, keys: Iterable[str]):
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _json_event_time(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e12:
            number /= 1000.0
        return datetime.fromtimestamp(number, tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        number = float(text)
        if number > 1e12:
            number /= 1000.0
        return datetime.fromtimestamp(number, tz=timezone.utc)
    parsed = parse_event_time(text)
    if parsed is not None:
        return parsed
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_jsonl_record(payload: dict, stats: dict) -> tuple[datetime, int, str, str] | None:
    winlog = payload.get("winlog") if isinstance(payload.get("winlog"), dict) else {}
    channel = _json_first(payload, ("Channel", "channel", "LogName"))
    if channel is None and winlog:
        channel = winlog.get("channel")
    event_id_raw = _json_first(
        payload, ("EventID", "EventCode", "event_id", "event")
    )
    if event_id_raw is None and winlog:
        event_id_raw = winlog.get("event_id")
    if isinstance(event_id_raw, dict):
        event_id_raw = event_id_raw.get("#text") or event_id_raw.get("value")
    try:
        event_id = int(event_id_raw)
    except (TypeError, ValueError):
        event_id = -1
    timestamp = _json_event_time(_json_first(
        payload,
        ("EventTime", "@timestamp", "TimeCreated", "datetime", "timestamp", "_time"),
    ))
    stats["events_scanned"] += 1
    if timestamp is None:
        stats["unparsed_timestamps"] += 1
        return None
    computer = _json_first(payload, ("Hostname", "Computer", "ComputerName"))
    if computer is None:
        host = payload.get("host")
        if isinstance(host, dict):
            computer = host.get("name")
        elif isinstance(host, str):
            computer = host
    if computer is None and winlog:
        computer = winlog.get("computer_name")
    return timestamp, event_id, str(channel or "").strip(), str(computer or "unknown").strip()


def iter_jsonl_events(
    archive: zipfile.ZipFile, member: str, stats: dict
) -> Iterator[tuple[datetime, int, str, str]]:
    with _open_text(archive, member) as stream:
        for line in stream:
            text = line.strip()
            if not text.startswith("{"):
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                stats["unparsed_records"] += 1
                continue
            if not isinstance(payload, dict):
                continue
            parsed = parse_jsonl_record(payload, stats)
            if parsed is not None:
                yield parsed


def iter_member_events(
    archive: zipfile.ZipFile, member: str, fmt: str, stats: dict
):
    if fmt == "xml":
        yield from iter_xml_events(archive, member, stats)
    elif fmt == "kv":
        yield from iter_kv_events(archive, member, stats)
    elif fmt == "jsonl":
        yield from iter_jsonl_events(archive, member, stats)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def yml_negative_members(archive: zipfile.ZipFile, folder: str, infos) -> set[str]:
    """Return member names whose YAML dataset entry is a negative control."""
    excluded: set[str] = set()
    for info in infos:
        if not info.filename.lower().endswith((".yml", ".yaml")):
            continue
        try:
            text = archive.read(info.filename).decode("utf-8-sig", "replace")
        except Exception:
            continue
        entries: list[dict[str, str]] = []
        for line in text.splitlines():
            name = re.match(r"\s*-\s*name\s*:\s*(.+?)\s*$", line)
            if name:
                entries.append({"name": _strip_quotes(name.group(1))})
                continue
            path = re.match(r"\s*path\s*:\s*(.+?)\s*$", line)
            if path and entries:
                entries[-1]["path"] = _strip_quotes(path.group(1))
        for entry in entries:
            candidate = f"{entry.get('name', '')} {entry.get('path', '')}".strip()
            if not NEGATIVE_RE.search(candidate):
                continue
            raw_path = entry.get("path", "")
            if raw_path.startswith("/datasets/"):
                member = f"{ARCHIVE_ROOT}{raw_path}"
            elif raw_path:
                member = f"{DATASETS_PREFIX}{folder}/{raw_path.rsplit('/', 1)[-1]}"
            else:
                member = f"{DATASETS_PREFIX}{folder}/{entry.get('name', '')}"
            excluded.add(member)
    return excluded


def capture_groups(
    archive: zipfile.ZipFile, stats: dict
) -> dict[str, list[zipfile.ZipInfo]]:
    """Group candidate Windows log members by capture folder."""
    grouped: dict[str, list[zipfile.ZipInfo]] = {}
    for info in archive.infolist():
        if info.is_dir():
            continue
        name = info.filename
        if not name.startswith(DATASETS_PREFIX):
            continue
        relative = name[len(DATASETS_PREFIX):]
        parts = relative.split("/")
        if len(parts) < 3 or parts[0] not in CATEGORIES:
            continue
        low = name.lower()
        if not low.endswith(LOG_SUFFIXES):
            continue
        folder = "/".join(parts[:-1])
        grouped.setdefault(folder, []).append(info)
    stats["candidate_files"] = sum(len(items) for items in grouped.values())
    stats["candidate_folders"] = len(grouped)
    return {folder: sorted(items, key=lambda item: item.filename)
            for folder, items in sorted(grouped.items())}


def build_rows(
    archive: zipfile.ZipFile,
    stats: dict,
) -> list[dict]:
    groups = capture_groups(archive, stats)
    rows: list[dict] = []
    for index, (folder, infos) in enumerate(groups.items(), start=1):
        excluded_names = yml_negative_members(archive, folder, infos)
        per_host: dict[str, dict] = {}
        folder_events = 0
        for info in infos:
            member = info.filename
            basename = member.rsplit("/", 1)[-1]
            if member in excluded_names or NEGATIVE_RE.search(basename):
                stats["skipped_negative_files"] += 1
                stats["skipped_negative_details"].append(member)
                continue
            fmt = detect_format(archive, member)
            stats["files_by_format"][fmt] = stats["files_by_format"].get(fmt, 0) + 1
            if fmt == "other":
                stats["skipped_unrecognized_files"] += 1
                if len(stats["skipped_unrecognized_details"]) < 30:
                    stats["skipped_unrecognized_details"].append(member)
                continue
            member_stats = {
                "events_scanned": 0,
                "unparsed_timestamps": 0,
                "unparsed_records": 0,
            }
            try:
                for timestamp, event_id, channel, computer in iter_member_events(
                    archive, member, fmt, member_stats
                ):
                    if not is_windows_channel(channel):
                        stats["non_windows_events"] += 1
                        continue
                    stats["windows_events"] += 1
                    folder_events += 1
                    entry = per_host.get(computer)
                    if entry is None:
                        entry = {
                            "counts": empty_counts(),
                            "first": timestamp,
                            "last": timestamp,
                        }
                        per_host[computer] = entry
                    add_event(entry["counts"], event_id, channel)
                    if timestamp < entry["first"]:
                        entry["first"] = timestamp
                    if timestamp > entry["last"]:
                        entry["last"] = timestamp
            except Exception as error:  # noqa: BLE001 - keep scanning archive
                stats["failed_members"] += 1
                stats["failed_details"].append(f"{member}: {str(error)[:160]}")
            stats["events_scanned"] += member_stats["events_scanned"]
            stats["unparsed_timestamps"] += member_stats["unparsed_timestamps"]
            stats["unparsed_records"] += member_stats["unparsed_records"]

        for computer, entry in sorted(per_host.items()):
            counts = entry["counts"]
            if counts["total_events"] <= 0:
                continue
            span_minutes = (
                entry["last"] - entry["first"]
            ).total_seconds() / 60.0
            window_minutes = round(max(span_minutes, 0.0001), 4)
            rows.append({
                "host": f"{HOST_PREFIX}/{folder}/{computer}",
                "window_start": entry["first"].isoformat(),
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
        stats["folders_with_events"] += 1 if folder_events else 0
        if index % 25 == 0 or index == len(groups):
            print(
                f"  captures {index}/{len(groups)} "
                f"(rows={len(rows)}, windows events={stats['windows_events']:,})",
                flush=True,
            )
    return rows


def build(zip_path: Path, output: Path) -> dict:
    stats: dict = {
        "archive": str(zip_path),
        "candidate_files": 0,
        "candidate_folders": 0,
        "files_by_format": {},
        "skipped_negative_files": 0,
        "skipped_negative_details": [],
        "skipped_unrecognized_files": 0,
        "skipped_unrecognized_details": [],
        "events_scanned": 0,
        "windows_events": 0,
        "non_windows_events": 0,
        "unparsed_timestamps": 0,
        "unparsed_records": 0,
        "failed_members": 0,
        "failed_details": [],
        "folders_with_events": 0,
        "rows": 0,
        "hosts": 0,
        "events_by_family": {},
        "events_by_signal": {},
    }
    with zipfile.ZipFile(zip_path) as archive:
        print(f"Reading {zip_path} in place ...", flush=True)
        rows = build_rows(archive, stats)

    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    stats["rows"] = len(rows)
    stats["hosts"] = len({row["host"] for row in rows})
    stats["events_by_family"] = {
        family: int(sum(row[family] for row in rows)) for family in FAMILIES
    }
    stats["events_by_signal"] = {
        signal: int(sum(row[signal] for row in rows)) for signal in SIGNALS
    }
    stats["total_events"] = int(sum(row["total_events"] for row in rows))
    stats["output"] = str(output)

    print("\n=== Splunk attack_data event-log rows ===")
    print(f"Candidate files    : {stats['candidate_files']:,} in "
          f"{stats['candidate_folders']:,} capture folders")
    print(f"Files by format    : {stats['files_by_format']}")
    print(f"Skipped negative   : {stats['skipped_negative_files']} "
          f"{stats['skipped_negative_details']}")
    print(f"Skipped other      : {stats['skipped_unrecognized_files']} "
          f"(capped list: {stats['skipped_unrecognized_details']})")
    print(f"Events scanned     : {stats['events_scanned']:,}")
    print(f"Windows events     : {stats['windows_events']:,} "
          f"(non-Windows ignored: {stats['non_windows_events']:,})")
    print(f"Unparsed timestamps: {stats['unparsed_timestamps']:,}, "
          f"unparsed records: {stats['unparsed_records']:,}, "
          f"failed members: {stats['failed_members']}")
    if stats["failed_details"]:
        for detail in stats["failed_details"][:20]:
            print(f"  failed: {detail}")
    print(f"Rows (label=1)     : {stats['rows']:,} across {stats['hosts']:,} host keys")
    print(f"Total events       : {stats['total_events']:,}")
    print(f"Families           : {stats['events_by_family']}")
    print(f"Signals            : {stats['events_by_signal']}")
    print(f"Output             : {output}")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build Splunk attack_data Windows event-log rows in place."
    )
    parser.add_argument("--zip", default=str(DEFAULT_ZIP))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()
    build(Path(args.zip), Path(args.output))


if __name__ == "__main__":
    main()
