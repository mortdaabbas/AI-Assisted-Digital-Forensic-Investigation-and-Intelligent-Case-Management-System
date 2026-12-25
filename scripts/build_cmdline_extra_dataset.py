"""Build extra real command-line training rows from new Windows log archives.

Sources (read in place, nothing extracted to disk):

* ``E:\\AI-dataset\\Security-Datasets-master.zip`` -- the same Windows host
  captures used by the Event Log adapter; Sysmon Event ID 1 and Security
  Event ID 4688 records with a non-empty ``CommandLine`` field.
* ``E:\\AI-dataset\\attack_data-master.zip`` -- Splunk attack_data Windows
  XML, key=value and JSONL logs from ``attack_techniques``, ``apt_simulations``
  and ``malware``; explicit negative-control captures/files are excluded.

Both archives contain attack telemetry only, so every emitted row is
``label=1``. Benign examples still come from the original Cerberus Trace NLME
table. Rows are grouped per ``(capture, host)`` through ``case_id`` and
``capture_id`` so grouped validation never splits one capture across folds.
Identical event rows (same source/capture/host/time/guid/command) are counted
once.

Usage:
    python scripts\\build_cmdline_extra_dataset.py
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import html
import io
import json
import re
import sys
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Iterator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_security_datasets_eventlog as sec  # noqa: E402
import build_splunk_attack_data_eventlog as spl  # noqa: E402
from app.parsers.eventlog_parser import parse_event_time  # noqa: E402

DEFAULT_SECURITY_ZIP = Path(r"E:\AI-dataset\Security-Datasets-master.zip")
DEFAULT_ATTACK_DATA_ZIP = Path(r"E:\AI-dataset\attack_data-master.zip")
DEFAULT_OUTPUT = (
    PROJECT_ROOT / "backend" / "app" / "models" / "cmdline_new_data.csv.gz"
)
LOG_SUFFIXES = (".json", ".jsonl", ".log")
CMDLINE_EVENT_IDS = {1, 4688}

COLUMNS = [
    "command", "label", "host", "case_id", "capture_id", "source",
    "source_file", "image", "process_guid", "event_time_utc",
]

DATA_RE = re.compile(
    r"<Data\s+Name\s*=\s*['\"]([^'\"]+)['\"]\s*>\s*(.*?)\s*</Data>",
    re.IGNORECASE | re.DOTALL,
)


def _as_datetime(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e12:
            number /= 1000.0
        return datetime.fromtimestamp(number, tz=sec.timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        number = float(text)
        if number > 1e12:
            number /= 1000.0
        return datetime.fromtimestamp(number, tz=sec.timezone.utc)
    parsed = parse_event_time(text)
    if parsed is not None:
        return parsed
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=sec.timezone.utc)
        except ValueError:
            continue
    return None


def _first(mapping: dict, keys: tuple[str, ...]):
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _int_event_id(value) -> int:
    if isinstance(value, dict):
        value = value.get("#text") or value.get("value")
    try:
        return int(value)
    except (TypeError, ValueError):
        return -1


def _data_fields(text: str) -> dict[str, str]:
    return {
        name: html.unescape(value).strip()
        for name, value in DATA_RE.findall(text)
    }


def _json_payload_fields(payload: dict) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key, value in payload.items():
        if isinstance(value, (str, int, float)):
            fields[key] = str(value)
    winlog = payload.get("winlog")
    if isinstance(winlog, dict):
        event_data = winlog.get("event_data")
        if isinstance(event_data, dict):
            for key, value in event_data.items():
                if isinstance(value, (str, int, float)):
                    fields.setdefault(str(key), str(value))
    event_data = payload.get("event_data")
    if isinstance(event_data, dict):
        for key, value in event_data.items():
            if isinstance(value, (str, int, float)):
                fields.setdefault(str(key), str(value))
    raw_xml = _first(payload, ("EventData_Xml", "EventDataXml", "event_data_xml"))
    if isinstance(raw_xml, str) and "<Data" in raw_xml:
        for name, value in _data_fields(raw_xml).items():
            fields.setdefault(name, value)
    return fields


def _make_row(
    command: str,
    host: str,
    case_id: str,
    capture_id: str,
    source: str,
    source_file: str,
    image: str,
    process_guid: str,
    timestamp: datetime,
) -> dict:
    return {
        "command": command.strip(),
        "label": 1,
        "host": host.strip() or "unknown",
        "case_id": case_id,
        "capture_id": capture_id,
        "source": source,
        "source_file": source_file,
        "image": image.strip(),
        "process_guid": process_guid.strip(),
        "event_time_utc": timestamp.isoformat(),
    }


def _row_key(row: dict) -> tuple:
    return (
        row["source"],
        row["case_id"],
        row["host"].lower(),
        row["event_time_utc"],
        row["process_guid"].upper(),
        row["command"],
    )


def _extract_security_payload(
    payload: dict,
) -> tuple[datetime, str, str, str, str, str] | None:
    """Return (timestamp, command, image, guid, host, channel) for a record."""
    winlog = payload.get("winlog") if isinstance(payload.get("winlog"), dict) else {}
    event = payload.get("event") if isinstance(payload.get("event"), dict) else {}
    raw_id = _first(payload, ("EventID", "EventCode", "event_id"))
    if raw_id is None and winlog:
        raw_id = winlog.get("event_id")
    if raw_id is None and event:
        raw_id = event.get("code") or event.get("EventID")
    event_id = _int_event_id(raw_id)
    if event_id not in CMDLINE_EVENT_IDS:
        return None

    timestamp = None
    for key in (
        "@timestamp", "TimeCreated", "TimeGenerated", "EventTime",
        "EventReceivedTime", "UtcTime", "timestamp", "_time",
    ):
        if key in payload:
            timestamp = _as_datetime(payload.get(key))
            if timestamp is not None:
                break
    if timestamp is None:
        return None

    channel = _first(payload, ("Channel", "channel", "LogName", "log_name"))
    if channel is None and winlog:
        channel = winlog.get("channel")
    channel = str(channel or "").strip()
    if not sec.is_windows_channel(channel):
        return None

    fields = _json_payload_fields(payload)
    command = fields.get("CommandLine", "").strip()
    if not command:
        return None
    image = _first(fields, ("Image", "NewProcessName", "ProcessName", "OriginalFileName")) or ""
    guid = _first(fields, ("ProcessGuid", "NewProcessId", "ProcessId")) or ""
    host = _first(
        payload,
        ("Hostname", "Computer", "ComputerName", "computer_name", "hostname"),
    )
    if host is None and winlog:
        host = winlog.get("computer_name")
    if host is None:
        host_value = payload.get("host")
        if isinstance(host_value, dict):
            host = host_value.get("name")
        elif isinstance(host_value, str):
            host = host_value
    if host is None:
        beat = payload.get("beat")
        if isinstance(beat, dict):
            host = beat.get("hostname")
    return timestamp, command, str(image), str(guid), str(host or "unknown"), channel


def _scan_security_archive(
    archive: zipfile.ZipFile,
    member: str,
    stats: dict,
) -> tuple[list[dict], set[str]]:
    rows: list[dict] = []
    log_hashes: set[str] = set()
    if member.lower().endswith(".tar.gz"):
        capture_id = sec.capture_id_for(member)
        with archive.open(member) as raw_stream:
            with tarfile.open(fileobj=raw_stream, mode="r|gz") as tar:
                for info in tar:
                    if not info.isfile():
                        continue
                    inner_name = info.name
                    if inner_name.startswith("__MACOSX/") or "/__MACOSX/" in inner_name:
                        stats["skipped_macos_members"] += 1
                        continue
                    if not inner_name.lower().endswith(LOG_SUFFIXES):
                        stats["skipped_nonlog_members"] += 1
                        continue
                    try:
                        stream = tar.extractfile(info)
                        if stream is None:
                            continue
                        digest = hashlib.sha256()
                        for raw_line in stream:
                            line = raw_line.strip()
                            if not line:
                                continue
                            digest.update(line)
                            digest.update(b"\n")
                            if not line.startswith(b"{"):
                                continue
                            stats["records_scanned"] += 1
                            try:
                                payload = json.loads(line.decode("utf-8-sig", "replace"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                stats["unparsed_records"] += 1
                                continue
                            if not isinstance(payload, dict):
                                continue
                            extracted = _extract_security_payload(payload)
                            if extracted is None:
                                continue
                            timestamp, command, image, guid, host, _ = extracted
                            stats["command_rows_found"] += 1
                            rows.append(_make_row(
                                command, host,
                                f"{sec.HOST_PREFIX}/{capture_id}/{host}",
                                capture_id, "security-datasets",
                                inner_name, image, guid, timestamp,
                            ))
                        log_hashes.add(digest.hexdigest())
                    except Exception as error:  # noqa: BLE001
                        stats["failed_members"] += 1
                        stats["failed_details"].append(
                            f"{member}!/{inner_name}: {str(error)[:160]}"
                        )
        return rows, log_hashes

    capture_id = sec.capture_id_for(member)
    try:
        inner = zipfile.ZipFile(io.BytesIO(archive.read(member)))
    except Exception as error:  # noqa: BLE001
        stats["failed_members"] += 1
        stats["failed_details"].append(f"{member}: {str(error)[:160]}")
        return rows, log_hashes
    for info in inner.infolist():
        if info.is_dir():
            continue
        inner_name = info.filename
        if inner_name.startswith("__MACOSX/") or "/__MACOSX/" in inner_name:
            stats["skipped_macos_members"] += 1
            continue
        if not inner_name.lower().endswith(LOG_SUFFIXES):
            stats["skipped_nonlog_members"] += 1
            continue
        try:
            digest = hashlib.sha256()
            with inner.open(info) as stream:
                for raw_line in stream:
                    line = raw_line.strip()
                    if not line:
                        continue
                    digest.update(line)
                    digest.update(b"\n")
                    if not line.startswith(b"{"):
                        continue
                    stats["records_scanned"] += 1
                    try:
                        payload = json.loads(line.decode("utf-8-sig", "replace"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        stats["unparsed_records"] += 1
                        continue
                    if not isinstance(payload, dict):
                        continue
                    extracted = _extract_security_payload(payload)
                    if extracted is None:
                        continue
                    timestamp, command, image, guid, host, _ = extracted
                    stats["command_rows_found"] += 1
                    rows.append(_make_row(
                        command, host,
                        f"{sec.HOST_PREFIX}/{capture_id}/{host}",
                        capture_id, "security-datasets",
                        inner_name, image, guid, timestamp,
                    ))
            log_hashes.add(digest.hexdigest())
        except Exception as error:  # noqa: BLE001
            stats["failed_members"] += 1
            stats["failed_details"].append(
                f"{member}!/{inner_name}: {str(error)[:160]}"
            )
    return rows, log_hashes


def build_security_rows(
    zip_path: Path,
    stats: dict,
    seen_rows: set[tuple],
) -> list[dict]:
    rows: list[dict] = []
    seen_hashes: set[str] = set()
    with zipfile.ZipFile(zip_path) as archive:
        candidates = []
        for info in archive.infolist():
            if info.is_dir() or not info.filename.startswith(sec.DATASETS_PREFIX):
                continue
            kind = sec.candidate_kind(info.filename)
            if kind is not None:
                candidates.append((info.filename, kind))
        candidates.sort(key=lambda item: item[0])
        stats["security_candidate_archives"] = len(candidates)
        for member, _kind in candidates:
            archive_rows, hashes = _scan_security_archive(archive, member, stats)
            if hashes and hashes.issubset(seen_hashes):
                stats["security_duplicate_archives_skipped"] += 1
                continue
            seen_hashes.update(hashes)
            for row in archive_rows:
                key = _row_key(row)
                if key in seen_rows:
                    stats["duplicate_rows_skipped"] += 1
                    continue
                seen_rows.add(key)
                rows.append(row)
            stats["security_archives_used"] += 1
    return rows


def _extract_xml_rows(
    block: str,
    source_file: str,
    folder: str,
    stats: dict,
) -> Iterator[dict]:
    time_match = spl.XML_TIME_RE.search(block)
    if time_match is None:
        stats["unparsed_timestamps"] += 1
        return
    timestamp = parse_event_time(time_match.group(1))
    if timestamp is None:
        stats["unparsed_timestamps"] += 1
        return
    id_match = spl.XML_EVENT_ID_RE.search(block)
    event_id = int(id_match.group(1)) if id_match else -1
    if event_id not in CMDLINE_EVENT_IDS:
        return
    channel_match = spl.XML_CHANNEL_RE.search(block)
    channel = channel_match.group(1).strip() if channel_match else ""
    if not spl.is_windows_channel(channel):
        stats["non_windows_records"] += 1
        return
    computer_match = spl.XML_COMPUTER_RE.search(block)
    host = computer_match.group(1).strip() if computer_match else "unknown"
    fields = _data_fields(block)
    command = fields.get("CommandLine", "").strip()
    if not command:
        return
    image = _first(fields, ("Image", "NewProcessName", "ProcessName", "OriginalFileName")) or ""
    guid = _first(fields, ("ProcessGuid", "NewProcessId", "ProcessId")) or ""
    stats["command_rows_found"] += 1
    yield _make_row(
        command, host,
        f"{spl.HOST_PREFIX}/{folder}/{host}", folder,
        "splunk-attack-data", source_file, image, guid, timestamp,
    )


def _iter_xml_cmdline(
    archive: zipfile.ZipFile,
    member: str,
    folder: str,
    stats: dict,
) -> Iterator[dict]:
    with spl._open_text(archive, member) as stream:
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
                stats["records_scanned"] += 1
                yield from _extract_xml_rows(block[start:], member, folder, stats)


def _iter_kv_cmdline(
    archive: zipfile.ZipFile,
    member: str,
    folder: str,
    stats: dict,
) -> Iterator[dict]:
    current_time: str | None = None
    block_lines: list[str] = []

    def emit(time_text: str | None, lines: list[str]):
        if not time_text:
            return
        stats["records_scanned"] += 1
        timestamp = spl.parse_kv_time(time_text)
        if timestamp is None:
            stats["unparsed_timestamps"] += 1
            return
        text = "\n".join(lines)
        event_code = ""
        host = ""
        channel = ""
        command = ""
        image = ""
        guid = ""
        for raw in lines:
            line = raw.strip()
            if line.startswith("EventCode="):
                event_code = line[len("EventCode="):].strip()
            elif line.startswith("ComputerName="):
                host = line[len("ComputerName="):].strip()
            elif line.startswith("LogName="):
                channel = line[len("LogName="):].strip()
            elif line.startswith("CommandLine="):
                command = line[len("CommandLine="):].strip()
            elif line.startswith("Image="):
                image = line[len("Image="):].strip()
            elif line.startswith("ProcessGuid="):
                guid = line[len("ProcessGuid="):].strip()
        # Some legacy Message bodies carry the command line as readable text.
        if not command:
            match = re.search(
                r"Process Command Line:[ \t]*([^\r\n]+)", text, re.IGNORECASE
            )
            if match:
                command = match.group(1).strip()
        if not image:
            match = re.search(
                r"New Process Name:[ \t]*([^\r\n]+)", text, re.IGNORECASE
            )
            if match:
                image = match.group(1).strip()
        if not guid:
            match = re.search(
                r"New Process ID:[ \t]*([^\r\n]+)", text, re.IGNORECASE
            )
            if match:
                guid = match.group(1).strip()
        # Handle both "EventCode=1" and XML-in-block styles.
        if not event_code and "<EventID>" in text:
            id_match = spl.XML_EVENT_ID_RE.search(text)
            if id_match:
                event_code = id_match.group(1)
            data = _data_fields(text)
            command = command or data.get("CommandLine", "")
            image = image or data.get("Image") or data.get("NewProcessName") or ""
            guid = guid or data.get("ProcessGuid") or data.get("NewProcessId") or ""
            if not channel:
                ch = spl.XML_CHANNEL_RE.search(text)
                if ch:
                    channel = ch.group(1)
            if host == "unknown" or not host:
                cm = spl.XML_COMPUTER_RE.search(text)
                if cm:
                    host = cm.group(1)
        try:
            event_id = int(event_code)
        except ValueError:
            return
        if event_id not in CMDLINE_EVENT_IDS:
            return
        if not spl.is_windows_channel(channel):
            stats["non_windows_records"] += 1
            return
        if not command.strip():
            return
        stats["command_rows_found"] += 1
        host = host or "unknown"
        yield _make_row(
            command, host,
            f"{spl.HOST_PREFIX}/{folder}/{host}", folder,
            "splunk-attack-data", member, image, guid, timestamp,
        )

    with spl._open_text(archive, member) as stream:
        for raw_line in stream:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            if spl.KV_TS_RE.match(stripped):
                yield from emit(current_time, block_lines)
                current_time = stripped
                block_lines = []
                continue
            if current_time is None:
                continue
            block_lines.append(line)
    yield from emit(current_time, block_lines)


def _iter_jsonl_cmdline(
    archive: zipfile.ZipFile,
    member: str,
    folder: str,
    stats: dict,
) -> Iterator[dict]:
    with spl._open_text(archive, member) as stream:
        for line in stream:
            text = line.strip()
            if not text.startswith("{"):
                continue
            stats["records_scanned"] += 1
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                stats["unparsed_records"] += 1
                continue
            if not isinstance(payload, dict):
                continue
            # Reuse the Event Log JSONL parser for time/event/channel/host and
            # then pull CommandLine from top-level, winlog event_data or XML.
            record = dict(payload)
            if "CommandLine" not in record:
                fields = _json_payload_fields(payload)
                if "CommandLine" in fields:
                    record["CommandLine"] = fields["CommandLine"]
                if "Image" not in record and "Image" in fields:
                    record["Image"] = fields["Image"]
                if "NewProcessName" not in record and "NewProcessName" in fields:
                    record["NewProcessName"] = fields["NewProcessName"]
                if "ProcessGuid" not in record and "ProcessGuid" in fields:
                    record["ProcessGuid"] = fields["ProcessGuid"]
            parsed = spl.parse_jsonl_record(record, stats)
            if parsed is None:
                continue
            timestamp, event_id, channel, host = parsed
            if event_id not in CMDLINE_EVENT_IDS:
                continue
            if not spl.is_windows_channel(channel):
                stats["non_windows_records"] += 1
                continue
            fields = _json_payload_fields(record)
            command = fields.get("CommandLine", "").strip()
            if not command:
                continue
            image = _first(fields, ("Image", "NewProcessName", "ImageFileName")) or ""
            guid = _first(fields, ("ProcessGuid", "NewProcessId", "ProcessId")) or ""
            stats["command_rows_found"] += 1
            yield _make_row(
                command, host,
                f"{spl.HOST_PREFIX}/{folder}/{host}", folder,
                "splunk-attack-data", member, image, guid, timestamp,
            )


def build_attack_data_rows(
    zip_path: Path,
    stats: dict,
    seen_rows: set[tuple],
) -> list[dict]:
    rows: list[dict] = []
    with zipfile.ZipFile(zip_path) as archive:
        group_stats: dict = {
            "candidate_files": 0,
            "candidate_folders": 0,
        }
        groups = spl.capture_groups(archive, group_stats)
        stats["attack_data_capture_folders"] = len(groups)
        stats["attack_data_candidate_files"] = group_stats["candidate_files"]
        for folder, infos in groups.items():
            excluded = spl.yml_negative_members(archive, folder, infos)
            for info in infos:
                member = info.filename
                basename = member.rsplit("/", 1)[-1]
                if member in excluded or spl.NEGATIVE_RE.search(basename):
                    stats["skipped_negative_files"] += 1
                    continue
                fmt = spl.detect_format(archive, member)
                stats["files_by_format"][fmt] = stats["files_by_format"].get(fmt, 0) + 1
                if fmt == "other":
                    stats["skipped_unrecognized_files"] += 1
                    continue
                try:
                    if fmt == "xml":
                        iterator = _iter_xml_cmdline(archive, member, folder, stats)
                    elif fmt == "kv":
                        iterator = _iter_kv_cmdline(archive, member, folder, stats)
                    else:
                        iterator = _iter_jsonl_cmdline(archive, member, folder, stats)
                    for row in iterator:
                        key = _row_key(row)
                        if key in seen_rows:
                            stats["duplicate_rows_skipped"] += 1
                            continue
                        seen_rows.add(key)
                        rows.append(row)
                except Exception as error:  # noqa: BLE001
                    stats["failed_members"] += 1
                    stats["failed_details"].append(f"{member}: {str(error)[:160]}")
                stats["attack_data_members_seen"] += 1
    return rows


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    opener = gzip.open if str(path).lower().endswith(".gz") else open
    with opener(path, "wt", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def collect(
    security_zip: Path,
    attack_data_zip: Path,
) -> tuple[list[dict], dict]:
    """Read both archives in place and return unique extra rows + stats."""
    stats: dict = {
        "security_candidate_archives": 0,
        "security_archives_used": 0,
        "security_duplicate_archives_skipped": 0,
        "attack_data_capture_folders": 0,
        "attack_data_candidate_files": 0,
        "attack_data_members_seen": 0,
        "files_by_format": {},
        "skipped_negative_files": 0,
        "skipped_unrecognized_files": 0,
        "skipped_macos_members": 0,
        "skipped_nonlog_members": 0,
        "records_scanned": 0,
        "events_scanned": 0,
        "command_rows_found": 0,
        "duplicate_rows_skipped": 0,
        "non_windows_records": 0,
        "unparsed_records": 0,
        "unparsed_timestamps": 0,
        "failed_members": 0,
        "failed_details": [],
    }
    seen_rows: set[tuple] = set()
    security_rows = build_security_rows(security_zip, stats, seen_rows)
    attack_rows = build_attack_data_rows(attack_data_zip, stats, seen_rows)
    rows = security_rows + attack_rows
    rows.sort(key=lambda row: (
        row["source"], row["case_id"], row["host"], row["event_time_utc"],
        row["process_guid"], row["command"],
    ))
    stats["security_rows"] = len(security_rows)
    stats["attack_data_rows"] = len(attack_rows)
    stats["rows"] = len(rows)
    stats["unique_commands"] = len({row["command"] for row in rows})
    stats["case_groups"] = len({row["case_id"] for row in rows})
    stats["hosts"] = len({row["host"] for row in rows})
    return rows, stats


def print_summary(stats: dict, output: Path | None = None) -> None:
    print("\n=== Extra command-line rows from new Windows archives ===")
    print(f"Security-Datasets rows : {stats['security_rows']:,} "
          f"(captures used={stats['security_archives_used']}, "
          f"dup archives skipped={stats['security_duplicate_archives_skipped']})")
    print(f"Splunk attack_data rows: {stats['attack_data_rows']:,} "
          f"(folders={stats['attack_data_capture_folders']}, "
          f"files={stats['attack_data_candidate_files']})")
    print(f"Records scanned        : {stats['records_scanned']:,}")
    print(f"Command rows found     : {stats['command_rows_found']:,}")
    print(f"Duplicate rows skipped : {stats['duplicate_rows_skipped']:,}")
    print(f"Negative files skipped : {stats['skipped_negative_files']:,}")
    print(f"Unparsed               : records={stats['unparsed_records']:,}, "
          f"timestamps={stats['unparsed_timestamps']:,}, "
          f"failed members={stats['failed_members']}")
    print(f"Rows (all label=1)     : {stats['rows']:,} "
          f"across {stats['case_groups']:,} capture/host groups, "
          f"{stats['unique_commands']:,} unique commands")
    if output is not None:
        print(f"Output                 : {output}")
    reasons = {}
    for detail in stats["failed_details"]:
        reason = detail.split(": ", 1)[-1]
        reason = re.sub(r"\d+", "N", reason)[:90]
        reasons[reason] = reasons.get(reason, 0) + 1
    for reason, count in sorted(reasons.items(), key=lambda item: -item[1])[:12]:
        print(f"  failure x{count}: {reason}")


def build(
    security_zip: Path,
    attack_data_zip: Path,
    output: Path,
) -> dict:
    rows, stats = collect(security_zip, attack_data_zip)
    _write_csv(output, rows)
    stats["output"] = str(output)
    print_summary(stats, output)
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build extra real command-line rows from new Windows log archives."
    )
    parser.add_argument("--security-zip", default=str(DEFAULT_SECURITY_ZIP))
    parser.add_argument("--attack-data-zip", default=str(DEFAULT_ATTACK_DATA_ZIP))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()
    build(Path(args.security_zip), Path(args.attack_data_zip), Path(args.output))


if __name__ == "__main__":
    main()
