"""Build event-log training rows from OTRF Security-Datasets (in place).

Source archive: ``E:\\AI-dataset\\Security-Datasets-master.zip``.
Nothing is extracted to disk: outer ZIP members, nested host ZIPs and nested
``tar.gz`` captures are streamed and parsed in memory.

Scope
-----
Only Windows Event Log captures are used:

* ``datasets/atomic/windows/**/host/*.zip`` and ``*.tar.gz`` (Atomic Red Team
  Mordor host logs);
* ``datasets/compound/apt29/day*/*_manual.zip`` (APT29 evaluation days);
* ``datasets/compound/windows/apt3/*.tar.gz`` (APT3 Empire / Caldera logs);
* ``datasets/compound/LSASS_campaign_*/*_lsass_memory_dump.zip`` (host logs,
  not the PCAP/Zeek archives);
* ``datasets/compound/Log4Shell/sysmon_*`` and ``securityauditing_*`` Windows
  logs (Linux syslog, cloud, PCAP and VM insights files are ignored);
* ``datasets/compound/GoldenSAMLADFSMailAccess/WindowsEvents.Zip``.

AWS, Linux, PCAP, Zeek, memory-dump, cloud-audit and macOS metadata members are
excluded. The archive's Windows captures are labelled attack telemetry, so they
add label=1 rows only; label=0 still comes from the existing Windows-APT /
AInception / Atomic-EVTX benign sources.

Rows are emitted per ``(capture archive, host)`` so different machines and
clocks are never merged into one window, while the host key keeps the capture
path (``security-datasets/<capture-id>/<host>``) so grouped splits cannot leak
a capture across folds. Inner log files with identical SHA-256 content (for
example ``empire_wmic_add_user_backdoor.zip`` appearing under both
``defense_evasion`` and ``lateral_movement``) are counted once.

Malicious captures have no pre-window baseline in the archive, so
``baseline_total_events`` is 0 and the baseline block is zero, matching
``build_atomic_evtx_main_dataset.py`` and
``build_splunk_attack_data_eventlog.py``. ``window_minutes`` is the observed
first-to-last event span per host (floored at 0.0001 minutes).

Usage:
    python scripts\\build_security_datasets_eventlog.py
    python scripts\\build_security_datasets_eventlog.py ^
        --zip "E:\\AI-dataset\\Security-Datasets-master.zip"
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    event_signals,
    event_to_family,
    parse_event_time,
)

DEFAULT_ZIP = Path(r"E:\AI-dataset\Security-Datasets-master.zip")
DEFAULT_OUTPUT = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_security_datasets_data.csv"
)
ARCHIVE_ROOT = "Security-Datasets-master"
DATASETS_PREFIX = f"{ARCHIVE_ROOT}/datasets/"
HOST_PREFIX = "security-datasets"
SOURCE = "security-datasets"
LOG_SUFFIXES = (".json", ".jsonl", ".log")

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


def candidate_kind(member: str) -> str | None:
    """Return the capture category for a Windows host-log archive."""
    low = member.lower()
    if "/atomic/windows/" in low and "/host/" in low and low.endswith((".zip", ".tar.gz")):
        return "atomic-windows"
    if "/compound/" not in low:
        return None
    if low.endswith("/goldensamladfsmailaccess/windowsevents.zip"):
        return "compound-goldensaml-windows"
    if "/lsass_campaign_" in low and low.endswith(".zip"):
        if "_pcapng" in low or "_zeek_logs" in low:
            return None
        return "compound-lsass"
    if "/compound/apt29/" in low and "/pcaps/" not in low and "/zeek/" not in low:
        if low.endswith(".zip") and "evals_day" in low.rsplit("/", 1)[-1]:
            return "compound-apt29"
    if "/compound/windows/apt3/" in low and low.endswith(".tar.gz"):
        return "compound-apt3"
    if "/compound/log4shell/" in low and low.endswith(".zip"):
        basename = low.rsplit("/", 1)[-1]
        if basename.startswith("sysmon_") or basename.startswith("securityauditing_"):
            return "compound-log4shell-windows"
    return None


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


def _first(mapping: dict, keys: tuple[str, ...]):
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _event_time(value) -> datetime | None:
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


def parse_record(payload: dict, stats: dict) -> tuple[datetime, int, str, str] | None:
    """Extract (timestamp, event_id, channel, host) from a Mordor/ECS line."""
    winlog = payload.get("winlog") if isinstance(payload.get("winlog"), dict) else {}
    event = payload.get("event") if isinstance(payload.get("event"), dict) else {}

    timestamp = None
    for key in (
        "@timestamp",
        "TimeCreated",
        "TimeGenerated",
        "EventTime",
        "EventReceivedTime",
        "timestamp",
        "_time",
    ):
        if key in payload:
            timestamp = _event_time(payload.get(key))
            if timestamp is not None:
                break
    stats["events_scanned"] += 1
    if timestamp is None:
        stats["unparsed_timestamps"] += 1
        return None

    channel = _first(payload, ("Channel", "channel", "log_name", "LogName"))
    if channel is None and winlog:
        channel = winlog.get("channel") or winlog.get("Channel")

    raw_id = _first(payload, ("EventID", "EventCode", "event_id"))
    if raw_id is None and winlog:
        raw_id = winlog.get("event_id")
    if raw_id is None and event:
        raw_id = event.get("code") or event.get("EventID")
    if isinstance(raw_id, dict):
        raw_id = raw_id.get("#text") or raw_id.get("value")
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError):
        event_id = -1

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
    return (
        timestamp,
        event_id,
        str(channel or "").strip(),
        str(host or "unknown").strip(),
    )


def iter_binary_lines(stream) -> Iterator[bytes]:
    for raw_line in stream:
        text = raw_line.strip()
        if text:
            yield text


def process_log_stream(
    stream,
    stats: dict,
    per_host: dict,
    capture_events: dict,
) -> str:
    """Parse one JSON-lines/NDJSON host log, returning its SHA-256."""
    digest = hashlib.sha256()
    for raw_line in iter_binary_lines(stream):
        digest.update(raw_line)
        digest.update(b"\n")
        if not raw_line.startswith(b"{"):
            continue
        try:
            payload = json.loads(raw_line.decode("utf-8-sig", "replace"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            stats["unparsed_records"] += 1
            continue
        if not isinstance(payload, dict):
            continue
        parsed = parse_record(payload, stats)
        if parsed is None:
            continue
        timestamp, event_id, channel, host = parsed
        if not is_windows_channel(channel):
            stats["non_windows_events"] += 1
            continue
        stats["windows_events"] += 1
        capture_events["events"] += 1
        entry = per_host.get(host)
        if entry is None:
            entry = {
                "counts": empty_counts(),
                "first": timestamp,
                "last": timestamp,
            }
            per_host[host] = entry
        add_event(entry["counts"], event_id, channel)
        if timestamp < entry["first"]:
            entry["first"] = timestamp
        if timestamp > entry["last"]:
            entry["last"] = timestamp
    return digest.hexdigest()


def capture_id_for(member: str) -> str:
    relative = member[len(DATASETS_PREFIX):]
    if relative.lower().endswith((".zip", ".tar.gz")):
        for suffix in (".zip", ".tar.gz"):
            if relative.lower().endswith(suffix):
                relative = relative[: -len(suffix)]
                break
    return relative


def process_zip_capture(
    member: str,
    raw: bytes,
    stats: dict,
) -> tuple[dict[str, dict], dict, set[str]]:
    """Process a nested ZIP capture (outer member already read into memory)."""
    per_host: dict[str, dict] = {}
    capture_events = {"events": 0}
    log_hashes: set[str] = set()
    inner = zipfile.ZipFile(io.BytesIO(raw))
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
            with inner.open(info) as stream:
                digest = process_log_stream(stream, stats, per_host, capture_events)
            log_hashes.add(digest)
        except Exception as error:  # noqa: BLE001 - keep scanning archive
            stats["failed_members"] += 1
            stats["failed_details"].append(f"{member}!/{inner_name}: {str(error)[:160]}")
    return per_host, capture_events, log_hashes


def process_tar_capture(
    archive: zipfile.ZipFile,
    member: str,
    stats: dict,
) -> tuple[dict[str, dict], dict, set[str]]:
    """Stream a direct ``*.tar.gz`` member from the outer ZIP."""
    per_host: dict[str, dict] = {}
    capture_events = {"events": 0}
    log_hashes: set[str] = set()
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
                    digest = process_log_stream(stream, stats, per_host, capture_events)
                    log_hashes.add(digest)
                except Exception as error:  # noqa: BLE001 - keep scanning archive
                    stats["failed_members"] += 1
                    stats["failed_details"].append(
                        f"{member}!/{inner_name}: {str(error)[:160]}"
                    )
    return per_host, capture_events, log_hashes


def build_rows(archive: zipfile.ZipFile, stats: dict) -> list[dict]:
    candidates = []
    for info in archive.infolist():
        if info.is_dir() or not info.filename.startswith(DATASETS_PREFIX):
            continue
        kind = candidate_kind(info.filename)
        if kind is not None:
            candidates.append((info.filename, kind, info))
    candidates.sort(key=lambda item: item[0])
    stats["candidate_archives"] = len(candidates)

    rows: list[dict] = []
    seen_hashes: set[str] = set()
    for index, (member, kind, info) in enumerate(candidates, start=1):
        stats["archives_by_kind"][kind] = stats["archives_by_kind"].get(kind, 0) + 1
        stats["archives_seen"] += 1
        if member.lower().endswith(".tar.gz"):
            per_host, capture_events, hashes = process_tar_capture(
                archive, member, stats
            )
        else:
            per_host, capture_events, hashes = process_zip_capture(
                member, archive.read(member), stats
            )

        if hashes and hashes.issubset(seen_hashes):
            stats["duplicate_archives_skipped"] += 1
            stats["duplicate_details"].append(member)
            stats["duplicate_events_skipped"] += capture_events["events"]
            stats["windows_events"] -= capture_events["events"]
            if index % 20 == 0 or index == len(candidates):
                print(
                    f"  archives {index}/{len(candidates)} "
                    f"(rows={len(rows)}, windows events={stats['windows_events']:,})",
                    flush=True,
                )
            continue
        seen_hashes.update(hashes)

        if capture_events["events"] <= 0:
            stats["empty_archives"] += 1
            continue

        capture_id = capture_id_for(member)
        for host, entry in sorted(per_host.items()):
            counts = entry["counts"]
            if counts["total_events"] <= 0:
                continue
            span_minutes = (entry["last"] - entry["first"]).total_seconds() / 60.0
            window_minutes = round(max(span_minutes, 0.0001), 4)
            rows.append({
                "host": f"{HOST_PREFIX}/{capture_id}/{host}",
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
        stats["captures_with_events"] += 1
        if index % 20 == 0 or index == len(candidates):
            print(
                f"  archives {index}/{len(candidates)} "
                f"(rows={len(rows)}, windows events={stats['windows_events']:,})",
                flush=True,
            )
    return rows


def build(zip_path: Path, output: Path) -> dict:
    stats: dict = {
        "archive": str(zip_path),
        "candidate_archives": 0,
        "archives_seen": 0,
        "captures_with_events": 0,
        "duplicate_archives_skipped": 0,
        "duplicate_events_skipped": 0,
        "duplicate_details": [],
        "empty_archives": 0,
        "archives_by_kind": {},
        "skipped_nonlog_members": 0,
        "skipped_macos_members": 0,
        "events_scanned": 0,
        "windows_events": 0,
        "non_windows_events": 0,
        "unparsed_timestamps": 0,
        "unparsed_records": 0,
        "failed_members": 0,
        "failed_details": [],
        "rows": 0,
        "hosts": 0,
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

    print("\n=== OTRF Security-Datasets event-log rows ===")
    print(f"Candidate archives : {stats['candidate_archives']:,} "
          f"{stats['archives_by_kind']}")
    print(f"Captures with rows : {stats['captures_with_events']:,}")
    print(f"Duplicates skipped : {stats['duplicate_archives_skipped']} "
          f"(events={stats['duplicate_events_skipped']:,}) "
          f"{stats['duplicate_details']}")
    print(f"Empty archives     : {stats['empty_archives']}")
    print(f"Skipped members    : non-log={stats['skipped_nonlog_members']}, "
          f"macOS={stats['skipped_macos_members']}")
    print(f"Events scanned     : {stats['events_scanned']:,}")
    print(f"Windows events     : {stats['windows_events']:,} "
          f"(non-Windows ignored: {stats['non_windows_events']:,})")
    print(f"Unparsed           : timestamps={stats['unparsed_timestamps']:,}, "
          f"records={stats['unparsed_records']:,}, "
          f"failed members={stats['failed_members']}")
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
        description="Build OTRF Security-Datasets Windows event-log rows in place."
    )
    parser.add_argument("--zip", default=str(DEFAULT_ZIP))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()
    build(Path(args.zip), Path(args.output))


if __name__ == "__main__":
    main()
