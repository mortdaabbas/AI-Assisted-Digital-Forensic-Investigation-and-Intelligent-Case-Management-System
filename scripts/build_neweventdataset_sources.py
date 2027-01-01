"""Build Event Log and Command Line rows from ``E:\\AI-dataset\\neweventdataset``.

All archives are read in place; nothing is extracted to disk and no raw
evidence is copied.  Derived CSVs are written under ``backend/app/models``
(event log) and ``data/results`` (command line).

Sources used:
* ``malwareDatasets-main.zip`` (AAU MalData, Sysmon/ELK JSON; read with ijson):
  Contagious samples -> label 1, Pure pre-infection captures -> label 0,
  Synthetic benign user session -> label 0.
* ``SysRunLab-dataset-20261028-public.zip`` (public reduced Sysmon telemetry):
  quality-pass runs only; ransomware -> label 1, benign -> label 0.  Events are
  grouped by sample group_id so repeated runs of one sample never cross folds.
* ``echolake-datasets-main.zip`` (EchoLake ART, native Windows Event XML gz):
  one capture per Atomic Red Team test; attack telemetry -> label 1.
* ``EVTX-to-MITRE-Attack-master.zip`` (293 raw EVTX): one capture per EVTX
  scenario; attack telemetry -> label 1.
* ``zenodo-package.zip`` (24h AD baseline, Wazuh JSON): benign 4-hour windows
  per host -> label 0.  Attack condition A/B files contain only event IDs
  (4662) outside the 7-family taxonomy and are not used as event-log rows.

Command-line extraction uses Sysmon Event ID 1 / Security Event ID 4688
``CommandLine`` values from the same real captures, preserving the source
labels and grouping.  Full script bodies from ``data_cmd`` are not command
lines and are excluded.

Usage:
    python scripts\\build_neweventdataset_sources.py
"""
from __future__ import annotations

import argparse
import collections
import csv
import gzip
import io
import json
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable
import xml.etree.ElementTree as ET

import ijson
import pandas as pd
from evtx import PyEvtxParser

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    _record_fields,
    channel_for_file,
    event_signals,
    event_to_family,
    parse_event_time,
)
from dataset_export_utils import write_dataframe_gz  # noqa: E402

DEFAULT_ROOT = Path(r"E:\AI-dataset\neweventdataset")
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
SUMMARY_PATH = PROJECT_ROOT / "data" / "results" / "neweventdataset_build_summary.json"

OUTPUT_FIELDS = [
    "host", "window_start", "window_minutes", *FAMILIES, "label",
    "total_events", *SIGNALS, "baseline_total_events", "baseline_minutes",
    *[f"baseline_{family}" for family in FAMILIES],
    *[f"baseline_{signal}" for signal in SIGNALS], "source",
]
CMD_COLUMNS = [
    "command", "label", "host", "case_id", "capture_id", "source",
    "source_file", "image", "process_guid", "event_time_utc",
]
XML_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
COMMAND_EVENT_IDS = {1, 4688}


def parse_ts(value: object) -> datetime | None:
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


def empty_counts() -> dict:
    return {
        **{family: 0 for family in FAMILIES},
        **{signal: 0 for signal in SIGNALS},
        "total_events": 0,
    }


def add_event(counts: dict, event_id: int, channel: str | None) -> None:
    family = event_to_family(event_id, channel)
    if family in counts:
        counts[family] += 1
    for signal in event_signals(event_id, channel):
        counts[signal] += 1
    counts["total_events"] += 1


def make_eventlog_row(
    host: str, start: datetime, end: datetime, counts: dict, label: int,
    source: str,
) -> dict:
    span_minutes = (end - start).total_seconds() / 60.0
    window_minutes = round(max(span_minutes, 0.0001), 4)
    return {
        "host": host,
        "window_start": start.isoformat(),
        "window_minutes": window_minutes,
        **{family: counts[family] for family in FAMILIES},
        "label": label,
        "total_events": counts["total_events"],
        **{signal: counts[signal] for signal in SIGNALS},
        "baseline_total_events": 0,
        "baseline_minutes": window_minutes,
        **{f"baseline_{family}": 0 for family in FAMILIES},
        **{f"baseline_{signal}": 0 for signal in SIGNALS},
        "source": source,
    }


def write_eventlog_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def cmd_row(
    command: str, label: int, host: str, source: str, source_file: str,
    image: str, process_guid: str, event_time: str,
) -> dict:
    return {
        "command": command.strip(),
        "label": label,
        "host": host,
        "case_id": host,
        "capture_id": host,
        "source": source,
        "source_file": source_file,
        "image": image or "",
        "process_guid": process_guid or "",
        "event_time_utc": event_time or "",
    }


def event_source_from_sysmon_source(src: dict) -> tuple[int, str, datetime | None, dict]:
    winlog = src.get("winlog", {}) or {}
    event = src.get("event", {}) or {}
    raw_id = winlog.get("event_id")
    if raw_id is None:
        raw_id = event.get("code")
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError):
        event_id = -1
    provider = event.get("provider") or winlog.get("provider") or ""
    channel = winlog.get("channel") or provider
    ts = parse_ts(src.get("@timestamp"))
    event_data = winlog.get("event_data", {}) or {}
    if not isinstance(event_data, dict):
        event_data = {}
    return event_id, str(channel), ts, event_data


def build_aau(root: Path, eventlog_rows: list[dict], cmd_rows: list[dict], stats: dict) -> None:
    archive_path = root / "malwareDatasets-main.zip"
    print(f"Reading {archive_path} in place ...")
    file_set = {"AAU_MalData_Contagious": 1, "AAU_MalData_Pure": 0}
    seen: set[tuple[str, str]] = set()
    command_rows_by_key: dict[tuple[str, str], list[dict]] = {}
    t0 = time.time()
    with zipfile.ZipFile(archive_path) as archive:
        for member in sorted(n for n in archive.namelist() if n.endswith(".json")):
            parts = member.split("/")
            if len(parts) < 3:
                continue
            folder = parts[1]
            if folder in file_set:
                label = file_set[folder]
                samples_in_file = 0
                with archive.open(member) as handle:
                    for key, events in ijson.kvitems(handle, ""):
                        if not isinstance(events, list):
                            continue
                        folder_key = (folder, key)
                        if folder_key in seen:
                            stats["aau_duplicate_keys_skipped"] += 1
                            continue
                        seen.add(folder_key)
                        counts = empty_counts()
                        first = last = None
                        local_cmds: list[dict] = []
                        for ev in events:
                            if not isinstance(ev, dict):
                                continue
                            src = ev.get("_source")
                            if not isinstance(src, dict):
                                continue
                            event_id, channel, ts, event_data = event_source_from_sysmon_source(src)
                            if ts is not None:
                                if first is None or ts < first:
                                    first = ts
                                if last is None or ts > last:
                                    last = ts
                            if event_id >= 0:
                                add_event(counts, event_id, channel)
                            if event_id in COMMAND_EVENT_IDS:
                                command = event_data.get("CommandLine")
                                if isinstance(command, str) and command.strip():
                                    local_cmds.append(cmd_row(
                                        command, label, f"aau-maldata/{key}",
                                        "aau-maldata", member,
                                        str(event_data.get("Image") or ""),
                                        str(event_data.get("ProcessGuid") or ""),
                                        str(event_data.get("UtcTime") or ""),
                                    ))
                        if first is None or last is None or counts["total_events"] == 0:
                            stats["aau_samples_skipped_no_time"] += 1
                            continue
                        eventlog_rows.append(make_eventlog_row(
                            f"aau-maldata/{key}", first, last, counts, label,
                            "aau-maldata",
                        ))
                        command_rows_by_key[folder_key] = local_cmds
                        samples_in_file += 1
                        stats["aau_samples"] += 1
                        stats["aau_events"] += counts["total_events"]
                        if label == 1:
                            stats["aau_malicious_samples"] += 1
                        else:
                            stats["aau_benign_samples"] += 1
                print(f"  {member.rsplit('/', 1)[-1]}: {samples_in_file} samples")
                continue
            if folder == "AAU_MalData_Synthetic":
                with archive.open(member) as handle:
                    payload = json.load(handle)
                events = payload.get("hits", {}).get("events", [])
                counts = empty_counts()
                first = last = None
                for ev in events:
                    if not isinstance(ev, dict):
                        continue
                    src = ev.get("_source")
                    if not isinstance(src, dict):
                        continue
                    event_id, channel, ts, event_data = event_source_from_sysmon_source(src)
                    if ts is not None:
                        if first is None or ts < first:
                            first = ts
                        if last is None or ts > last:
                            last = ts
                    if event_id >= 0:
                        add_event(counts, event_id, channel)
                    if event_id in COMMAND_EVENT_IDS:
                        command = event_data.get("CommandLine")
                        if isinstance(command, str) and command.strip():
                            cmd_rows.append(cmd_row(
                                command, 0, "aau-maldata/synthetic",
                                "aau-maldata", member,
                                str(event_data.get("Image") or ""),
                                str(event_data.get("ProcessGuid") or ""),
                                str(event_data.get("UtcTime") or ""),
                            ))
                if first is not None and last is not None and counts["total_events"] > 0:
                    eventlog_rows.append(make_eventlog_row(
                        "aau-maldata/synthetic", first, last, counts, 0,
                        "aau-maldata",
                    ))
                    stats["aau_synthetic_samples"] = 1
                    stats["aau_events"] += counts["total_events"]
                print(f"  {member.rsplit('/', 1)[-1]}: {len(events)} events (benign synthetic session)")
        for folder_key in sorted(command_rows_by_key):
            cmd_rows.extend(command_rows_by_key[folder_key])
    stats["aau_cmd_rows"] = sum(1 for row in cmd_rows if row["source"] == "aau-maldata")
    stats["aau_time_seconds"] = round(time.time() - t0, 1)


def build_sysrunlab(root: Path, eventlog_rows: list[dict], stats: dict) -> None:
    archive_path = root / "SysRunLab-dataset-20261028-public.zip"
    print(f"Reading {archive_path} in place ...")
    base = "all-families-benign-seq32-20261028-094152-public/dataset/"
    with zipfile.ZipFile(archive_path) as archive:
        with archive.open(base + "runs.jsonl.gz") as handle:
            runs = [json.loads(line) for line in gzip.decompress(handle.read()).decode("utf-8").splitlines() if line]
        with archive.open(base + "events.jsonl.gz") as handle:
            events = [json.loads(line) for line in gzip.decompress(handle.read()).decode("utf-8").splitlines() if line]
    runs_by_key = {run["run_key"]: run for run in runs}
    grouped: dict[str, list[dict]] = collections.defaultdict(list)
    for event in events:
        grouped[event["run_key"]].append(event)
    for run_key, run in runs_by_key.items():
        if not (run.get("quality_pass") and run.get("training_candidate")):
            continue
        raw_label = str(run.get("label", "")).strip().lower()
        if raw_label == "ransomware":
            label = 1
        elif raw_label == "benign":
            label = 0
        else:
            stats["sysrunlab_unknown_label_skipped"] += 1
            continue
        run_events = grouped.get(run_key, [])
        counts = empty_counts()
        first = last = None
        for event in run_events:
            try:
                event_id = int(event.get("event_id"))
            except (TypeError, ValueError):
                continue
            ts = parse_ts(event.get("selected_utc"))
            if ts is not None:
                if first is None or ts < first:
                    first = ts
                if last is None or ts > last:
                    last = ts
            add_event(counts, event_id, "Microsoft-Windows-Sysmon/Operational")
        if first is None or last is None or counts["total_events"] == 0:
            stats["sysrunlab_empty_runs_skipped"] += 1
            continue
        group_id = str(run.get("group_id") or run_key)
        eventlog_rows.append(make_eventlog_row(
            f"sysrunlab/{group_id}", first, last, counts, label,
            "sysrunlab-20261028",
        ))
        stats["sysrunlab_rows"] += 1
        stats["sysrunlab_events"] += counts["total_events"]
        if label == 1:
            stats["sysrunlab_malicious_rows"] += 1
        else:
            stats["sysrunlab_benign_rows"] += 1


def xml_event_elements(raw: bytes) -> Iterable[ET.Element]:
    root = ET.fromstring(raw)
    yield from root.findall(XML_NS + "Event")


def xml_data_dict(event: ET.Element) -> dict[str, str]:
    data: dict[str, str] = {}
    for node in event.findall(f"{XML_NS}EventData/{XML_NS}Data"):
        name = node.get("Name")
        text = (node.text or "").strip()
        if name:
            data[name] = text
        elif text:
            data.setdefault("_Values", "")
            data["_Values"] = (data["_Values"] + "\n" + text).strip()
    return data


def build_echolake(root: Path, eventlog_rows: list[dict], cmd_rows: list[dict], stats: dict) -> None:
    archive_path = root / "echolake-datasets-main.zip"
    print(f"Reading {archive_path} in place ...")
    t0 = time.time()
    prefix = "echolake-datasets-main/datasets/art/"
    with zipfile.ZipFile(archive_path) as archive:
        datasets: dict[str, list[str]] = collections.defaultdict(list)
        for name in archive.namelist():
            if name.startswith(prefix) and name.endswith(".xml.gz"):
                parts = name[len(prefix):].split("/")
                if len(parts) >= 3 and parts[1] == "data":
                    datasets[parts[0]].append(name)
        for index, dataset in enumerate(sorted(datasets), start=1):
            counts = empty_counts()
            first = last = None
            commands_seen: set[str] = set()
            computer = ""
            for member in sorted(datasets[dataset]):
                try:
                    raw = gzip.decompress(archive.read(member))
                except Exception:
                    stats["echolake_failed_gz"] += 1
                    continue
                filename = member.rsplit("/", 1)[-1]
                channel_hint = filename.replace(".xml.gz", "")
                for event in xml_event_elements(raw):
                    system = event.find(XML_NS + "System")
                    if system is None:
                        continue
                    eid_text = (system.findtext(XML_NS + "EventID") or "").strip()
                    try:
                        event_id = int(eid_text)
                    except ValueError:
                        continue
                    channel = (system.findtext(XML_NS + "Channel") or "").strip() or channel_hint
                    time_node = system.find(XML_NS + "TimeCreated")
                    raw_time = time_node.get("SystemTime") if time_node is not None else None
                    ts = parse_event_time(raw_time) or parse_ts(raw_time)
                    if ts is not None:
                        if first is None or ts < first:
                            first = ts
                        if last is None or ts > last:
                            last = ts
                    if not computer:
                        computer = (system.findtext(XML_NS + "Computer") or "").strip()
                    add_event(counts, event_id, channel)
                    if event_id in COMMAND_EVENT_IDS:
                        data = xml_data_dict(event)
                        command = data.get("CommandLine", "")
                        if command.strip() and command not in commands_seen:
                            commands_seen.add(command)
                            host = f"echolake-art/{dataset}"
                            cmd_rows.append(cmd_row(
                                command, 1, host, "echolake-art", member,
                                data.get("Image") or data.get("NewProcessName") or "",
                                data.get("ProcessGuid") or data.get("NewProcessId") or "",
                                data.get("UtcTime") or (time_node.get("SystemTime") if time_node is not None else ""),
                            ))
            if first is not None and last is not None and counts["total_events"] > 0:
                eventlog_rows.append(make_eventlog_row(
                    f"echolake-art/{dataset}", first, last, counts, 1,
                    "echolake-art",
                ))
                stats["echolake_rows"] += 1
                stats["echolake_events"] += counts["total_events"]
                stats["echolake_cmd_rows"] += len(commands_seen)
            if index % 200 == 0 or index == len(datasets):
                print(f"  echolake captures {index}/{len(datasets)} "
                      f"({stats['echolake_rows']} rows, {stats['echolake_cmd_rows']:,} commands)")
    stats["echolake_time_seconds"] = round(time.time() - t0, 1)


def payload_command_data(payload: dict) -> tuple[int, str, datetime | None, dict]:
    event = payload.get("Event", {}) or {}
    system = event.get("System", {}) or {}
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
    ts = parse_event_time((system.get("TimeCreated") or {}).get("SystemTime")) if isinstance(system.get("TimeCreated"), dict) else None
    data = event.get("EventData", {}) or {}
    if isinstance(data, list):
        flat: dict[str, str] = {}
        for item in data:
            if isinstance(item, dict):
                name = item.get("Name") or item.get("@Name")
                if name:
                    flat[str(name)] = str(item.get("#text", ""))
        data = flat
    if not isinstance(data, dict):
        data = {}
    return event_id, channel, ts, data


def build_evtx_to_mitre(root: Path, eventlog_rows: list[dict], cmd_rows: list[dict], stats: dict) -> None:
    archive_path = root / "EVTX-to-MITRE-Attack-master.zip"
    print(f"Reading {archive_path} in place ...")
    with zipfile.ZipFile(archive_path) as archive:
        members = sorted(n for n in archive.namelist() if n.lower().endswith(".evtx"))
        for index, member in enumerate(members, start=1):
            parts = member.split("/")
            folder = parts[1] if len(parts) > 1 else "root"
            stem = Path(member).stem
            capture = f"{folder}/{stem}"
            host = f"evtx-to-mitre/{capture}"
            counts = empty_counts()
            first = last = None
            commands_seen: set[str] = set()
            try:
                parser = PyEvtxParser(io.BytesIO(archive.read(member)), skip_errors=True)
                for record in parser.records_json():
                    try:
                        payload = json.loads(record["data"])
                    except Exception:
                        continue
                    event_id, channel, ts, data = payload_command_data(payload)
                    if ts is None:
                        ts = parse_event_time(record.get("timestamp"))
                    event_id2, channel2 = _record_fields(payload)
                    if event_id < 0:
                        event_id = event_id2
                    if not channel:
                        channel = channel2 or channel_for_file(Path(member).name)
                    if ts is not None:
                        if first is None or ts < first:
                            first = ts
                        if last is None or ts > last:
                            last = ts
                    if event_id >= 0:
                        add_event(counts, event_id, channel)
                    if event_id in COMMAND_EVENT_IDS:
                        command = data.get("CommandLine")
                        if isinstance(command, str) and command.strip() and command not in commands_seen:
                            commands_seen.add(command)
                            cmd_rows.append(cmd_row(
                                command, 1, host, "evtx-to-mitre", member,
                                str(data.get("Image") or data.get("NewProcessName") or ""),
                                str(data.get("ProcessGuid") or data.get("NewProcessId") or ""),
                                str(data.get("UtcTime") or (record.get("timestamp") or "")),
                            ))
            except Exception:
                stats["evtx_to_mitre_failed_files"] += 1
                continue
            if first is not None and last is not None and counts["total_events"] > 0:
                eventlog_rows.append(make_eventlog_row(host, first, last, counts, 1, "evtx-to-mitre"))
                stats["evtx_to_mitre_rows"] += 1
                stats["evtx_to_mitre_events"] += counts["total_events"]
                stats["evtx_to_mitre_cmd_rows"] += len(commands_seen)
    print(f"  EVTX-to-MITRE: {stats['evtx_to_mitre_rows']} rows, "
          f"{stats['evtx_to_mitre_cmd_rows']:,} commands")


def build_zenodo_baseline(root: Path, eventlog_rows: list[dict], stats: dict) -> None:
    archive_path = root / "zenodo-package.zip"
    print(f"Reading {archive_path} in place (24h baseline only) ...")
    member = "zenodo-package/raw-data/baseline-24h/a2-baseline-24h-full-20260906-20260907.json.gz"
    with zipfile.ZipFile(archive_path) as archive:
        with archive.open(member) as handle:
            lines = gzip.decompress(handle.read()).decode("utf-8", "replace").splitlines()
    windows: dict[tuple[str, datetime], dict] = {}
    for line in lines:
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except Exception:
            stats["zenodo_unparsed_lines"] += 1
            continue
        win = None
        data = payload.get("data")
        if isinstance(data, dict):
            win = data.get("win")
        if win is None and isinstance(payload.get("full_log"), str):
            try:
                win = json.loads(payload["full_log"]).get("win")
            except Exception:
                win = None
        if not isinstance(win, dict):
            continue
        system = win.get("system", {}) or {}
        try:
            event_id = int(system.get("eventID"))
        except (TypeError, ValueError):
            continue
        channel = system.get("channel") or system.get("providerName") or ""
        ts = parse_ts(system.get("systemTime"))
        if ts is None:
            continue
        host = (system.get("computer") or payload.get("agent", {}).get("name") or "unknown").strip()
        start = ts.replace(hour=ts.hour - ts.hour % 4, minute=0, second=0, microsecond=0)
        key = (host, start)
        entry = windows.setdefault(key, {"counts": empty_counts()})
        add_event(entry["counts"], event_id, channel)
    by_host: dict[str, dict[datetime, dict]] = collections.defaultdict(dict)
    for (host, start), entry in windows.items():
        by_host[host][start] = entry
    for (host, start), entry in sorted(windows.items()):
        counts = entry["counts"]
        if counts["total_events"] == 0:
            continue
        previous = by_host[host].get(start - timedelta(hours=4))
        baseline = previous["counts"] if previous else empty_counts()
        window_minutes = 240.0
        row = {
            "host": f"zenodo-ad-2026/{host}",
            "window_start": start.isoformat(timespec="seconds"),
            "window_minutes": window_minutes,
            **{family: counts[family] for family in FAMILIES},
            "label": 0,
            "total_events": counts["total_events"],
            **{signal: counts[signal] for signal in SIGNALS},
            "baseline_total_events": baseline["total_events"],
            "baseline_minutes": window_minutes if previous else 0.0,
            **{f"baseline_{family}": baseline[family] for family in FAMILIES},
            **{f"baseline_{signal}": baseline[signal] for signal in SIGNALS},
            "source": "zenodo-ad-2026",
        }
        eventlog_rows.append(row)
        stats["zenodo_rows"] += 1
        stats["zenodo_events"] += counts["total_events"]


def build(root: Path) -> dict:
    stats: dict = collections.Counter()
    stats["root"] = str(root)
    aau_eventlog: list[dict] = []
    aau_cmd: list[dict] = []
    build_aau(root, aau_eventlog, aau_cmd, stats)
    sysrun_eventlog: list[dict] = []
    build_sysrunlab(root, sysrun_eventlog, stats)
    echolake_eventlog: list[dict] = []
    echolake_cmd: list[dict] = []
    build_echolake(root, echolake_eventlog, echolake_cmd, stats)
    evtx_eventlog: list[dict] = []
    evtx_cmd: list[dict] = []
    build_evtx_to_mitre(root, evtx_eventlog, evtx_cmd, stats)
    zenodo_eventlog: list[dict] = []
    build_zenodo_baseline(root, zenodo_eventlog, stats)

    write_eventlog_csv(MODELS_DIR / "eventlog_aau_maldata.csv", aau_eventlog)
    write_eventlog_csv(MODELS_DIR / "eventlog_sysrunlab_data.csv", sysrun_eventlog)
    write_eventlog_csv(MODELS_DIR / "eventlog_echolake_art_data.csv", echolake_eventlog)
    write_eventlog_csv(MODELS_DIR / "eventlog_evtx_to_mitre_data.csv", evtx_eventlog)
    write_eventlog_csv(MODELS_DIR / "eventlog_zenodo_data.csv", zenodo_eventlog)

    cmd_frame = pd.DataFrame(aau_cmd + echolake_cmd + evtx_cmd, columns=CMD_COLUMNS)
    write_dataframe_gz(cmd_frame, PROJECT_ROOT / "data" / "results" / "cmdline_neweventdataset_sources.csv.gz")

    stats["eventlog_rows_total"] = (
        len(aau_eventlog) + len(sysrun_eventlog) + len(echolake_eventlog)
        + len(evtx_eventlog) + len(zenodo_eventlog)
    )
    summary = dict(stats)
    summary["command_rows_total"] = int(len(cmd_frame))
    summary["command_label_counts"] = {
        str(k): int(v) for k, v in cmd_frame["label"].value_counts().sort_index().items()
    }
    summary["command_source_counts"] = {
        str(k): int(v) for k, v in cmd_frame["source"].value_counts().sort_index().items()
    }
    summary["eventlog_sources"] = {
        "aau-maldata": {"rows": len(aau_eventlog),
                        "label_counts": {str(k): int(v) for k, v in pd.Series([r["label"] for r in aau_eventlog]).value_counts().sort_index().items()}},
        "sysrunlab-20261028": {"rows": len(sysrun_eventlog),
                               "label_counts": {str(k): int(v) for k, v in pd.Series([r["label"] for r in sysrun_eventlog]).value_counts().sort_index().items()}},
        "echolake-art": {"rows": len(echolake_eventlog),
                         "label_counts": {str(k): int(v) for k, v in pd.Series([r["label"] for r in echolake_eventlog]).value_counts().sort_index().items()}},
        "evtx-to-mitre": {"rows": len(evtx_eventlog),
                          "label_counts": {str(k): int(v) for k, v in pd.Series([r["label"] for r in evtx_eventlog]).value_counts().sort_index().items()}},
        "zenodo-ad-2026": {"rows": len(zenodo_eventlog),
                           "label_counts": {str(k): int(v) for k, v in pd.Series([r["label"] for r in zenodo_eventlog]).value_counts().sort_index().items()}},
    }
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    args = parser.parse_args()
    summary = build(Path(args.root))
    print("\n=== neweventdataset build summary ===")
    for key in ("eventlog_rows_total", "aau_samples", "aau_events", "sysrunlab_rows",
                "echolake_rows", "echolake_events", "evtx_to_mitre_rows",
                "evtx_to_mitre_events", "zenodo_rows", "command_rows_total",
                "command_label_counts", "command_source_counts"):
        print(f"  {key}: {summary.get(key)}")
    print(f"  summary: {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
