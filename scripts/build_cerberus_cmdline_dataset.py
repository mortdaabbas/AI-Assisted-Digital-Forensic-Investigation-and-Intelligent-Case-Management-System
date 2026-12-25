"""Build the real Windows command-line training table from real log archives.

Sources (read in place, never copied/extracted to disk):
    E:/AI-dataset/cerberus-trace-main.zip  (override with AI_DATASET_ROOT)
      - cerberus-trace-main/NLME.csv       event-level labels
      - cerberus-trace-main/NLME EVTX.zip  3 raw Sysmon EVTX captures
    E:/AI-dataset/Security-Datasets-master.zip  attack-only Windows host logs
    E:/AI-dataset/attack_data-master.zip        attack-only Splunk Windows logs

Cerberus Trace Sysmon Event ID 1 records are matched 1:1 to NLME.csv by
(Computer, ProcessGuid) and carry the original 0/1 label. Extra rows are real
Sysmon EID 1 / Security EID 4688 CommandLine values extracted by
``build_cmdline_extra_dataset``; they are attack-only label=1 and supply no
benign examples. Nothing is relabelled, synthesised or rendered.
"""
from __future__ import annotations

import collections
import csv
import io
import json
import os
import sys
import zipfile
from pathlib import Path

import pandas as pd
from evtx import PyEvtxParser

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dataset_export_utils import (  # noqa: E402
    OUT_DIR,
    empty_cells,
    label_counts,
    sha256_file,
    update_manifest_entry,
    utc_now,
    write_dataframe_gz,
)

RAW_ROOT = Path(os.environ.get("AI_DATASET_ROOT", r"E:\AI-dataset"))
CMDLINE_ARCHIVE = RAW_ROOT / "cerberus-trace-main.zip"
SECURITY_DATASETS_ARCHIVE = RAW_ROOT / "Security-Datasets-master.zip"
ATTACK_DATA_ARCHIVE = RAW_ROOT / "attack_data-master.zip"
OUTPUT_PATH = OUT_DIR / "cmdline_training_data.csv.gz"

CSV_MEMBER = "cerberus-trace-main/NLME.csv"
EVTX_ZIP_MEMBER = "cerberus-trace-main/NLME EVTX.zip"
COLUMNS = [
    "command", "label", "host", "case_id", "capture_id", "source",
    "source_file", "image", "process_guid", "event_time_utc",
]


def _event_id(system: dict) -> str:
    value = system.get("EventID")
    if isinstance(value, dict):
        value = value.get("#text")
    return str(value)


def _load_event_labels(archive: zipfile.ZipFile) -> dict[tuple[str, str], int]:
    labels: dict[tuple[str, str], int] = {}
    with archive.open(CSV_MEMBER) as handle:
        text = io.TextIOWrapper(handle, encoding="utf-8-sig", errors="replace")
        for row in csv.DictReader(text):
            if str(row.get("EventID", "")).strip() != "1":
                continue
            host = str(row.get("host_name", "")).strip().lower()
            guid = str(row.get("ProcessGuid", "")).strip().upper()
            raw_label = str(row.get("label", "")).strip()
            if raw_label not in {"0", "1"}:
                raise ValueError(f"Unexpected NLME label {raw_label!r} for {host}/{guid}")
            key = (host, guid)
            label = int(raw_label)
            if key in labels and labels[key] != label:
                raise ValueError(f"Conflicting NLME labels for {key}: {labels[key]} vs {label}")
            labels[key] = label
    return labels


def build_cmdline_dataset(write_manifest: bool = True) -> dict:
    print("=" * 78)
    print("CMDLINE (Cerberus Trace NLME Sysmon EID 1)")
    print(f"  source: {CMDLINE_ARCHIVE}")
    if not CMDLINE_ARCHIVE.exists():
        raise FileNotFoundError(CMDLINE_ARCHIVE)

    with zipfile.ZipFile(CMDLINE_ARCHIVE) as archive:
        labels = _load_event_labels(archive)
        print(f"  NLME EventID 1 labels: {len(labels):,} unique (host, ProcessGuid)")
        inner = zipfile.ZipFile(io.BytesIO(archive.read(EVTX_ZIP_MEMBER)))
        rows: list[dict] = []
        matched_keys: set[tuple[str, str]] = set()
        unmatched = 0
        no_command = 0
        for member_name in sorted(inner.namelist()):
            if not member_name.lower().endswith(".evtx"):
                continue
            parser = PyEvtxParser(io.BytesIO(inner.read(member_name)), skip_errors=True)
            source_file = f"NLME EVTX.zip/{Path(member_name).name}"
            for record in parser.records_json():
                try:
                    event = json.loads(record["data"])["Event"]
                except Exception:
                    continue
                system = event.get("System", {})
                if _event_id(system) != "1":
                    continue
                data = event.get("EventData", {}) or {}
                host = str(system.get("Computer", "")).strip()
                guid = str(data.get("ProcessGuid", "")).strip()
                key = (host.lower(), guid.upper())
                label = labels.get(key)
                if label is None:
                    unmatched += 1
                    continue
                command = str(data.get("CommandLine", "") or "").strip()
                if not command:
                    no_command += 1
                    continue
                if key in matched_keys:
                    continue
                matched_keys.add(key)
                rows.append({
                    "command": command,
                    "label": label,
                    "host": host,
                    "case_id": f"NLME/{host}",
                    "capture_id": f"NLME/{host}",
                    "source": "cerberus-trace",
                    "source_file": source_file,
                    "image": str(data.get("Image", "") or ""),
                    "process_guid": guid,
                    "event_time_utc": str(data.get("UtcTime", "") or ""),
                })

    if unmatched:
        raise ValueError(f"{unmatched} Sysmon EventID 1 records had no NLME label")
    if no_command:
        raise ValueError(f"{no_command} matched EventID 1 records had an empty CommandLine")
    if len(rows) != len(labels):
        raise ValueError(
            f"Matched {len(rows)} EVTX EventID 1 rows but NLME.csv has {len(labels)} labels"
        )

    from build_cmdline_extra_dataset import collect as collect_extra_rows
    from build_cmdline_extra_dataset import print_summary as print_extra_summary

    for path in (SECURITY_DATASETS_ARCHIVE, ATTACK_DATA_ARCHIVE):
        if not path.exists():
            raise FileNotFoundError(path)
    extra_rows, extra_stats = collect_extra_rows(
        SECURITY_DATASETS_ARCHIVE, ATTACK_DATA_ARCHIVE
    )
    print_extra_summary(extra_stats)
    rows.extend(extra_rows)

    frame = pd.DataFrame(rows, columns=COLUMNS)
    frame = frame.sort_values(
        ["source", "case_id", "host", "event_time_utc", "process_guid"],
        kind="mergesort",
    ).reset_index(drop=True)
    write_dataframe_gz(frame, OUTPUT_PATH)

    command_labels: dict[str, set[int]] = collections.defaultdict(set)
    command_counts: collections.Counter = collections.Counter()
    for command, label in zip(frame["command"], frame["label"]):
        command_labels[command].add(int(label))
        command_counts[command] += 1
    conflicting = [c for c, values in command_labels.items() if len(values) > 1]
    conflicting_rows = int(sum(command_counts[c] for c in conflicting))
    by_host = (
        frame.groupby(["host", "label"]).size().reset_index(name="rows")
        .sort_values(["host", "label"]).to_dict(orient="records")
    )
    hosts = sorted(frame["host"].unique().tolist())

    source_counts = frame["source"].value_counts().to_dict()
    notes = [
        "Primary source: Cerberus Trace NLME (NLME EVTX.zip + NLME.csv) read in "
        "place from cerberus-trace-main.zip; raw EVTX bytes are never copied or "
        "committed. One row per Sysmon Event ID 1 matched 1:1 to the original "
        "NLME.csv label by (Computer, ProcessGuid); all 20,956 source EventID 1 "
        "rows matched with no unmatched or empty-command rows.",
        f"Extra real sources: Security-Datasets-master.zip ({extra_stats['security_rows']:,} "
        f"rows from {extra_stats['security_archives_used']} Windows host captures) and "
        f"attack_data-master.zip ({extra_stats['attack_data_rows']:,} rows from "
        f"{extra_stats['attack_data_capture_folders']:,} capture folders), read in "
        "place. Extra rows are Windows Sysmon EID 1 / Security EID 4688 command "
        "lines with a non-empty CommandLine; all are attack-only label=1 from "
        "attack telemetry and supply no benign examples. Explicit negative-control "
        "files/captures and non-Windows channels were excluded; exact duplicate "
        "events were skipped.",
        "Labels are the source datasets' original 0/1 labels (0=benign, "
        "1=malicious); no rows were synthesised, rendered, imputed or relabelled.",
        f"host/case_id/capture_id group each real capture/host ({len(hosts):,} hosts, "
        f"{frame['case_id'].nunique():,} capture groups) for grouped training and "
        "cross-host evaluation; source_file records which archive member each row "
        "came from.",
        f"Distinct command strings: {len(command_labels):,}; "
        f"{len(conflicting):,} strings ({conflicting_rows:,} rows) occur under both "
        "labels in the combined table and are kept as-is, not relabelled.",
    ]
    entry = {
        "dataset": "cmdline_training_data",
        "filename": OUTPUT_PATH.name,
        "source_path": str(CMDLINE_ARCHIVE),
        "source_paths": [
            str(CMDLINE_ARCHIVE),
            str(SECURITY_DATASETS_ARCHIVE),
            str(ATTACK_DATA_ARCHIVE),
        ],
        "source_root": str(RAW_ROOT),
        "export_timestamp_utc": utc_now(),
        "row_count": int(len(frame)),
        "label_counts": label_counts(frame["label"]),
        "columns": COLUMNS,
        "empty_cells": empty_cells(frame),
        "sha256": sha256_file(OUTPUT_PATH),
        "size_bytes": OUTPUT_PATH.stat().st_size,
        "label_normalization": (
            "Cerberus Trace NLME: original EventID 1 'label' column joined by "
            "(Computer, ProcessGuid), 0=benign, 1=malicious. Security-Datasets and "
            "Splunk attack_data captures are attack telemetry only: every extra row "
            "is label=1 with no mapping or relabelling."
        ),
        "notes": notes,
        "hosts": hosts,
        "capture_groups": int(frame["case_id"].nunique()),
        "host_label_rows": by_host,
        "source_row_counts": {str(k): int(v) for k, v in source_counts.items()},
        "source_label_counts": {
            str(source): label_counts(group["label"])
            for source, group in frame.groupby("source", sort=True)
        },
        "extra_source_stats": {
            key: extra_stats[key]
            for key in (
                "security_candidate_archives", "security_archives_used",
                "security_duplicate_archives_skipped", "attack_data_capture_folders",
                "attack_data_candidate_files", "attack_data_members_seen",
                "skipped_negative_files", "skipped_unrecognized_files",
                "skipped_macos_members", "skipped_nonlog_members", "records_scanned",
                "command_rows_found", "duplicate_rows_skipped", "non_windows_records",
                "unparsed_records", "unparsed_timestamps", "failed_members",
            )
        },
        "unique_commands": len(command_labels),
        "duplicate_commands": int(sum(1 for v in command_counts.values() if v > 1)),
        "conflicting_label_commands": {
            "commands": len(conflicting),
            "rows": conflicting_rows,
        },
    }
    if write_manifest:
        update_manifest_entry(entry)
        print(f"  wrote {OUTPUT_PATH} ({entry['size_bytes']:,} bytes)")
        print(f"  rows={entry['row_count']:,} labels={entry['label_counts']} "
              f"hosts={len(hosts)} groups={entry['capture_groups']:,} "
              f"unique_commands={len(command_labels):,}")
    return entry


def main() -> None:
    build_cmdline_dataset(write_manifest=True)


if __name__ == "__main__":
    main()
