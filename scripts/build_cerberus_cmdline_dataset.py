"""Build the real Windows command-line training table from Cerberus Trace NLME.

Source (read in place, never copied/extracted to disk):
    E:/AI-dataset/cerberus-trace-main.zip  (override with AI_DATASET_ROOT)
      - cerberus-trace-main/NLME.csv       event-level labels
      - cerberus-trace-main/NLME EVTX.zip  3 raw Sysmon EVTX captures

Every Sysmon Event ID 1 (Process Create) record in the EVTX captures is matched
1:1 to NLME.csv by (Computer, ProcessGuid) and carries the original dataset
label (0 benign, 1 malicious).  Nothing is relabelled, synthesised or rendered.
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
OUTPUT_PATH = OUT_DIR / "cmdline_training_data.csv.gz"
EXTRA_CMDLINE_PATH = OUT_DIR / "cmdline_neweventdataset_sources.csv.gz"
DATA_CMD_FEATURES_PATH = OUT_DIR / "cmdline_data_cmd_features.csv.gz"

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


def _load_extra_cmdline_rows(path: Path) -> pd.DataFrame:
    """Load pre-built command-line rows from neweventdataset captures."""
    if not path.exists():
        return pd.DataFrame(columns=COLUMNS)
    frame = pd.read_csv(path)
    missing = [column for column in COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError(f"{path} missing command-line columns: {missing}")
    return frame[COLUMNS].copy()


def build_cmdline_dataset(write_manifest: bool = True) -> dict:
    print("=" * 78)
    print("CMDLINE (Cerberus Trace NLME Sysmon EID 1 + neweventdataset captures)")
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

    frame = pd.DataFrame(rows, columns=COLUMNS)
    extra_frame = _load_extra_cmdline_rows(EXTRA_CMDLINE_PATH)
    extra_source_counts = (
        {str(k): int(v) for k, v in extra_frame["source"].value_counts().sort_index().items()}
        if len(extra_frame) else {}
    )
    if len(extra_frame):
        frame = pd.concat([frame, extra_frame], ignore_index=True)
        print(f"  neweventdataset extra rows: {len(extra_frame):,} "
              f"({extra_source_counts})")
    frame = frame.sort_values(
        ["host", "event_time_utc", "process_guid"], kind="mergesort"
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

    notes = [
        "Primary source: Cerberus Trace NLME (NLME EVTX.zip + NLME.csv) read in "
        "place from cerberus-trace-main.zip; raw EVTX bytes are never copied or "
        "committed. One row per Sysmon Event ID 1 matched 1:1 to the original "
        "NLME.csv event-level label by (Computer, ProcessGuid).",
        "Additional real sources (pre-built by build_neweventdataset_sources.py "
        "from neweventdataset archives read in place): AAU MalData Sysmon EID 1 "
        "(Contagious label 1, Pure label 0, Synthetic benign session label 0; "
        "capture-level weak labels), EchoLake ART Security 4688/Sysmon EID 1 "
        "(label 1), EVTX-to-MITRE Sysmon EID 1 / Security 4688 (label 1). "
        "EchoLake and EVTX-to-MITRE labels are capture-level attack labels, not "
        "event-confirmed malicious commands.",
        "Labels are the sources' original 0/1 labels (0=benign, 1=malicious); no "
        "rows were synthesised, rendered or relabelled.",
        "data_cmd full PowerShell scripts are not command lines and are not rows "
        "of this table. build_neweventdataset_sources.py writes derived ten-"
        "feature rows to cmdline_data_cmd_features.csv.gz (grouped by "
        "content_sha256, raw script text not stored); train_cmdline_xgb.py "
        "combines those rows with this command-line table.",
        "host/case_id/capture_id group each real capture for grouped training and "
        "cross-host evaluation; source_file records which archive member each row "
        "came from.",
        f"Distinct command strings: {len(command_labels):,}; "
        f"{len(conflicting):,} strings ({conflicting_rows:,} rows) occur under both "
        "labels across sources and are kept as-is, not relabelled.",
    ]
    entry = {
        "dataset": "cmdline_training_data",
        "filename": OUTPUT_PATH.name,
        "source_path": str(CMDLINE_ARCHIVE),
        "additional_sources": (
            str(EXTRA_CMDLINE_PATH) if len(extra_frame) else []
        ),
        "derived_data_cmd_features": (
            str(DATA_CMD_FEATURES_PATH) if DATA_CMD_FEATURES_PATH.is_file() else None
        ),
        "source_root": str(RAW_ROOT),
        "export_timestamp_utc": utc_now(),
        "row_count": int(len(frame)),
        "label_counts": label_counts(frame["label"]),
        "columns": COLUMNS,
        "empty_cells": empty_cells(frame),
        "sha256": sha256_file(OUTPUT_PATH),
        "size_bytes": OUTPUT_PATH.stat().st_size,
        "label_normalization": (
            "Cerberus: NLME.csv EventID 1 'label' column joined by "
            "(Computer, ProcessGuid). neweventdataset: original capture labels "
            "from build_neweventdataset_sources.py. No mapping or relabelling."
        ),
        "notes": notes,
        "hosts": hosts,
        "capture_groups": len(hosts),
        "host_label_rows": by_host,
        "source_counts": {
            str(k): int(v) for k, v in frame["source"].value_counts().sort_index().items()
        },
        "extra_source_counts": extra_source_counts,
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
              f"hosts={len(hosts)} unique_commands={len(command_labels):,}")
    return entry


def main() -> None:
    build_cmdline_dataset(write_manifest=True)


if __name__ == "__main__":
    main()
