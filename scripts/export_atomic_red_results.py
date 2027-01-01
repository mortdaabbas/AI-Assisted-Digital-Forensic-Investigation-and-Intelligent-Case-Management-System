"""Export the retrained Event Log training table to ``data/results``.

Writes a deterministic gzip copy and updates ``manifest.json`` with row counts,
label counts, columns, empty-cell counts and SHA-256. Existing export entries
are preserved; only the dataset below is added or replaced.

Usage:
    python scripts\\export_atomic_red_results.py
"""
from __future__ import annotations

import gzip
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
OUT_DIR = PROJECT_ROOT / "data" / "results"
MANIFEST = OUT_DIR / "manifest.json"

EXPORTS = [
    {
        "dataset": "eventlog_training_data",
        "source": MODELS_DIR / "eventlog_training_data.csv",
        "filename": "eventlog_training_data.csv.gz",
        "notes": (
            "Windows-APT 2025 combined.csv aggregated per host per 4-hour window with "
            "channel-aware event-ID family counts, high-signal event counts and an "
            "equal-length preceding-window baseline, plus the 8 Atomic Red Team "
            "captures, 1,128 Atomic-EVTX archive rows (1,064 attack test captures "
            "and 64 benign 4-hour windows, EVTX members streamed from the ZIP) and "
            "2,326 AInception SL300 windows from variants 7 and 10 "
            "(5 benign days + 1 attack day per variant, winlogbeat ECS JSON), "
            "plus 1,789 attack rows (label=1) from Splunk attack_data "
            "(attack_data-master.zip) read in place: 1,420 Windows capture "
            "folders aggregated per (capture folder, host) across XML, legacy "
            "key=value and JSONL logs; non-Windows channels and explicit "
            "negative-control captures are excluded; baseline is unavailable "
            "(zero) and window_minutes is the observed event span, plus 310 "
            "attack rows (label=1) from OTRF Security-Datasets "
            "(Security-Datasets-master.zip) read in place: 134 Windows host "
            "captures (atomic Windows host logs, APT29/APT3, LSASS campaigns, "
            "Log4Shell Windows logs, GoldenSAML WindowsEvents) aggregated per "
            "(capture archive, host); AWS/Linux/PCAP/Zeek/cloud/macOS members "
            "and one duplicate inner log are skipped; baseline is unavailable "
            "(zero) and window_minutes is the observed event span, plus 7,497 "
            "rows from neweventdataset archives read in place by "
            "build_neweventdataset_sources.py: 4,974 AAU MalData Sysmon/ELK "
            "capture rows (Contagious malicious 2,490; Pure benign 2,483; "
            "Synthetic benign session 1; capture-level weak labels, 9 samples "
            "without usable timestamps skipped), 563 SysRunLab quality-pass "
            "reduced Sysmon runs (448 ransomware / 115 benign, run-level weak "
            "labels, grouped by sample group_id), 1,653 EchoLake ART attack "
            "captures (label=1, 3,983,202 native Windows XML events), 293 "
            "EVTX-to-MITRE attack captures (label=1, 12,812 events), and 14 "
            "Zenodo 24h AD baseline 4-hour windows (label=0) with preceding-"
            "window baseline. Rows with a single capture span have baseline "
            "unavailable (zero) or preceding-window baseline as noted. "
            "Labels: 1 = window/capture has a MITRE-tagged or dataset-labelled "
            "malicious event, 0 = no tag. Stored as raw family/signal/baseline "
            "counts plus window_minutes; the trainer derives the 26 derived-v2 "
            "features (shares, rates, deltas) through "
            "app/parsers/eventlog_features.py."
        ),
    },
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def count_empty(series: pd.Series) -> int:
    na = int(series.isna().sum())
    blank = int((series.fillna("__NA__").astype(str).str.strip() == "").sum())
    return na + blank


def write_gzip(source: Path, target: Path) -> None:
    """Deterministic gzip: fixed mtime and no embedded file name."""
    with open(source, "rb") as src, open(target, "wb") as dst:
        with gzip.GzipFile(filename="", mode="wb", fileobj=dst, mtime=0) as gz:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                gz.write(chunk)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {
        "schema_version": 1,
        "files": [],
    }

    entries = {entry["dataset"]: entry for entry in manifest.get("files", [])}

    for spec in EXPORTS:
        source = spec["source"]
        if not source.exists():
            raise FileNotFoundError(f"Training table not found: {source}")
        frame = pd.read_csv(source)
        target = OUT_DIR / spec["filename"]
        write_gzip(source, target)

        labels = {str(key): int(value) for key, value in frame["label"].value_counts().sort_index().items()}
        per_column = {str(column): count_empty(frame[column]) for column in frame.columns}
        entries[spec["dataset"]] = {
            "dataset": spec["dataset"],
            "filename": spec["filename"],
            "size_bytes": target.stat().st_size,
            "source_path": str(source),
            "export_timestamp_utc": utc_now(),
            "row_count": int(len(frame)),
            "label_counts": labels,
            "columns": [str(column) for column in frame.columns],
            "empty_cells": {"total": int(sum(per_column.values())), "per_column": per_column},
            "sha256": sha256_file(target),
            "label_normalization": "labels are already 0/1; nothing was remapped",
            "notes": spec["notes"],
        }
        print(f"Wrote {target} ({target.stat().st_size:,} bytes, {len(frame):,} rows, labels={labels})")

    manifest["generated_at_utc"] = utc_now()
    manifest["files"] = list(entries.values())
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Updated {MANIFEST}")


if __name__ == "__main__":
    sys.exit(main())
