"""Build the memory training table with capture/case/file identifiers.

Sources (read in place, never copied as raw evidence):
    E:/AI-dataset/MalMem2022.csv (override with AI_DATASET_ROOT)
    data/new_memory_dump_features.csv - derived real Volatility 3 dump-level
        feature vectors from E:/AI-dataset/newmemorydataset raw dumps, built by
        scripts/build_new_memory_dump_features.py.

MalMem2022 contains 58,596 rows, 55 VolMemLyzer features, and three identifier
columns (Class, Category, Filename).  Labels are mapped strictly from Class
('Benign' -> 0, 'Malware' -> 1).  New rows use the same 55-column schema and
the original source labels (Vedaang folder labels; Zenodo attack-only label=1).
No rows are dropped, imputed or relabelled.

Grouping metadata:
* Malware rows carry the original raw-dump filename.  ``case_id`` removes the
  trailing ``-<chunk>.raw`` suffix so chunks of one dump stay in one split.
* Benign rows only say ``Benign`` in the source; no dump filename exists.  Each
  benign row (and any exact feature-duplicate rows) is therefore assigned a
  deterministic identifier ``benign-<sha1(feature values)[:12]>`` used as
  ``case_id``/``capture_id``/``file``.  This is documented grouping metadata,
  not a claimed raw filename; the original literal remains in ``filename``.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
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
MEMORY_SOURCE = RAW_ROOT / "MalMem2022.csv"
NEW_MEMORY_FEATURES = PROJECT_ROOT / "data" / "new_memory_dump_features.csv"
OUTPUT_PATH = OUT_DIR / "memory_training_data.csv.gz"

ID_COLUMNS = [
    "Class", "Category", "case_id", "capture_id", "file", "filename",
    "source_file", "label",
]
NON_FEATURE_COLUMNS = {"Class", "Category", "Filename"}
LABEL_MAP = {"Benign": 0, "Malware": 1}
CASE_RE = re.compile(r"^(?P<dump>.+?)-\d+\.raw$", re.IGNORECASE)


def _row_digest(values: np.ndarray) -> str:
    # Round to 8 decimals so float formatting is stable across pandas builds.
    rounded = np.round(np.asarray(values, dtype=float), 8)
    payload = ",".join(f"{value:.8f}" for value in rounded).encode("ascii")
    return hashlib.sha1(payload).hexdigest()[:12]


def build_memory_dataset(write_manifest: bool = True) -> dict:
    print("=" * 78)
    print("MEMORY (MalMem2022.csv)")
    print(f"  source: {MEMORY_SOURCE}")
    if not MEMORY_SOURCE.exists():
        raise FileNotFoundError(MEMORY_SOURCE)

    started = time.time()
    source = pd.read_csv(MEMORY_SOURCE, low_memory=False)
    features = [c for c in source.columns if c not in NON_FEATURE_COLUMNS]
    print(f"  csv: {len(source):,} rows x {len(source.columns)} columns "
          f"({len(features)} features, {time.time() - started:.1f}s)")

    unexpected = sorted(set(source["Class"].astype(str)) - set(LABEL_MAP))
    if unexpected:
        raise ValueError(f"Unmapped Class values: {unexpected!r}")

    labels = source["Class"].map(LABEL_MAP).astype("int8")
    category = source["Category"].astype(str)
    source_filename = source["Filename"].astype(str)

    case_ids: list[str] = []
    capture_ids: list[str] = []
    file_ids: list[str] = []
    filename_ids: list[str] = []
    feature_matrix = source[features].to_numpy(dtype=float)
    for index in range(len(source)):
        label = int(labels.iloc[index])
        filename = source_filename.iloc[index]
        if label == 0:
            digest = _row_digest(feature_matrix[index])
            group_id = f"benign-{digest}"
            case_ids.append(group_id)
            capture_ids.append(group_id)
            file_ids.append(group_id)
            # Preserve the literal source value in filename; it is 'Benign'.
            filename_ids.append(filename)
        else:
            match = CASE_RE.match(filename)
            case_id = match.group("dump") if match else filename
            case_ids.append(case_id)
            capture_ids.append(case_id)
            file_ids.append(filename)
            filename_ids.append(filename)

    out = pd.DataFrame(index=source.index)
    out["Class"] = source["Class"].astype(str).to_numpy()
    out["Category"] = category.to_numpy()
    out["case_id"] = case_ids
    out["capture_id"] = capture_ids
    out["file"] = file_ids
    out["filename"] = filename_ids
    out["source_file"] = MEMORY_SOURCE.name
    out["label"] = labels.to_numpy()
    for column in features:
        out[column] = source[column]

    additional_sources = []
    new_rows_count = 0
    if NEW_MEMORY_FEATURES.is_file():
        extra = pd.read_csv(NEW_MEMORY_FEATURES, low_memory=False)
        required_columns = set(out.columns)
        missing_columns = sorted(required_columns - set(extra.columns))
        if missing_columns:
            raise ValueError(
                f"{NEW_MEMORY_FEATURES} lacks required columns: {missing_columns}"
            )
        unexpected_classes = sorted(set(extra["Class"].astype(str)) - set(LABEL_MAP))
        if unexpected_classes:
            raise ValueError(f"Unmapped Class values in new memory rows: {unexpected_classes}")
        if extra["case_id"].astype(str).isin(out["case_id"].astype(str)).any():
            raise ValueError("New memory rows reuse an existing case_id")
        if extra["case_id"].astype(str).duplicated().any():
            raise ValueError("New memory rows contain duplicate case_id values")
        extra_labels = extra["Class"].map(LABEL_MAP).astype("int8")
        if not extra_labels.equals(extra["label"].astype(int).astype("int8")):
            raise ValueError("New memory rows have inconsistent label/Class values")
        extra = extra.reindex(columns=out.columns)
        extra["label"] = extra["label"].astype("int8")
        new_rows_count = len(extra)
        additional_sources = sorted(extra["source_file"].astype(str).unique().tolist())
        out = pd.concat([out, extra], ignore_index=True)

    write_dataframe_gz(out, OUTPUT_PATH)

    groups = out["case_id"].astype(str)
    group_counts = groups.value_counts()
    benign_groups = out.assign(_group=groups).groupby("_group")["label"].max().eq(0).sum()
    malware_groups = out.assign(_group=groups).groupby("_group")["label"].max().eq(1).sum()
    notes = [
        "Source: MalMem2022.csv (CIC-MalMem-2022 feature table). Labels are the "
        "source Class column: 'Benign' -> 0, 'Malware' -> 1; no other values exist.",
        "All 55 source features are exported with empty cells counted; no feature "
        "is imputed, fabricated or silently dropped.",
        "Malware case_id/capture_id strip the trailing '-<chunk>.raw' suffix from "
        "the raw Filename so chunks of one dump share a split group; file and "
        "filename keep the raw Filename.",
        "Benign source rows only carry the literal Filename 'Benign'. To provide "
        "grouped splits without inventing raw dump names, benign rows (including "
        "exact feature duplicates) receive case_id/capture_id/file = "
        "'benign-<sha1(feature values)[:12]>'; filename keeps the literal 'Benign'.",
        f"Source rows: {len(out):,}; capture/case groups: {groups.nunique():,}; "
        f"benign groups: {int(benign_groups):,}; "
        f"malware groups: {int(malware_groups):,}.",
        f"Real raw-dump rows added from Volatility 3 plugin extraction: {new_rows_count}. "
        "Sources: Vedaang raw dumps (4 benign + 7 ransomware, labels from source folder) "
        "and Zenodo Memory Forensics Attack Simulation Dataset attack-only dumps "
        "(label=1); converted by scripts/build_new_memory_dump_features.py with "
        "the 49-feature MemoryParser contract. Truncated/corrupt and incomplete "
        "dumps are excluded, not imputed.",
        "The deployed MemoryParser model contract selects 49 of these 55 features; "
        "six Volatility-2-only psxview columns remain in the table for provenance "
        "and are excluded from the Volatility-3 model.",
    ]

    entry = {
        "dataset": "memory_training_data",
        "filename": OUTPUT_PATH.name,
        "source_path": str(MEMORY_SOURCE),
        "source_root": str(RAW_ROOT),
        "export_timestamp_utc": utc_now(),
        "row_count": int(len(out)),
        "label_counts": label_counts(out["label"]),
        "columns": [str(c) for c in out.columns],
        "feature_columns": features,
        "identifier_columns": ID_COLUMNS,
        "empty_cells": empty_cells(out),
        "sha256": sha256_file(OUTPUT_PATH),
        "size_bytes": OUTPUT_PATH.stat().st_size,
        "label_normalization": (
            "Class: 'Benign' -> 0, 'Malware' -> 1. Other values raise."
        ),
        "notes": notes,
        "capture_groups": int(groups.nunique()),
        "benign_groups": int(benign_groups),
        "malware_groups": int(malware_groups),
        "additional_sources": additional_sources,
        "additional_rows": int(new_rows_count),
        "additional_feature_source": (
            str(NEW_MEMORY_FEATURES.relative_to(PROJECT_ROOT))
            if NEW_MEMORY_FEATURES.is_file() else None
        ),
    }
    if write_manifest:
        update_manifest_entry(entry)
        print(f"  wrote {OUTPUT_PATH} ({entry['size_bytes']:,} bytes)")
        print(f"  labels: {entry['label_counts']} groups={entry['capture_groups']:,}")
    return entry


def main() -> None:
    build_memory_dataset(write_manifest=True)


if __name__ == "__main__":
    main()
