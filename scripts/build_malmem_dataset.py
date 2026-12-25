"""Build the MalMem2022 memory training table with capture/case/file identifiers.

Source (read in place, never copied):
    E:/AI-dataset/MalMem2022.csv (override with AI_DATASET_ROOT)

The source contains 58,596 rows, 55 VolMemLyzer features, and three identifier
columns (Class, Category, Filename).  Labels are mapped strictly from Class
('Benign' -> 0, 'Malware' -> 1).  No rows are dropped, imputed or relabelled.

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

    write_dataframe_gz(out, OUTPUT_PATH)

    groups = pd.Series(case_ids)
    group_counts = groups.value_counts()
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
        f"benign groups: {sum(1 for c in group_counts.index if c.startswith('benign-')):,}; "
        f"malware groups: {sum(1 for c in group_counts.index if not c.startswith('benign-')):,}.",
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
        "benign_groups": int(sum(1 for c in group_counts.index if c.startswith("benign-"))),
        "malware_groups": int(sum(1 for c in group_counts.index if not c.startswith("benign-"))),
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
