"""Rebuild the 15-feature host training table from every available source.

Sources:
  * Raw host images / KAPE triage trees (F, I, C)
  * Five forensic inventory CSVs inside the artefacts ZIP (Magnet/NIST/Stolen)
  * Atomic Red Team ``host_atomic_data.csv`` rows (Parts 1-4, 6 + both benign)

The original seven features are recomputed with the same extractor as the new
eight, so one row never mixes two different counting methods. A diff against
the previous table is printed before the file is overwritten.

Usage:
    python scripts\\rebuild_host_training_data.py
"""
from __future__ import annotations

import csv
import sys
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from build_host_csv_features import extract_features as extract_csv_features  # noqa: E402
from build_host_csv_features import find_inventory  # noqa: E402
from build_host_features import FEATURE_FIELDS, extract_features as extract_dir_features  # noqa: E402

OUTPUT = PROJECT_ROOT / "backend" / "app" / "models" / "host_training_data.csv"
ATOMIC = PROJECT_ROOT / "backend" / "app" / "models" / "host_atomic_data.csv"
ARTEFACT_ZIP = Path(r"E:\AI-dataset\host_artifacts\Dataset of Windows operating system forensics artefacts.zip")

IMAGE_ROWS = [
    (Path(r"E:\AI-dataset\host_artifacts\iamges\malicious\F"), 1, "F"),
    (Path(r"E:\AI-dataset\malicious\I"), 1, "I"),
    (Path(r"E:\AI-dataset\host_artifacts\iamges\Bngin"), 0, "C"),
]
INVENTORY_CASES = [
    "Magnet_CTF_2019_Windows_Desktop",
    "Magnet_CTF_2020_Windows_Desktop",
    "Magnet_CTF_2022_Windows_Laptop",
    "Stolen_Szechuan_Sauce_DC",
    "NIST_Data_Leakage_Case",
]


def read_existing(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return {row["host"]: row for row in csv.DictReader(handle)}


def main() -> None:
    existing = read_existing(OUTPUT)
    rows = []

    for directory, label, name in IMAGE_ROWS:
        if not directory.exists():
            print(f"WARNING: missing image directory {directory}")
            continue
        rows.append(extract_dir_features(directory, label, name))
        print(f"Extracted image {name}: {rows[-1]['total_files']} files, {rows[-1]['total_size_mb']} MB")

    if not ARTEFACT_ZIP.exists():
        raise FileNotFoundError(f"Inventory ZIP not found: {ARTEFACT_ZIP}")
    with zipfile.ZipFile(ARTEFACT_ZIP) as archive:
        for case in INVENTORY_CASES:
            entry = find_inventory(archive, case)
            print(f"Streaming {entry} ...")
            rows.append(extract_csv_features(archive, entry, case, 1))

    if ATOMIC.exists():
        atomic_rows = []
        with open(ATOMIC, "r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                atomic_rows.append({field: row[field] for field in FEATURE_FIELDS})
        rows.extend(atomic_rows)
        print(f"Added {len(atomic_rows)} atomic host rows")
    else:
        print(f"WARNING: {ATOMIC} not found; run build_atomic_red_dataset.py first")

    print("\n=== Diffs against the previous 7-feature table ===")
    for row in rows:
        old = existing.get(row["host"])
        if not old:
            print(f"{row['host']}: new row")
            continue
        changes = [
            f"{key}: {old.get(key)} -> {row[key]}"
            for key in FEATURE_FIELDS[2:9]
            if str(old.get(key, "")) != str(row[key])
        ]
        print(f"{row['host']}: " + ("; ".join(changes) if changes else "7 core features unchanged"))

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FEATURE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    malicious = sum(1 for row in rows if int(row["label"]) == 1)
    print(f"\nWrote {len(rows)} rows ({malicious} malicious, {len(rows) - malicious} benign) to {OUTPUT}")


if __name__ == "__main__":
    main()
