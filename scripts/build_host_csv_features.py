"""Build host forensics features from a forensic tool inventory CSV.

The public "Dataset of Windows operating system forensics artefacts" ships one
``*_file.csv`` inventory per case instead of a raw disk image. This script
derives the same seven features as ``build_host_features.py`` from that
inventory so both sources can share one training table.

Usage:
    python scripts\\build_host_csv_features.py --zip E:\\AI-dataset\\host_artifacts\\Dataset.zip \\
        --case NIST_Data_Leakage_Case --label 1 --output host_training_data.csv --append

Reads the case straight from the zip; nothing is extracted to disk.
"""
from __future__ import annotations

import argparse
import csv
import io
import sys
import zipfile
from pathlib import Path

NTFS_METADATA_NAMES = ("$mft", "$logfile", "$boot", "$secure_$sds")
REGISTRY_HIVES = (
    "ntuser.dat", "usrclass.dat", "system", "software", "sam", "security", "default",
)
BROWSER_NAMES = ("history", "cookies", "webcache", "login data", "favicons", "top sites")

FEATURE_FIELDS = [
    "host", "label", "evtx_count", "prefetch_count", "registry_count",
    "browser_count", "ntfs_metadata_count", "total_files", "total_size_mb",
]


def find_inventory(archive: zipfile.ZipFile, case: str) -> str:
    suffix = f"/{case}_file.csv"
    for name in archive.namelist():
        if name.lower().endswith(suffix.lower()):
            return name
    raise FileNotFoundError(f"No *_file.csv found for case {case!r} in archive")


def extract_features(archive: zipfile.ZipFile, entry: str, case: str, label: int) -> dict:
    evtx = prefetch = registry = browser = ntfs = 0
    total_files = 0
    total_size = 0
    size_marker = "file_size: "

    with archive.open(entry) as raw:
        text = io.TextIOWrapper(raw, encoding="utf-8", errors="ignore", newline="")
        reader = csv.reader(text)
        header = next(reader, [])
        index = {name.strip(): i for i, name in enumerate(header)}
        i_path = index.get("file_path", 1)
        i_name = index.get("name", 15)
        i_extra = index.get("extra", 3)
        width = max(i_path, i_name, i_extra)

        for row in reader:
            if len(row) <= width:
                continue
            total_files += 1

            path = row[i_path].lower()
            base = row[i_name].lower() or path.rsplit("\\", 1)[-1]

            if path.endswith(".evtx") or "\\winevt\\logs\\" in path:
                evtx += 1
            elif path.endswith(".pf") or "\\prefetch\\" in path:
                prefetch += 1
            elif base in REGISTRY_HIVES or path.endswith((".dat", ".log1", ".log2")):
                registry += 1
            elif any(key in path for key in BROWSER_NAMES):
                browser += 1
            elif base in NTFS_METADATA_NAMES or "\\$extend\\" in path:
                ntfs += 1

            extra = row[i_extra]
            if extra:
                pos = extra.find(size_marker)
                if pos >= 0:
                    end = extra.find(";", pos)
                    value = extra[pos + len(size_marker): end if end >= 0 else None]
                    try:
                        total_size += int(value)
                    except ValueError:
                        pass

    return {
        "host": case,
        "label": label,
        "evtx_count": evtx,
        "prefetch_count": prefetch,
        "registry_count": registry,
        "browser_count": browser,
        "ntfs_metadata_count": ntfs,
        "total_files": total_files,
        "total_size_mb": round(total_size / (1024 * 1024), 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build host features from a forensic inventory CSV inside a zip."
    )
    parser.add_argument("--zip", required=True, help="Archive containing the case CSVs")
    parser.add_argument("--case", required=True, help="Case folder name, e.g. NIST_Data_Leakage_Case")
    parser.add_argument("--label", type=int, required=True, choices=(0, 1))
    parser.add_argument("--output", required=True)
    parser.add_argument("--append", action="store_true")
    args = parser.parse_args()

    archive_path = Path(args.zip)
    if not archive_path.exists():
        raise FileNotFoundError(f"Archive not found: {archive_path}")

    with zipfile.ZipFile(archive_path) as archive:
        entry = find_inventory(archive, args.case)
        print(f"Reading {entry} ...")
        features = extract_features(archive, entry, args.case, args.label)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if args.append and output.exists() else "w"
    with open(output, mode, newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FEATURE_FIELDS)
        if mode == "w":
            writer.writeheader()
        writer.writerow(features)

    print(f"Wrote features for {args.case} (label={args.label}) to {output}")
    for key in FEATURE_FIELDS[2:]:
        print(f"  {key}: {features[key]}")


if __name__ == "__main__":
    main()
