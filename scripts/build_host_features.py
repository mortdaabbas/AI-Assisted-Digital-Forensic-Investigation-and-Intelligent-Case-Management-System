r"""Build host forensics features from disk image artifacts.

Scans a host image directory (malicious or benign) and extracts per-host
features suitable for XGBoost training:

  - Number of EVTX event log files
  - Number of prefetch files
  - Number of registry hive files
  - Number of browser artifacts (History, Cookies, WebCache)
  - Number of NTFS metadata files
  - Total file count
  - Total data size (MB)

Usage:
    python scripts\build_host_features.py --image-dir E:\AI-dataset\host_artifacts\iamges\malicious --label 1 --output host_features.csv
    python scripts\build_host_features.py --image-dir E:\AI-dataset\host_artifacts\iamges\Bngin --label 0 --output host_features.csv --append
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

# File extension categories we track
EVTX_EXT = ".evtx"
PREFETCH_EXT = ".pf"
REGISTRY_EXT = (".dat", ".LOG1", ".LOG2")
BROWSER_NAMES = ("history", "cookies", "webcache", "login data", "favicons", "top sites")
NTFS_METADATA_NAMES = ("$mft", "$logfile", "$boot", "$secure_$sds", "$extend", "$j", "$t")


def extract_features(image_dir: Path, label: int, host_name: str) -> dict:
    """Extract features from a host image directory."""
    evtx_count = 0
    prefetch_count = 0
    registry_count = 0
    browser_count = 0
    ntfs_metadata_count = 0
    total_files = 0
    total_size_bytes = 0

    for f in image_dir.rglob("*"):
        if not f.is_file():
            continue
        total_files += 1
        total_size_bytes += f.stat().st_size

        name_lower = f.name.lower()

        if name_lower.endswith(EVTX_EXT):
            evtx_count += 1
        elif name_lower.endswith(PREFETCH_EXT):
            prefetch_count += 1
        elif any(name_lower.endswith(ext.lower()) for ext in REGISTRY_EXT):
            registry_count += 1
        elif any(browser in name_lower for browser in BROWSER_NAMES):
            browser_count += 1
        elif any(ntfs in name_lower for ntfs in NTFS_METADATA_NAMES):
            ntfs_metadata_count += 1

    return {
        "host": host_name,
        "label": label,
        "evtx_count": evtx_count,
        "prefetch_count": prefetch_count,
        "registry_count": registry_count,
        "browser_count": browser_count,
        "ntfs_metadata_count": ntfs_metadata_count,
        "total_files": total_files,
        "total_size_mb": round(total_size_bytes / (1024 * 1024), 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build host forensics features from disk images.")
    parser.add_argument("--image-dir", required=True, help="Path to the host image directory")
    parser.add_argument("--label", type=int, required=True, help="Label: 1=malicious, 0=benign")
    parser.add_argument("--output", required=True, help="Output CSV path")
    parser.add_argument("--append", action="store_true", help="Append to existing CSV instead of overwriting")
    args = parser.parse_args()

    image_dir = Path(args.image_dir)
    if not image_dir.exists():
        raise FileNotFoundError(f"Image directory not found: {image_dir}")

    host_name = image_dir.name
    features = extract_features(image_dir, args.label, host_name)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "host", "label", "evtx_count", "prefetch_count", "registry_count",
        "browser_count", "ntfs_metadata_count", "total_files", "total_size_mb",
    ]

    mode = "a" if args.append and output_path.exists() else "w"
    with open(output_path, mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if mode == "w":
            writer.writeheader()
        writer.writerow(features)

    print(f"Wrote features for {host_name} (label={args.label}) to {output_path}")
    print(f"  EVTX: {features['evtx_count']}, Prefetch: {features['prefetch_count']}")
    print(f"  Registry: {features['registry_count']}, Browser: {features['browser_count']}")
    print(f"  NTFS metadata: {features['ntfs_metadata_count']}, Total files: {features['total_files']}")
    print(f"  Total size: {features['total_size_mb']} MB")


if __name__ == "__main__":
    main()