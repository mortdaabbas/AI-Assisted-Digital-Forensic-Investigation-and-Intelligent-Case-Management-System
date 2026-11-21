r"""Build host forensics features from disk image artifacts.

Scans a host image directory (malicious or benign) and extracts per-host
features suitable for XGBoost training. The first seven are the original
contract; the last eight are the upgrade recommended in
``mitre_att_ck_host_event_log_reference.txt`` Section 3 Part B.

 1. evtx_count                - Number of EVTX event log files
 2. prefetch_count            - Number of prefetch files
 3. registry_count            - Number of registry hive/transaction files
 4. browser_count             - Number of browser artifacts
 5. ntfs_metadata_count       - Number of NTFS metadata files
 6. total_files               - Total file count
 7. total_size_mb             - Total data size (MB)
 8. lolbin_prefetch_count     - Prefetch files for known LOLBins
 9. evtx_total_size_mb        - Total size of *.evtx files
10. security_evtx_size_mb     - Size of Security.evtx
11. powershell_evtx_size_mb   - Size of PowerShell Operational.evtx
12. scheduled_tasks_count     - Files under Windows\System32\Tasks
13. lnk_jumplist_count        - .lnk files plus Recent JumpList files
14. srum_size_mb              - Size of Windows\System32\sru\SRUDB.dat
15. amcache_size_mb           - Size of Windows\AppCompat\Programs\Amcache.hve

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

# Section 3 Part B feature 8: the LOLBins named in the reference.
LOLBIN_NAMES = (
    "rundll32", "regsvr32", "mshta", "certutil", "fodhelper",
    "vssadmin", "bcdedit", "mavinject", "bitsadmin", "wmic",
)

FEATURE_FIELDS = [
    "host", "label", "evtx_count", "prefetch_count", "registry_count",
    "browser_count", "ntfs_metadata_count", "total_files", "total_size_mb",
    "lolbin_prefetch_count", "evtx_total_size_mb", "security_evtx_size_mb",
    "powershell_evtx_size_mb", "scheduled_tasks_count", "lnk_jumplist_count",
    "srum_size_mb", "amcache_size_mb",
]

MB = 1024 * 1024


def extract_features(image_dir: Path, label: int, host_name: str) -> dict:
    """Extract the 15 host features from a host image/triage directory."""
    evtx_count = 0
    prefetch_count = 0
    registry_count = 0
    browser_count = 0
    ntfs_metadata_count = 0
    total_files = 0
    total_size_bytes = 0
    lolbin_prefetch_count = 0
    evtx_total_bytes = 0
    security_evtx_bytes = 0
    powershell_evtx_bytes = 0
    scheduled_tasks_count = 0
    lnk_jumplist_count = 0
    srum_bytes = 0
    amcache_bytes = 0

    for f in image_dir.rglob("*"):
        if not f.is_file():
            continue
        size = f.stat().st_size
        total_files += 1
        total_size_bytes += size

        name_lower = f.name.lower()
        path_lower = str(f).lower().replace("/", "\\")

        if name_lower.endswith(EVTX_EXT):
            evtx_count += 1
            evtx_total_bytes += size
            if name_lower == "security.evtx":
                security_evtx_bytes += size
            elif "powershell" in name_lower and "operational" in name_lower:
                powershell_evtx_bytes += size
        elif name_lower.endswith(PREFETCH_EXT):
            prefetch_count += 1
            stem = name_lower[: -len(PREFETCH_EXT)]
            if any(lolbin in stem for lolbin in LOLBIN_NAMES):
                lolbin_prefetch_count += 1
        elif any(name_lower.endswith(ext.lower()) for ext in REGISTRY_EXT):
            registry_count += 1
        elif any(browser in name_lower for browser in BROWSER_NAMES):
            browser_count += 1
        elif any(ntfs in name_lower for ntfs in NTFS_METADATA_NAMES):
            ntfs_metadata_count += 1

        if "\\windows\\system32\\tasks\\" in path_lower:
            scheduled_tasks_count += 1
        if name_lower.endswith(".lnk") or "\\recent\\automaticdestinations\\" in path_lower \
                or "\\recent\\customdestinations\\" in path_lower:
            lnk_jumplist_count += 1
        if name_lower == "srudb.dat":
            srum_bytes += size
        elif name_lower == "amcache.hve":
            amcache_bytes += size

    return {
        "host": host_name,
        "label": label,
        "evtx_count": evtx_count,
        "prefetch_count": prefetch_count,
        "registry_count": registry_count,
        "browser_count": browser_count,
        "ntfs_metadata_count": ntfs_metadata_count,
        "total_files": total_files,
        "total_size_mb": round(total_size_bytes / MB, 2),
        "lolbin_prefetch_count": lolbin_prefetch_count,
        "evtx_total_size_mb": round(evtx_total_bytes / MB, 2),
        "security_evtx_size_mb": round(security_evtx_bytes / MB, 2),
        "powershell_evtx_size_mb": round(powershell_evtx_bytes / MB, 2),
        "scheduled_tasks_count": scheduled_tasks_count,
        "lnk_jumplist_count": lnk_jumplist_count,
        "srum_size_mb": round(srum_bytes / MB, 2),
        "amcache_size_mb": round(amcache_bytes / MB, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build host forensics features from disk images.")
    parser.add_argument("--image-dir", required=True, help="Path to the host image directory")
    parser.add_argument("--label", type=int, required=True, choices=(0, 1), help="1=malicious, 0=benign")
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

    mode = "a" if args.append and output_path.exists() else "w"
    with open(output_path, mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FEATURE_FIELDS)
        if mode == "w":
            writer.writeheader()
        writer.writerow(features)

    print(f"Wrote features for {host_name} (label={args.label}) to {output_path}")
    for key in FEATURE_FIELDS[2:]:
        print(f"  {key}: {features[key]}")


if __name__ == "__main__":
    main()
