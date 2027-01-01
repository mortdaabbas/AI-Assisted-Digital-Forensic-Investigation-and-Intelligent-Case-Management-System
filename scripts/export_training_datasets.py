"""Export compressed training tables into ``data/results``.

Current real sources (read in place, never copied or extracted to disk):

* Memory: ``E:/AI-dataset/MalMem2022.csv`` plus real Volatility 3 feature rows
  derived from ``E:/AI-dataset/newmemorydataset`` raw dumps
  (``data/new_memory_dump_features.csv``) -> ``memory_training_data.csv.gz``
  55 source features + Class/Category/case_id/capture_id/file/filename/
  source_file/label identifiers.
* Command line: ``E:/AI-dataset/cerberus-trace-main.zip`` (NLME EVTX + CSV)
  -> ``cmdline_training_data.csv.gz``
  real Sysmon Event ID 1 command lines + original labels + host/case/source
  grouping columns. ``data_cmd`` PowerShell scripts are reduced separately by
  ``build_neweventdataset_sources.py`` to ``cmdline_data_cmd_features.csv.gz``
  (derived ten-feature rows only, grouped by content hash) and combined by
  ``train_cmdline_xgb.py``; this script preserves that manifest entry.

The Event Log export entry is produced by ``export_atomic_red_results.py`` and
is preserved untouched when this script updates ``manifest.json``.

Usage:
    python scripts\\export_training_datasets.py
    python scripts\\verify_exports.py
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from build_cerberus_cmdline_dataset import build_cmdline_dataset  # noqa: E402
from build_malmem_dataset import build_memory_dataset  # noqa: E402


def main() -> None:
    memory = build_memory_dataset(write_manifest=True)
    cmdline = build_cmdline_dataset(write_manifest=True)
    print("=" * 78)
    print("SUMMARY")
    for entry in (memory, cmdline):
        labels = ", ".join(f"{k}={v:,}" for k, v in entry["label_counts"].items())
        print(f"  {entry['filename']:<36} {entry['size_bytes']:>10,} bytes  "
              f"{entry['row_count']:>7,} rows  {labels}")
    print("\nNext:  python scripts\\verify_exports.py")


if __name__ == "__main__":
    main()
