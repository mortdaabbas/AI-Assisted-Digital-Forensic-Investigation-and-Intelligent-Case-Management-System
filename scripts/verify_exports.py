"""Independent acceptance checks for data/results/.

Re-opens each exported gzip with pandas, compares it against manifest.json, and
prints a PASS/FAIL line per requirement. Run after
``python scripts\\export_training_datasets.py``.

Usage:
    python scripts\\verify_exports.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_ROOT / "data" / "results"
MANIFEST_PATH = OUT_DIR / "manifest.json"

EXPECTED_FILES = {
    "memory_training_data.csv.gz",
    "cmdline_training_data.csv.gz",
    "eventlog_training_data.csv.gz",
    "manifest.json",
    "atomic_red_audit.json",
    "atomic_red_scoring.json",
    "test_samples_results.json",
    "README.md",
    "neweventdataset_build_summary.json",
    "cmdline_neweventdataset_sources.csv.gz",
    "cmdline_data_cmd_features.csv.gz",
}
# Pre-existing local scratch captures in data/results (untracked, not exports).
SCRATCH_SUFFIX = "_engine_results.json"
EXPECTED_COLUMN_COUNTS = {
    "memory_training_data": 8 + 55,
    "cmdline_training_data": 10,
    "cmdline_data_cmd_features": 18,
    "eventlog_training_data": 40,
}
FORBIDDEN_SUFFIXES = {
    ".raw", ".e01", ".dd", ".vmdk", ".vhd", ".vhdx", ".aff", ".mem", ".sys",
    ".parquet", ".tar", ".gz", ".zip", ".7z", ".ps1", ".py", ".exe", ".dll",
    ".db", ".sqlite",
}

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f"\n        {detail}" if detail else ""))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if not MANIFEST_PATH.is_file():
        print(f"ERROR: {MANIFEST_PATH} not found. Run the exporter first.")
        return 2

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    entries = {entry["dataset"]: entry for entry in manifest["files"]}

    frames: dict[str, pd.DataFrame] = {}
    for dataset, entry in entries.items():
        path = OUT_DIR / entry["filename"]
        frames[dataset] = pd.read_csv(path, compression="gzip", low_memory=False)

    # 1 - columns -------------------------------------------------------------
    print("\n1) Compressed CSVs open with pandas and have the expected columns")
    for dataset, frame in frames.items():
        entry = entries[dataset]
        expected = EXPECTED_COLUMN_COUNTS[dataset]
        columns_match = list(frame.columns) == entry["columns"]
        check(
            f"1) {dataset}: {len(frame.columns)} columns (expected {expected}), "
            f"manifest order match={columns_match}",
            len(frame.columns) == expected and columns_match,
            "" if columns_match else f"file={list(frame.columns)[:5]}... "
                                     f"manifest={entry['columns'][:5]}...",
        )
        if dataset == "memory_training_data":
            check(
                "1) memory: required identifier columns present",
                all(c in frame.columns for c in
                    ("Class", "Category", "case_id", "capture_id", "file",
                     "filename", "source_file", "label")),
            )
            entry_ids = entry.get("identifier_columns", [])
            check(
                "1) memory: first 8 columns are the identifier columns",
                list(frame.columns[:8]) == entry_ids and len(entry_ids) == 8,
                f"first={list(frame.columns[:8])} manifest={entry_ids}",
            )
        if dataset == "cmdline_training_data":
            check(
                "1) cmdline: required grouping/source columns present",
                all(c in frame.columns for c in
                    ("command", "label", "host", "case_id", "capture_id",
                     "source", "source_file", "image", "process_guid",
                     "event_time_utc")),
            )
    # 2 - labels --------------------------------------------------------------
    print("\n2) label contains only 0 and 1")
    for dataset in (
        "memory_training_data", "cmdline_training_data",
        "cmdline_data_cmd_features",
    ):
        values = set(frames[dataset]["label"].dropna().unique().tolist())
        check(f"2) {dataset}: label values = {sorted(values)}",
              values <= {0, 1}, "" if values <= {0, 1} else f"unexpected {values}")

    # 3 - empty feature columns ----------------------------------------------
    print("\n3) No required feature column is entirely empty")
    feature_slices = {
        "memory_training_data": frames["memory_training_data"].columns[8:],
    }
    for dataset, feature_columns in feature_slices.items():
        blank_columns = []
        for column in feature_columns:
            series = frames[dataset][column]
            blank = series.isna() | (series.astype(str).str.strip() == "")
            if bool(blank.all()):
                blank_columns.append(column)
        if blank_columns:
            absent = entries[dataset].get("absent_required", [])
            documented = [c for c in blank_columns if c in absent]
            detail = (f"entirely empty: {', '.join(blank_columns)}")
            if documented:
                detail += (f"\n        cause: {len(documented)} of these columns do not "
                           f"exist in the source and were exported empty, not imputed "
                           f"(documented in the manifest).")
            check(f"3) {dataset}: no blank feature columns", not blank_columns, detail)
        else:
            check(f"3) {dataset}: no blank feature columns", True)
    cmd_frame = frames["cmdline_training_data"]
    check("3) cmdline: command/label/host/case_id/source populated",
          all(
              (cmd_frame[col].notna() & (cmd_frame[col].astype(str).str.strip() != "")).all()
              for col in ("command", "label", "host", "case_id", "capture_id",
                          "source", "source_file")
          ))
    if "cmdline_data_cmd_features" in frames:
        data_cmd_frame = frames["cmdline_data_cmd_features"]
        feature_columns = [
            column for column in data_cmd_frame.columns
            if column not in {
                "label", "host", "case_id", "capture_id", "source",
                "source_file", "content_sha256",
            }
        ]
        check("3) cmdline_data_cmd_features: metadata populated and no raw script column",
              all(
                  (data_cmd_frame[col].notna()
                   & (data_cmd_frame[col].astype(str).str.strip() != "")).all()
                  for col in ("label", "host", "case_id", "capture_id",
                              "source", "source_file", "content_sha256")
              ) and "content" not in data_cmd_frame.columns
              and not data_cmd_frame[feature_columns].isna().any().any())
        check("3) cmdline_data_cmd_features: content-hash groups match host",
              bool(
                  (data_cmd_frame["host"]
                   == "data_cmd/" + data_cmd_frame["content_sha256"]).all()
              ))

    # 4 - row counts ----------------------------------------------------------
    print("\n4) Manifest row counts match the files")
    for dataset, frame in frames.items():
        entry = entries[dataset]
        check(f"4) {dataset}: {len(frame):,} rows (manifest {entry['row_count']:,})",
              len(frame) == entry["row_count"])

    # 5 - hashes --------------------------------------------------------------
    print("\n5) Manifest SHA-256 values match freshly computed hashes")
    for dataset, entry in entries.items():
        path = OUT_DIR / entry["filename"]
        actual = sha256_file(path)
        check(f"5) {entry['filename']}", actual == entry["sha256"],
              "" if actual == entry["sha256"] else f"manifest={entry['sha256']} actual={actual}")
    check("5) manifest size_bytes match",
          all((OUT_DIR / e["filename"]).stat().st_size == e["size_bytes"]
              for e in entries.values()))

    # 6 - directory hygiene ---------------------------------------------------
    print("\n6) Export directory contains only the expected files")
    all_files = {p.name for p in OUT_DIR.iterdir() if p.is_file()}
    files = {name for name in all_files if not name.endswith(SCRATCH_SUFFIX)}
    dirs = [p.name for p in OUT_DIR.iterdir() if p.is_dir()]
    check("6) exact file set", files == EXPECTED_FILES,
          "" if files == EXPECTED_FILES else f"unexpected={files - EXPECTED_FILES} "
                                            f"missing={EXPECTED_FILES - files}")
    check("6) no subdirectories", not dirs, f"subdirs={dirs}" if dirs else "")

    forbidden = []
    for path in OUT_DIR.rglob("*"):
        if not path.is_file():
            continue
        lower = path.name.lower()
        # .csv.gz is the only allowed .gz; allow manifest.json
        if lower.endswith(".csv.gz") or lower == "manifest.json":
            continue
        if path.suffix.lower() in FORBIDDEN_SUFFIXES or lower.endswith(".tar.gz"):
            forbidden.append(path.name)
    check("6) no raw images, archives, parquet, or scripts", not forbidden,
          f"found={forbidden}" if forbidden else "")

    gzip_magic_ok = all(
        (OUT_DIR / entry["filename"]).read_bytes()[:2] == b"\x1f\x8b"
        for entry in entries.values()
    )
    check("6) all exported CSV files are real gzip streams", gzip_magic_ok)

    # summary ----------------------------------------------------------------
    failed = [name for name, ok, _ in results if not ok]
    print("\n" + "=" * 78)
    print(f"RESULT: {len(results) - len(failed)}/{len(results)} checks passed")
    if failed:
        print("Failed checks:")
        for name in failed:
            print(f"  - {name}")
    print("\nExport summary")
    print(f"  {'file':<36} {'size':>12} {'rows':>9}  labels")
    for entry in manifest["files"]:
        labels = ", ".join(f"{k}={v:,}" for k, v in entry["label_counts"].items())
        print(f"  {entry['filename']:<36} {entry['size_bytes']:>12,} "
              f"{entry['row_count']:>9,}  {labels}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
