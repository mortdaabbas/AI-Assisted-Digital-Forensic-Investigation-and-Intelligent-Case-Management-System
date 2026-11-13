"""Export compressed, training-ready feature tables from the raw dataset root.

Reads raw evidence from ``E:/AI-dataset`` (override with ``AI_DATASET_ROOT``) and
writes only small, compressed CSV files plus a manifest into ``data/results/``:

    memory_training_data.csv.gz
    cmdline_training_data.csv.gz
    host_web_training_data.csv.gz
    manifest.json

No raw images, archives, parquet files, or scripts are ever copied to the output
directory. Missing values stay empty; nothing is imputed or invented.

Usage:
    python scripts\\export_training_datasets.py
    python scripts\\verify_exports.py        # independent acceptance checks
"""
from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import json
import os
import random
import re
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

RAW_ROOT = Path(os.environ.get("AI_DATASET_ROOT", r"E:\AI-dataset"))
OUT_DIR = PROJECT_ROOT / "data" / "results"

MEMORY_SOURCE = RAW_ROOT / "archive" / "Obfuscated-MalMem2022.parquet"
CMDLINE_SOURCE = RAW_ROOT / "ast_ps1_by_label.tar.gz"
HOST_WEB_SOURCE = RAW_ROOT / "host_artifacts"

MEMORY_EXPECTED_ROWS_HINT = 57866  # stated expectation; the real file is authoritative

# --- Memory schema -----------------------------------------------------------
# The 57 features required by the export contract, in the requested order.
MEMORY_REQUIRED_FEATURES = [
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.nprocs64bit",
    "pslist.avg_handlers", "dlllist.ndlls", "dlllist.avg_dlls_per_proc",
    "handles.nhandles", "handles.avg_handles_per_proc", "handles.nport",
    "handles.nfile", "handles.nevent", "handles.ndesktop", "handles.nkey",
    "handles.nthread", "handles.ndirectory", "handles.nsemaphore", "handles.ntimer",
    "handles.nsection", "handles.nmutant",
    "ldrmodules.not_in_load", "ldrmodules.not_in_init", "ldrmodules.not_in_mem",
    "ldrmodules.not_in_load_avg", "ldrmodules.not_in_init_avg",
    "ldrmodules.not_in_mem_avg",
    "malfind.ninjections", "malfind.commitCharge", "malfind.protection",
    "malfind.uniqueInjections",
    "psxview.not_in_pslist", "psxview.not_in_eprocess_pool",
    "psxview.not_in_ethread_pool", "psxview.not_in_csrss_handles",
    "psxview.not_in_pslist_false_avg", "psxview.not_in_eprocess_pool_false_avg",
    "psxview.not_in_ethread_pool_false_avg",
    "psxview.not_in_csrss_handles_false_avg",
    "modules.nmodules",
    "svcscan.nservices", "svcscan.kernel_drivers", "svcscan.fs_drivers",
    "svcscan.process_services", "svcscan.shared_process_services",
    "svcscan.interactive_process_services", "svcscan.nactive",
    "callbacks.ncallbacks", "callbacks.nanonymous", "callbacks.ngeneric",
    "netscan.nconns", "netscan.nconns_tcp", "netscan.nconns_udp",
    "netscan.nconns_listening", "netscan.nconns_established",
    "netscan.unique_remote_ports", "netscan.suspicious_ports",
    "netscan.avg_conns_per_proc",
]
MEMORY_ID_COLUMNS = ["Category", "case_id", "file", "filename", "source_file", "label"]

MEMORY_LABEL_MAP = {"Benign": 0, "Malware": 1}
MEMORY_LABEL_RULE = (
    "parquet Class column: 'Benign' -> 0, 'Malware' -> 1. "
    "No other values are present; anything else raises instead of being guessed."
)

MEMORY_CASE_RE = re.compile(r"^(?P<dump>.+)-(?P<chunk>\d+)\.raw$", re.IGNORECASE)

# --- Command-line launcher contract (mirrors train_cmdline_xgb.archive_positives)
USER_DIRS = [
    r"C:\Users\analyst\Desktop", r"C:\Users\analyst\Downloads",
    r"C:\Users\analyst\AppData\Local\Temp", r"C:\Users\Public",
    r"C:\Users\analyst\AppData\Roaming",
]
CMD_MIN_BYTES = 20
CMD_READ_BYTES = 1200

# --- Host & Web --------------------------------------------------------------
HOST_WEB_FEATURE_NAMES = None  # imported lazily so --help works without backend deps

# Parent directory names that carry the label.
LABEL_DIRS = {
    "bngin": 0, "benign": 0, "clean": 0, "normal": 0, "benign_samples": 0,
    "malicious": 1, "malware": 1, "mal": 1, "infected": 1,
}

# Case folders outside the stated source root that were already part of host
# training. They are included explicitly and flagged in the manifest.
EXTRA_HOST_CASES = [RAW_ROOT / "malicious" / "I"]


# --------------------------------------------------------------------------- io
def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def open_gzip_text(path: Path, newline: str = ""):
    """Open a deterministic gzip text stream (mtime=0, no embedded filename)."""
    raw = open(path, "wb")
    gz = gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9)
    text = io.TextIOWrapper(gz, encoding="utf-8", newline=newline)
    return raw, gz, text


def close_gzip_text(raw, gz, text) -> None:
    try:
        text.flush()
    finally:
        text.close()  # flushes and closes the gzip layer
        if not raw.closed:
            raw.close()


def write_dataframe_gz(frame: pd.DataFrame, path: Path) -> None:
    raw, gz, text = open_gzip_text(path)
    try:
        frame.to_csv(text, index=False, na_rep="", lineterminator="\n")
    finally:
        close_gzip_text(raw, gz, text)


def count_empty(series: pd.Series) -> int:
    na = int(series.isna().sum())
    blank = int((series.fillna("__NA__").astype(str).str.strip() == "").sum())
    return na + blank


def empty_cells(frame: pd.DataFrame) -> dict:
    per_column = {str(col): count_empty(frame[col]) for col in frame.columns}
    return {"total": int(sum(per_column.values())), "per_column": per_column}


def label_counts(series: pd.Series) -> dict:
    counts = series.value_counts(dropna=False)
    result = {}
    for key, value in counts.items():
        result[str(key)] = int(value)
    return result


# ---------------------------------------------------------------------- memory
def memory_case_id(category: str, label: int) -> str:
    """Collapse per-chunk dump names so all chunks of one dump share a split."""
    if label == 0:
        return "Benign"
    match = MEMORY_CASE_RE.match(category)
    return match.group("dump") if match else category


def export_memory() -> dict:
    print("=" * 78)
    print("MEMORY")
    print(f"  source: {MEMORY_SOURCE}")
    if not MEMORY_SOURCE.exists():
        raise FileNotFoundError(MEMORY_SOURCE)

    started = time.time()
    table = pq.read_table(MEMORY_SOURCE)
    source = table.to_pandas()
    print(f"  parquet: {len(source):,} rows x {len(source.columns)} cols "
          f"({time.time() - started:.1f}s)")

    unexpected = sorted(set(source["Class"]) - set(MEMORY_LABEL_MAP))
    if unexpected:
        raise ValueError(f"Unmapped Class values: {unexpected!r}")

    labels = source["Class"].map(MEMORY_LABEL_MAP).astype("int8")
    categories = source["Category"].astype(str)

    out = pd.DataFrame(index=source.index)
    out["Category"] = categories
    out["case_id"] = [memory_case_id(c, int(l)) for c, l in zip(categories, labels)]
    out["file"] = categories
    out["filename"] = [Path(c).name for c in categories]
    out["source_file"] = source_file_label(MEMORY_SOURCE)
    out["label"] = labels

    present, absent = [], []
    for column in MEMORY_REQUIRED_FEATURES:
        if column in source.columns:
            out[column] = source[column]
            present.append(column)
        else:
            out[column] = pd.NA
            absent.append(column)

    # Real source columns that are not part of the 57-feature contract.
    extra_source = [
        c for c in source.columns
        if c not in MEMORY_REQUIRED_FEATURES and c not in ("Category", "Class")
    ]

    path = OUT_DIR / "memory_training_data.csv.gz"
    write_dataframe_gz(out, path)

    notes = [
        f"{len(absent)} required columns are absent from the parquet and are exported as "
        f"empty cells, not imputed: {', '.join(absent)}.",
        f"Source has {len(extra_source)} columns outside the required 57; they were not "
        f"exported: {', '.join(extra_source)}.",
        "Category is the raw dump file name as stored in the parquet ('Benign' for the "
        "benign group). file/filename mirror Category; case_id is derived.",
        "case_id derivation: benign rows -> 'Benign'; malware names "
        "'<family>-<sha256>-<chunk>.raw' collapse to '<family>-<sha256>' so chunks of the "
        "same dump stay in the same split.",
        f"Expected row count was ~{MEMORY_EXPECTED_ROWS_HINT:,}; the parquet actually "
        f"contains {len(out):,} rows and that real count was exported.",
    ]

    return {
        "dataset": "memory_training_data",
        "filename": path.name,
        "source_path": str(MEMORY_SOURCE),
        "frame": out,
        "rows": len(out),
        "label_counts": label_counts(out["label"]),
        "label_normalization": MEMORY_LABEL_RULE,
        "notes": notes,
        "present_required": present,
        "absent_required": absent,
        "extra_source_columns": extra_source,
    }


def source_file_label(path: Path) -> str:
    try:
        return path.relative_to(RAW_ROOT).as_posix()
    except ValueError:
        return path.name


# --------------------------------------------------------------------- cmdline
def export_cmdline() -> dict:
    print("=" * 78)
    print("CMDLINE")
    print(f"  source: {CMDLINE_SOURCE}")
    if not CMDLINE_SOURCE.exists():
        raise FileNotFoundError(CMDLINE_SOURCE)

    path = OUT_DIR / "cmdline_training_data.csv.gz"
    rng = random.Random(42)

    rows = 0
    label_tally = {0: 0, 1: 0}
    encoded_tally = {0: 0, 1: 0}
    seen_labels: dict[str, set[int]] = {}
    seen_counts: dict[str, int] = {}
    skipped_short = 0
    skipped_no_label = 0
    skipped_unreadable = 0
    skipped_non_ps1 = 0
    started = time.time()

    raw, gz, text = open_gzip_text(path)
    try:
        writer = csv.writer(text, lineterminator="\n")
        writer.writerow(["command", "label", "source"])
        with tarfile.open(CMDLINE_SOURCE, "r:gz") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                if not member.name.lower().endswith(".ps1"):
                    skipped_non_ps1 += 1
                    continue

                parts = Path(member.name).parts
                if "1" in parts:
                    label = 1
                elif "0" in parts:
                    label = 0
                else:
                    skipped_no_label += 1
                    continue

                handle = archive.extractfile(member)
                if handle is None:
                    skipped_unreadable += 1
                    continue
                script = handle.read(CMD_READ_BYTES).decode("utf-8", errors="ignore").strip()
                if len(script) < CMD_MIN_BYTES:
                    skipped_short += 1
                    continue

                # Same 50/50 launcher choice as archive_positives().
                if rng.random() < 0.5:
                    blob = base64.b64encode(script.encode("utf-8", "ignore")).decode()
                    command = f"powershell.exe -NoP -W Hidden -EncodedCommand {blob}"
                    encoded_tally[label] += 1
                else:
                    stem = Path(member.name).stem
                    command = (
                        "powershell.exe -ExecutionPolicy Bypass -File "
                        f'"{rng.choice(USER_DIRS)}\\{stem}.ps1"'
                    )

                writer.writerow([command, label, "archive"])
                rows += 1
                label_tally[label] += 1
                seen_labels.setdefault(command, set()).add(label)
                seen_counts[command] = seen_counts.get(command, 0) + 1
    finally:
        close_gzip_text(raw, gz, text)

    duplicate_commands = sum(1 for count in seen_counts.values() if count > 1)
    conflicting = [command for command, labels in seen_labels.items() if len(labels) > 1]
    conflicting_rows = sum(seen_counts[command] for command in conflicting)

    print(f"  wrote {rows:,} command rows in {time.time() - started:.1f}s")
    print(f"  labels: 0={label_tally[0]:,}  1={label_tally[1]:,}")
    print(f"  encoded launchers: 0={encoded_tally[0]:,}  1={encoded_tally[1]:,}")
    print(f"  duplicate commands: {duplicate_commands:,}; "
          f"conflicting-label commands: {len(conflicting):,} ({conflicting_rows:,} rows)")
    print(f"  skipped: short={skipped_short:,} no-label-dir={skipped_no_label:,} "
          f"unreadable={skipped_unreadable:,} non-ps1={skipped_non_ps1:,}")

    notes = [
        "One row per PowerShell script in the archive, rendered as the command line "
        "that would launch it. Script bodies are not exported.",
        "Each script gets the same 50/50 launcher choice with one random.Random(42) "
        "stream, exactly like archive_positives(): 50% "
        "'powershell.exe -NoP -W Hidden -EncodedCommand <base64 of first 1200 bytes>' "
        "and 50% 'powershell.exe -ExecutionPolicy Bypass -File ...'.",
        "The 50/50 split is applied to benign (0) and positive (1) scripts alike, so "
        "the launcher shape carries no label information and the model cannot learn "
        "'encoded means malicious' from this export alone.",
        f"Scripts shorter than {CMD_MIN_BYTES} bytes after stripping are skipped "
        f"({skipped_short:,} skipped), matching the training script.",
        "No synthetic negatives are included; those are regenerated inside "
        "train_cmdline_xgb.py and are intentionally absent here.",
        "source is always 'archive'.",
        f"{duplicate_commands:,} command lines occur more than once because identical "
        f"script bodies appear in several shards. {len(conflicting):,} of those "
        f"({conflicting_rows:,} rows) appear under both a 0 and a 1 directory and "
        "therefore carry conflicting labels; rows were kept as-is (not deduplicated) "
        "and are counted here so the consumer can drop or reweight them.",
    ]

    columns = ["command", "label", "source"]
    empty = {column: 0 for column in columns}
    return {
        "dataset": "cmdline_training_data",
        "filename": path.name,
        "source_path": str(CMDLINE_SOURCE),
        "rows": rows,
        "label_counts": {str(k): v for k, v in label_tally.items()},
        "columns": columns,
        "empty_cells": {"total": 0, "per_column": empty},
        "sha256": sha256_file(path),
        "size_bytes": path.stat().st_size,
        "export_timestamp_utc": utc_now(),
        "label_normalization": (
            "label = 1 when the archive member path contains a '1' directory, "
            "0 when it contains a '0' directory. Members under neither are skipped."
        ),
        "notes": notes,
        "skipped": {
            "shorter_than_min_bytes": skipped_short,
            "no_label_directory": skipped_no_label,
            "unreadable_member": skipped_unreadable,
            "non_ps1_members": skipped_non_ps1,
        },
        "duplicate_commands": duplicate_commands,
        "conflicting_label_commands": {
            "commands": len(conflicting),
            "rows": conflicting_rows,
        },
    }


# -------------------------------------------------------------------- host_web
def looks_like_case(entries: dict[str, Path]) -> bool:
    """A case root directly holds $MFT (all three images do).

    Fallback for triage folders without $MFT: both Prefetch/ and Users/ at the
    top level. Nested folders such as ProgramData/Microsoft/Windows cannot match
    either rule.
    """
    mft = entries.get("$mft")
    if mft is not None and mft.is_file():
        return True
    return "prefetch" in entries and "users" in entries


def discover_host_cases(root: Path) -> tuple[list[Path], list[str]]:
    """Find case roots: directories that directly hold the evidence markers."""
    cases: list[Path] = []
    skipped: list[str] = []
    if not root.exists():
        return cases, [f"{root} does not exist"]

    for path in sorted(root.rglob("*")):
        if not path.is_dir():
            continue
        name = path.name.lower()
        if name in ("$extend", "$recycle.bin", "system volume information"):
            continue
        try:
            entries = {entry.name.lower(): entry for entry in path.iterdir()}
        except OSError as exc:
            skipped.append(f"{path}: unreadable ({exc})")
            continue
        if looks_like_case(entries):
            cases.append(path)

    # Keep the topmost case root when one case is nested inside another (e.g. a
    # mounted image inside an extracted folder), so evidence is not double-counted.
    case_set = set(cases)
    deduped = [c for c in cases if not any(parent in case_set for parent in c.parents)]
    return deduped, skipped


def infer_label(case_dir: Path, root: Path) -> tuple[int | None, str]:
    """Infer a 0/1 label from labels.csv / label.txt / parent directory names."""
    for base in (case_dir, root):
        csv_path = base / "labels.csv"
        if csv_path.is_file():
            try:
                with open(csv_path, newline="", encoding="utf-8-sig") as handle:
                    for record in csv.DictReader(handle):
                        key = (record.get("case_id") or record.get("case")
                               or record.get("name") or record.get("folder") or "")
                        if Path(str(key)).name == case_dir.name:
                            raw = (record.get("label") or "").strip()
                            if raw in ("0", "1"):
                                return int(raw), f"labels.csv ({csv_path})"
            except OSError:
                pass
        for filename in ("label.txt", "label"):
            label_path = base / filename
            if label_path.is_file():
                raw = label_path.read_text(encoding="utf-8", errors="ignore").strip()
                if raw in ("0", "1"):
                    return int(raw), f"{filename} ({label_path})"

    for parent in case_dir.parents:
        mapped = LABEL_DIRS.get(parent.name.lower())
        if mapped is not None:
            return mapped, f"parent directory '{parent.name}'"
        if parent == root.parent:
            break
    return None, "unknown"


def export_host_web() -> dict:
    global HOST_WEB_FEATURE_NAMES
    print("=" * 78)
    print("HOST & WEB")
    print(f"  source: {HOST_WEB_SOURCE}")

    from app.parsers.host_web_parser import (  # noqa: E402
        HOST_WEB_FULL_FEATURE_NAMES,
        HostWebParser,
    )

    HOST_WEB_FEATURE_NAMES = list(HOST_WEB_FULL_FEATURE_NAMES)

    case_dirs, discovery_skips = discover_host_cases(HOST_WEB_SOURCE)
    for extra in EXTRA_HOST_CASES:
        if extra.is_dir() and extra not in case_dirs:
            case_dirs.append(extra)

    if not case_dirs:
        raise RuntimeError(f"No case folders found under {HOST_WEB_SOURCE}")

    print("  discovered case folders:")
    for case_dir in case_dirs:
        print(f"    - {case_dir}")

    records: list[dict] = []
    case_notes: list[dict] = []
    unknown_cases: list[str] = []

    for case_dir in case_dirs:
        label, label_source = infer_label(case_dir, HOST_WEB_SOURCE)
        if label is None:
            unknown_cases.append(str(case_dir))

        started = time.time()
        parser = HostWebParser(case_dir)
        frame = parser.parse()
        elapsed = time.time() - started

        row = {"case_id": case_dir.name, "label": label}
        for column in HOST_WEB_FEATURE_NAMES:
            row[column] = frame.iloc[0][column]
        records.append(row)

        inside_root = HOST_WEB_SOURCE in case_dir.parents or case_dir == HOST_WEB_SOURCE
        case_notes.append({
            "case_id": case_dir.name,
            "source_path": str(case_dir),
            "inside_stated_source_root": inside_root,
            "label": label,
            "label_source": label_source,
            "families_present": int(frame.iloc[0]["meta.families_present"]),
            "missing_families": str(frame.iloc[0]["meta.missing_families"]),
            "feature_coverage": float(frame.iloc[0]["meta.feature_coverage"]),
            "parse_seconds": round(elapsed, 2),
        })
        print(f"    parsed {case_dir.name}: label={label} ({label_source}), "
              f"{elapsed:.1f}s, coverage={float(frame.iloc[0]['meta.feature_coverage']):.2%}")

    columns = ["case_id", "label", *HOST_WEB_FEATURE_NAMES]
    out = pd.DataFrame(records, columns=columns)
    out["label"] = out["label"].astype("Int64")

    path = OUT_DIR / "host_web_training_data.csv.gz"
    write_dataframe_gz(out, path)

    notes = [
        f"Stated source root {HOST_WEB_SOURCE} is not a flat one-folder-per-case "
        "layout. Actual layout: iamges/<label>/<case>, where Bngin and malicious are "
        "label holding directories and C and F are the case folders. Each case folder "
        "is a leaf directory directly containing evidence markers ($MFT, Users, "
        "Windows, ProgramData, Prefetch), so it can be parsed without guessing.",
        "Case I lives outside the stated root at E:/AI-dataset/malicious/I; it was "
        "already part of host training and is included explicitly, flagged as "
        "inside_stated_source_root=false.",
        "Labels: inferred from the parent directory name (bngin/benign -> 0, "
        "malicious/malware -> 1). labels.csv and label.txt are consulted first if "
        "present. No case here required a guess.",
        "meta.missing_families is a text column (comma-joined family names), not a "
        "number; it matches host_web_parser.py. Coerce or drop it before fitting a "
        "model that only accepts numeric features.",
        "Several exec/activity/fs features are hard-coded placeholder zeroes in "
        "host_web_parser.py (suspicious paths, lolbins, unsigned binaries, ADS, "
        "hidden files, VSS, entropy/size/path outliers, MRU, activities cache). They "
        "are reproduced exactly as the parser returns them.",
        "Skipped: host_dataset/ (byte-identical duplicate of host_artifacts), "
        "iamges/Bngin and iamges/malicious (label holding directories), raw images "
        "(memdump.mem, pagefile.sys, LoneWolf.e01), the artefacts ZIP and m-url.zip "
        "(archives), and m-url's malicious_phish.csv (URL reputation data, not host "
        "artifacts).",
        "The five Magnet/NIST/Stolen_Szechuan cases exist only as CSV inventories "
        "inside the artefacts ZIP, not as extracted artifacts, so HostWebParser "
        "cannot run on them. They belong to host_training_data, not host_web.",
    ]

    return {
        "dataset": "host_web_training_data",
        "filename": path.name,
        "source_path": str(HOST_WEB_SOURCE),
        "frame": out,
        "rows": len(out),
        "label_counts": label_counts(out["label"]),
        "label_normalization": (
            "label = 0 for cases under a benign folder (bngin/benign), 1 for cases "
            "under a malicious folder (malicious/malware), or an explicit value from "
            "labels.csv/label.txt. Unresolved cases are left empty and listed."
        ),
        "notes": notes,
        "cases": case_notes,
        "unknown_cases": unknown_cases,
        "discovery_skips": discovery_skips,
        "layout": "iamges/<label-holder>/<case> (one folder per case at the leaf)",
        "non_numeric_columns": ["meta.missing_families"],
    }


# ---------------------------------------------------------------------- manifest
def finalize(entry: dict, frame: pd.DataFrame | None = None) -> dict:
    path = OUT_DIR / entry["filename"]
    size = path.stat().st_size
    result = {
        "dataset": entry["dataset"],
        "filename": entry["filename"],
        "size_bytes": size,
        "source_path": entry["source_path"],
        "export_timestamp_utc": entry.get("export_timestamp_utc") or utc_now(),
        "row_count": entry["rows"],
        "label_counts": entry["label_counts"],
        "columns": entry.get("columns") or list(frame.columns),
        "empty_cells": entry.get("empty_cells") or empty_cells(frame),
        "sha256": entry.get("sha256") or sha256_file(path),
        "label_normalization": entry["label_normalization"],
        "notes": entry["notes"],
    }
    for key in ("present_required", "absent_required", "extra_source_columns",
                "skipped", "cases", "unknown_cases", "discovery_skips", "layout",
                "non_numeric_columns", "duplicate_commands",
                "conflicting_label_commands"):
        if key in entry:
            result[key] = entry[key]
    return result


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    memory = export_memory()
    cmdline = export_cmdline()
    host_web = export_host_web()

    manifest = {
        "schema_version": 1,
        "generated_at_utc": utc_now(),
        "generator": "scripts/export_training_datasets.py",
        "raw_source_root": str(RAW_ROOT),
        "output_directory": str(OUT_DIR),
        "python_version": sys.version.split()[0],
        "pandas_version": pd.__version__,
        "files": [
            finalize(memory, memory["frame"]),
            finalize(cmdline),
            finalize(host_web, host_web["frame"]),
        ],
    }

    manifest_path = OUT_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print("=" * 78)
    print("SUMMARY")
    for entry in manifest["files"]:
        labels = ", ".join(f"{k}={v:,}" for k, v in entry["label_counts"].items())
        print(f"  {entry['filename']:<36} {entry['size_bytes']:>10,} bytes  "
              f"{entry['row_count']:>7,} rows  {labels}")
    print(f"  {'manifest.json':<36} {manifest_path.stat().st_size:>10,} bytes")
    print(f"\nOutput: {OUT_DIR}")
    print("Next:  python scripts\\verify_exports.py")


if __name__ == "__main__":
    main()
