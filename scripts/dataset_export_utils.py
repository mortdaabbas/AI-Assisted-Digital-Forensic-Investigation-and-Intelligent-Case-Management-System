"""Shared helpers for deterministic dataset exports into ``data/results``."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_ROOT / "data" / "results"
MANIFEST_PATH = OUT_DIR / "manifest.json"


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
        text.close()
        if not raw.closed:
            raw.close()


def write_dataframe_gz(frame: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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


def label_counts(series: pd.Series) -> dict[str, int]:
    counts = series.value_counts(dropna=False)
    return {str(key): int(value) for key, value in counts.items()}


def update_manifest_entry(entry: dict) -> None:
    """Update one dataset entry in manifest.json, preserving the others."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if MANIFEST_PATH.is_file():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    else:
        manifest = {"schema_version": 1, "files": []}
    entries = {item["dataset"]: item for item in manifest.get("files", [])}
    entries[entry["dataset"]] = entry
    manifest["schema_version"] = 1
    manifest["generated_at_utc"] = utc_now()
    manifest["generator"] = "scripts/export_training_datasets.py"
    manifest["raw_source_root"] = str(entry.get("source_root", ""))
    manifest["output_directory"] = str(OUT_DIR)
    manifest["python_version"] = __import__("sys").version.split()[0]
    manifest["pandas_version"] = pd.__version__
    manifest["files"] = list(entries.values())
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
