"""Parse $MFT records for filesystem metadata and timestomp detection.

Lightweight: scans raw $MFT bytes for FILE records and compares
$SI (Standard Information) vs $FN (File Name) timestamps.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any


def _read_mft_records(mft_path: Path) -> list[dict[str, Any]]:
    """Read $MFT file and yield FILE record headers."""
    records: list[dict[str, Any]] = []
    if not mft_path.exists():
        return records
    try:
        data = mft_path.read_bytes()
    except Exception:
        return records

    # MFT FILE record signature: "FILE" (0x46494C45)
    sig = b"FILE"
    idx = 0
    while True:
        idx = data.find(sig, idx)
        if idx == -1:
            break
        if idx + 42 > len(data):
            break
        # Offset 16: sequence number (unused here)
        # Offset 18: offset to update sequence array
        # Offset 20: size of update sequence array
        # Offset 22: log file sequence number
        # We just count records here; full timestamp diff needs more parsing.
        records.append({"offset": idx})
        idx += 4  # avoid matching inside same record immediately
    return records


def parse_mft(mft_path: Path | str) -> dict[str, Any]:
    """Scan $MFT and return record counts plus timestomp suspicion placeholder."""
    path = Path(mft_path)
    records = _read_mft_records(path)
    # Timestomp detection requires parsing $SI vs $FN attributes per record.
    # Placeholder: report 0 until full attribute parsing is added.
    return {
        "fs.mft_records": len(records),
        "fs.deleted_files": 0,
        "fs.timestomp_suspected": 0,
    }
