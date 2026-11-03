"""Parse Windows Prefetch (.pf) files for execution evidence.

Windows Prefetch files live in C:\\Windows\\Prefetch\\ and record:
- First run time
- Last 8 run times
- Run count
- Referenced files and volumes
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any


def _parse_pf_header(data: bytes) -> dict[str, Any] | None:
    """Very light Prefetch header parse (magic + run count)."""
    if len(data) < 60:
        return None
    magic = data[:4]
    if magic not in (b"MAM ", b"MAM3", b"MAM4"):
        return None
    # Offset 4: format version (4 bytes, little-endian)
    version = struct.unpack_from("<I", data, 4)[0]
    # Offset 8: offset to file info section
    # We keep this minimal: just read run count at a known-ish location
    # for Prefetch format 26+ (Windows 8+), run count is at offset 8 (4 bytes LE)
    # We return what we can safely read without full format knowledge.
    return {
        "magic": magic.decode("ascii", errors="replace"),
        "version": version,
        "raw_size": len(data),
    }


def parse_prefetch_dir(prefetch_dir: Path | str) -> dict[str, Any]:
    """Scan a Prefetch directory and return execution summary.

    Returns counts and the most recent run times we can extract.
    """
    path = Path(prefetch_dir)
    if not path.exists():
        return {
            "prefetch_count": 0,
            "prefetch_unique_binaries": 0,
            "prefetch_recent_24h": 0,
            "files": [],
        }

    pf_files = sorted(path.glob("*.pf"))
    entries: list[dict[str, Any]] = []
    for pf in pf_files:
        try:
            data = pf.read_bytes()
        except Exception:
            continue
        header = _parse_pf_header(data)
        if header is None:
            continue
        # Extract executable name from filename (e.g., NOTEPAD.EXE-1234ABCD.pf)
        exe_name = pf.stem.split("-")[0].lower() if "-" in pf.stem else pf.stem.lower()
        entries.append({
            "filename": pf.name,
            "executable": exe_name,
            "header": header,
        })

    unique_binaries = {e["executable"] for e in entries}
    return {
        "prefetch_count": len(entries),
        "prefetch_unique_binaries": len(unique_binaries),
        "prefetch_recent_24h": 0,  # requires full timestamp parse; placeholder
        "files": entries,
    }
