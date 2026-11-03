"""Parse UserAssist registry values from NTUSER.DAT.

UserAssist lives at:
    Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count
Values are ROT13-encoded GUID names with binary data containing run count
and last execution time.
"""
from __future__ import annotations

import codecs
from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def _rot13_decode(text: str) -> str:
    return codecs.decode(text, "rot_13")


def parse_userassist(ntuser_path: Path | str) -> dict[str, Any]:
    """Extract UserAssist execution entries from NTUSER.DAT.

    Returns summary counts and a list of decoded executable entries.
    """
    path = Path(ntuser_path)
    if not path.exists():
        return {
            "userassist_entries": 0,
            "userassist_suspicious": 0,
            "entries": [],
        }

    reg_key = (
        "Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
    )
    rows = []
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
        key = reg.open(reg_key)
    except Exception:
        return {
            "userassist_entries": 0,
            "userassist_suspicious": 0,
            "entries": [],
        }

    suspicious_guids = {
        "{75048700-EF1F-11D0-9888-006097DEACF9}",  # Explorer
        "{5E6AB780-D779-11D0-9341-00A02488A0D0}",  # Start menu
    }

    entries: list[dict[str, Any]] = []
    suspicious_count = 0

    try:
        for subkey in key.subkeys():
            guid_name = subkey.name()
            decoded = _rot13_decode(guid_name)
            try:
                count_key = subkey.open("Count")
            except Exception:
                continue
            for value in count_key.values():
                raw = value.value()
                run_count = 0
                if isinstance(raw, bytes) and len(raw) >= 8:
                    # DWORD run count at offset 4 (little-endian) in Win10+
                    try:
                        run_count = int.from_bytes(raw[4:8], "little")
                    except Exception:
                        run_count = 0
                entries.append({
                    "guid": guid_name,
                    "decoded_executable": decoded,
                    "run_count": run_count,
                    "value_name": value.name(),
                })
                if run_count > 0 and decoded.lower().endswith((".exe", ".dll", ".ps1", ".bat", ".cmd")):
                    suspicious_count += 1
    except Exception:
        pass

    return {
        "userassist_entries": len(entries),
        "userassist_suspicious": suspicious_count,
        "entries": entries,
    }
