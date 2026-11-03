"""Read values from Windows registry hives (NTUSER.DAT, SYSTEM, SOFTWARE, USRCLASS.DAT)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_registry_hive(hive_path: Path | str, key_path: str) -> list[dict[str, Any]]:
    """Extract all values under a registry key path.

    Returns a list of dicts: {"name": ..., "value": ..., "type": ...}.
    Empty list if hive or key is missing.
    """
    reg = read_registry_hive(hive_path)
    if reg is None:
        return []
    try:
        key = reg.open(key_path)
    except Exception:
        return []
    results: list[dict[str, Any]] = []
    try:
        for value in key.values():
            results.append({
                "name": value.name(),
                "value": value.value(),
                "type": str(value.value_type()),
            })
    except Exception:
        pass
    return results
