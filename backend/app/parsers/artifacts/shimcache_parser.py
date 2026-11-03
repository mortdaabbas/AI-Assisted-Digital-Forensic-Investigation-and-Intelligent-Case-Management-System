"""Parse ShimCache (AppCompatCache) from SYSTEM hive for execution evidence."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_shimcache(system_hive_path: Path | str) -> dict[str, Any]:
    """Extract AppCompatCache entries from SYSTEM hive.

    Reads ControlSet001\\Control\\Session Manager\\AppCompatCache.
    Returns entry count and executed flag count placeholder.
    """
    path = Path(system_hive_path)
    if not path.exists():
        return {
            "exec.shimcache_entries": 0,
            "exec.shimcache_executed": 0,
        }

    reg_key = (
        "ControlSet001\\Control\\Session Manager\\AppCompatCache"
    )
    count = 0
    executed = 0
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
        key = reg.open(reg_key)
    except Exception:
        return {
            "exec.shimcache_entries": 0,
            "exec.shimcache_executed": 0,
        }

    try:
        for value in key.values():
            count += 1
            # AppCompatCache binary data contains a flag; we skip deep parse.
            if value.value():
                executed += 1
    except Exception:
        pass

    return {
        "exec.shimcache_entries": count,
        "exec.shimcache_executed": executed,
    }
