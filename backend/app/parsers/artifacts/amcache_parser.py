"""Parse Amcache.hve for installed/uninstalled program execution evidence."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_amcache(amcache_path: Path | str) -> dict[str, Any]:
    """Extract AmCache entries from Amcache.hve.

    Looks for Programs\\Amcache and Programs\\Uninstall keys.
    Returns entry count and unbacked-file placeholder.
    """
    path = Path(amcache_path)
    if not path.exists():
        return {
            "exec.amcache_entries": 0,
            "exec.amcache_unbacked": 0,
        }

    count = 0
    unbacked = 0
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
    except Exception:
        return {
            "exec.amcache_entries": 0,
            "exec.amcache_unbacked": 0,
        }

    for reg_key in (
        "Root\\Programs\\Amcache",
        "Root\\Programs\\Uninstall",
    ):
        try:
            key = reg.open(reg_key)
            for _ in key.subkeys():
                count += 1
        except Exception:
            continue

    return {
        "exec.amcache_entries": count,
        "exec.amcache_unbacked": unbacked,
    }
