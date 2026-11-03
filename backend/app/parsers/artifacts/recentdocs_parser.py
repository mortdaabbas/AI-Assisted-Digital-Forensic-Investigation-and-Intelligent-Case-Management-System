"""Parse RecentDocs registry values from NTUSER.DAT for recently opened documents."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_recentdocs(ntuser_path: Path | str) -> dict[str, Any]:
    """Extract RecentDocs entries from NTUSER.DAT.

    Path: Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs
    Returns count placeholder.
    """
    path = Path(ntuser_path)
    if not path.exists():
        return {"activity.recentdocs_count": 0}

    reg_key = (
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"
    )
    count = 0
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
        key = reg.open(reg_key)
    except Exception:
        return {"activity.recentdocs_count": 0}

    try:
        for value in key.values():
            count += 1
        for subkey in key.subkeys():
            count += 1
    except Exception:
        pass

    return {"activity.recentdocs_count": count}
