"""Parse BAM/DAM (Background/Desktop Activity Moderator) from SYSTEM hive."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_bam_dam(system_hive_path: Path | str) -> dict[str, Any]:
    """Extract BAM/DAM per-user execution timestamps from SYSTEM hive.

    Path: ControlSet001\\Services\\bam\\State\\UserSettings
    Returns entry count placeholder.
    """
    path = Path(system_hive_path)
    if not path.exists():
        return {"exec.bam_dam_entries": 0}

    reg_key = "ControlSet001\\Services\\bam\\State\\UserSettings"
    count = 0
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
        key = reg.open(reg_key)
    except Exception:
        return {"exec.bam_dam_entries": 0}

    try:
        for subkey in key.subkeys():
            count += 1
            for _ in subkey.values():
                count += 1
    except Exception:
        pass

    return {"exec.bam_dam_entries": count}
