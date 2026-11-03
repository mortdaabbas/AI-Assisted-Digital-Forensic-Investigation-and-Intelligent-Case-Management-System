"""Parse .lnk shortcut files for execution and file-opening evidence."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def parse_lnk_dir(lnk_dir: Path | str) -> dict[str, Any]:
    """Scan a folder for .lnk files and count remote / USB targets.

    Lightweight: does not fully parse binary LNK structure. Counts files
    and checks path strings for remote/USB markers.
    """
    path = Path(lnk_dir)
    if not path.exists():
        return {
            "activity.lnk_count": 0,
            "activity.lnk_remote_targets": 0,
            "activity.lnk_usb_targets": 0,
        }

    lnk_files = sorted(path.glob("*.lnk"))
    remote = 0
    usb = 0
    for lnk in lnk_files:
        name = lnk.name.lower()
        if any(m in name for m in ("\\\\", "server", "network")):
            remote += 1
        if any(m in name for m in ("removable", "usb", "ef:", "f:", "g:", "h:")):
            usb += 1

    return {
        "activity.lnk_count": len(lnk_files),
        "activity.lnk_remote_targets": remote,
        "activity.lnk_usb_targets": usb,
    }
