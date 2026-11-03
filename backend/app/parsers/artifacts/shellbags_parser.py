"""Parse ShellBags from USRCLASS.DAT for folder and USB access evidence."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_registry_hive


def parse_shellbags(usrclass_path: Path | str) -> dict[str, Any]:
    """Extract ShellBag folder access entries from USRCLASS.DAT.

    Looks for the ShellBags key under Local Settings\\Software\\Microsoft\\Windows\\Shell.
    Returns counts of folders accessed and removable-media references.
    """
    path = Path(usrclass_path)
    if not path.exists():
        return {
            "activity.shellbags_count": 0,
            "activity.shellbags_usb": 0,
        }

    reg_key = (
        "Microsoft\\Windows\\Shell\\Bags"
    )
    count = 0
    usb_count = 0
    try:
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(str(path))
        key = reg.open(reg_key)
    except Exception:
        return {
            "activity.shellbags_count": 0,
            "activity.shellbags_usb": 0,
        }

    try:
        for subkey in key.recursive_subkeys():
            count += 1
            name = subkey.name().lower()
            if any(m in name for m in ("removable", "usb", "usbdevice", "volume")):
                usb_count += 1
    except Exception:
        pass

    return {
        "activity.shellbags_count": count,
        "activity.shellbags_usb": usb_count,
    }
