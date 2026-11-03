"""Parse $UsnJrnl:$J for recent filesystem change volume."""
from __future__ import annotations

from pathlib import Path


def parse_usn_journal(usn_path: Path | str) -> dict[str, Any]:
    """Return USN journal record count placeholder."""
    path = Path(usn_path)
    if not path.exists():
        return {"fs.usn_journal_records": 0}
    try:
        size = path.stat().st_size
        # Rough estimate: each USN record is at least ~48 bytes
        est_records = max(0, size // 48)
    except Exception:
        est_records = 0
    return {"fs.usn_journal_records": est_records}
