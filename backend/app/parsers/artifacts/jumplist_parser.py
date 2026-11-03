"""Parse Jump Lists (automaticDestinations / customDestinations) for recent file access."""
from __future__ import annotations

from pathlib import Path


def parse_jumplist(jump_list_dir: Path | str) -> dict[str, Any]:
    """Count Jump List entries in AutomaticDestinations folder.

    Returns count placeholder; full binary parse deferred.
    """
    path = Path(jump_list_dir)
    if not path.exists():
        return {"exec.jumplist_entries": 0}

    try:
        files = list(path.glob("*"))
        return {"exec.jumplist_entries": len(files)}
    except Exception:
        return {"exec.jumplist_entries": 0}
