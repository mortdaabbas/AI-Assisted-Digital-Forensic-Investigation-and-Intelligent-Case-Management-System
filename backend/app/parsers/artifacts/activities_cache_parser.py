"""Parse Windows Timeline ActivitiesCache.db (SQLite) for user activity."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_sqlite_readonly


def parse_activities_cache(db_path: Path | str) -> dict[str, Any]:
    """Count ActivitiesCache records from ActivitiesCache.db.

    Queries the Activity table if present.
    Returns count placeholder.
    """
    path = Path(db_path)
    if not path.exists():
        return {"activity.activitiescache_entries": 0}

    rows = read_sqlite_readonly(path, "SELECT count(*) FROM Activity;")
    count = rows[0][0] if rows else 0
    return {"activity.activitiescache_entries": count}
