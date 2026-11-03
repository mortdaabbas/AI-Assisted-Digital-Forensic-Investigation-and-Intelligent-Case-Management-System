"""Parse browser artifacts from Chromium (Chrome/Edge), Firefox SQLite databases.

Reads History, Downloads, Cookies tables from places.sqlite / History / Cookies.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from app.parsers.artifacts.base import read_sqlite_readonly


def _query_history(db_path: Path) -> dict[str, int]:
    stats = {"history_entries": 0, "unique_domains": 0, "file_scheme_visits": 0, "data_uri_visits": 0}
    # Chromium: urls table
    rows = read_sqlite_readonly(db_path, "SELECT count(*) FROM urls;")
    if rows:
        stats["history_entries"] = rows[0][0]
    rows = read_sqlite_readonly(db_path, "SELECT count(DISTINCT host) FROM urls;")
    if rows:
        stats["unique_domains"] = rows[0][0]
    rows = read_sqlite_readonly(db_path, "SELECT count(*) FROM urls WHERE url LIKE 'file://%';")
    if rows:
        stats["file_scheme_visits"] = rows[0][0]
    rows = read_sqlite_readonly(db_path, "SELECT count(*) FROM urls WHERE url LIKE 'data:%';")
    if rows:
        stats["data_uri_visits"] = rows[0][0]
    return stats


def _query_downloads(db_path: Path) -> dict[str, int]:
    stats = {"downloads": 0, "downloads_executables": 0}
    # Chromium: downloads table
    rows = read_sqlite_readonly(db_path, "SELECT count(*) FROM downloads;")
    if rows:
        stats["downloads"] = rows[0][0]
    rows = read_sqlite_readonly(
        db_path,
        "SELECT count(*) FROM downloads WHERE target_path LIKE '%.exe' "
        "OR target_path LIKE '%.dll' OR target_path LIKE '%.bat' "
        "OR target_path LIKE '%.ps1' OR target_path LIKE '%.cmd';",
    )
    if rows:
        stats["downloads_executables"] = rows[0][0]
    return stats


def parse_browser_profile(profile_dir: Path | str) -> dict[str, Any]:
    """Parse a single browser profile directory (Chrome/Default or Firefox profile).

    Looks for History, Cookies, Downloads, places.sqlite.
    Returns aggregated stats for the browser family.
    """
    path = Path(profile_dir)
    if not path.exists():
        return {
            "web.history_entries": 0,
            "web.unique_domains": 0,
            "web.downloads": 0,
            "web.downloads_executables": 0,
            "web.cookies": 0,
            "web.sessions": 0,
            "web.saved_logins": 0,
            "web.autofill_entries": 0,
            "web.extensions": 0,
            "web.suspicious_domains": 0,
            "web.typosquat_domains": 0,
            "web.file_scheme_visits": 0,
            "web.data_uri_visits": 0,
            "web.night_activity_ratio": 0.0,
        }

    stats: dict[str, Any] = {
        "web.history_entries": 0,
        "web.unique_domains": 0,
        "web.downloads": 0,
        "web.downloads_executables": 0,
        "web.cookies": 0,
        "web.sessions": 0,
        "web.saved_logins": 0,
        "web.autofill_entries": 0,
        "web.extensions": 0,
        "web.suspicious_domains": 0,
        "web.typosquat_domains": 0,
        "web.file_scheme_visits": 0,
        "web.data_uri_visits": 0,
        "web.night_activity_ratio": 0.0,
    }

    # Try Chromium-style files
    history = path / "History"
    downloads = path / "Downloads"
    cookies = path / "Cookies"

    if history.exists():
        h = _query_history(history)
        stats["web.history_entries"] = h["history_entries"]
        stats["web.unique_domains"] = h["unique_domains"]
        stats["web.file_scheme_visits"] = h["file_scheme_visits"]
        stats["web.data_uri_visits"] = h["data_uri_visits"]
    if downloads.exists():
        d = _query_downloads(downloads)
        stats["web.downloads"] = d["downloads"]
        stats["web.downloads_executables"] = d["downloads_executables"]
    if cookies.exists():
        rows = read_sqlite_readonly(cookies, "SELECT count(*) FROM cookies;")
        if rows:
            stats["web.cookies"] = rows[0][0]

    # Try Firefox places.sqlite
    places = path / "places.sqlite"
    if places.exists() and stats["web.history_entries"] == 0:
        h = _query_history(places)
        stats["web.history_entries"] = h["history_entries"]
        stats["web.unique_domains"] = h["unique_domains"]

    return stats
