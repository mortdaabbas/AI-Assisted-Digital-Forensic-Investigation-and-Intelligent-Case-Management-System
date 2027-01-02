"""Local-only IOC layer: feed store, SHA-256 extraction, matching and enrichment.

The layer is deterministic and offline. It never calls the network, never
writes the case database and never feeds indicator data into model training.

Local feed store layout (SQLite, user-supplied file outside the repository):

* ``ioc_feeds``       - one row per imported feed file (source hash, timestamp, counts)
* ``ioc_indicators``  - canonical indicator rows (``sha256`` values and optional enrichment)
* ``ioc_observations``- SHA-256 values observed in evidence (file hashes, content hits)
* ``ioc_matches``     - joins an observation to a matched indicator with a snapshot
                        of the enrichment metadata at match time

Supported import formats:
  * ``malwarebazaar_sha256`` - ``full_sha256.txt`` (plain or inside a ``.zip``)
  * ``malwarebazaar_recent`` - MalwareBazaar ``recent.csv`` (48h export)
  * ``generic_csv`` / ``generic_json`` - analyst exports with sha256 values

Sidecar job kinds (see ``__main__.py``):
  * ``ioc_import`` - import a local feed file into the store
  * ``ioc_scan``   - extract SHA-256 values from evidence and match them

One-shot read-only actions (never create or modify the store's data):
  * ``ioc_status`` - local store status, counts, feeds and facets
  * ``ioc_query``  - paginated indicator / match history browser queries
"""
from __future__ import annotations

import csv
import fnmatch
import gzip
import hashlib
import json
import os
import re
import sqlite3
import zipfile
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

IOC_STORE_SCHEMA_VERSION = "ioc-store-v2"
IOC_REPORT_SCHEMA = "ioc-match-v1"
IOC_IMPORT_SCHEMA = "ioc-import-v1"
IOC_QUERY_SCHEMA = "ioc-query-v1"
IOC_STATUS_SCHEMA = "ioc-status-v1"
IOC_STORE_ENV_VAR = "IOC_STORE_PATH"

DEFAULT_STORE_RELATIVE = Path("data") / "ioc_store.db"
IMPORT_BATCH_SIZE = 5_000
MAX_TEXT_SCAN_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_HASH_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 20_000
DEFAULT_QUERY_LIMIT = 100
MAX_QUERY_LIMIT = 500
CONTEXT_RADIUS = 48
CONTEXT_MAX_CHARS = 180
MAX_WARNINGS = 20

_IMPORT_FILTER_KEYS = (
    "families", "tags", "file_types", "min_confidence", "seen_since", "seen_until", "limit",
)
_MATCH_FILTER_KEYS = ("families", "tags", "file_types", "min_confidence", "source_feed")
_INDICATOR_FILTER_KEYS = ("hash_prefix", "family", "tag", "file_type", "source_feed", "min_confidence")
_MATCH_QUERY_FILTER_KEYS = (
    "case_name", "hash_prefix", "family", "tag", "file_type", "min_confidence",
    "evidence_kind", "evidence_path", "created_from", "created_to",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_PREFIX = re.compile(r"^[0-9a-f]{1,64}$")
_SHA256_BYTES_RE = re.compile(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
_UPDATED_RE = re.compile(r"Last updated:\s*([^#]+)")
_NA_VALUES = {"", "n/a", "na", "none", "null", "-", "unknown"}

_CSV_SHA_KEYS = (
    "sha256_hash", "sha256", "sha256sum", "hash_sha256", "sha256_hex",
    "file_sha256", "sample_sha256", "ioc_value",
)
_CSV_FAMILY_KEYS = (
    "malware_family", "family", "signature", "malware_printable", "malware",
    "threat", "family_name",
)
_CSV_FIRST_SEEN_KEYS = ("first_seen", "first_seen_utc", "firstseen", "created_at")
_CSV_LAST_SEEN_KEYS = ("last_seen", "last_seen_utc", "lastseen", "updated_at")
_CSV_TYPE_KEYS = ("file_type", "filetype", "file_type_mime", "mime_type", "mime")
_CSV_TAGS_KEYS = ("tags", "tag", "labels")
_CSV_CONFIDENCE_KEYS = ("confidence_level", "confidence", "score")
_CSV_REFERENCE_KEYS = ("reference", "references", "source_url")


class IocError(RuntimeError):
    """Job-level failure with a user-facing message."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in _NA_VALUES:
        return None
    return text


def _canonical_sha256(value: Any) -> str | None:
    text = _clean(value)
    if text is None:
        return None
    lowered = text.lower()
    return lowered if _HEX64.match(lowered) else None


def _normalise_tags(value: Any) -> list[str]:
    if value is None:
        return []
    raw: list[str]
    if isinstance(value, (list, tuple)):
        raw = [str(item) for item in value]
    else:
        raw = re.split(r"[,;|\s]+", str(value))
    tags: list[str] = []
    seen: set[str] = set()
    for item in raw:
        cleaned = _clean(item)
        if not cleaned:
            continue
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            tags.append(cleaned)
    return tags


def _int_or_none(value: Any, low: int | None = None, high: int | None = None) -> int | None:
    cleaned = _clean(value)
    if cleaned is None:
        return None
    try:
        number = int(float(cleaned.replace("%", "")))
    except (TypeError, ValueError):
        return None
    if low is not None and number < low:
        return None
    if high is not None and number > high:
        return None
    return number


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _json_loads(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Filter normalisation and timestamps
# ---------------------------------------------------------------------------
def _parse_timestamp(value: Any, *, end_of_day: bool = False) -> datetime | None:
    """Parse ISO-8601 / ``YYYY-MM-DD HH:MM:SS`` timestamps into naive UTC."""
    text = _clean(value)
    if text is None:
        return None
    candidate = text.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    date_only = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", candidate)
    if date_only:
        try:
            parsed = datetime(
                int(date_only.group(1)), int(date_only.group(2)), int(date_only.group(3)),
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None
        if end_of_day:
            parsed = parsed.replace(hour=23, minute=59, second=59)
        return parsed.replace(tzinfo=None)
    normalised = candidate
    if "T" not in normalised and " " in normalised:
        normalised = normalised.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed.replace(microsecond=0)


def _format_timestamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S")


def _normalise_timestamp_filter(value: Any, *, name: str, end_of_day: bool = False) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    parsed = _parse_timestamp(value, end_of_day=end_of_day)
    if parsed is None:
        raise IocError(
            f"Invalid {name} timestamp: {value!r}. "
            "Use ISO-8601 (for example 2027-01-01 or 2027-01-01T12:00:00Z)."
        )
    return _format_timestamp(parsed)


def _filter_digest(filters: Mapping[str, Any]) -> str:
    return hashlib.sha256(_json_dumps(dict(filters)).encode("utf-8")).hexdigest()


def _coerce_filters_mapping(raw: Any, *, label: str = "filters") -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        return {str(key): value for key, value in raw.items()}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except ValueError as error:
            raise IocError(f"{label} must be a JSON object: {error}") from error
        if not isinstance(parsed, Mapping):
            raise IocError(f"{label} must be a JSON object.")
        return {str(key): value for key, value in parsed.items()}
    raise IocError(f"{label} must be an object.")


def _normalise_lower_list(value: Any, *, name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: list[Any] = re.split(r"[,;\n]+", value)
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        raise IocError(f"Filter {name} must be a list of strings.")
    cleaned: set[str] = set()
    for item in items:
        if item is None:
            continue
        text = str(item).strip().lower()
        if text:
            cleaned.add(text)
    return sorted(cleaned)


def _normalise_bounded_int(
    value: Any,
    *,
    name: str,
    low: int,
    high: int | None = None,
    allow_blank: bool = True,
) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise IocError(f"Filter {name} must be an integer.")
    if isinstance(value, str):
        text = value.strip()
        if not text:
            if allow_blank:
                return None
            raise IocError(f"Filter {name} must be an integer.")
        try:
            number = int(text)
        except ValueError as error:
            raise IocError(f"Filter {name} must be an integer.") from error
    elif isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    else:
        raise IocError(f"Filter {name} must be an integer.")
    if number < low or (high is not None and number > high):
        bounds = f"{low}..{high}" if high is not None else f">= {low}"
        raise IocError(f"Filter {name} must be within {bounds}.")
    return number


def _normalise_import_filters(filters: Any, *, feed_format: str) -> dict[str, Any]:
    raw = _coerce_filters_mapping(filters)
    unknown = sorted(set(raw) - set(_IMPORT_FILTER_KEYS))
    if unknown:
        raise IocError(
            f"Unknown import filter key(s): {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(_IMPORT_FILTER_KEYS)}."
        )
    normalised: dict[str, Any] = {}
    for key in ("families", "tags", "file_types"):
        values = _normalise_lower_list(raw.get(key), name=key)
        if values:
            normalised[key] = values
    min_confidence = _normalise_bounded_int(
        raw.get("min_confidence"), name="min_confidence", low=0, high=100
    )
    if min_confidence is not None:
        normalised["min_confidence"] = min_confidence
    seen_since = _normalise_timestamp_filter(raw.get("seen_since"), name="seen_since", end_of_day=False)
    seen_until = _normalise_timestamp_filter(raw.get("seen_until"), name="seen_until", end_of_day=True)
    if seen_since and seen_until and seen_since > seen_until:
        raise IocError("Filter seen_since must not be after seen_until.")
    if seen_since:
        normalised["seen_since"] = seen_since
    if seen_until:
        normalised["seen_until"] = seen_until
    limit = _normalise_bounded_int(raw.get("limit"), name="limit", low=1)
    if limit is not None:
        normalised["limit"] = limit
    if feed_format == "malwarebazaar_sha256":
        metadata_keys = sorted(set(normalised) - {"limit"})
        if metadata_keys:
            raise IocError(
                "malwarebazaar_sha256 feeds are plain SHA-256 hash lists without enrichment "
                "metadata; only the limit filter is supported "
                f"(rejected: {', '.join(metadata_keys)})."
            )
    return normalised


def _normalise_match_filters(
    filters: Any = None,
    *,
    families: Any = None,
    tags: Any = None,
    file_types: Any = None,
    min_confidence: Any = None,
    source_feed: Any = None,
) -> dict[str, Any]:
    raw = _coerce_filters_mapping(filters, label="Scan filters")
    overrides = {
        "families": families,
        "tags": tags,
        "file_types": file_types,
        "min_confidence": min_confidence,
        "source_feed": source_feed,
    }
    for key, value in overrides.items():
        if value is not None:
            raw[key] = value
    unknown = sorted(set(raw) - set(_MATCH_FILTER_KEYS))
    if unknown:
        raise IocError(
            f"Unknown scan filter key(s): {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(_MATCH_FILTER_KEYS)}."
        )
    normalised: dict[str, Any] = {}
    for key in ("families", "tags", "file_types", "source_feed"):
        values = _normalise_lower_list(raw.get(key), name=key)
        if values:
            normalised[key] = values
    min_value = _normalise_bounded_int(
        raw.get("min_confidence"), name="min_confidence", low=0, high=100
    )
    if min_value is not None:
        normalised["min_confidence"] = min_value
    return normalised


def _normalise_patterns(value: Any, *, name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: list[Any] = re.split(r"[\n,]+", value)
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        raise IocError(f"{name} must be a list of glob patterns.")
    patterns: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if not text:
            continue
        key = text.replace("\\", "/").lower()
        if key not in seen:
            seen.add(key)
            patterns.append(text)
    return patterns


def _record_matches_import_filters(record: Mapping[str, Any], filters: Mapping[str, Any]) -> bool:
    families = filters.get("families")
    if families:
        family = str(record.get("malware_family") or "").strip().lower()
        if family not in families:
            return False
    tags = filters.get("tags")
    if tags:
        parsed_tags = _json_loads(record.get("tags_json"), [])
        record_tags = (
            {str(item).strip().lower() for item in parsed_tags if str(item).strip()}
            if isinstance(parsed_tags, list)
            else set()
        )
        if not record_tags.intersection(tags):
            return False
    file_types = filters.get("file_types")
    if file_types:
        file_type = str(record.get("file_type") or "").strip().lower()
        if file_type not in file_types:
            return False
    min_confidence = filters.get("min_confidence")
    if min_confidence is not None:
        confidence = record.get("confidence")
        if confidence is None or confidence < min_confidence:
            return False
    if filters.get("seen_since") or filters.get("seen_until"):
        observed = _parse_timestamp(record.get("last_seen") or record.get("first_seen"))
        if observed is None:
            return False
        since = _parse_timestamp(filters["seen_since"]) if filters.get("seen_since") else None
        until = _parse_timestamp(filters["seen_until"]) if filters.get("seen_until") else None
        if since is not None and observed < since:
            return False
        if until is not None and observed > until:
            return False
    return True


def _apply_import_filters(
    records: Sequence[dict[str, Any]],
    filters: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], int]:
    matched = [record for record in records if _record_matches_import_filters(record, filters)]
    limit = filters.get("limit")
    if limit is not None and len(matched) > limit:
        return matched[:limit], len(records) - limit
    return matched, len(records) - len(matched)


# ---------------------------------------------------------------------------
# Store schema
# ---------------------------------------------------------------------------
_FEEDS_TABLE_V2 = """
CREATE TABLE IF NOT EXISTS {name} (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    source         TEXT NOT NULL,
    feed_format    TEXT NOT NULL,
    source_path    TEXT,
    source_sha256  TEXT,
    source_bytes   INTEGER,
    feed_timestamp TEXT,
    imported_at    TEXT NOT NULL,
    rows_seen      INTEGER NOT NULL DEFAULT 0,
    rows_added     INTEGER NOT NULL DEFAULT 0,
    rows_updated   INTEGER NOT NULL DEFAULT 0,
    rows_skipped   INTEGER NOT NULL DEFAULT 0,
    rows_filtered  INTEGER NOT NULL DEFAULT 0,
    filter_json    TEXT,
    filter_sha256  TEXT NOT NULL DEFAULT '',
    warnings_json  TEXT,
    metadata_json  TEXT,
    UNIQUE(source, feed_format, source_sha256, filter_sha256)
);
"""

_STORE_INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_type_family ON ioc_indicators(indicator_type, malware_family)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_family ON ioc_indicators(malware_family)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_file_type ON ioc_indicators(file_type)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_confidence ON ioc_indicators(confidence)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_source_feed ON ioc_indicators(source_feed)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_indicators_last_seen ON ioc_indicators(last_seen)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_feeds_source_sha256 ON ioc_feeds(source_sha256)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_observations_value ON ioc_observations(value)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_observations_case ON ioc_observations(case_name)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_observations_evidence ON ioc_observations(evidence_path)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_observations_evidence_kind ON ioc_observations(evidence_kind)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_observations_observed_at ON ioc_observations(observed_at)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_matches_indicator ON ioc_matches(indicator_id)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_matches_value ON ioc_matches(match_value)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_matches_family ON ioc_matches(malware_family)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_matches_created_at ON ioc_matches(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_matches_confidence ON ioc_matches(confidence)",
)

_STORE_SCHEMA = (
    """
CREATE TABLE IF NOT EXISTS ioc_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""
    + _FEEDS_TABLE_V2.format(name="ioc_feeds")
    + """
CREATE TABLE IF NOT EXISTS ioc_indicators (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type  TEXT NOT NULL,
    value           TEXT NOT NULL,
    first_seen      TEXT,
    last_seen       TEXT,
    malware_family  TEXT,
    file_type       TEXT,
    mime_type       TEXT,
    tags_json       TEXT,
    reporter        TEXT,
    confidence      INTEGER,
    reference       TEXT,
    source_feed     TEXT NOT NULL,
    source_import_id INTEGER REFERENCES ioc_feeds(id) ON DELETE SET NULL,
    extra_json      TEXT,
    imported_at     TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE(indicator_type, value)
);

CREATE TABLE IF NOT EXISTS ioc_observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_name       TEXT NOT NULL DEFAULT '',
    evidence_path   TEXT NOT NULL,
    evidence_sha256 TEXT,
    evidence_kind   TEXT NOT NULL,
    artifact_name   TEXT NOT NULL DEFAULT '',
    value           TEXT NOT NULL,
    line_number     INTEGER NOT NULL DEFAULT -1,
    byte_offset     INTEGER NOT NULL DEFAULT 0,
    context         TEXT,
    observed_at     TEXT NOT NULL,
    metadata_json   TEXT,
    UNIQUE(case_name, evidence_path, evidence_kind, value, line_number, byte_offset)
);

CREATE TABLE IF NOT EXISTS ioc_matches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    observation_id INTEGER NOT NULL REFERENCES ioc_observations(id) ON DELETE CASCADE,
    indicator_id   INTEGER NOT NULL REFERENCES ioc_indicators(id) ON DELETE CASCADE,
    match_type     TEXT NOT NULL DEFAULT 'sha256',
    match_value    TEXT NOT NULL,
    malware_family TEXT,
    file_type      TEXT,
    tags_json      TEXT,
    confidence     INTEGER,
    created_at     TEXT NOT NULL,
    UNIQUE(observation_id, indicator_id)
);
"""
)


def default_store_path(workspace: str | Path | None = None) -> Path:
    raw = (os.environ.get(IOC_STORE_ENV_VAR) or "").strip()
    if raw:
        return Path(raw).expanduser()
    base = Path(workspace).expanduser() if workspace else Path.cwd()
    return base / DEFAULT_STORE_RELATIVE


def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Rebuild ``ioc_feeds`` to the v2 shape inside one immediate transaction."""
    legacy_filter_json = _json_dumps({})
    legacy_digest = _filter_digest({})
    previous_isolation = conn.isolation_level
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DROP TABLE IF EXISTS ioc_feeds_v2")
            conn.execute(_FEEDS_TABLE_V2.format(name="ioc_feeds_v2"))
            conn.execute(
                """
                INSERT INTO ioc_feeds_v2(
                    id, source, feed_format, source_path, source_sha256, source_bytes,
                    feed_timestamp, imported_at, rows_seen, rows_added, rows_updated,
                    rows_skipped, rows_filtered, filter_json, filter_sha256,
                    warnings_json, metadata_json
                )
                SELECT id, source, feed_format, source_path, source_sha256, source_bytes,
                       feed_timestamp, imported_at, rows_seen, rows_added, rows_updated,
                       rows_skipped, 0, ?, ?, warnings_json, metadata_json
                  FROM ioc_feeds
                """,
                (legacy_filter_json, legacy_digest),
            )
            conn.execute("DROP TABLE ioc_feeds")
            conn.execute("ALTER TABLE ioc_feeds_v2 RENAME TO ioc_feeds")
            for statement in _STORE_INDEX_STATEMENTS:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO ioc_meta(key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (IOC_STORE_SCHEMA_VERSION,),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.isolation_level = previous_isolation
        conn.execute("PRAGMA foreign_keys=ON")


def _ensure_indexes_and_version(conn: sqlite3.Connection) -> None:
    with conn:
        for statement in _STORE_INDEX_STATEMENTS:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO ioc_meta(key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (IOC_STORE_SCHEMA_VERSION,),
        )


def _ensure_store_schema(conn: sqlite3.Connection, *, create: bool) -> None:
    tables = {
        str(row[0])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    core = {"ioc_meta", "ioc_feeds", "ioc_indicators", "ioc_observations", "ioc_matches"}
    if not core <= tables:
        if not create:
            raise IocError(
                "The file is not an initialized IOC store (missing local IOC tables). "
                "Import a feed first."
            )
        conn.executescript(_STORE_SCHEMA)
        for statement in _STORE_INDEX_STATEMENTS:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO ioc_meta(key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (IOC_STORE_SCHEMA_VERSION,),
        )
        conn.commit()
        return
    row = conn.execute("SELECT value FROM ioc_meta WHERE key = 'schema_version'").fetchone()
    version = str(row[0]) if row is not None and row[0] is not None else ""
    if version == IOC_STORE_SCHEMA_VERSION:
        return
    feed_columns = {str(item[1]) for item in conn.execute("PRAGMA table_info(ioc_feeds)")}
    if {"rows_filtered", "filter_json", "filter_sha256"} <= feed_columns:
        _ensure_indexes_and_version(conn)
        return
    _migrate_v1_to_v2(conn)


def connect_store(store_path: str | Path, *, create: bool = True) -> sqlite3.Connection:
    path = Path(store_path).expanduser()
    if not create and not path.is_file():
        raise IocError(f"IOC store not found: {path}. Import a feed first.")
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    if create:
        conn.execute("PRAGMA journal_mode=WAL")
    try:
        _ensure_store_schema(conn, create=create)
    except Exception:
        conn.close()
        raise
    return conn


def init_store(store_path: str | Path) -> Path:
    path = Path(store_path).expanduser().resolve()
    conn = connect_store(path, create=True)
    conn.close()
    return path


def _empty_facets() -> dict[str, list[str]]:
    return {"families": [], "tags": [], "file_types": [], "source_feeds": []}


def _store_facets(conn: sqlite3.Connection) -> dict[str, list[str]]:
    families = [
        str(row[0])
        for row in conn.execute(
            "SELECT DISTINCT malware_family FROM ioc_indicators "
            "WHERE malware_family IS NOT NULL AND malware_family != '' ORDER BY malware_family"
        )
    ]
    file_types = [
        str(row[0])
        for row in conn.execute(
            "SELECT DISTINCT file_type FROM ioc_indicators "
            "WHERE file_type IS NOT NULL AND file_type != '' ORDER BY file_type"
        )
    ]
    source_feeds = [
        str(row[0])
        for row in conn.execute(
            "SELECT DISTINCT source_feed FROM ioc_indicators "
            "WHERE source_feed IS NOT NULL AND source_feed != '' ORDER BY source_feed"
        )
    ]
    tags: set[str] = set()
    for row in conn.execute(
        "SELECT DISTINCT tags_json FROM ioc_indicators "
        "WHERE tags_json IS NOT NULL AND tags_json != '' AND tags_json != '[]'"
    ):
        parsed = _json_loads(row[0], [])
        if isinstance(parsed, list):
            for item in parsed:
                cleaned = _clean(item)
                if cleaned:
                    tags.add(cleaned)
    return {
        "families": families,
        "tags": sorted(tags, key=lambda value: (value.lower(), value)),
        "file_types": file_types,
        "source_feeds": source_feeds,
    }


def _feed_public(row: Mapping[str, Any] | sqlite3.Row) -> dict[str, Any]:
    feed = dict(row)
    feed["warnings"] = _json_loads(feed.pop("warnings_json", None), [])
    feed["metadata"] = _json_loads(feed.pop("metadata_json", None), {})
    raw_filters = feed.pop("filter_json", None)
    parsed_filters = _json_loads(raw_filters, {}) if raw_filters else {}
    feed["filters"] = parsed_filters if isinstance(parsed_filters, dict) else {}
    feed.setdefault("rows_filtered", 0)
    if not feed.get("filter_sha256"):
        feed["filter_sha256"] = _filter_digest({})
    return feed


def store_summary(store_path: str | Path) -> dict[str, Any]:
    path = Path(store_path).expanduser().resolve()
    if not path.is_file():
        return {
            "store_path": str(path),
            "exists": False,
            "schema_version": IOC_STORE_SCHEMA_VERSION,
            "feeds": [],
            "counts": {"indicators": 0, "sha256": 0, "families": 0, "observations": 0, "matches": 0},
            "facets": _empty_facets(),
        }
    conn = connect_store(path, create=False)
    try:
        counts = {
            "indicators": int(conn.execute("SELECT COUNT(*) FROM ioc_indicators").fetchone()[0]),
            "sha256": int(
                conn.execute(
                    "SELECT COUNT(*) FROM ioc_indicators WHERE indicator_type = 'sha256'"
                ).fetchone()[0]
            ),
            "families": int(
                conn.execute(
                    "SELECT COUNT(DISTINCT malware_family) FROM ioc_indicators "
                    "WHERE malware_family IS NOT NULL AND malware_family != ''"
                ).fetchone()[0]
            ),
            "observations": int(conn.execute("SELECT COUNT(*) FROM ioc_observations").fetchone()[0]),
            "matches": int(conn.execute("SELECT COUNT(*) FROM ioc_matches").fetchone()[0]),
        }
        feeds = [
            _feed_public(row)
            for row in conn.execute("SELECT * FROM ioc_feeds ORDER BY id DESC")
        ]
        facets = _store_facets(conn)
        meta = dict(conn.execute("SELECT key, value FROM ioc_meta").fetchall())
    finally:
        conn.close()
    return {
        "store_path": str(path),
        "exists": True,
        "schema_version": meta.get("schema_version", IOC_STORE_SCHEMA_VERSION),
        "feeds": feeds,
        "counts": counts,
        "facets": facets,
    }


# ---------------------------------------------------------------------------
# Import format detection
# ---------------------------------------------------------------------------
def _detect_format(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            names = [item.filename for item in archive.infolist() if not item.is_dir()]
        if any("sha256" in member.lower() or member.lower().endswith(".txt") for member in names):
            return "malwarebazaar_sha256"
        raise IocError(f"Unsupported zip feed contents in {path.name}: {names[:5]}")
    if name.endswith(".json") or name.endswith(".json.gz"):
        return "generic_json"
    if name.endswith(".csv") or name.endswith(".csv.gz"):
        if "recent" in name:
            return "malwarebazaar_recent"
        try:
            with _open_maybe_gzip_text(path) as handle:
                for _ in range(40):
                    line = handle.readline()
                    if not line:
                        break
                    if line.lstrip().startswith("#") or not line.strip():
                        continue
                    first = next(csv.reader([line], skipinitialspace=True), [])
                    second = first[1].strip().lower() if len(first) > 1 else ""
                    if _HEX64.match(second):
                        return "malwarebazaar_recent"
                    break
        except OSError:
            pass
        return "generic_csv"
    if name.endswith(".txt"):
        return "malwarebazaar_sha256"
    raise IocError(
        f"Could not infer IOC feed format for {path.name}; pass format explicitly "
        "(malwarebazaar_sha256, malwarebazaar_recent, generic_csv, generic_json)."
    )


def _open_maybe_gzip_text(path: Path, encoding: str = "utf-8-sig"):
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding=encoding, newline="")
    return path.open("r", encoding=encoding, newline="")


def _comments_and_rows(lines: Iterable[str]) -> tuple[list[str], list[str]]:
    comments: list[str] = []
    rows: list[str] = []
    for line in lines:
        if line.lstrip().startswith("#"):
            comments.append(line.strip())
        elif line.strip():
            rows.append(line)
    return comments, rows


def _feed_timestamp(comments: Sequence[str]) -> str | None:
    for line in comments:
        match = _UPDATED_RE.search(line)
        if match:
            value = _clean(match.group(1))
            if value:
                return value
    return None


# ---------------------------------------------------------------------------
# Import helpers
# ---------------------------------------------------------------------------
def _indicator_values(
    value: str,
    *,
    family: str | None = None,
    file_type: str | None = None,
    mime_type: str | None = None,
    tags: Sequence[str] = (),
    reporter: str | None = None,
    confidence: int | None = None,
    reference: str | None = None,
    first_seen: str | None = None,
    last_seen: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    clean_extra = {key: val for key, val in (extra or {}).items() if val not in (None, "", "n/a")}
    return {
        "value": value,
        "first_seen": _clean(first_seen),
        "last_seen": _clean(last_seen),
        "malware_family": _clean(family),
        "file_type": _clean(file_type),
        "mime_type": _clean(mime_type),
        "tags_json": _json_dumps(list(tags)) if tags else None,
        "reporter": _clean(reporter),
        "confidence": confidence,
        "reference": _clean(reference),
        "extra_json": _json_dumps(clean_extra) if clean_extra else None,
    }


def _existing_sha_values(conn: sqlite3.Connection, values: Sequence[str]) -> set[str]:
    found: set[str] = set()
    unique = list(dict.fromkeys(values))
    for start in range(0, len(unique), 500):
        chunk = unique[start:start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT value FROM ioc_indicators WHERE indicator_type = 'sha256' "
            f"AND value IN ({placeholders})",
            chunk,
        )
        found.update(row[0] for row in rows)
    return found


def _upsert_records(
    conn: sqlite3.Connection,
    records: Sequence[dict[str, Any]],
    *,
    source: str,
    import_id: int,
    now: str,
) -> tuple[int, int]:
    """Insert or enrich indicator rows; returns (rows_added, rows_updated)."""
    deduped: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
    for record in records:
        deduped[record["value"]] = record
    if not deduped:
        return 0, 0
    existing = _existing_sha_values(conn, list(deduped))
    params = []
    for value, record in deduped.items():
        params.append(
            (
                value,
                record["first_seen"],
                record["last_seen"],
                record["malware_family"],
                record["file_type"],
                record["mime_type"],
                record["tags_json"],
                record["reporter"],
                record["confidence"],
                record["reference"],
                source,
                import_id,
                record["extra_json"],
                now,
                now,
            )
        )
    conn.executemany(
        """
        INSERT INTO ioc_indicators(
            indicator_type, value, first_seen, last_seen, malware_family,
            file_type, mime_type, tags_json, reporter, confidence, reference,
            source_feed, source_import_id, extra_json, imported_at, updated_at
        ) VALUES ('sha256', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(indicator_type, value) DO UPDATE SET
            first_seen     = COALESCE(excluded.first_seen, ioc_indicators.first_seen),
            last_seen      = COALESCE(excluded.last_seen, ioc_indicators.last_seen),
            malware_family = COALESCE(excluded.malware_family, ioc_indicators.malware_family),
            file_type      = COALESCE(excluded.file_type, ioc_indicators.file_type),
            mime_type      = COALESCE(excluded.mime_type, ioc_indicators.mime_type),
            tags_json      = COALESCE(excluded.tags_json, ioc_indicators.tags_json),
            reporter       = COALESCE(excluded.reporter, ioc_indicators.reporter),
            confidence     = COALESCE(excluded.confidence, ioc_indicators.confidence),
            reference      = COALESCE(excluded.reference, ioc_indicators.reference),
            source_feed    = excluded.source_feed,
            source_import_id = excluded.source_import_id,
            extra_json     = COALESCE(excluded.extra_json, ioc_indicators.extra_json),
            updated_at     = excluded.updated_at
        """,
        params,
    )
    added = len(set(deduped) - existing)
    return added, len(deduped) - added


def _insert_feed(
    conn: sqlite3.Connection,
    *,
    source: str,
    feed_format: str,
    source_path: Path,
    source_sha256: str,
    source_bytes: int,
    feed_timestamp: str | None,
    filters: Mapping[str, Any],
    filter_sha256: str,
    metadata: Mapping[str, Any] | None = None,
) -> int:
    now = utc_now()
    cursor = conn.execute(
        """
        INSERT INTO ioc_feeds(
            source, feed_format, source_path, source_sha256, source_bytes,
            feed_timestamp, imported_at, filter_json, filter_sha256, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source, feed_format, str(source_path), source_sha256, source_bytes,
            feed_timestamp, now, _json_dumps(dict(filters)), filter_sha256,
            _json_dumps(metadata or {}) if metadata else None,
        ),
    )
    return int(cursor.lastrowid)


def _finish_feed(
    conn: sqlite3.Connection,
    feed_id: int,
    *,
    rows_seen: int,
    rows_added: int,
    rows_updated: int,
    rows_skipped: int,
    rows_filtered: int,
    warnings: Sequence[str],
) -> None:
    conn.execute(
        """
        UPDATE ioc_feeds
           SET rows_seen = ?, rows_added = ?, rows_updated = ?,
               rows_skipped = ?, rows_filtered = ?, warnings_json = ?
         WHERE id = ?
        """,
        (
            rows_seen, rows_added, rows_updated, rows_skipped, rows_filtered,
            _json_dumps(list(warnings)) if warnings else None, feed_id,
        ),
    )


def _existing_feed(
    conn: sqlite3.Connection,
    source: str,
    feed_format: str,
    sha: str,
    filter_sha256: str,
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM ioc_feeds WHERE source = ? AND feed_format = ? "
        "AND source_sha256 = ? AND filter_sha256 = ?",
        (source, feed_format, sha, filter_sha256),
    ).fetchone()


def _feed_result(
    conn: sqlite3.Connection,
    feed_id: int,
    *,
    store_path: Path,
    already_imported: bool,
) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM ioc_feeds WHERE id = ?", (feed_id,)).fetchone()
    summary = store_summary(store_path)
    filters = _json_loads(row["filter_json"], {})
    return {
        "schema": IOC_IMPORT_SCHEMA,
        "local_only": True,
        "store_path": str(store_path),
        "already_imported": already_imported,
        "feed_id": feed_id,
        "source": row["source"],
        "format": row["feed_format"],
        "source_path": row["source_path"],
        "source_sha256": row["source_sha256"],
        "source_bytes": row["source_bytes"],
        "feed_timestamp": row["feed_timestamp"],
        "imported_at": row["imported_at"],
        "filters": filters if isinstance(filters, dict) else {},
        "filter_sha256": row["filter_sha256"],
        "rows_seen": row["rows_seen"],
        "rows_added": row["rows_added"],
        "rows_updated": row["rows_updated"],
        "rows_skipped": row["rows_skipped"],
        "rows_filtered": row["rows_filtered"],
        "warnings": _json_loads(row["warnings_json"], []),
        "store_counts": summary["counts"],
    }


# ---------------------------------------------------------------------------
# MalwareBazaar SHA-256 full dump
# ---------------------------------------------------------------------------
def _iter_mb_sha256_lines(path: Path) -> tuple[Iterable[bytes], list[str]]:
    comments: list[str] = []
    if path.name.lower().endswith(".zip"):
        archive = zipfile.ZipFile(path)
        members = [item for item in archive.infolist() if not item.is_dir()]
        chosen = next(
            (item for item in members if "sha256" in item.filename.lower()),
            members[0] if members else None,
        )
        if chosen is None:
            archive.close()
            raise IocError(f"Zip feed contains no files: {path}")
        handle = archive.open(chosen)

        def close_all() -> None:
            handle.close()
            archive.close()

        return _stream_hash_lines(handle, comments, close_all), comments
    handle = path.open("rb")

    def close_plain() -> None:
        handle.close()

    return _stream_hash_lines(handle, comments, close_plain), comments


def _stream_hash_lines(handle, comments: list[str], closer: Callable[[], None]):
    try:
        for raw in handle:
            text = raw.decode("ascii", errors="ignore").strip()
            if not text:
                continue
            if text.startswith("#"):
                comments.append(text)
                continue
            yield raw
    finally:
        closer()


def _import_mb_sha256(
    conn: sqlite3.Connection,
    path: Path,
    *,
    source: str,
    feed_format: str,
    source_sha256: str,
    source_bytes: int,
    import_id: int,
    now: str,
    warnings: list[str],
    progress: Callable[[int], None] | None,
    limit: int | None = None,
) -> tuple[int, int, int, int, int, str | None]:
    lines, comments = _iter_mb_sha256_lines(path)
    seen = added = updated = skipped = filtered = 0
    valid_seen = 0
    invalid = 0
    batch: list[tuple[str, str, int, str, str]] = []

    def flush() -> None:
        nonlocal added
        if not batch:
            return
        before = conn.total_changes
        conn.executemany(
            """
            INSERT OR IGNORE INTO ioc_indicators(
                indicator_type, value, source_feed, source_import_id, imported_at, updated_at
            ) VALUES ('sha256', ?, ?, ?, ?, ?)
            """,
            batch,
        )
        added += conn.total_changes - before
        batch.clear()

    try:
        for raw in lines:
            seen += 1
            text = raw.decode("ascii", errors="ignore").strip()
            value = _canonical_sha256(text)
            if value is None:
                skipped += 1
                invalid += 1
                continue
            valid_seen += 1
            if limit is not None and valid_seen > limit:
                filtered += 1
                continue
            batch.append((value, source, import_id, now, now))
            if len(batch) >= IMPORT_BATCH_SIZE:
                flush()
                if progress is not None:
                    progress(seen)
        flush()
    except (OSError, zipfile.BadZipFile) as error:
        raise IocError(f"Failed reading SHA-256 feed {path}: {error}") from error
    if invalid:
        warnings.append(f"{invalid} non-SHA-256 line(s) were skipped.")
    if not seen:
        raise IocError(f"No rows found in SHA-256 feed: {path}")
    skipped = seen - added
    feed_timestamp = _feed_timestamp(comments)
    return seen, added, updated, skipped, filtered, feed_timestamp


# ---------------------------------------------------------------------------
# MalwareBazaar recent CSV and generic adapters
# ---------------------------------------------------------------------------
def _header_index(header: Sequence[str]) -> dict[str, int]:
    return {cell.strip().lower(): index for index, cell in enumerate(header)}


def _first_cell(row: Sequence[str], mapping: Mapping[str, int], keys: Sequence[str]) -> str | None:
    for key in keys:
        index = mapping.get(key)
        if index is not None and index < len(row):
            return _clean(row[index])
    return None


def _mb_recent_records(path: Path, warnings: list[str]) -> tuple[list[dict[str, Any]], str | None, int]:
    with _open_maybe_gzip_text(path) as handle:
        lines = handle.readlines()
    comments, data_lines = _comments_and_rows(lines)
    timestamp = _feed_timestamp(comments)
    reader = csv.reader(data_lines, skipinitialspace=True)
    rows = list(reader)
    if not rows:
        return [], timestamp, 0
    mapping: dict[str, int] | None = None
    header = rows[0]
    lowered = [cell.strip().lower() for cell in header]
    if any(cell in _CSV_SHA_KEYS for cell in lowered):
        mapping = _header_index(header)
        rows = rows[1:]
    records: list[dict[str, Any]] = []
    invalid = 0
    for row in rows:
        if not row:
            continue
        if mapping is not None:
            sha = _canonical_sha256(_first_cell(row, mapping, _CSV_SHA_KEYS))
            first_seen = _first_cell(row, mapping, _CSV_FIRST_SEEN_KEYS)
            signature = _first_cell(row, mapping, _CSV_FAMILY_KEYS)
            reporter = _first_cell(row, mapping, ("reporter",))
            file_name = _first_cell(row, mapping, ("file_name", "filename"))
            md5 = _first_cell(row, mapping, ("md5_hash", "md5"))
            sha1 = _first_cell(row, mapping, ("sha1_hash", "sha1"))
            clamav = _first_cell(row, mapping, ("clamav",))
            vtpercent = _first_cell(row, mapping, ("vtpercent", "vt_percent"))
            imphash = _first_cell(row, mapping, ("imphash",))
            ssdeep = _first_cell(row, mapping, ("ssdeep",))
            tlsh = _first_cell(row, mapping, ("tlsh",))
            type_candidates = []
            for key in ("file_type", "file_type_mime", "mime_type", "mime"):
                index = mapping.get(key)
                if index is not None and index < len(row):
                    type_candidates.append(_clean(row[index]))
        else:
            if len(row) < 6:
                invalid += 1
                continue
            padded = list(row) + [""] * (14 - len(row))
            sha = _canonical_sha256(padded[1])
            first_seen = _clean(padded[0])
            reporter = _clean(padded[4])
            file_name = _clean(padded[5])
            type_candidates = [_clean(padded[6]), _clean(padded[7])]
            signature = _clean(padded[8])
            clamav = _clean(padded[9])
            vtpercent = _clean(padded[10])
            imphash = _clean(padded[11])
            ssdeep = _clean(padded[12])
            tlsh = _clean(padded[13])
            md5 = _clean(padded[2])
            sha1 = _clean(padded[3])
        if sha is None:
            invalid += 1
            continue
        file_type = None
        mime_type = None
        for candidate in type_candidates:
            if not candidate:
                continue
            if "/" in candidate:
                if mime_type is None:
                    mime_type = candidate
            elif file_type is None:
                file_type = candidate
        signature_clean = _clean(signature)
        tags = _normalise_tags(signature_clean) if signature_clean else []
        records.append(
            _indicator_values(
                sha,
                family=signature_clean,
                file_type=file_type,
                mime_type=mime_type,
                tags=tags,
                reporter=reporter,
                first_seen=first_seen,
                last_seen=first_seen,
                extra={
                    "md5": md5,
                    "sha1": sha1,
                    "file_name": file_name,
                    "signature": signature_clean,
                    "clamav": clamav,
                    "vtpercent": vtpercent,
                    "imphash": imphash,
                    "ssdeep": ssdeep,
                    "tlsh": tlsh,
                },
            )
        )
    if invalid:
        warnings.append(f"{invalid} MalwareBazaar recent row(s) lacked a valid SHA-256 and were skipped.")
    return records, timestamp, len(rows)


def _generic_record(item: Mapping[str, Any]) -> dict[str, Any] | None:
    lowered = {str(key).strip().lower(): value for key, value in item.items()}
    sha: str | None = None
    for key in _CSV_SHA_KEYS:
        if key == "ioc_value" and str(lowered.get("ioc_type", "")).lower() not in ("sha256", "sha256_hash"):
            continue
        value = lowered.get(key)
        if isinstance(value, str):
            sha = _canonical_sha256(value)
            if sha:
                break
    if sha is None:
        return None
    family = None
    for key in _CSV_FAMILY_KEYS:
        candidate = _clean(lowered.get(key))
        if candidate:
            family = candidate
            break
    file_type = None
    mime_type = None
    for key in _CSV_TYPE_KEYS:
        candidate = _clean(lowered.get(key))
        if not candidate:
            continue
        if "/" in candidate and mime_type is None:
            mime_type = candidate
        elif file_type is None:
            file_type = candidate
    first_seen = None
    for key in _CSV_FIRST_SEEN_KEYS:
        first_seen = _clean(lowered.get(key))
        if first_seen:
            break
    last_seen = None
    for key in _CSV_LAST_SEEN_KEYS:
        last_seen = _clean(lowered.get(key))
        if last_seen:
            break
    confidence = None
    for key in _CSV_CONFIDENCE_KEYS:
        confidence = _int_or_none(lowered.get(key), 0, 100)
        if confidence is not None:
            break
    reference = None
    for key in _CSV_REFERENCE_KEYS:
        reference = _clean(lowered.get(key))
        if reference:
            break
    tags = _normalise_tags(lowered.get("tags")) if "tags" in lowered else []
    if family and not tags:
        tags = _normalise_tags(family)
    return _indicator_values(
        sha,
        family=family,
        file_type=file_type,
        mime_type=mime_type,
        tags=tags,
        reporter=_clean(lowered.get("reporter")),
        confidence=confidence,
        reference=reference,
        first_seen=first_seen,
        last_seen=last_seen,
        extra={"reference": reference} if reference else None,
    )


def _read_generic_csv(path: Path) -> tuple[list[dict[str, Any]], str | None, int]:
    with _open_maybe_gzip_text(path) as handle:
        comments, data_lines = _comments_and_rows(handle.readlines())
    timestamp = _feed_timestamp(comments)
    reader = csv.DictReader(data_lines, skipinitialspace=True)
    records: list[dict[str, Any]] = []
    seen_rows = 0
    for row in reader:
        if not isinstance(row, dict):
            continue
        seen_rows += 1
        record = _generic_record(row)
        if record is not None:
            records.append(record)
    return records, timestamp, seen_rows


def _read_generic_json(path: Path) -> tuple[list[dict[str, Any]], str | None, int]:
    text = path.read_text(encoding="utf-8-sig")
    payload = json.loads(text)
    items: list[Any]
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            items = payload["data"]
        elif isinstance(payload.get("indicators"), list):
            items = payload["indicators"]
        elif isinstance(payload.get("iocs"), list):
            items = payload["iocs"]
        else:
            items = []
            for key, value in payload.items():
                if isinstance(key, str) and _canonical_sha256(key):
                    if isinstance(value, dict):
                        items.append({"sha256": key, **value})
                    elif isinstance(value, str):
                        items.append({"sha256": key, "malware_family": value})
                    else:
                        items.append({"sha256": key})
    else:
        items = []
    records: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, str):
            sha = _canonical_sha256(item)
            if sha:
                records.append(_indicator_values(sha))
        elif isinstance(item, Mapping):
            record = _generic_record(item)
            if record is not None:
                records.append(record)
    return records, None, len(items)


# ---------------------------------------------------------------------------
# Public feed import
# ---------------------------------------------------------------------------
def import_feed(
    store_path: str | Path,
    source_path: str | Path,
    *,
    feed_format: str = "auto",
    source: str | None = None,
    filters: Any = None,
    progress: Callable[[int, int | None], None] | None = None,
) -> dict[str, Any]:
    """Import a local IOC feed file into the SQLite store.

    Idempotent by ``(source, feed_format, source_sha256, filter_sha256)`` so the
    same file can be imported with different filter sets.
    """
    store = Path(store_path).expanduser().resolve()
    path = Path(source_path).expanduser()
    if not path.is_file():
        raise IocError(f"IOC feed file not found: {path}")
    fmt = (_detect_format(path) if feed_format == "auto" else feed_format.strip().lower())
    if fmt not in {
        "malwarebazaar_sha256", "malwarebazaar_recent", "generic_csv", "generic_json",
    }:
        raise IocError(f"Unsupported IOC feed format: {feed_format!r}")
    normalised = _normalise_import_filters(filters, feed_format=fmt)
    filter_sha256 = _filter_digest(normalised)

    source_name = source or (
        "malwarebazaar" if fmt.startswith("malwarebazaar_") else f"local:{path.stem.lower()}"
    )
    source_sha256 = sha256_file(path)
    source_bytes = path.stat().st_size
    warnings: list[str] = []

    conn = connect_store(store, create=True)
    try:
        existing = _existing_feed(conn, source_name, fmt, source_sha256, filter_sha256)
        if existing is not None:
            return _feed_result(conn, int(existing["id"]), store_path=store, already_imported=True)
        now = utc_now()
        with conn:
            feed_id = _insert_feed(
                conn,
                source=source_name,
                feed_format=fmt,
                source_path=path.resolve(),
                source_sha256=source_sha256,
                source_bytes=source_bytes,
                feed_timestamp=None,
                filters=normalised,
                filter_sha256=filter_sha256,
                metadata={"rows_seen": 0},
            )
            feed_timestamp: str | None = None
            if fmt == "malwarebazaar_sha256":
                seen, added, updated, skipped, rows_filtered, feed_timestamp = _import_mb_sha256(
                    conn, path,
                    source=source_name,
                    feed_format=fmt,
                    source_sha256=source_sha256,
                    source_bytes=source_bytes,
                    import_id=feed_id,
                    now=now,
                    warnings=warnings,
                    progress=(lambda count: progress(count, None)) if progress else None,
                    limit=normalised.get("limit"),
                )
            elif fmt == "malwarebazaar_recent":
                records, feed_timestamp, rows_read = _mb_recent_records(path, warnings)
                read = len(records)
                if progress:
                    progress(read, read)
                kept, rows_filtered = _apply_import_filters(records, normalised)
                added, updated = _upsert_records(
                    conn, kept, source=source_name, import_id=feed_id, now=now
                )
                seen = rows_read
                skipped = max(0, seen - added - updated)
            else:
                if fmt == "generic_csv":
                    records, feed_timestamp, seen = _read_generic_csv(path)
                else:
                    records, feed_timestamp, seen = _read_generic_json(path)
                if progress:
                    progress(len(records), len(records))
                kept, rows_filtered = _apply_import_filters(records, normalised)
                added, updated = _upsert_records(
                    conn, kept, source=source_name, import_id=feed_id, now=now
                )
                skipped = max(0, seen - added - updated)
            if not seen:
                raise IocError(f"IOC feed contained no rows: {path}")
            _finish_feed(
                conn, feed_id,
                rows_seen=seen, rows_added=added, rows_updated=updated,
                rows_skipped=skipped, rows_filtered=rows_filtered,
                warnings=warnings[:MAX_WARNINGS],
            )
            conn.execute(
                "UPDATE ioc_feeds SET feed_timestamp = ?, metadata_json = ? WHERE id = ?",
                (feed_timestamp, _json_dumps({"source_name": source_name}), feed_id),
            )
        return _feed_result(conn, feed_id, store_path=store, already_imported=False)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Evidence extraction and matching
# ---------------------------------------------------------------------------
def _matches_glob(patterns: Sequence[str], *, file_name: str, relative_path: str) -> bool:
    if not patterns:
        return False
    candidates = [file_name.lower(), relative_path.replace("\\", "/").lower()]
    for pattern in patterns:
        normalised = pattern.replace("\\", "/").lower()
        for candidate in candidates:
            if fnmatch.fnmatchcase(candidate, normalised):
                return True
    return False


def _iter_target_files(
    inputs: Sequence[str | Path],
    max_files: int,
    include_patterns: Sequence[str] = (),
    exclude_patterns: Sequence[str] = (),
) -> tuple[list[tuple[Path, str]], int, int]:
    files: list[tuple[Path, str]] = []
    skipped = 0
    filtered = 0
    seen: set[str] = set()
    for raw in inputs:
        path = Path(raw).expanduser()
        if not path.exists():
            raise IocError(f"Evidence path not found: {path}")
        if path.is_file():
            candidates = [(path, path.name)]
        elif path.is_dir():
            candidates = [
                (item, item.relative_to(path).as_posix())
                for item in sorted(path.rglob("*"))
                if item.is_file()
            ]
        else:
            skipped += 1
            continue
        for candidate, relative in candidates:
            resolved = candidate.resolve()
            key = os.path.normcase(str(resolved))
            if key in seen:
                continue
            seen.add(key)
            if include_patterns and not _matches_glob(
                include_patterns, file_name=resolved.name, relative_path=relative
            ):
                filtered += 1
                continue
            if exclude_patterns and _matches_glob(
                exclude_patterns, file_name=resolved.name, relative_path=relative
            ):
                filtered += 1
                continue
            if len(files) >= max_files:
                skipped += 1
                continue
            files.append((resolved, relative))
    return files, skipped, filtered


def _as_bool(value: Any, *, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"", "default"}:
            return default
        if lowered in {"0", "false", "no", "off"}:
            return False
        if lowered in {"1", "true", "yes", "on"}:
            return True
    return bool(value)


def _indicator_matches_match_filters(indicator: sqlite3.Row, filters: Mapping[str, Any]) -> bool:
    if not filters:
        return True
    families = filters.get("families")
    if families:
        family = str(indicator["malware_family"] or "").strip().lower()
        if family not in families:
            return False
    tags = filters.get("tags")
    if tags:
        parsed = _json_loads(indicator["tags_json"], [])
        row_tags = (
            {str(item).strip().lower() for item in parsed if str(item).strip()}
            if isinstance(parsed, list)
            else set()
        )
        if not row_tags.intersection(tags):
            return False
    file_types = filters.get("file_types")
    if file_types:
        file_type = str(indicator["file_type"] or "").strip().lower()
        if file_type not in file_types:
            return False
    min_confidence = filters.get("min_confidence")
    if min_confidence is not None:
        confidence = indicator["confidence"]
        if confidence is None or confidence < min_confidence:
            return False
    source_feed = filters.get("source_feed")
    if source_feed:
        feed = str(indicator["source_feed"] or "").strip().lower()
        if feed not in source_feed:
            return False
    return True


def extract_sha256_from_text(text: str) -> list[str]:
    """Deterministically extract unique lowercase SHA-256 values in order."""
    found: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])", text):
        value = match.group(0).lower()
        if value not in seen:
            seen.add(value)
            found.append(value)
    return found


def _clean_context(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > CONTEXT_MAX_CHARS:
        cleaned = cleaned[: CONTEXT_MAX_CHARS - 3] + "..."
    return cleaned


def _scan_file_content(path: Path, max_bytes: int) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    try:
        size = path.stat().st_size
    except OSError:
        return observations
    if size > max_bytes:
        return observations
    tail = b""
    offset = 0
    newlines_total = 0
    seen_keys: set[tuple[str, int, int]] = set()
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                data = tail + chunk
                base = offset - len(tail)
                tail_len = len(tail)
                for match in _SHA256_BYTES_RE.finditer(data):
                    abs_start = base + match.start()
                    abs_end = abs_start + 64
                    if abs_end <= offset:
                        continue
                    value = match.group(0).decode("ascii").lower()
                    if match.start() >= tail_len:
                        line = newlines_total + 1 + data[tail_len:match.start()].count(b"\n")
                    else:
                        line = newlines_total + 1 - data[match.start():tail_len].count(b"\n")
                    context_start = max(0, match.start() - CONTEXT_RADIUS)
                    context_end = min(len(data), match.end() + CONTEXT_RADIUS)
                    key = (value, line, abs_start)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    observations.append({
                        "value": value,
                        "line_number": int(line),
                        "byte_offset": int(abs_start),
                        "context": _clean_context(data[context_start:context_end]),
                    })
                newlines_total += chunk.count(b"\n")
                offset += len(chunk)
                tail = data[-63:] if len(data) >= 63 else data
    except OSError:
        return observations
    return observations


def _indicator_public(row: sqlite3.Row) -> dict[str, Any]:
    extra = _json_loads(row["extra_json"], {})
    tags = _json_loads(row["tags_json"], [])
    return {
        "type": row["indicator_type"],
        "value": row["value"],
        "malware_family": row["malware_family"],
        "signature": extra.get("signature") or row["malware_family"],
        "file_type": row["file_type"],
        "mime_type": row["mime_type"],
        "tags": tags if isinstance(tags, list) else [],
        "confidence": row["confidence"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "source_feed": row["source_feed"],
        "reference": row["reference"],
        "extra": extra if isinstance(extra, dict) else {},
    }


def _lookup_indicators(conn: sqlite3.Connection, values: Sequence[str]) -> dict[str, sqlite3.Row]:
    result: dict[str, sqlite3.Row] = {}
    unique = sorted(set(values))
    for start in range(0, len(unique), 500):
        chunk = unique[start:start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"SELECT * FROM ioc_indicators WHERE indicator_type = 'sha256' "
            f"AND value IN ({placeholders})",
            chunk,
        )
        for row in rows:
            result[row["value"]] = row
    return result


def scan_evidence(
    store_path: str | Path,
    inputs: Sequence[str | Path],
    *,
    case_name: str | None = None,
    hash_artifacts: bool = True,
    scan_content: bool = True,
    include_patterns: Any = None,
    exclude_patterns: Any = None,
    filters: Any = None,
    families: Any = None,
    tags: Any = None,
    file_types: Any = None,
    min_confidence: Any = None,
    source_feed: Any = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_text_scan_bytes: int = MAX_TEXT_SCAN_BYTES,
    max_artifact_hash_bytes: int = MAX_ARTIFACT_HASH_BYTES,
    progress: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    """Extract SHA-256 indicators from evidence and match them against the local store.

    Include/exclude glob patterns filter evidence files before hashing or
    content extraction. Indicator match filters suppress matching indicators
    from findings and ``ioc_matches``; their observations are still recorded.
    """
    if not inputs:
        raise IocError("No evidence paths were provided for IOC scanning.")
    include_list = _normalise_patterns(include_patterns, name="include_patterns")
    exclude_list = _normalise_patterns(exclude_patterns, name="exclude_patterns")
    match_filters = _normalise_match_filters(
        filters,
        families=families,
        tags=tags,
        file_types=file_types,
        min_confidence=min_confidence,
        source_feed=source_feed,
    )
    max_files_value = max(1, int(max_files))
    store = Path(store_path).expanduser().resolve()
    conn = connect_store(store, create=False)
    case_value = (case_name or "").strip()
    warnings: list[str] = []
    try:
        files, skipped_files, filtered_files = _iter_target_files(
            list(inputs), max_files_value, include_list, exclude_list
        )
        observations: list[dict[str, Any]] = []
        hashed_files = 0
        for index, (path, _relative) in enumerate(files):
            if progress is not None:
                progress(index, len(files), str(path))
            try:
                size = path.stat().st_size
            except OSError as error:
                warnings.append(f"{path}: unreadable ({error})")
                continue
            artifact_name = path.name
            try:
                evidence_sha = sha256_file(path) if hash_artifacts and size <= max_artifact_hash_bytes else None
            except OSError as error:
                evidence_sha = None
                warnings.append(f"{path}: hash failed ({error})")
            if hash_artifacts and size > max_artifact_hash_bytes:
                warnings.append(f"{path}: skipped file hash (larger than {max_artifact_hash_bytes} bytes)")
            if evidence_sha:
                hashed_files += 1
                observations.append({
                    "evidence_path": str(path),
                    "evidence_sha256": evidence_sha,
                    "evidence_kind": "file_sha256",
                    "artifact_name": artifact_name,
                    "value": evidence_sha,
                    "line_number": None,
                    "byte_offset": 0,
                    "context": f"artifact sha256 ({artifact_name})",
                })
            if scan_content:
                if size <= max_text_scan_bytes:
                    for hit in _scan_file_content(path, max_text_scan_bytes):
                        observations.append({
                            "evidence_path": str(path),
                            "evidence_sha256": evidence_sha,
                            "evidence_kind": "content_sha256",
                            "artifact_name": artifact_name,
                            "value": hit["value"],
                            "line_number": hit["line_number"],
                            "byte_offset": hit["byte_offset"],
                            "context": hit["context"],
                        })
                else:
                    warnings.append(f"{path}: skipped content scan (larger than {max_text_scan_bytes} bytes)")
        if progress is not None:
            progress(len(files), len(files), "")

        # Deduplicate observations by their natural key before writing.
        deduped: "OrderedDict[tuple[Any, ...], dict[str, Any]]" = OrderedDict()
        for obs in observations:
            key = (
                case_value, obs["evidence_path"], obs["evidence_kind"], obs["value"],
                obs["line_number"], obs["byte_offset"],
            )
            deduped[key] = obs
        observed_values = sorted({obs["value"] for obs in deduped.values()})
        indicators = _lookup_indicators(conn, observed_values)
        now = utc_now()

        matched_observations: list[tuple[dict[str, Any], sqlite3.Row]] = []
        suppressed_values: set[str] = set()
        filtered_observations = 0
        with conn:
            for obs in deduped.values():
                stored_line = obs["line_number"] if obs["line_number"] is not None else -1
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO ioc_observations(
                        case_name, evidence_path, evidence_sha256, evidence_kind,
                        artifact_name, value, line_number, byte_offset, context,
                        observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        case_value, obs["evidence_path"], obs["evidence_sha256"],
                        obs["evidence_kind"], obs["artifact_name"], obs["value"],
                        stored_line, obs["byte_offset"], obs["context"], now,
                    ),
                )
                if cursor.rowcount:
                    observation_id = int(cursor.lastrowid)
                else:
                    row = conn.execute(
                        """
                        SELECT id FROM ioc_observations
                         WHERE case_name = ? AND evidence_path = ? AND evidence_kind = ?
                           AND value = ? AND line_number = ? AND byte_offset = ?
                        """,
                        (
                            case_value, obs["evidence_path"], obs["evidence_kind"],
                            obs["value"], stored_line, obs["byte_offset"],
                        ),
                    ).fetchone()
                    if row is None:
                        continue
                    observation_id = int(row["id"])
                indicator = indicators.get(obs["value"])
                if indicator is None:
                    continue
                if not _indicator_matches_match_filters(indicator, match_filters):
                    filtered_observations += 1
                    suppressed_values.add(obs["value"])
                    continue
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ioc_matches(
                        observation_id, indicator_id, match_type, match_value,
                        malware_family, file_type, tags_json, confidence, created_at
                    ) VALUES (?, ?, 'sha256', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        observation_id, int(indicator["id"]), obs["value"],
                        indicator["malware_family"], indicator["file_type"],
                        indicator["tags_json"], indicator["confidence"], now,
                    ),
                )
                matched_observations.append((obs, indicator))

        findings_by_value: dict[str, dict[str, Any]] = {}
        for obs, indicator in matched_observations:
            value = obs["value"]
            finding = findings_by_value.get(value)
            if finding is None:
                finding = {
                    "indicator": _indicator_public(indicator),
                    "observations": [],
                }
                findings_by_value[value] = finding
            finding["observations"].append({
                "evidence_path": obs["evidence_path"],
                "evidence_sha256": obs["evidence_sha256"],
                "artifact_name": obs["artifact_name"],
                "evidence_kind": obs["evidence_kind"],
                "line_number": obs["line_number"],
                "byte_offset": obs["byte_offset"],
                "context": obs["context"],
            })
        findings = [findings_by_value[value] for value in sorted(findings_by_value)]
        for finding in findings:
            finding["observations"].sort(
                key=lambda item: (
                    item["evidence_path"], item["artifact_name"],
                    item["line_number"] if item["line_number"] is not None else -1,
                    item["byte_offset"] if item["byte_offset"] is not None else -1,
                )
            )
        matched_values = set(findings_by_value)
        filtered_values = suppressed_values - matched_values
        warnings = warnings[:MAX_WARNINGS]
        return {
            "schema": IOC_REPORT_SCHEMA,
            "local_only": True,
            "network_calls": 0,
            "store_path": str(store),
            "case_name": case_value or None,
            "inputs": [str(Path(item).expanduser()) for item in inputs],
            "filters": {
                "include_patterns": include_list,
                "exclude_patterns": exclude_list,
                "hash_artifacts": bool(hash_artifacts),
                "scan_content": bool(scan_content),
                "max_files": max_files_value,
                "families": match_filters.get("families", []),
                "tags": match_filters.get("tags", []),
                "file_types": match_filters.get("file_types", []),
                "min_confidence": match_filters.get("min_confidence"),
                "source_feed": match_filters.get("source_feed", []),
            },
            "summary": {
                "files_scanned": len(files),
                "files_hashed": hashed_files,
                "files_skipped": skipped_files,
                "files_filtered": filtered_files,
                "hashes_observed": len(observed_values),
                "matched_hashes": len(matched_values),
                "matched_observations": len(matched_observations),
                "filtered_hashes": len(filtered_values),
                "filtered_observations": filtered_observations,
                "unmatched_hashes": len(observed_values) - len(matched_values) - len(filtered_values),
            },
            "findings": findings,
            "unmatched_hashes": sorted(set(observed_values) - matched_values - filtered_values),
            "warnings": warnings,
            "generated_at": now,
        }
    finally:
        conn.close()


def render_ioc_markdown(report: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown summary of an IOC match report."""
    summary = report.get("summary", {})
    raw_filters = report.get("filters")
    filters: Mapping[str, Any] = raw_filters if isinstance(raw_filters, Mapping) else {}
    include_patterns = [str(item) for item in (filters.get("include_patterns") or [])]
    exclude_patterns = [str(item) for item in (filters.get("exclude_patterns") or [])]
    scan_content = filters.get("scan_content", True)
    match_parts: list[str] = []
    for key in ("families", "tags", "file_types"):
        values = filters.get(key) or []
        if values:
            match_parts.append(f"{key}={'|'.join(str(item) for item in values)}")
    if filters.get("min_confidence") is not None:
        match_parts.append(f"min_confidence={filters.get('min_confidence')}")
    source_feed = filters.get("source_feed") or []
    if source_feed:
        match_parts.append(f"source_feed={'|'.join(str(item) for item in source_feed)}")
    match_summary = "; ".join(match_parts)
    lines = [
        "# IOC Match Report",
        "",
        f"- Generated: {report.get('generated_at', '')}",
        f"- Case: {report.get('case_name') or '(unassigned)'}",
        f"- Local-only: {str(bool(report.get('local_only'))).lower()} (network calls: {report.get('network_calls', 0)})",
        f"- Files scanned: {summary.get('files_scanned', 0)}",
        f"- Files filtered by glob: {summary.get('files_filtered', 0)}",
        f"- Hashes observed: {summary.get('hashes_observed', 0)}",
        f"- Matched hashes: {summary.get('matched_hashes', 0)}",
        f"- Matched observations: {summary.get('matched_observations', 0)}",
        f"- Filtered hashes (suppressed): {summary.get('filtered_hashes', 0)}",
        f"- Filtered observations (suppressed): {summary.get('filtered_observations', 0)}",
        f"- Include patterns: {', '.join(include_patterns) or '(none)'}",
        f"- Exclude patterns: {', '.join(exclude_patterns) or '(none)'}",
        f"- Content scan: {'on' if scan_content else 'off'}",
        f"- Match filters: {match_summary or '(none)'}",
        "",
        "## Findings",
        "",
    ]
    findings = report.get("findings") or []
    if not findings:
        lines.append("No SHA-256 indicators matched the local IOC store.")
    for finding in findings:
        indicator = finding.get("indicator", {})
        tags = ", ".join(indicator.get("tags") or []) or "-"
        lines.extend([
            f"### {indicator.get('value', '')}",
            "",
            f"- Family/signature: {indicator.get('malware_family') or indicator.get('signature') or 'unknown'}",
            f"- File type: {indicator.get('file_type') or '-'}",
            f"- Tags: {tags}",
            f"- Source feed: {indicator.get('source_feed') or '-'}",
            f"- First seen: {indicator.get('first_seen') or '-'}",
            f"- Last seen: {indicator.get('last_seen') or '-'}",
            "- Observations:",
        ])
        for obs in finding.get("observations", []):
            location = obs.get("evidence_path", "")
            if obs.get("line_number") is not None:
                location += f":{obs['line_number']}"
            lines.append(f"  - {obs.get('evidence_kind', '')}: {location} — {obs.get('context') or ''}")
        lines.append("")
    warnings = report.get("warnings") or []
    if warnings:
        lines.extend(["## Warnings", ""])
        lines.extend(f"- {warning}" for warning in warnings)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Read-only query layer (indicators and match history)
# ---------------------------------------------------------------------------
def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _normalise_query_limit(limit: Any) -> int:
    value = _normalise_bounded_int(
        limit if limit is not None else DEFAULT_QUERY_LIMIT,
        name="limit",
        low=1,
        allow_blank=False,
    )
    assert value is not None
    return min(value, MAX_QUERY_LIMIT)


def _normalise_query_offset(offset: Any) -> int:
    value = _normalise_bounded_int(
        offset if offset is not None else 0,
        name="offset",
        low=0,
        allow_blank=False,
    )
    assert value is not None
    return value


def _normalise_hash_prefix(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    if not _HEX_PREFIX.match(text):
        raise IocError("Filter hash_prefix must be 1-64 hexadecimal characters.")
    return text


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalise_indicator_query_filters(filters: Any) -> dict[str, Any]:
    raw = _coerce_filters_mapping(filters, label="Indicator query filters")
    unknown = sorted(set(raw) - set(_INDICATOR_FILTER_KEYS))
    if unknown:
        raise IocError(
            f"Unknown indicator filter key(s): {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(_INDICATOR_FILTER_KEYS)}."
        )
    normalised: dict[str, Any] = {}
    hash_prefix = _normalise_hash_prefix(raw.get("hash_prefix"))
    if hash_prefix:
        normalised["hash_prefix"] = hash_prefix
    for key in ("family", "file_type", "source_feed"):
        value = _optional_text(raw.get(key))
        if value:
            normalised[key] = value
    tag = _optional_text(raw.get("tag"))
    if tag:
        normalised["tag"] = tag.lower()
    min_confidence = _normalise_bounded_int(
        raw.get("min_confidence"), name="min_confidence", low=0, high=100
    )
    if min_confidence is not None:
        normalised["min_confidence"] = min_confidence
    return normalised


def _normalise_match_query_filters(filters: Any) -> dict[str, Any]:
    raw = _coerce_filters_mapping(filters, label="Match query filters")
    unknown = sorted(set(raw) - set(_MATCH_QUERY_FILTER_KEYS))
    if unknown:
        raise IocError(
            f"Unknown match filter key(s): {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(_MATCH_QUERY_FILTER_KEYS)}."
        )
    normalised: dict[str, Any] = {}
    case_name = _optional_text(raw.get("case_name"))
    if case_name:
        normalised["case_name"] = case_name
    hash_prefix = _normalise_hash_prefix(raw.get("hash_prefix"))
    if hash_prefix:
        normalised["hash_prefix"] = hash_prefix
    for key in ("family", "file_type"):
        value = _optional_text(raw.get(key))
        if value:
            normalised[key] = value
    tag = _optional_text(raw.get("tag"))
    if tag:
        normalised["tag"] = tag.lower()
    min_confidence = _normalise_bounded_int(
        raw.get("min_confidence"), name="min_confidence", low=0, high=100
    )
    if min_confidence is not None:
        normalised["min_confidence"] = min_confidence
    evidence_kind_raw = _optional_text(raw.get("evidence_kind"))
    if evidence_kind_raw:
        evidence_kind = evidence_kind_raw.lower()
        if evidence_kind not in {"file_sha256", "content_sha256"}:
            raise IocError("Filter evidence_kind must be 'file_sha256' or 'content_sha256'.")
        normalised["evidence_kind"] = evidence_kind
    evidence_path = _optional_text(raw.get("evidence_path"))
    if evidence_path:
        normalised["evidence_path"] = evidence_path
    created_from = _normalise_timestamp_filter(
        raw.get("created_from"), name="created_from", end_of_day=False
    )
    created_to = _normalise_timestamp_filter(
        raw.get("created_to"), name="created_to", end_of_day=True
    )
    if created_from and created_to and created_from > created_to:
        raise IocError("Filter created_from must not be after created_to.")
    if created_from:
        normalised["created_from"] = created_from
    if created_to:
        normalised["created_to"] = created_to
    return normalised


_INDICATOR_SORTS: dict[str, str] = {
    "hash": "i.value ASC, i.id ASC",
    "hash_desc": "i.value DESC, i.id ASC",
    "family": "i.malware_family IS NULL ASC, i.malware_family COLLATE NOCASE ASC, i.value ASC",
    "family_desc": "i.malware_family IS NULL ASC, i.malware_family COLLATE NOCASE DESC, i.value ASC",
    "file_type": "i.file_type IS NULL ASC, i.file_type COLLATE NOCASE ASC, i.value ASC",
    "file_type_desc": "i.file_type IS NULL ASC, i.file_type COLLATE NOCASE DESC, i.value ASC",
    "confidence": "i.confidence IS NULL ASC, i.confidence ASC, i.value ASC",
    "confidence_desc": "i.confidence IS NULL ASC, i.confidence DESC, i.value ASC",
    "first_seen": "i.first_seen IS NULL ASC, i.first_seen ASC, i.value ASC",
    "first_seen_desc": "i.first_seen IS NULL ASC, i.first_seen DESC, i.value ASC",
    "last_seen": "i.last_seen IS NULL ASC, i.last_seen ASC, i.value ASC",
    "last_seen_desc": "i.last_seen IS NULL ASC, i.last_seen DESC, i.value ASC",
    "source_feed": "i.source_feed COLLATE NOCASE ASC, i.value ASC",
    "source_feed_desc": "i.source_feed COLLATE NOCASE DESC, i.value ASC",
    "updated_at": "i.updated_at IS NULL ASC, i.updated_at ASC, i.value ASC",
    "updated_at_desc": "i.updated_at IS NULL ASC, i.updated_at DESC, i.value ASC",
}

_MATCH_SORTS: dict[str, str] = {
    "newest": "m.created_at DESC, m.id DESC",
    "oldest": "m.created_at ASC, m.id ASC",
    "hash": "m.match_value COLLATE NOCASE ASC, m.id ASC",
    "hash_desc": "m.match_value COLLATE NOCASE DESC, m.id ASC",
    "family": "m.malware_family IS NULL ASC, m.malware_family COLLATE NOCASE ASC, m.id ASC",
    "family_desc": "m.malware_family IS NULL ASC, m.malware_family COLLATE NOCASE DESC, m.id ASC",
    "confidence": "m.confidence IS NULL ASC, m.confidence ASC, m.id ASC",
    "confidence_desc": "m.confidence IS NULL ASC, m.confidence DESC, m.id ASC",
    "case_name": "o.case_name COLLATE NOCASE ASC, m.id ASC",
    "case_name_desc": "o.case_name COLLATE NOCASE DESC, m.id ASC",
}

_MATCH_SELECT = """
    m.id AS id, m.observation_id AS observation_id, m.indicator_id AS indicator_id,
    m.match_type AS match_type, m.match_value AS match_value,
    m.malware_family AS malware_family, m.file_type AS file_type,
    m.tags_json AS tags_json, m.confidence AS confidence, m.created_at AS created_at,
    o.case_name AS case_name, o.evidence_path AS evidence_path,
    o.evidence_sha256 AS evidence_sha256, o.evidence_kind AS evidence_kind,
    o.artifact_name AS artifact_name, o.line_number AS line_number,
    o.byte_offset AS byte_offset, o.context AS context, o.observed_at AS observed_at,
    i.source_feed AS source_feed, i.reference AS reference
"""


def _indicator_query_item(row: sqlite3.Row) -> dict[str, Any]:
    item = _indicator_public(row)
    item["id"] = int(row["id"])
    item["reporter"] = row["reporter"]
    item["imported_at"] = row["imported_at"]
    item["updated_at"] = row["updated_at"]
    return item


def _match_query_item(row: sqlite3.Row) -> dict[str, Any]:
    tags = _json_loads(row["tags_json"], [])
    line_number = row["line_number"]
    return {
        "id": int(row["id"]),
        "match_id": int(row["id"]),
        "observation_id": int(row["observation_id"]),
        "indicator_id": int(row["indicator_id"]),
        "match_type": row["match_type"],
        "match_value": row["match_value"],
        "malware_family": row["malware_family"],
        "file_type": row["file_type"],
        "tags": tags if isinstance(tags, list) else [],
        "confidence": row["confidence"],
        "created_at": row["created_at"],
        "case_name": row["case_name"],
        "evidence_path": row["evidence_path"],
        "evidence_sha256": row["evidence_sha256"],
        "evidence_kind": row["evidence_kind"],
        "artifact_name": row["artifact_name"],
        "line_number": int(line_number) if line_number is not None and line_number >= 0 else None,
        "byte_offset": row["byte_offset"],
        "context": row["context"],
        "observed_at": row["observed_at"],
        "source_feed": row["source_feed"],
        "reference": row["reference"],
    }


def _indicator_query_plan(filters: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
    conditions: list[str] = []
    params: list[Any] = []
    hash_prefix = filters.get("hash_prefix")
    if hash_prefix:
        conditions.append("i.value LIKE ? ESCAPE '\\'")
        params.append(f"{_escape_like(str(hash_prefix))}%")
    if filters.get("family"):
        conditions.append("i.malware_family IS NOT NULL AND LOWER(i.malware_family) = ?")
        params.append(str(filters["family"]).lower())
    if filters.get("tag"):
        conditions.append("LOWER(COALESCE(i.tags_json, '')) LIKE ? ESCAPE '\\'")
        params.append(f'%"{_escape_like(str(filters["tag"]).lower())}"%')
    if filters.get("file_type"):
        conditions.append("i.file_type IS NOT NULL AND LOWER(i.file_type) = ?")
        params.append(str(filters["file_type"]).lower())
    if filters.get("source_feed"):
        conditions.append("LOWER(i.source_feed) = ?")
        params.append(str(filters["source_feed"]).lower())
    if filters.get("min_confidence") is not None:
        conditions.append("i.confidence IS NOT NULL AND i.confidence >= ?")
        params.append(int(filters["min_confidence"]))
    return conditions, params


def _match_query_plan(filters: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
    conditions: list[str] = []
    params: list[Any] = []
    if filters.get("case_name"):
        conditions.append("LOWER(COALESCE(o.case_name, '')) LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(str(filters['case_name']).lower())}%")
    if filters.get("hash_prefix"):
        conditions.append("m.match_value LIKE ? ESCAPE '\\'")
        params.append(f"{_escape_like(str(filters['hash_prefix']).lower())}%")
    if filters.get("family"):
        conditions.append("m.malware_family IS NOT NULL AND LOWER(m.malware_family) = ?")
        params.append(str(filters["family"]).lower())
    if filters.get("tag"):
        conditions.append("LOWER(COALESCE(m.tags_json, '')) LIKE ? ESCAPE '\\'")
        params.append(f'%"{_escape_like(str(filters["tag"]).lower())}"%')
    if filters.get("file_type"):
        conditions.append("m.file_type IS NOT NULL AND LOWER(m.file_type) = ?")
        params.append(str(filters["file_type"]).lower())
    if filters.get("min_confidence") is not None:
        conditions.append("m.confidence IS NOT NULL AND m.confidence >= ?")
        params.append(int(filters["min_confidence"]))
    if filters.get("evidence_kind"):
        conditions.append("o.evidence_kind = ?")
        params.append(str(filters["evidence_kind"]).lower())
    if filters.get("evidence_path"):
        conditions.append("LOWER(COALESCE(o.evidence_path, '')) LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(str(filters['evidence_path']).lower())}%")
    if filters.get("created_from"):
        conditions.append("substr(m.created_at, 1, 19) >= ?")
        params.append(str(filters["created_from"]))
    if filters.get("created_to"):
        conditions.append("substr(m.created_at, 1, 19) <= ?")
        params.append(str(filters["created_to"]))
    return conditions, params


def query_store(
    store_path: str | Path,
    *,
    target: str = "indicators",
    filters: Any = None,
    limit: Any = DEFAULT_QUERY_LIMIT,
    offset: Any = 0,
    sort: str | None = None,
) -> dict[str, Any]:
    """Read-only paginated browser query over indicators or match history."""
    target_name = str(target or "").strip().lower()
    if target_name not in {"indicators", "matches"}:
        raise IocError("Query target must be 'indicators' or 'matches'.")
    if target_name == "indicators":
        normalised_filters = _normalise_indicator_query_filters(filters)
        sort_map = _INDICATOR_SORTS
        default_sort = "hash"
    else:
        normalised_filters = _normalise_match_query_filters(filters)
        sort_map = _MATCH_SORTS
        default_sort = "newest"
    sort_name = str(sort or default_sort).strip().lower()
    if sort_name not in sort_map:
        raise IocError(
            f"Unsupported {target_name} sort: {sort!r}. "
            f"Allowed sorts: {', '.join(sorted(sort_map))}."
        )
    limit_value = _normalise_query_limit(limit)
    offset_value = _normalise_query_offset(offset)
    path = Path(store_path).expanduser().resolve()
    result: dict[str, Any] = {
        "schema": IOC_QUERY_SCHEMA,
        "local_only": True,
        "network_calls": 0,
        "read_only": True,
        "target": target_name,
        "store_path": str(path),
        "store_exists": path.is_file(),
        "total": 0,
        "count": 0,
        "limit": limit_value,
        "offset": offset_value,
        "sort": sort_name,
        "filters": normalised_filters,
        "items": [],
    }
    if not path.is_file():
        return result
    conn = connect_store(path, create=False)
    try:
        if target_name == "indicators":
            conditions, params = _indicator_query_plan(normalised_filters)
            where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM ioc_indicators i{where}", params
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"SELECT i.* FROM ioc_indicators i{where} "
                f"ORDER BY {sort_map[sort_name]} LIMIT ? OFFSET ?",
                [*params, limit_value, offset_value],
            ).fetchall()
            items = [_indicator_query_item(row) for row in rows]
        else:
            conditions, params = _match_query_plan(normalised_filters)
            where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
            from_sql = (
                " FROM ioc_matches m "
                "JOIN ioc_observations o ON o.id = m.observation_id "
                "LEFT JOIN ioc_indicators i ON i.id = m.indicator_id"
            )
            total = int(
                conn.execute(f"SELECT COUNT(*) {from_sql}{where}", params).fetchone()[0]
            )
            rows = conn.execute(
                f"SELECT {_MATCH_SELECT} {from_sql}{where} "
                f"ORDER BY {sort_map[sort_name]} LIMIT ? OFFSET ?",
                [*params, limit_value, offset_value],
            ).fetchall()
            items = [_match_query_item(row) for row in rows]
    finally:
        conn.close()
    result["total"] = total
    result["count"] = len(items)
    result["items"] = items
    return result


# ---------------------------------------------------------------------------
# Sidecar job handlers
# ---------------------------------------------------------------------------
def _merge_filter_inputs(payload: Mapping[str, Any], filter_keys: Sequence[str]) -> Any:
    raw_filters = payload.get("filters")
    if isinstance(raw_filters, Mapping) or raw_filters is None:
        merged: dict[str, Any] = dict(raw_filters or {})
        for key in filter_keys:
            if key in payload and payload.get(key) is not None:
                merged[key] = payload[key]
        return merged
    return raw_filters


def _store_path_for_job(ctx, payload: Mapping[str, Any]) -> Path:
    raw = (
        payload.get("store_path")
        or payload.get("ioc_store_path")
        or ctx.job.get("ioc_store_path")
        or os.environ.get(IOC_STORE_ENV_VAR)
    )
    if raw:
        candidate = Path(str(raw)).expanduser()
        if not candidate.is_absolute():
            candidate = ctx.workspace / candidate
        return candidate.resolve()
    return default_store_path(ctx.workspace).resolve()


def run_ioc_import(ctx) -> dict[str, Any]:
    payload = ctx.job.get("payload")
    if not isinstance(payload, Mapping):
        raise IocError("IOC import job requires a payload object.")
    raw_source = payload.get("source_path") or payload.get("path")
    if not raw_source:
        raise IocError("IOC import job requires payload.source_path.")
    source = Path(str(raw_source)).expanduser()
    if not source.is_absolute():
        resolved = ctx.resolve_path(str(raw_source))
        source = resolved if resolved is not None else (ctx.workspace / source)
    if not source.is_file():
        raise IocError(f"IOC feed file not found: {source}")
    store = _store_path_for_job(ctx, payload)
    feed_format = str(payload.get("format") or "auto").strip().lower()
    feed_source = payload.get("source")
    filters = _merge_filter_inputs(payload, _IMPORT_FILTER_KEYS)
    ctx.emit.phase("import", "Importing local IOC feed", 0.05)
    ctx.emit.log(f"Feed: {source.name} ({source.stat().st_size:,} bytes)")
    ctx.emit.log(f"Local IOC store: {store}")
    if isinstance(filters, Mapping) and filters:
        ctx.emit.log(f"Import filters: {json.dumps(dict(filters), sort_keys=True, default=str)}")

    def on_progress(done: int, total: int | None) -> None:
        value = min(0.95, 0.1 + 0.85 * (done / total)) if total else 0.5
        ctx.emit.progress(value, f"Imported {done:,} rows")

    result = import_feed(
        store, source, feed_format=feed_format, source=str(feed_source) if feed_source else None,
        filters=filters, progress=on_progress,
    )
    ctx.emit.log(
        f"Feed {result['format']}: seen={result['rows_seen']:,} added={result['rows_added']:,} "
        f"updated={result['rows_updated']:,} skipped={result['rows_skipped']:,} "
        f"filtered={result['rows_filtered']:,}"
    )
    for warning in result.get("warnings") or []:
        ctx.emit.log(f"Warning: {warning}", "warn")
    ctx.emit.phase("complete", "IOC feed import ready", 1.0)
    return result


def run_ioc_scan(ctx) -> dict[str, Any]:
    payload = ctx.job.get("payload")
    if not isinstance(payload, Mapping):
        raise IocError("IOC scan job requires a payload object.")
    raw_paths = payload.get("paths")
    inputs: list[str] = []
    if isinstance(raw_paths, list):
        inputs = [str(item) for item in raw_paths if str(item).strip()]
    elif raw_paths:
        inputs = [str(raw_paths)]
    if not inputs:
        single = payload.get("path") or payload.get("input_path") or payload.get("evidence_path")
        if single:
            inputs = [str(single)]
    if not inputs:
        raise IocError("IOC scan job requires payload.path or payload.paths.")
    resolved_inputs: list[Path] = []
    for raw in inputs:
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            resolved = ctx.resolve_path(raw)
            candidate = resolved if resolved is not None else (ctx.workspace / candidate)
        if not candidate.exists():
            raise IocError(f"Evidence path not found: {candidate}")
        resolved_inputs.append(candidate)
    store = _store_path_for_job(ctx, payload)
    if not store.is_file():
        raise IocError(
            f"IOC store not found: {store}. Import a local feed with ioc_import first."
        )
    case_name = payload.get("case_name") or payload.get("case")
    hash_artifacts = _as_bool(payload.get("hash_artifacts"), default=True)
    scan_content = _as_bool(payload.get("scan_content"), default=True)
    include_patterns = payload.get("include_patterns")
    exclude_patterns = payload.get("exclude_patterns")
    raw_max_files = payload.get("max_files")
    if raw_max_files is None or (isinstance(raw_max_files, str) and not raw_max_files.strip()):
        max_files = DEFAULT_MAX_FILES
    else:
        max_files_value = _normalise_bounded_int(
            raw_max_files, name="max_files", low=1, allow_blank=False
        )
        assert max_files_value is not None
        max_files = max_files_value
    scan_filters = _merge_filter_inputs(payload, _MATCH_FILTER_KEYS)
    ctx.emit.phase("scan", "Extracting SHA-256 indicators from evidence", 0.05)
    ctx.emit.log(f"Local IOC store: {store}")

    def on_progress(done: int, total: int, path_text: str) -> None:
        ratio = (done / total) if total else 0.0
        value = min(0.9, 0.05 + 0.85 * ratio)
        label = f"Scanning {done + 1}/{total}" if done < total else f"Scanned {total} files"
        ctx.emit.progress(value, label)

    ctx.emit.phase("match", "Matching observed hashes against the local IOC store", 0.92)
    result = scan_evidence(
        store, resolved_inputs, case_name=str(case_name) if case_name else None,
        hash_artifacts=hash_artifacts,
        scan_content=scan_content,
        include_patterns=include_patterns,
        exclude_patterns=exclude_patterns,
        filters=scan_filters,
        max_files=max_files,
        progress=on_progress,
    )
    summary = result["summary"]
    ctx.emit.log(
        f"Scanned {summary['files_scanned']} file(s): {summary['hashes_observed']} hash(es), "
        f"{summary['matched_hashes']} matched, {summary['filtered_hashes']} filtered, "
        f"{summary['files_filtered']} file(s) excluded by glob."
    )
    for warning in result.get("warnings") or []:
        ctx.emit.log(f"Warning: {warning}", "warn")
    result["report_markdown"] = render_ioc_markdown(result)
    ctx.emit.phase("complete", "IOC matching ready", 1.0)
    return result


def run_ioc_status(ctx) -> dict[str, Any]:
    """One-shot read-only store status/counts/feeds/facets."""
    payload = ctx.job.get("payload")
    if not isinstance(payload, Mapping):
        payload = {}
    store = _store_path_for_job(ctx, payload)
    summary = store_summary(store)
    return {
        "schema": IOC_STATUS_SCHEMA,
        "local_only": True,
        "network_calls": 0,
        "read_only": True,
        **summary,
    }


def run_ioc_query(ctx) -> dict[str, Any]:
    """One-shot read-only paginated query over indicators or match history."""
    payload = ctx.job.get("payload")
    if not isinstance(payload, Mapping):
        payload = {}
    store = _store_path_for_job(ctx, payload)
    target = str(payload.get("target") or "indicators")
    target_name = target.strip().lower()
    if target_name not in {"indicators", "matches"}:
        raise IocError("Query target must be 'indicators' or 'matches'.")
    filter_keys = _INDICATOR_FILTER_KEYS if target_name == "indicators" else _MATCH_QUERY_FILTER_KEYS
    filters = _merge_filter_inputs(payload, filter_keys)
    return query_store(
        store,
        target=target_name,
        filters=filters,
        limit=payload.get("limit", DEFAULT_QUERY_LIMIT),
        offset=payload.get("offset", 0),
        sort=payload.get("sort"),
    )
