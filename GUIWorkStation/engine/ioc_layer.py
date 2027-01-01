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
"""
from __future__ import annotations

import csv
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

IOC_STORE_SCHEMA_VERSION = "ioc-store-v1"
IOC_REPORT_SCHEMA = "ioc-match-v1"
IOC_IMPORT_SCHEMA = "ioc-import-v1"
IOC_STORE_ENV_VAR = "IOC_STORE_PATH"

DEFAULT_STORE_RELATIVE = Path("data") / "ioc_store.db"
IMPORT_BATCH_SIZE = 5_000
MAX_TEXT_SCAN_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_HASH_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 20_000
CONTEXT_RADIUS = 48
CONTEXT_MAX_CHARS = 180
MAX_WARNINGS = 20

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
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
# Store schema
# ---------------------------------------------------------------------------
_STORE_SCHEMA = """
CREATE TABLE IF NOT EXISTS ioc_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ioc_feeds (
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
    warnings_json  TEXT,
    metadata_json  TEXT,
    UNIQUE(source, feed_format, source_sha256)
);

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

CREATE INDEX IF NOT EXISTS idx_ioc_indicators_type_family
    ON ioc_indicators(indicator_type, malware_family);
CREATE INDEX IF NOT EXISTS idx_ioc_indicators_family
    ON ioc_indicators(malware_family);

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

CREATE INDEX IF NOT EXISTS idx_ioc_observations_value
    ON ioc_observations(value);
CREATE INDEX IF NOT EXISTS idx_ioc_observations_case
    ON ioc_observations(case_name);
CREATE INDEX IF NOT EXISTS idx_ioc_observations_evidence
    ON ioc_observations(evidence_path);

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

CREATE INDEX IF NOT EXISTS idx_ioc_matches_indicator
    ON ioc_matches(indicator_id);
CREATE INDEX IF NOT EXISTS idx_ioc_matches_value
    ON ioc_matches(match_value);
"""


def default_store_path(workspace: str | Path | None = None) -> Path:
    raw = (os.environ.get(IOC_STORE_ENV_VAR) or "").strip()
    if raw:
        return Path(raw).expanduser()
    base = Path(workspace).expanduser() if workspace else Path.cwd()
    return base / DEFAULT_STORE_RELATIVE


def connect_store(store_path: str | Path, *, create: bool = True) -> sqlite3.Connection:
    path = Path(store_path).expanduser()
    if not create and not path.is_file():
        raise IocError(f"IOC store not found: {path}. Import a feed first.")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    if create:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(_STORE_SCHEMA)
        conn.execute(
            "INSERT INTO ioc_meta(key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (IOC_STORE_SCHEMA_VERSION,),
        )
        conn.commit()
    return conn


def init_store(store_path: str | Path) -> Path:
    path = Path(store_path).expanduser().resolve()
    conn = connect_store(path, create=True)
    conn.close()
    return path


def store_summary(store_path: str | Path) -> dict[str, Any]:
    path = Path(store_path).expanduser().resolve()
    if not path.is_file():
        return {
            "store_path": str(path),
            "exists": False,
            "schema_version": IOC_STORE_SCHEMA_VERSION,
            "feeds": [],
            "counts": {"indicators": 0, "sha256": 0, "families": 0, "observations": 0, "matches": 0},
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
        feeds = [dict(row) for row in conn.execute("SELECT * FROM ioc_feeds ORDER BY id DESC")]
        for feed in feeds:
            feed["warnings"] = _json_loads(feed.pop("warnings_json", None), [])
            feed["metadata"] = _json_loads(feed.pop("metadata_json", None), {})
        meta = dict(conn.execute("SELECT key, value FROM ioc_meta").fetchall())
    finally:
        conn.close()
    return {
        "store_path": str(path),
        "exists": True,
        "schema_version": meta.get("schema_version", IOC_STORE_SCHEMA_VERSION),
        "feeds": feeds,
        "counts": counts,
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
    metadata: Mapping[str, Any] | None = None,
) -> int:
    now = utc_now()
    cursor = conn.execute(
        """
        INSERT INTO ioc_feeds(
            source, feed_format, source_path, source_sha256, source_bytes,
            feed_timestamp, imported_at, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source, feed_format, str(source_path), source_sha256, source_bytes,
            feed_timestamp, now, _json_dumps(metadata or {}) if metadata else None,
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
    warnings: Sequence[str],
) -> None:
    conn.execute(
        """
        UPDATE ioc_feeds
           SET rows_seen = ?, rows_added = ?, rows_updated = ?,
               rows_skipped = ?, warnings_json = ?
         WHERE id = ?
        """,
        (
            rows_seen, rows_added, rows_updated, rows_skipped,
            _json_dumps(list(warnings)) if warnings else None, feed_id,
        ),
    )


def _existing_feed(conn: sqlite3.Connection, source: str, feed_format: str, sha: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM ioc_feeds WHERE source = ? AND feed_format = ? AND source_sha256 = ?",
        (source, feed_format, sha),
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
        "rows_seen": row["rows_seen"],
        "rows_added": row["rows_added"],
        "rows_updated": row["rows_updated"],
        "rows_skipped": row["rows_skipped"],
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
) -> tuple[int, int, int, int, str | None]:
    lines, comments = _iter_mb_sha256_lines(path)
    seen = added = updated = skipped = 0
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
    return seen, added, updated, skipped, feed_timestamp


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
    progress: Callable[[int, int | None], None] | None = None,
) -> dict[str, Any]:
    """Import a local IOC feed file into the SQLite store (idempotent by source hash)."""
    store = Path(store_path).expanduser().resolve()
    path = Path(source_path).expanduser()
    if not path.is_file():
        raise IocError(f"IOC feed file not found: {path}")
    fmt = (_detect_format(path) if feed_format == "auto" else feed_format.strip().lower())
    if fmt not in {
        "malwarebazaar_sha256", "malwarebazaar_recent", "generic_csv", "generic_json",
    }:
        raise IocError(f"Unsupported IOC feed format: {feed_format!r}")

    source_name = source or (
        "malwarebazaar" if fmt.startswith("malwarebazaar_") else f"local:{path.stem.lower()}"
    )
    source_sha256 = sha256_file(path)
    source_bytes = path.stat().st_size
    warnings: list[str] = []

    conn = connect_store(store, create=True)
    try:
        existing = _existing_feed(conn, source_name, fmt, source_sha256)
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
                metadata={"rows_seen": 0},
            )
            feed_timestamp: str | None = None
            if fmt == "malwarebazaar_sha256":
                seen, added, updated, skipped, feed_timestamp = _import_mb_sha256(
                    conn, path,
                    source=source_name,
                    feed_format=fmt,
                    source_sha256=source_sha256,
                    source_bytes=source_bytes,
                    import_id=feed_id,
                    now=now,
                    warnings=warnings,
                    progress=(lambda count: progress(count, None)) if progress else None,
                )
            elif fmt == "malwarebazaar_recent":
                records, feed_timestamp, rows_read = _mb_recent_records(path, warnings)
                read = len(records)
                if progress:
                    progress(read, read)
                added, updated = _upsert_records(
                    conn, records, source=source_name, import_id=feed_id, now=now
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
                added, updated = _upsert_records(
                    conn, records, source=source_name, import_id=feed_id, now=now
                )
                skipped = max(0, seen - added - updated)
            if not seen:
                raise IocError(f"IOC feed contained no rows: {path}")
            _finish_feed(
                conn, feed_id,
                rows_seen=seen, rows_added=added, rows_updated=updated,
                rows_skipped=skipped, warnings=warnings[:MAX_WARNINGS],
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
def _iter_target_files(inputs: Sequence[str | Path], max_files: int) -> tuple[list[Path], int]:
    files: list[Path] = []
    skipped = 0
    seen: set[str] = set()
    for raw in inputs:
        path = Path(raw).expanduser()
        if not path.exists():
            raise IocError(f"Evidence path not found: {path}")
        if path.is_file():
            candidates = [path]
        elif path.is_dir():
            candidates = sorted(item for item in path.rglob("*") if item.is_file())
        else:
            skipped += 1
            continue
        for candidate in candidates:
            key = os.path.normcase(str(candidate.resolve()))
            if key in seen:
                continue
            if len(files) >= max_files:
                skipped += 1
                continue
            seen.add(key)
            files.append(candidate.resolve())
    return files, skipped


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
    max_files: int = DEFAULT_MAX_FILES,
    max_text_scan_bytes: int = MAX_TEXT_SCAN_BYTES,
    max_artifact_hash_bytes: int = MAX_ARTIFACT_HASH_BYTES,
    progress: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    """Extract SHA-256 indicators from evidence and match them against the local store."""
    if not inputs:
        raise IocError("No evidence paths were provided for IOC scanning.")
    store = Path(store_path).expanduser().resolve()
    conn = connect_store(store, create=False)
    case_value = (case_name or "").strip()
    warnings: list[str] = []
    try:
        files, skipped_files = _iter_target_files(list(inputs), max(1, int(max_files)))
        observations: list[dict[str, Any]] = []
        hashed_files = 0
        scanned_files = 0
        for index, path in enumerate(files):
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
            if size <= max_text_scan_bytes:
                scanned_files += 1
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
        warnings = warnings[:MAX_WARNINGS]
        return {
            "schema": IOC_REPORT_SCHEMA,
            "local_only": True,
            "network_calls": 0,
            "store_path": str(store),
            "case_name": case_value or None,
            "inputs": [str(Path(item).expanduser()) for item in inputs],
            "summary": {
                "files_scanned": len(files),
                "files_hashed": hashed_files,
                "files_skipped": skipped_files,
                "hashes_observed": len(observed_values),
                "matched_hashes": len(matched_values),
                "matched_observations": len(matched_observations),
                "unmatched_hashes": len(observed_values) - len(matched_values),
            },
            "findings": findings,
            "unmatched_hashes": sorted(set(observed_values) - matched_values),
            "warnings": warnings,
            "generated_at": now,
        }
    finally:
        conn.close()


def render_ioc_markdown(report: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown summary of an IOC match report."""
    summary = report.get("summary", {})
    lines = [
        "# IOC Match Report",
        "",
        f"- Generated: {report.get('generated_at', '')}",
        f"- Case: {report.get('case_name') or '(unassigned)'}",
        f"- Local-only: {str(bool(report.get('local_only'))).lower()} (network calls: {report.get('network_calls', 0)})",
        f"- Files scanned: {summary.get('files_scanned', 0)}",
        f"- Hashes observed: {summary.get('hashes_observed', 0)}",
        f"- Matched hashes: {summary.get('matched_hashes', 0)}",
        f"- Matched observations: {summary.get('matched_observations', 0)}",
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
# Sidecar job handlers
# ---------------------------------------------------------------------------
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
    ctx.emit.phase("import", "Importing local IOC feed", 0.05)
    ctx.emit.log(f"Feed: {source.name} ({source.stat().st_size:,} bytes)")
    ctx.emit.log(f"Local IOC store: {store}")

    def on_progress(done: int, total: int | None) -> None:
        value = min(0.95, 0.1 + 0.85 * (done / total)) if total else 0.5
        ctx.emit.progress(value, f"Imported {done:,} rows")

    result = import_feed(
        store, source, feed_format=feed_format, source=str(feed_source) if feed_source else None,
        progress=on_progress,
    )
    ctx.emit.log(
        f"Feed {result['format']}: seen={result['rows_seen']:,} added={result['rows_added']:,} "
        f"updated={result['rows_updated']:,} skipped={result['rows_skipped']:,}"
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
    hash_artifacts = payload.get("hash_artifacts", True)
    max_files = int(payload.get("max_files") or DEFAULT_MAX_FILES)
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
        hash_artifacts=bool(hash_artifacts), max_files=max_files, progress=on_progress,
    )
    summary = result["summary"]
    ctx.emit.log(
        f"Scanned {summary['files_scanned']} file(s): {summary['hashes_observed']} hash(es), "
        f"{summary['matched_hashes']} matched."
    )
    for warning in result.get("warnings") or []:
        ctx.emit.log(f"Warning: {warning}", "warn")
    result["report_markdown"] = render_ioc_markdown(result)
    ctx.emit.phase("complete", "IOC matching ready", 1.0)
    return result
