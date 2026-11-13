"""Ingest helper: index artifact metadata and feature JSON into the case DB."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from . import store

FAMILY_BY_NAME = {
    "ntuser.dat": "registry",
    "usrclass.dat": "registry",
    "system": "registry",
    "software": "registry",
    "sam": "registry",
    "security": "registry",
    "amcache.hve": "registry",
    "$mft": "filesystem",
    "$usnjrnl:$j": "filesystem",
}

BROWSER_HINTS = (
    "history",
    "cookies",
    "webcache",
    "login data",
    "places.sqlite",
    "bookmarks",
    "favicons",
    "top sites",
)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def guess_family(name: str, rel_path: str | Path = "") -> str:
    lower = name.lower()
    rel = str(rel_path).lower().replace("\\", "/")

    if lower.endswith(".evtx"):
        return "eventlog"
    if lower.endswith(".pf"):
        return "execution"
    if lower in FAMILY_BY_NAME:
        return FAMILY_BY_NAME[lower]
    if lower.endswith(".lnk"):
        return "file_activity"
    if any(hint in lower for hint in BROWSER_HINTS):
        return "browser"
    if "usnjrnl" in lower or lower in {"$j", "$logfile", "$boot"}:
        return "filesystem"
    if "/prefetch/" in "/" + rel:
        return "execution"
    if "/winevt/" in "/" + rel:
        return "eventlog"
    if "/recent/" in "/" + rel:
        return "file_activity"
    if "/automaticdestinations/" in "/" + rel:
        return "file_activity"
    return "other"


def iter_artifact_rows(
    root: str | Path, hash_files: bool = False
) -> Iterable[dict[str, Any]]:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"Artifact directory not found: {root}")

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        stat = path.stat()
        rel = path.relative_to(root)
        suffix = path.suffix.lower().lstrip(".")
        yield {
            "family": guess_family(path.name, rel),
            "type": suffix or "file",
            "name": path.name,
            "path": str(rel).replace("\\", "/"),
            "ext": suffix,
            "sha256": sha256_file(path) if hash_files else None,
            "size_bytes": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(
                timespec="seconds"
            ),
            "metadata_json": json.dumps(
                {"source_root": str(root)}, ensure_ascii=False
            ),
        }


def feature_engine(path: str | Path) -> str:
    stem = Path(path).stem.lower()
    for engine in ("host_web", "memory", "eventlog", "cmdline"):
        if stem.startswith(engine):
            return engine
    return stem.replace("_features", "") or "unknown"


def discover_feature_files(case_dir: str | Path) -> list[Path]:
    case_dir = Path(case_dir)
    if not case_dir.exists():
        return []
    return sorted(
        path for path in case_dir.rglob("*.json") if "features" in path.stem.lower()
    )


def load_feature_payload(path: str | Path) -> dict[str, Any]:
    payload = json.loads(
        Path(path).read_text(encoding="utf-8-sig")
    )
    if not isinstance(payload, dict):
        raise ValueError(f"Feature file is not a JSON object: {path}")
    return payload


def ingest_case(
    conn,
    case: str,
    label: int | None = None,
    os_version: str | None = None,
    source: str | None = None,
    notes: str | None = None,
    artifacts_dir: str | Path | None = None,
    feature_files: Iterable[str | Path] | None = None,
    hash_files: bool = False,
) -> dict[str, Any]:
    """Index one case: registry row, artifact metadata, feature payloads."""
    case_id = store.upsert_case(
        conn, case, label=label, os_version=os_version, source=source, notes=notes
    )

    artifact_count = 0
    if artifacts_dir:
        artifact_count = store.add_artifacts(
            conn, case_id, iter_artifact_rows(artifacts_dir, hash_files=hash_files)
        )

    feature_ids: list[int] = []
    for feature_file in feature_files or []:
        payload = load_feature_payload(feature_file)
        feature_ids.append(
            store.record_features(
                conn,
                case_id,
                feature_engine(feature_file),
                payload,
            )
        )

    return {
        "case_id": case_id,
        "artifacts": artifact_count,
        "features": feature_ids,
    }
