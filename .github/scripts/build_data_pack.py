#!/usr/bin/env python3
"""Prepare and package a signed-schema Sync Data Pack for release.

Two stages are used so the release workflow can sign ``manifest.json`` with
``tauri signer sign`` between staging and zipping:

  prepare  stage payload/data/cases.db, JSON model artifacts and JSON result
           records under an output directory and write manifest.json
  package  verify staged hashes + manifest signature file presence, then build
           a deterministic zip containing manifest.json, manifest.json.sig and
           payload/**

The pack format is versioned and consumed by the Rust ``data_pack`` module.
No executable or script content is ever included.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

PACK_FORMAT = "forensic-sync-data-pack"
SCHEMA_VERSION = 1
THRESHOLDS = {"malicious": 80, "suspicious_high": 65, "suspicious_low": 55}
REMOVED_MODEL_TOKENS = (
    "host_web",
    "xgboost_host",
    "host_feature",
    "host_training",
    "host_model",
)
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_PACK_FILES = 4096
MAX_PACK_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
SAFE_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


class PackError(RuntimeError):
    """Raised when a data pack cannot be prepared or packaged safely."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            moment = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
            return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_created_at(value: str | None) -> str:
    if not value:
        return utc_now()
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as error:
        raise PackError(f"--created-at is not a valid ISO-8601 timestamp: {value!r}") from error
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc).replace(microsecond=0)
    return moment.isoformat().replace("+00:00", "Z")


def validate_version(value: str, label: str) -> str:
    text = value.strip()
    if not text or len(text) > 80:
        raise PackError(f"{label} must be a non-empty value of at most 80 characters.")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+")
    if any(char not in allowed for char in text):
        raise PackError(f"{label} contains unsupported characters: {text!r}")
    return text


def validate_source_database(db_path: Path) -> None:
    if not db_path.is_file():
        raise PackError(f"Source database not found: {db_path}")
    try:
        uri = "file:" + quote(db_path.resolve().as_posix(), safe="/:") + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as error:
        raise PackError(f"Could not open source database without modifying it: {error}") from error
    try:
        check = conn.execute("PRAGMA integrity_check").fetchall()
        if check != [("ok",)]:
            raise PackError(f"Source database failed PRAGMA integrity_check: {check!r}")
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        for required in ("cases", "runs", "models"):
            if required not in tables:
                raise PackError(f"Source database is missing the required '{required}' table.")
    except sqlite3.Error as error:
        raise PackError(f"Source database validation failed: {error}") from error
    finally:
        conn.close()


def safe_model_name(name: str) -> bool:
    lowered = name.lower()
    if not lowered.endswith(".json") or len(name) <= len(".json"):
        return False
    if any(token in lowered for token in REMOVED_MODEL_TOKENS):
        return False
    return all(ch.isascii() and (ch.isalnum() or ch in "._-") for ch in name)


def safe_payload_path(path: str) -> bool:
    """Mirror the Rust data_pack allowlist for archive member paths."""
    if (
        not path
        or len(path) > 260
        or path.startswith("/")
        or "\\" in path
        or "\0" in path
        or ":" in path
    ):
        return False
    parts = path.split("/")
    if len(parts) < 2 or parts[0] != "payload":
        return False
    for part in parts:
        if not part or part in (".", "..") or any(ch not in SAFE_PATH_CHARS for ch in part):
            return False
    if path == "payload/data/cases.db":
        return True
    if path.startswith("payload/backend/app/models/"):
        rest = path[len("payload/backend/app/models/") :]
        return bool(rest) and rest.endswith(".json") and "/" not in rest
    if path.startswith("payload/data/results/"):
        rest = path[len("payload/data/results/") :]
        return bool(rest) and rest.endswith(".json")
    return False


def collect_payload_files(
    source_db: Path,
    models_dir: Path | None,
    results_dir: Path | None,
    limit: int = MAX_FILE_BYTES,
) -> list[tuple[str, Path, bytes]]:
    """Return (archive path, source path, bytes) sorted by archive path."""
    items: list[tuple[str, Path, bytes]] = []

    def add(archive_path: str, source_path: Path) -> None:
        if not safe_payload_path(archive_path):
            raise PackError(f"Unsupported archive path for data pack: {archive_path!r}")
        size = source_path.stat().st_size
        if size > limit:
            raise PackError(f"{source_path} is {size} bytes, above the {limit} byte pack file limit.")
        data = source_path.read_bytes()
        if len(data) != size:
            raise PackError(f"{source_path} changed while it was being read.")
        items.append((archive_path, source_path, data))

    add("payload/data/cases.db", source_db)

    if models_dir is not None:
        if not models_dir.is_dir():
            raise PackError(f"Models directory not found: {models_dir}")
        for entry in sorted(models_dir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_file() or not safe_model_name(entry.name):
                continue
            add(f"payload/backend/app/models/{entry.name}", entry)

    if results_dir is not None:
        if not results_dir.is_dir():
            raise PackError(f"Results directory not found: {results_dir}")
        for entry in sorted(results_dir.rglob("*.json"), key=lambda p: p.as_posix().lower()):
            if not entry.is_file():
                continue
            relative = entry.relative_to(results_dir).as_posix()
            parts = relative.split("/")
            if any(
                not part
                or part in (".", "..")
                or any(ch not in SAFE_PATH_CHARS for ch in part)
                for part in parts
            ):
                raise PackError(f"Result path contains unsupported characters: {relative!r}")
            if any(token in relative.lower() for token in REMOVED_MODEL_TOKENS):
                continue
            add(f"payload/data/results/{relative}", entry)

    # The database snapshot is required; everything else is deterministic order.
    items.sort(key=lambda item: item[0])
    if len(items) > MAX_PACK_FILES:
        raise PackError(f"Data pack would contain {len(items)} files, above the {MAX_PACK_FILES} limit.")
    total_bytes = sum(len(data) for _path, _source, data in items)
    if total_bytes > MAX_PACK_UNCOMPRESSED_BYTES:
        raise PackError(
            f"Data pack payload is {total_bytes} bytes, above the {MAX_PACK_UNCOMPRESSED_BYTES} byte limit."
        )
    return items


def prepare_pack(
    source_db: Path,
    models_dir: Path | None,
    results_dir: Path | None,
    out_dir: Path,
    pack_version: str,
    app_version: str,
    source_commit: str,
    created_at: str,
    notes: str,
) -> dict[str, Any]:
    pack_version = validate_version(pack_version, "pack_version")
    app_version = validate_version(app_version, "app_version")
    source_commit = source_commit.strip() or "unknown"
    validate_source_database(source_db)
    items = collect_payload_files(source_db, models_dir, results_dir)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    manifest_files: list[dict[str, Any]] = []
    for archive_path, _source, data in items:
        target = out_dir.joinpath(*archive_path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        manifest_files.append(
            {
                "path": archive_path,
                "size": len(data),
                "sha256": sha256_bytes(data),
            }
        )

    manifest: dict[str, Any] = {
        "format": PACK_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "pack_version": pack_version,
        "app_version": app_version,
        "created_at": created_at,
        "source_commit": source_commit,
        "thresholds": THRESHOLDS,
        "notes": notes.strip()
        or "Signed Sync Data Pack produced by the AI-Assisted Digital Forensic Investigation and Intelligent Case Management System release workflow.",
        "files": manifest_files,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    (out_dir / "manifest.json").write_text(manifest_text, encoding="utf-8", newline="\n")
    return manifest


def validate_manifest_signature_file(path: Path) -> str:
    if not path.is_file():
        raise PackError(f"Manifest signature not found: {path}. Sign manifest.json before packaging.")
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        raise PackError("Manifest signature file is empty.")
    try:
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
    except Exception as error:  # noqa: BLE001
        raise PackError(f"Manifest signature is not valid base64-encoded minisign text: {error}") from error
    if "untrusted comment:" not in decoded or "trusted comment:" not in decoded:
        raise PackError("Manifest signature does not look like a minisign signature (missing comment lines).")
    return raw


def package_pack(pack_dir: Path, output_zip: Path) -> dict[str, Any]:
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        raise PackError(f"Staged manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("format") != PACK_FORMAT or manifest.get("schema_version") != SCHEMA_VERSION:
        raise PackError("Staged manifest.json has an unexpected format or schema_version.")
    pack_version = manifest.get("pack_version")
    app_version = manifest.get("app_version")
    if not isinstance(pack_version, str) or not isinstance(app_version, str):
        raise PackError("Staged manifest.json is missing pack_version or app_version.")
    validate_version(pack_version, "pack_version")
    validate_version(app_version, "app_version")
    signature_path = pack_dir / "manifest.json.sig"
    validate_manifest_signature_file(signature_path)

    files = manifest.get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_PACK_FILES:
        raise PackError("Staged manifest has no payload files or exceeds the file limit.")
    expected_paths = {"manifest.json", "manifest.json.sig"}
    total_bytes = 0
    for item in files:
        if not isinstance(item, dict):
            raise PackError("Staged manifest contains a malformed files entry.")
        relative = str(item.get("path", ""))
        if not safe_payload_path(relative):
            raise PackError(f"Manifest contains an unsupported or unsafe path: {relative!r}")
        if relative in expected_paths:
            raise PackError(f"Manifest lists duplicated path: {relative!r}")
        sha256 = str(item.get("sha256", "")).lower()
        if len(sha256) != 64 or any(ch not in "0123456789abcdef" for ch in sha256):
            raise PackError(f"Manifest has an invalid sha256 for: {relative!r}")
        size = item.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise PackError(f"Manifest has an invalid size for: {relative!r}")
        if size > MAX_PACK_UNCOMPRESSED_BYTES:
            raise PackError(f"Manifest file exceeds the pack size limit: {relative!r}")
        total_bytes += size
        if total_bytes > MAX_PACK_UNCOMPRESSED_BYTES:
            raise PackError("Staged payload exceeds the uncompressed data pack limit.")
        target = pack_dir.joinpath(*relative.split("/"))
        if not target.is_file():
            raise PackError(f"Staged payload file is missing: {relative}")
        data = target.read_bytes()
        if len(data) != size or sha256_bytes(data) != sha256:
            raise PackError(f"Staged payload file failed integrity verification: {relative}")
        expected_paths.add(relative)
    if "payload/data/cases.db" not in expected_paths:
        raise PackError("Staged payload is missing the required payload/data/cases.db snapshot.")

    actual_paths: set[str] = set()
    for entry in pack_dir.rglob("*"):
        if entry.is_file():
            actual_paths.add(entry.relative_to(pack_dir).as_posix())
    unexpected = sorted(actual_paths - expected_paths)
    if unexpected:
        raise PackError(
            "Staged pack directory contains unlisted files: " + ", ".join(unexpected[:8])
        )

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    temp_path = output_zip.with_suffix(output_zip.suffix + ".tmp")
    try:
        with zipfile.ZipFile(temp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for relative in sorted(expected_paths):
                source = pack_dir.joinpath(*relative.split("/"))
                data = source.read_bytes()
                info = zipfile.ZipInfo(relative, date_time=FIXED_ZIP_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = (0o100644 & 0xFFFF) << 16
                info.flag_bits |= 0x800
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        os.replace(temp_path, output_zip)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return {
        "zip": str(output_zip),
        "size": output_zip.stat().st_size,
        "sha256": sha256_file(output_zip),
        "manifest_sha256": sha256_file(manifest_path),
        "files": len(files),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    prep = sub.add_parser("prepare", help="Stage payload files and write manifest.json")
    prep.add_argument("--source-db", type=Path, required=True)
    prep.add_argument("--models-dir", type=Path)
    prep.add_argument("--results-dir", type=Path)
    prep.add_argument("--out-dir", type=Path, required=True)
    prep.add_argument("--pack-version", required=True)
    prep.add_argument("--app-version", required=True)
    prep.add_argument("--source-commit", default="")
    prep.add_argument("--created-at")
    prep.add_argument("--notes", default="")

    pkg = sub.add_parser("package", help="Verify staged pack and write deterministic zip")
    pkg.add_argument("--dir", type=Path, required=True)
    pkg.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            manifest = prepare_pack(
                source_db=args.source_db,
                models_dir=args.models_dir,
                results_dir=args.results_dir,
                out_dir=args.out_dir,
                pack_version=args.pack_version,
                app_version=args.app_version,
                source_commit=args.source_commit,
                created_at=normalize_created_at(args.created_at),
                notes=args.notes,
            )
            print(
                json.dumps(
                    {
                        "manifest": str(args.out_dir / "manifest.json"),
                        "files": len(manifest["files"]),
                        "pack_version": manifest["pack_version"],
                        "created_at": manifest["created_at"],
                    },
                    ensure_ascii=False,
                )
            )
            print(f"Sign next: {args.out_dir / 'manifest.json'}")
            return 0
        if args.command == "package":
            summary = package_pack(args.dir, args.output)
            print(json.dumps(summary, ensure_ascii=False))
            return 0
    except PackError as error:
        print(f"build_data_pack: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
