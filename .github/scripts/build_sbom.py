#!/usr/bin/env python3
"""Build a CycloneDX 1.5 JSON SBOM from the workstation lockfiles.

The SBOM is assembled offline from pinned dependency sources so the release
pipeline does not need an extra scanner download:

  * ``GUIWorkStation/package-lock.json`` (npm dependencies)
  * ``GUIWorkStation/src-tauri/Cargo.lock`` (third-party Rust crates, when present)
  * ``GUIWorkStation/engine/requirements*.txt`` (pinned Python dependencies)

Only component name, version and package URL are recorded; the output is
deterministic for identical inputs when ``SOURCE_DATE_EPOCH`` is set.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

REQUIREMENT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;#]+)$")


class SbomError(RuntimeError):
    """Raised when an input lockfile cannot be turned into SBOM components."""


def utc_now() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            moment = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
            return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def component(purl: str, name: str, version: str) -> dict[str, str]:
    return {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "purl": purl,
    }


def read_npm_components(lock_path: Path) -> list[dict[str, str]]:
    if not lock_path.is_file():
        raise SbomError(f"npm lockfile not found: {lock_path}")
    try:
        payload = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SbomError(f"Could not read npm lockfile {lock_path}: {error}") from error
    packages = payload.get("packages")
    components: list[dict[str, str]] = []
    if not isinstance(packages, dict):
        raise SbomError(f"npm lockfile has no lockfile v2/v3 'packages' map: {lock_path}")
    for key, meta in packages.items():
        if not key or not isinstance(meta, dict) or meta.get("link"):
            continue
        if "node_modules/" not in key:
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            continue
        purl = f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='')}"
        components.append(component(purl, name, version))
    if not components:
        raise SbomError(f"npm lockfile contains no packages: {lock_path}")
    return components


def read_cargo_components(lock_path: Path) -> list[dict[str, str]]:
    if not lock_path.is_file():
        raise SbomError(f"Cargo lockfile not found: {lock_path}")
    try:
        import tomllib
    except ImportError as error:  # pragma: no cover - Python 3.12+ always has tomllib
        raise SbomError(f"tomllib is unavailable in this Python: {error}") from error
    try:
        payload = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SbomError(f"Could not read Cargo lockfile {lock_path}: {error}") from error
    by_purl: dict[str, dict[str, str]] = {}
    for pkg in payload.get("package", []):
        if not isinstance(pkg, dict) or not pkg.get("source"):
            # Workspace crates have no source; only external dependencies are listed.
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            continue
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
        by_purl[purl] = component(purl, name, version)
    if not by_purl:
        raise SbomError(f"Cargo lockfile contains no external packages: {lock_path}")
    return list(by_purl.values())


def read_python_components(requirements_path: Path) -> list[dict[str, str]]:
    if not requirements_path.is_file():
        raise SbomError(f"Python requirements file not found: {requirements_path}")
    components: list[dict[str, str]] = []
    for raw in requirements_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = REQUIREMENT_RE.match(line)
        if not match:
            raise SbomError(
                f"Python requirement is not pinned as name==version in {requirements_path}: {raw!r}"
            )
        name, version = match.group(1), match.group(2)
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        purl = f"pkg:pypi/{quote(normalized, safe='')}@{quote(version, safe='')}"
        components.append(component(purl, name, version))
    if not components:
        raise SbomError(f"Python requirements file contains no pinned dependencies: {requirements_path}")
    return components


def merge_components(*groups: list[dict[str, str]]) -> list[dict[str, str]]:
    by_purl: dict[str, dict[str, str]] = {}
    for group in groups:
        for item in group:
            by_purl[item["purl"]] = item
    return [by_purl[purl] for purl in sorted(by_purl)]


def build_sbom(
    components: list[dict[str, str]],
    name: str = "forensic-workstation",
    version: str = "1.0.0-beta.1",
    timestamp: str | None = None,
) -> dict[str, Any]:
    if not components:
        raise SbomError("Cannot build an SBOM with zero components.")
    timestamp = timestamp or utc_now()
    digest = hashlib.sha256(
        "\n".join(item["purl"] for item in components).encode("utf-8")
    ).hexdigest()
    serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensic-sbom:{name}:{version}:{digest}"))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "forensic-workstation-sbom",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": name,
                "version": version,
            },
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-root", type=Path, default=default_root)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--name", default="forensic-workstation")
    parser.add_argument("--version", required=True)
    parser.add_argument("--timestamp")
    parser.add_argument(
        "--require-cargo-lock",
        action="store_true",
        help="Fail if GUIWorkStation/src-tauri/Cargo.lock is missing",
    )
    args = parser.parse_args(argv)

    root = args.repo_root.resolve()
    gui = root / "GUIWorkStation"
    try:
        groups = [
            read_npm_components(gui / "package-lock.json"),
            read_python_components(gui / "engine" / "requirements.txt"),
            read_python_components(gui / "engine" / "requirements-build.txt"),
        ]
        cargo_lock = gui / "src-tauri" / "Cargo.lock"
        if cargo_lock.is_file():
            groups.append(read_cargo_components(cargo_lock))
        elif args.require_cargo_lock:
            raise SbomError(f"Cargo lockfile not found: {cargo_lock}")
        else:
            print(f"build_sbom: warning: {cargo_lock} not found; Rust crates omitted", file=sys.stderr)
        components = merge_components(*groups)
        sbom = build_sbom(components, name=args.name, version=args.version, timestamp=args.timestamp)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(sbom, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"Wrote CycloneDX SBOM {args.output} with {len(components)} components")
        return 0
    except (SbomError, OSError) as error:
        print(f"build_sbom: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
