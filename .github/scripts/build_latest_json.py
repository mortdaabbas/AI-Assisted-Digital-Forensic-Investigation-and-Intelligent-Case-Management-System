#!/usr/bin/env python3
"""Build the Tauri updater latest.json manifest for a GitHub Release."""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
SAFE_ASSET_RE = re.compile(r"^[0-9A-Za-z._+-]+$")
SAFE_TAG_RE = re.compile(r"^[0-9A-Za-z._+-]+$")
VALID_CHANNELS = ("stable", "beta")
BETA_CHANNEL_TAG = "beta"


class LatestJsonError(RuntimeError):
    pass


def channel_for_version(version: str) -> str:
    """Return the release channel implied by a semver version."""
    normalized = version.strip().lstrip("v")
    if not SEMVER_RE.match(normalized):
        raise LatestJsonError(f"Version is not valid semver: {normalized!r}")
    core = normalized.split("+", 1)[0]
    return "beta" if "-" in core else "stable"


def channel_endpoint(repository: str, channel: str) -> str:
    """Return the public Tauri updater manifest endpoint for a channel."""
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repository):
        raise LatestJsonError(f"Repository must look like owner/name: {repository!r}")
    if channel == "stable":
        return f"https://github.com/{repository}/releases/latest/download/latest.json"
    if channel == "beta":
        return f"https://github.com/{repository}/releases/download/{BETA_CHANNEL_TAG}/latest.json"
    raise LatestJsonError(f"Unsupported release channel: {channel!r}")


def build_latest_json(
    version: str,
    tag: str,
    repository: str,
    asset_name: str,
    signature: str,
    notes: str,
    pub_date: str | None = None,
    channel: str | None = None,
) -> dict:
    version = version.strip().lstrip("v")
    if not SEMVER_RE.match(version):
        raise LatestJsonError(f"Version is not valid semver: {version!r}")
    expected_channel = channel_for_version(version)
    if channel is None:
        channel = expected_channel
    if channel not in VALID_CHANNELS:
        raise LatestJsonError(f"Unsupported release channel: {channel!r}")
    if channel != expected_channel:
        raise LatestJsonError(
            f"Version {version!r} belongs to the {expected_channel} channel, not {channel!r}."
        )
    tag = tag.strip()
    if not tag or not SAFE_TAG_RE.match(tag):
        raise LatestJsonError(f"Tag contains unsupported characters: {tag!r}")
    asset_name = asset_name.strip()
    if not asset_name or not SAFE_ASSET_RE.match(asset_name):
        raise LatestJsonError(f"Asset name contains unsupported characters: {asset_name!r}")
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repository):
        raise LatestJsonError(f"Repository must look like owner/name: {repository!r}")
    signature = signature.strip()
    if not signature or any(char.isspace() for char in signature):
        raise LatestJsonError("Signature file must contain a single non-empty base64 string.")
    try:
        import base64

        base64.b64decode(signature, validate=True)
    except Exception as error:  # noqa: BLE001
        raise LatestJsonError(f"Signature is not valid base64: {error}") from error
    if pub_date is None:
        pub_date = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    url = (
        f"https://github.com/{repository}/releases/download/"
        f"{quote(tag, safe='')}/{quote(asset_name, safe='')}"
    )
    return {
        "version": version,
        "notes": notes.strip(),
        "pub_date": pub_date,
        "platforms": {
            "windows-x86_64": {
                "signature": signature,
                "url": url,
            }
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--asset-name", required=True)
    parser.add_argument("--signature-file", type=Path, required=True)
    parser.add_argument("--notes-file", type=Path)
    parser.add_argument("--notes", default="")
    parser.add_argument("--pub-date")
    parser.add_argument("--channel", choices=VALID_CHANNELS)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        signature = args.signature_file.read_text(encoding="utf-8")
        notes = args.notes_file.read_text(encoding="utf-8") if args.notes_file else args.notes
        payload = build_latest_json(
            version=args.version,
            tag=args.tag,
            repository=args.repository,
            asset_name=args.asset_name,
            signature=signature,
            notes=notes,
            pub_date=args.pub_date,
            channel=args.channel,
        )
        channel = args.channel or channel_for_version(payload["version"])
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"Wrote {args.output} for version {payload['version']} ({channel} channel)")
        return 0
    except (LatestJsonError, OSError) as error:
        print(f"build_latest_json: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
