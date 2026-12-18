#!/usr/bin/env python3
"""Write a SHA256SUMS.txt file for all regular files in a directory."""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(directory: Path, output: Path) -> int:
    if not directory.is_dir():
        raise FileNotFoundError(f"Checksum directory not found: {directory}")
    entries = sorted(
        (entry for entry in directory.iterdir() if entry.is_file() and entry.name != output.name),
        key=lambda entry: entry.name,
    )
    lines = [f"{sha256_file(entry)}  {entry.name}\n" for entry in entries]
    output.write_text("".join(lines), encoding="utf-8", newline="\n")
    return len(entries)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    output = args.output or (args.dir / "SHA256SUMS.txt")
    try:
        count = write_checksums(args.dir, output)
        print(f"Wrote {output} with {count} checksums")
        return 0
    except OSError as error:
        print(f"build_checksums: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
