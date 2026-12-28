#!/usr/bin/env python3
"""Render release changelog artifacts from GUIWorkStation/src/lib/changelog.json.

Outputs:
- updater notes for latest.json (bullet list shown in the app update dialog)
- GitHub release body (title, release date, changelog bullets)
- NSIS include consumed by the installer's What's new page
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CHANGELOG = REPO_ROOT / "GUIWorkStation" / "src" / "lib" / "changelog.json"
DEFAULT_NSIS_OUT = (
    REPO_ROOT / "GUIWorkStation" / "src-tauri" / "installer" / "changelog.generated.nsh"
)

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# NSIS classic string variables hold 1024 characters. Each bullet is sent as
# its own WM_SETTEXT/EM_REPLACESEL chunk, so keep every chunk comfortably below
# the limit and fail the release if an entry is too long to render safely.
NSIS_CHUNK_LIMIT = 900


class ChangelogError(RuntimeError):
    pass


def load_changelog(path: Path = DEFAULT_CHANGELOG) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ChangelogError(f"Could not read changelog {path}: {error}") from error
    if not isinstance(data, list) or not data:
        raise ChangelogError("Changelog must be a non-empty JSON array")
    releases: list[dict] = []
    seen_versions: set[str] = set()
    for index, entry in enumerate(data):
        where = f"changelog[{index}]"
        if not isinstance(entry, dict):
            raise ChangelogError(f"{where} must be an object")
        version = entry.get("version")
        label = entry.get("label")
        date = entry.get("date")
        changes = entry.get("changes")
        if not isinstance(version, str) or not SEMVER_RE.match(version):
            raise ChangelogError(f"{where}.version is not valid semver: {version!r}")
        if version in seen_versions:
            raise ChangelogError(f"Duplicate changelog version: {version}")
        seen_versions.add(version)
        if not isinstance(label, str) or not label.strip():
            raise ChangelogError(f"{where}.label must be a non-empty string")
        if not isinstance(date, str) or not DATE_RE.match(date):
            raise ChangelogError(f"{where}.date must be YYYY-MM-DD, got {date!r}")
        if not isinstance(changes, list) or not changes:
            raise ChangelogError(f"{where}.changes must be a non-empty array")
        normalized_changes: list[str] = []
        for change_index, change in enumerate(changes):
            if not isinstance(change, str):
                raise ChangelogError(
                    f"{where}.changes[{change_index}] must be a string"
                )
            text = change.strip()
            if not text:
                raise ChangelogError(
                    f"{where}.changes[{change_index}] must not be empty"
                )
            if "\n" in text or "\r" in text:
                raise ChangelogError(
                    f"{where}.changes[{change_index}] must be a single line"
                )
            normalized_changes.append(text)
        releases.append(
            {
                "version": version,
                "label": label.strip(),
                "date": date,
                "changes": normalized_changes,
            }
        )
    return releases


def select_release(releases: list[dict], version: str | None = None) -> dict:
    top = releases[0]
    if version is not None:
        normalized = version.strip().lstrip("v")
        if top["version"] != normalized:
            raise ChangelogError(
                "Top changelog entry "
                f"{top['version']!r} does not match release version {normalized!r}; "
                "update the first changelog.json entry before releasing."
            )
    return top


def render_updater_notes(release: dict) -> str:
    return "\n".join(f"- {change}" for change in release["changes"]) + "\n"


def render_github_body(release: dict) -> str:
    lines = [
        f"# Forensic Workstation {release['version']}",
        "",
        f"**Release date:** {release['date']}",
        "",
        f"## What's changed in {release['label']}",
        "",
    ]
    lines.extend(f"- {change}" for change in release["changes"])
    return "\n".join(lines) + "\n"


# NSIS is compiled from source that may be read in the Windows ANSI code page,
# so typographic punctuation is folded to ASCII before it reaches the script.
_NSIS_ASCII_FOLD = str.maketrans(
    {
        "\u2013": "-",
        "\u2014": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2022": "-",
        "\u00a0": " ",
    }
)


def nsis_escape(text: str) -> str:
    if "\r" in text or "\n" in text:
        raise ChangelogError("NSIS strings must be single-line")
    text = text.translate(_NSIS_ASCII_FOLD)
    try:
        text.encode("ascii")
    except UnicodeEncodeError as error:
        raise ChangelogError(
            f"Changelog text contains characters NSIS cannot render: {text!r}"
        ) from error
    return text.replace("$", "$$").replace('"', '$\\"')


def render_nsis_include(release: dict) -> str:
    bullets = [f"- {change}" for change in release["changes"]]
    lines = [
        "; Generated by .github/scripts/build_changelog.py from",
        "; GUIWorkStation/src/lib/changelog.json. Do not edit by hand.",
        f'!define FUI_CHANGELOG_VERSION "{nsis_escape(release["version"])}"',
        f'!define FUI_CHANGELOG_LABEL "{nsis_escape(release["label"])}"',
        f'!define FUI_CHANGELOG_DATE "{nsis_escape(release["date"])}"',
        "",
        "!macro FUI_CHANGELOG_FILL EDIT",
    ]
    first = bullets[0]
    if len(first) >= NSIS_CHUNK_LIMIT:
        raise ChangelogError(
            f"Changelog bullet is too long for NSIS ({len(first)} chars, limit "
            f"{NSIS_CHUNK_LIMIT}); split it in changelog.json."
        )
    lines.append(
        f'  SendMessage ${{EDIT}} ${{WM_SETTEXT}} 0 "STR:{nsis_escape(first)}"'
    )
    # NSIS $\r and $\n are literal CR/LF escapes in string operands; escape the
    # bullet text separately so its dollar signs (if any) stay literal.
    nsis_separator = "$\\r$\\n$\\r$\\n"
    for bullet in bullets[1:]:
        if len(nsis_separator) + len(bullet) >= NSIS_CHUNK_LIMIT:
            raise ChangelogError(
                f"Changelog bullet is too long for NSIS ({len(nsis_separator) + len(bullet)} "
                f"chars, limit {NSIS_CHUNK_LIMIT}); split it in changelog.json."
            )
        lines.append("  SendMessage ${EDIT} ${EM_SETSEL} -1 -1")
        lines.append(
            f'  SendMessage ${{EDIT}} ${{EM_REPLACESEL}} 0 '
            f'"STR:{nsis_separator}{nsis_escape(bullet)}"'
        )
    lines.append("!macroend")
    return "\n".join(lines) + "\n"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--changelog", type=Path, default=DEFAULT_CHANGELOG)
    parser.add_argument(
        "--version",
        help="Release version; must match the first (newest) changelog entry.",
    )
    parser.add_argument("--updater-notes-out", type=Path)
    parser.add_argument("--github-body-out", type=Path)
    parser.add_argument("--nsis-out", type=Path)
    args = parser.parse_args(argv)
    try:
        releases = load_changelog(args.changelog)
        release = select_release(releases, args.version)
        if args.updater_notes_out:
            write_text(args.updater_notes_out, render_updater_notes(release))
        if args.github_body_out:
            write_text(args.github_body_out, render_github_body(release))
        if args.nsis_out:
            write_text(args.nsis_out, render_nsis_include(release))
        print(
            f"Changelog {release['version']} ({release['date']}): "
            f"{len(release['changes'])} changes rendered"
        )
        return 0
    except (ChangelogError, OSError) as error:
        print(f"build_changelog: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
