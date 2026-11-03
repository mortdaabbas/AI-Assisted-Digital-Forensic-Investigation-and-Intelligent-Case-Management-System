"""Run the Volatility plugins that feed the 55-feature dump model and store their JSON.

Each plugin's raw JSON is written into the case directory so the parser can rebuild the
feature vector without re-analysing a 1 GB image.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PLUGINS = {
    "windows.pslist": "pslist.json",
    "windows.dlllist": "dlllist.json",
    "windows.handles": "handles.json",
    "windows.ldrmodules": "ldrmodules.json",
    "windows.malfind": "malfind.json",
    "windows.psxview": "psxview.json",
    "windows.modules": "modules.json",
    "windows.svcscan": "svcscan.json",
    "windows.callbacks": "callbacks.json",
    "windows.cmdline": "cmdline.json",
    "windows.netscan": "netscan.json",
}


def run_plugin(dump: Path, plugin: str) -> list[dict]:
    command = ["vol", "-f", str(dump), "-q", "-r", "json", plugin]
    started = time.time()
    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                               errors="replace")
    elapsed = time.time() - started
    if completed.returncode != 0:
        raise RuntimeError(f"{plugin} failed ({completed.returncode}):\n{completed.stderr[-2000:]}")
    text = completed.stdout.strip()
    if not text:
        print(f"  {plugin:<22} {elapsed:6.1f}s  (no rows)")
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{plugin} produced invalid JSON: {error}\n{text[:500]}") from error
    rows = payload if isinstance(payload, list) else [payload]
    print(f"  {plugin:<22} {elapsed:6.1f}s  {len(rows):>7} rows")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Volatility 3 and store plugin JSON.")
    parser.add_argument("dump", type=Path, help="raw memory image")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    parser.add_argument("--plugins", nargs="*", default=list(PLUGINS),
                        choices=list(PLUGINS), help="subset of plugins to run")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    args = parser.parse_args()

    dump = args.dump if args.dump.is_absolute() else PROJECT_ROOT / args.dump
    if not dump.exists():
        raise FileNotFoundError(dump)
    case_dir = PROJECT_ROOT / "data" / "parsed_json" / args.case
    case_dir.mkdir(parents=True, exist_ok=True)

    print(f"Volatility 3 -> {case_dir}  ({dump.name}, {dump.stat().st_size / 2**20:.0f} MB)")
    for plugin in args.plugins:
        target = case_dir / PLUGINS[plugin]
        if target.exists() and not args.force:
            print(f"  {plugin:<22} skipped (exists)")
            continue
        rows = run_plugin(dump, plugin)
        target.write_text(json.dumps(rows, indent=2, default=str), encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 - surface the failure clearly from a CLI script
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1) from error
