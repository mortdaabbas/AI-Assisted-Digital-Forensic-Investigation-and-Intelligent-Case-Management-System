"""Build eventlog_features.json for one case from its .evtx files.

Exported EVTX files contain the full channel history, so the capture window must
be supplied explicitly; otherwise the model scores months of unrelated events.

Usage:
    python scripts\\build_eventlog_features.py --case Lab2 --evtx-dir path\\to\\evtx ^
        --meta path\\to\\test_meta.json
    python scripts\\build_eventlog_features.py --case Lab2 --evtx-dir path\\to\\evtx ^
        --start 2026-11-23T19:05:06Z --end 2026-11-23T19:15:36Z

Writes: data/parsed_json/<case>/eventlogs/eventlog_features.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import build_features  # noqa: E402


def meta_window(path: Path) -> tuple[str | None, str | None]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return payload.get("start_utc"), payload.get("end_utc")


INVISIBLE = "".join(
    chr(code) for code in (
        0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
    )
)


def clean_path(value: str) -> str:
    """Remove invisible bidi controls added by 'Copy as path'."""
    cleaned = value.strip().strip('"').strip("'")
    for char in INVISIBLE:
        cleaned = cleaned.replace(char, "")
    return cleaned.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build event log features for a case.")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    parser.add_argument(
        "--evtx-dir", required=True, help="directory containing .evtx files for this case"
    )
    parser.add_argument(
        "--meta", help="test_meta.json / part_meta.json with start_utc and end_utc"
    )
    parser.add_argument("--start", help="capture window start (ISO-8601 UTC)")
    parser.add_argument("--end", help="capture window end (ISO-8601 UTC)")
    args = parser.parse_args()

    args.evtx_dir = clean_path(args.evtx_dir)
    if args.meta:
        args.meta = clean_path(args.meta)

    evtx_dir = Path(args.evtx_dir)
    if not evtx_dir.is_dir():
        raise SystemExit(f"EVTX directory not found: {evtx_dir}")
    evtx_files = sorted(evtx_dir.glob("*.evtx"))
    if not evtx_files:
        raise SystemExit(f"No .evtx files found in: {evtx_dir}")

    start, end = args.start, args.end
    if args.meta:
        meta_start, meta_end = meta_window(Path(args.meta))
        start = start or meta_start
        end = end or meta_end

    if not start and not end:
        print("WARNING: no capture window supplied; counting the entire log history. "
              "Pass --meta or --start/--end for a meaningful score.")

    case_dir = PROJECT_ROOT / "data" / "parsed_json" / args.case
    out_dir = case_dir / "eventlogs"
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = build_features(evtx_dir, start_utc=start, end_utc=end,
                             case_label=args.case)
    target = out_dir / "eventlog_features.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Wrote {target}")
    print(f"Window: {payload['window_start']} .. {payload['window_end']}")
    print(f"Events: {payload['events_scanned']:,} scanned, "
          f"{payload['total_events']:,} inside window")
    print(f"Coverage: {payload['coverage']}")
    if payload.get("signals"):
        active = {k: v for k, v in payload["signals"].items() if v}
        if active:
            print(f"High-signal events: {active}")
    if payload.get("baseline_start"):
        print(f"Baseline: {payload['baseline_start']} .. {payload['baseline_end']} "
              f"({payload['baseline_total_events']:,} events)")
    if payload["missing_families"]:
        print(f"No events for: {', '.join(payload['missing_families'])}")


if __name__ == "__main__":
    main()
