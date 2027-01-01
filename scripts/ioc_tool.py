"""Developer CLI for the local-only IOC layer.

The IOC store is a user-local SQLite file and is never committed to the
repository or bundled into the seed database. No network calls are made.

Examples:
    python scripts\\ioc_tool.py import E:\\AI-dataset\\IOCs\\sha256_full.txt.zip ^
        --store E:\\AI-dataset\\ioc_work\\ioc_store.db

    python scripts\\ioc_tool.py scan E:\\evidence\\case01 --case Case01 ^
        --store E:\\AI-dataset\\ioc_work\\ioc_store.db --report out\\ioc_report.md

    python scripts\\ioc_tool.py status --store E:\\AI-dataset\\ioc_work\\ioc_store.db
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = PROJECT_ROOT / "GUIWorkStation" / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from ioc_layer import (  # noqa: E402
    IocError,
    import_feed,
    render_ioc_markdown,
    scan_evidence,
    store_summary,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local-only IOC feed and evidence matcher")
    sub = parser.add_subparsers(dest="command", required=True)

    import_cmd = sub.add_parser("import", help="Import a local IOC feed file")
    import_cmd.add_argument("source", help="Feed path (.zip, .txt, .csv, .json)")
    import_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")
    import_cmd.add_argument(
        "--format", default="auto",
        choices=("auto", "malwarebazaar_sha256", "malwarebazaar_recent", "generic_csv", "generic_json"),
    )
    import_cmd.add_argument("--source-name", default=None, help="Override feed source name")

    scan_cmd = sub.add_parser("scan", help="Extract SHA-256 indicators from evidence and match")
    scan_cmd.add_argument("paths", nargs="+", help="Evidence file(s) or folder(s)")
    scan_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")
    scan_cmd.add_argument("--case", default=None, help="Optional case name for observations")
    scan_cmd.add_argument("--no-file-hashes", action="store_true", help="Skip hashing artifact files")
    scan_cmd.add_argument("--max-files", type=int, default=20_000)
    scan_cmd.add_argument("--report", default=None, help="Write Markdown report to this path")
    scan_cmd.add_argument("--json-out", default=None, help="Write full JSON report to this path")

    status_cmd = sub.add_parser("status", help="Show local IOC store counts and feeds")
    status_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "import":
            result = import_feed(args.store, args.source, feed_format=args.format, source=args.source_name)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "scan":
            if not Path(args.store).is_file():
                raise IocError(f"IOC store not found: {args.store}. Import a feed first.")
            result = scan_evidence(
                args.store, args.paths, case_name=args.case,
                hash_artifacts=not args.no_file_hashes, max_files=args.max_files,
            )
            markdown = render_ioc_markdown(result)
            if args.report:
                report_path = Path(args.report)
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(markdown, encoding="utf-8")
            if args.json_out:
                json_path = Path(args.json_out)
                json_path.parent.mkdir(parents=True, exist_ok=True)
                json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
            print(markdown)
            return 0
        if args.command == "status":
            print(json.dumps(store_summary(args.store), indent=2, ensure_ascii=False))
            return 0
    except IocError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
