"""Developer CLI for the local-only IOC layer.

The IOC store is a user-local SQLite file and is never committed to the
repository or bundled into the seed database. No network calls are made.

Examples:
    python scripts\\ioc_tool.py import E:\\AI-dataset\\IOCs\\sha256_full.txt.zip ^
        --store E:\\AI-dataset\\ioc_work\\ioc_store.db

    python scripts\\ioc_tool.py import E:\\AI-dataset\\IOCs\\recent.csv ^
        --store E:\\AI-dataset\\ioc_work\\ioc_store.db --family AgentTesla --min-confidence 70

    python scripts\\ioc_tool.py scan E:\\evidence\\case01 --case Case01 ^
        --store E:\\AI-dataset\\ioc_work\\ioc_store.db --report out\\ioc_report.md

    python scripts\\ioc_tool.py status --store E:\\AI-dataset\\ioc_work\\ioc_store.db

    python scripts\\ioc_tool.py query indicators --store E:\\AI-dataset\\ioc_work\\ioc_store.db ^
        --family AgentTesla --sort confidence_desc --limit 25

    python scripts\\ioc_tool.py query matches --store E:\\AI-dataset\\ioc_work\\ioc_store.db ^
        --case Case01 --sort newest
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
    query_store,
    render_ioc_markdown,
    scan_evidence,
    store_summary,
)


def _add_import_filter_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--family", dest="families", action="append", default=None, help="Keep only this malware family (repeatable, any-of)")
    parser.add_argument("--tag", dest="tags", action="append", default=None, help="Keep only rows carrying this tag (repeatable, any-of)")
    parser.add_argument("--file-type", dest="file_types", action="append", default=None, help="Keep only this file type (repeatable, any-of)")
    parser.add_argument("--min-confidence", type=int, default=None, help="Keep only rows with confidence >= N (0-100)")
    parser.add_argument("--seen-since", default=None, help="Keep rows last/first seen at or after this ISO-8601 timestamp")
    parser.add_argument("--seen-until", default=None, help="Keep rows last/first seen at or before this ISO-8601 date/timestamp")
    parser.add_argument("--limit", type=int, default=None, help="Keep at most N matching rows")


def _add_scan_filter_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--include", dest="include_patterns", action="append", default=None, help="Only scan files matching this glob (repeatable)")
    parser.add_argument("--exclude", dest="exclude_patterns", action="append", default=None, help="Skip files matching this glob (repeatable, wins over --include)")
    parser.add_argument("--no-content", action="store_true", help="Skip content SHA-256 extraction")
    parser.add_argument("--family", dest="families", action="append", default=None, help="Only report matches in this malware family (repeatable)")
    parser.add_argument("--tag", dest="tags", action="append", default=None, help="Only report matches carrying this tag (repeatable)")
    parser.add_argument("--file-type", dest="file_types", action="append", default=None, help="Only report matches of this file type (repeatable)")
    parser.add_argument("--min-confidence", type=int, default=None, help="Only report matches with confidence >= N (0-100)")
    parser.add_argument("--source-feed", dest="source_feed", action="append", default=None, help="Only report matches from this source feed (repeatable)")


def _add_query_filter_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hash-prefix", default=None, help="Indicator hash prefix (1-64 hex characters)")
    parser.add_argument("--family", default=None, help="Exact malware family (case-insensitive)")
    parser.add_argument("--tag", default=None, help="Tag contained in the row's tags (case-insensitive)")
    parser.add_argument("--file-type", default=None, help="Exact file type (case-insensitive)")
    parser.add_argument("--min-confidence", type=int, default=None, help="Minimum confidence (0-100)")
    parser.add_argument("--source-feed", default=None, help="Indicator source feed (indicators target)")
    parser.add_argument("--case", dest="case_name", default=None, help="Case name substring (matches target)")
    parser.add_argument("--evidence-kind", default=None, choices=("file_sha256", "content_sha256"), help="Observed evidence kind (matches target)")
    parser.add_argument("--evidence-path", default=None, help="Evidence path substring (matches target)")
    parser.add_argument("--created-from", default=None, help="Match created at or after this ISO-8601 timestamp (matches target)")
    parser.add_argument("--created-to", default=None, help="Match created at or before this ISO-8601 date/timestamp (matches target)")


def _filters_from_args(args: argparse.Namespace, keys: tuple[str, ...]) -> dict[str, object]:
    filters: dict[str, object] = {}
    for key in keys:
        value = getattr(args, key, None)
        if value is not None:
            filters[key] = value
    return filters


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
    _add_import_filter_arguments(import_cmd)

    scan_cmd = sub.add_parser("scan", help="Extract SHA-256 indicators from evidence and match")
    scan_cmd.add_argument("paths", nargs="+", help="Evidence file(s) or folder(s)")
    scan_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")
    scan_cmd.add_argument("--case", default=None, help="Optional case name for observations")
    scan_cmd.add_argument("--no-file-hashes", action="store_true", help="Skip hashing artifact files")
    scan_cmd.add_argument("--max-files", type=int, default=20_000)
    scan_cmd.add_argument("--report", default=None, help="Write Markdown report to this path")
    scan_cmd.add_argument("--json-out", default=None, help="Write full JSON report to this path")
    _add_scan_filter_arguments(scan_cmd)

    status_cmd = sub.add_parser("status", help="Show local IOC store counts, feeds and facets")
    status_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")

    query_cmd = sub.add_parser("query", help="Query indicators or match history (read-only)")
    query_cmd.add_argument("target", choices=("indicators", "matches"), help="Store table to browse")
    query_cmd.add_argument("--store", required=True, help="Local IOC SQLite store path")
    query_cmd.add_argument("--limit", type=int, default=100, help="Page size (1-500, default 100)")
    query_cmd.add_argument("--offset", type=int, default=0, help="Row offset (default 0)")
    query_cmd.add_argument("--sort", default=None, help="Sort key (hash default for indicators, newest for matches)")
    _add_query_filter_arguments(query_cmd)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "import":
            filters = _filters_from_args(
                args,
                ("families", "tags", "file_types", "min_confidence", "seen_since", "seen_until", "limit"),
            )
            result = import_feed(
                args.store, args.source, feed_format=args.format, source=args.source_name,
                filters=filters or None,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "scan":
            if not Path(args.store).is_file():
                raise IocError(f"IOC store not found: {args.store}. Import a feed first.")
            filters = _filters_from_args(
                args, ("families", "tags", "file_types", "min_confidence", "source_feed")
            )
            result = scan_evidence(
                args.store, args.paths, case_name=args.case,
                hash_artifacts=not args.no_file_hashes,
                scan_content=not args.no_content,
                include_patterns=args.include_patterns,
                exclude_patterns=args.exclude_patterns,
                filters=filters or None,
                max_files=args.max_files,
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
        if args.command == "query":
            if args.target == "indicators":
                keys = ("hash_prefix", "family", "tag", "file_type", "source_feed", "min_confidence")
            else:
                keys = (
                    "case_name", "hash_prefix", "family", "tag", "file_type", "min_confidence",
                    "evidence_kind", "evidence_path", "created_from", "created_to",
                )
            filters = _filters_from_args(args, keys)
            result = query_store(
                args.store,
                target=args.target,
                filters=filters or None,
                limit=args.limit,
                offset=args.offset,
                sort=args.sort,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
    except IocError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
