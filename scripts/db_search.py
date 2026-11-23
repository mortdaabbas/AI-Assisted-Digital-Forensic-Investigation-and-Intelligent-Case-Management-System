"""Search the local case database from the command line.

Examples:
    python scripts/db_search.py stats
    python scripts/db_search.py cases --label 1
    python scripts/db_search.py artifacts --q chrome
    python scripts/db_search.py artifacts --family browser --label 1
    python scripts/db_search.py features --name suspicious_exec_paths --min 1
    python scripts/db_search.py runs --verdict MALICIOUS --min-risk 80
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, resolve_db_path  # noqa: E402
from app.db import store  # noqa: E402


def _cell(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.2f}"
    text = str(value).replace("\n", " ")
    return text if len(text) <= 48 else text[:45] + "..."


def _parse_labels(text) -> dict:
    if isinstance(text, dict):
        return text
    if not isinstance(text, str) or not text.strip():
        return {}
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _labels_text(counts: dict) -> str | None:
    parts = [
        f"{'mal' if key == '1' else 'ben'} {value}"
        for key, value in counts.items()
        if key in ("0", "1")
    ]
    return " · ".join(parts) if parts else None


def _status_text(counts: dict) -> str:
    status = str(counts.get("status") or "unknown")
    estimated = counts.get("estimated_rows")
    if estimated is not None and status in ("missing", "estimated"):
        return f"{status} (estimated {int(estimated):,})"
    return status


def print_table(items: list[dict], columns: list[tuple[str, str]]) -> None:
    if not items:
        print("No rows.")
        return
    headers = [header for _, header in columns]
    rows = [[_cell(item.get(key)) for key, _ in columns] for item in items]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    line = "  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))
    print(line)
    print("-" * len(line))
    for row in rows:
        print("  ".join(value.ljust(widths[i]) for i, value in enumerate(row)))


def dump(items) -> None:
    print(json.dumps(items, indent=2, ensure_ascii=False, default=str))


def main() -> None:
    parser = argparse.ArgumentParser(description="Search the case database.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p):
        p.add_argument("--json", action="store_true", help="output JSON")
        p.add_argument("--limit", type=int, default=50)
        p.add_argument("--offset", type=int, default=0)

    p_stats = sub.add_parser("stats", help="database summary")
    p_stats.add_argument("--json", action="store_true")

    p_cases = sub.add_parser("cases", help="list/search cases")
    p_cases.add_argument("--q", help="match name/source/notes")
    p_cases.add_argument("--label", type=int, choices=(0, 1))
    add_common(p_cases)

    p_art = sub.add_parser("artifacts", help="search indexed artifacts")
    p_art.add_argument("--q", help="full-text name/path search")
    p_art.add_argument("--family")
    p_art.add_argument("--ext")
    p_art.add_argument("--case")
    p_art.add_argument("--label", type=int, choices=(0, 1))
    add_common(p_art)

    p_feat = sub.add_parser("features", help="search feature sets")
    p_feat.add_argument("--case")
    p_feat.add_argument("--engine")
    p_feat.add_argument("--name", help="feature name filter")
    p_feat.add_argument("--min", type=float, dest="min_value")
    p_feat.add_argument("--max", type=float, dest="max_value")
    add_common(p_feat)

    p_runs = sub.add_parser("runs", help="search scoring runs")
    p_runs.add_argument("--case")
    p_runs.add_argument("--engine")
    p_runs.add_argument("--verdict")
    p_runs.add_argument("--min-risk", type=float, dest="min_risk")
    add_common(p_runs)

    p_alerts = sub.add_parser("alerts", help="search rule alerts")
    p_alerts.add_argument("--severity")
    p_alerts.add_argument("--rule")
    add_common(p_alerts)

    p_models = sub.add_parser("models", help="list trained models")
    p_models.add_argument("--engine")
    add_common(p_models)

    p_datasets = sub.add_parser("datasets", help="list tracked datasets")
    add_common(p_datasets)

    args = parser.parse_args()
    db_path = resolve_db_path(args.db)
    if not db_path.exists():
        raise SystemExit(f"Database not found: {db_path}\nRun: python scripts/db_init.py")

    conn = connect(db_path)
    try:
        if args.command == "stats":
            result = store.stats(conn, db_path=str(db_path))
            if args.json:
                dump(result)
                return
            print(f"Database : {result['db_path']}")
            for key in ("cases", "artifacts", "features", "runs", "alerts", "models"):
                print(f"{key:<10}: {result[key]}")
            print(f"labels   : {result['labels']}")
            print(f"verdicts : {result['verdicts']}")
            coverage = result.get("family_coverage") or []
            if coverage:
                covered = sum(1 for row in coverage if row["present"])
                print(f"coverage : {covered}/{len(coverage)} families")
                missing = [row["family"] for row in coverage if not row["present"]]
                if missing:
                    print(f"missing  : {', '.join(missing)}")
            if result["families"]:
                print("families :")
                for row in result["families"]:
                    print(f"  {row['family']:<12} {row['count']}")
            return

        if args.command == "cases":
            result = store.search_cases(
                conn, q=args.q, label=args.label, limit=args.limit, offset=args.offset
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("name", "Case"), ("label", "Label"),
                 ("os_version", "OS"), ("source", "Source"), ("created_at", "Created")],
            )
            print(f"\n{result['total']} case(s)")
            return

        if args.command == "artifacts":
            result = store.search_artifacts(
                conn,
                q=args.q,
                family=args.family,
                ext=args.ext,
                case=args.case,
                label=args.label,
                limit=args.limit,
                offset=args.offset,
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("name", "Name"), ("family", "Family"),
                 ("ext", "Ext"), ("size_bytes", "Bytes"), ("case_name", "Case"),
                 ("path", "Path")],
            )
            print(f"\n{result['total']} artifact(s)")
            return

        if args.command == "features":
            result = store.search_features(
                conn,
                case=args.case,
                engine=args.engine,
                name=args.name,
                min_value=args.min_value,
                max_value=args.max_value,
                limit=args.limit,
                offset=args.offset,
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("case_name", "Case"), ("engine", "Engine"),
                 ("completeness", "Complete"), ("created_at", "Created")],
            )
            print(f"\n{result['total']} feature set(s)")
            return

        if args.command == "runs":
            result = store.search_runs(
                conn,
                case=args.case,
                engine=args.engine,
                verdict=args.verdict,
                min_risk=args.min_risk,
                limit=args.limit,
                offset=args.offset,
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("case_name", "Case"), ("engine", "Engine"),
                 ("risk", "Risk"), ("verdict", "Verdict"), ("created_at", "Created")],
            )
            print(f"\n{result['total']} run(s)")
            return

        if args.command == "alerts":
            result = store.search_alerts(
                conn,
                severity=args.severity,
                rule=args.rule,
                limit=args.limit,
                offset=args.offset,
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("severity", "Severity"), ("rule", "Rule"),
                 ("message", "Message"), ("created_at", "Created")],
            )
            print(f"\n{result['total']} alert(s)")
            return

        if args.command == "models":
            result = store.search_models(
                conn, engine=args.engine, limit=args.limit, offset=args.offset
            )
            if args.json:
                dump(result)
                return
            print_table(
                result["items"],
                [("id", "ID"), ("engine", "Engine"), ("version", "Version"),
                 ("path", "Path"), ("trained_at", "Trained")],
            )
            print(f"\n{result['total']} model(s)")
            return

        if args.command == "datasets":
            result = store.search_datasets(
                conn, limit=args.limit, offset=args.offset
            )
            if args.json:
                dump(result)
                return
            items = []
            for item in result["items"]:
                counts = _parse_labels(item.get("label_counts_json"))
                items.append(
                    {
                        **item,
                        "labels": _labels_text(counts),
                        "status": _status_text(counts),
                        "origin": counts.get("origin") or item.get("path"),
                    }
                )
            print_table(
                items,
                [("id", "ID"), ("name", "Name"), ("rows", "Rows"),
                 ("labels", "Labels"), ("status", "Status"), ("origin", "Origin")],
            )
            print(f"\n{result['total']} dataset(s)")
            return
    finally:
        conn.close()


if __name__ == "__main__":
    main()
