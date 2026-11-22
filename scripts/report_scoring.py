"""Report scoring accuracy from the case database.

Verdicts are derived from each run's risk using the project thresholds
(80 MALICIOUS, 55 SUSPICIOUS, below 55 BENIGN) and compared with the
ground-truth labels stored by the scoring importer.

Usage:
    python scripts\\report_scoring.py
    python scripts\\report_scoring.py --json data\\results\\scoring_report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.db import connect, init_db  # noqa: E402
from app.db import store  # noqa: E402


def _pct(value) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _print_scope(title: str, scope: dict) -> None:
    alert = scope["alert"]
    strict = scope["strict"]
    print(f"\n{title} ({scope['n']} runs)")
    print(
        "  Alert   : "
        f"TP {alert['tp']}  FP {alert['fp']}  TN {alert['tn']}  FN {alert['fn']}  "
        f"precision {_pct(alert['precision'])}  recall {_pct(alert['recall'])}  "
        f"F1 {_pct(alert['f1'])}  accuracy {_pct(alert['accuracy'])}"
    )
    print(
        "  Strict  : "
        f"TP {strict['tp']}  FP {strict['fp']}  TN {strict['tn']}  FN {strict['fn']}  "
        f"precision {_pct(strict['precision'])}  recall {_pct(strict['recall'])}  "
        f"F1 {_pct(strict['f1'])}  accuracy {_pct(strict['accuracy'])}"
    )
    print(
        "  Truth   : "
        f"{scope['truth']['malicious']} malicious / {scope['truth']['benign']} benign"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate scoring runs against truth.")
    parser.add_argument("--db", help="database path (default: data/cases.db)")
    parser.add_argument("--json", help="write the full report as JSON")
    args = parser.parse_args()

    db_path = init_db(args.db)
    conn = connect(db_path)
    try:
        report = store.evaluate_scoring(conn)
    finally:
        conn.close()

    sample = report["sample"]
    print(f"Database : {db_path}")
    print(
        "Thresholds: "
        f"malicious >= {report['thresholds']['malicious']:.0f}, "
        f"suspicious >= {report['thresholds']['suspicious_medium']:.0f}, "
        "benign below that"
    )
    print(f"Sample   : {sample['labelled_runs']} labelled runs, "
          f"{sample['captures']} captures")
    print(f"Truth    : {sample['truth']['malicious']} malicious, "
          f"{sample['truth']['benign']} benign")
    print(f"Note     : {sample['note']}")

    _print_scope("Overall", report["overall"])
    for engine, scope in report["engines"].items():
        _print_scope(engine, scope)

    mismatches = report["mismatches"]
    print(f"\nStored verdicts differing from risk-derived thresholds: {len(mismatches)}")
    for item in mismatches[:10]:
        print(
            f"  {item['external_id']}: stored {item['stored_verdict']} "
            f"vs threshold {item['threshold_verdict']} (risk {item['risk']})"
        )

    if args.json:
        output = Path(args.json)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"\nWrote {output}")


if __name__ == "__main__":
    main()
