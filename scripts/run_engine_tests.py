"""One-command runner for the Event Log, Host and Memory ML engines.

Select one or more engines; the wrapper runs the preparation scripts each one
needs, scores the capture, applies the corroboration policy, and writes a single
evidence JSON.

Usage
-----
    # Event Log only (needs the EVTX folder + capture window)
    python scripts\\run_engine_tests.py -e --case Case01 ^
        --evtx-dir E:\\cases\\Case01\\EvtxExport --meta E:\\cases\\Case01\\test_meta.json

    # Memory only (needs the raw dump; Volatility 3 `vol` on PATH)
    python scripts\\run_engine_tests.py -m --case Case01 ^
        --dump E:\\cases\\Case01\\Memory\\mem.raw

    # Host only (needs the KAPE "C" tree)
    python scripts\\run_engine_tests.py -H --case Case01 ^
        --host-dir E:\\cases\\Case01\\KAPE_Out\\C

    # All three at once
    python scripts\\run_engine_tests.py -e -m -H --case Case01 ^
        --evtx-dir ... --meta ... --dump ... --host-dir ...

Outputs
-------
    data/results/<case>_engine_results.json     combined evidence
    data/parsed_json/<case>/...                 Event Log features and Volatility JSON

The raw memory image and the host tree are read in place; nothing is copied.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.engines.memory_engine import verdict_for  # noqa: E402
from app.engines.policy import assess_case  # noqa: E402
from build_host_features import extract_features  # noqa: E402
from score_test_samples import (  # noqa: E402
    model_audit,
    score_eventlog,
    score_memory,
)

MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
RESULTS_DIR = PROJECT_ROOT / "data" / "results"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# "Copy as path" in some Windows tools prefixes the path with invisible bidi
# controls such as U+202A. They make Path(...) point at a non-existent file and
# used to produce a silent zero-event score, so strip them up front.
INVISIBLE = "".join(
    chr(code) for code in (
        0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
    )
)


def clean_path(value: str) -> str:
    cleaned = value.strip().strip('"').strip("'")
    for char in INVISIBLE:
        cleaned = cleaned.replace(char, "")
    return cleaned.strip()



def run_step(label: str, command: list[str]) -> None:
    print(f"\n--- {label} ---")
    print("  " + " ".join(command))
    subprocess.run(command, cwd=PROJECT_ROOT, check=True)


def score_host_dir(host_dir: Path, case: str) -> dict:
    """Extract the 15 features from a KAPE C tree and score the Host model."""
    import pandas as pd
    import xgboost as xgb

    if not host_dir.exists():
        return {"available": False, "reason": f"missing host directory {host_dir}"}

    features = extract_features(host_dir, 0, case)
    stats = json.loads((MODELS_DIR / "host_feature_stats.json").read_text(encoding="utf-8"))
    names = stats["feature_names"]
    model = xgb.XGBClassifier()
    model.load_model(MODELS_DIR / "xgboost_host_model.json")

    row = pd.Series({name: float(features[name]) for name in names}).to_frame().T
    probability = float(model.predict_proba(row)[0, 1])
    risk = round(probability * 100.0, 2)
    verdict, level = verdict_for(risk)

    return {
        "available": True,
        "features": {name: features[name] for name in names},
        "probabilities": {"malicious": round(probability, 6)},
        "risk_score": risk,
        "verdict": verdict,
        "threat_level": level,
        "corroborated": False,
        "corroboration_reasons": [],
        "model_used": "xgboost_host_model.json (15 features)",
        "note": (
            "Host features are lifetime aggregate counts, not windowed. The "
            "model is aggregate-only and cannot lift a case to CRITICAL by "
            "itself; it needs Event Log or Memory corroboration."
        ),
    }


def read_window(case: str) -> dict:
    path = PROJECT_ROOT / "data" / "parsed_json" / case / "eventlogs" / "eventlog_features.json"
    if not path.exists():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return {
        "start": payload.get("window_start"),
        "end": payload.get("window_end"),
        "minutes": payload.get("window_minutes"),
        "baseline_start": payload.get("baseline_start"),
        "baseline_end": payload.get("baseline_end"),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the Event Log, Host and/or Memory ML engines for one capture "
            "and write a combined evidence JSON."
        )
    )
    parser.add_argument("-e", "--eventlog", action="store_true",
                        help="run the Event Log engine")
    parser.add_argument("-m", "--memory", action="store_true",
                        help="run the Memory engine (requires Volatility 3 `vol`)")
    parser.add_argument("-H", "--host", action="store_true",
                        help="run the Host engine")
    parser.add_argument("--case", required=True,
                        help="case name; used for data/parsed_json/<case> and output")
    parser.add_argument("--evtx-dir", help="folder containing the case .evtx files (-e)")
    parser.add_argument("--meta", help="test_meta.json / part_meta.json with the window (-e)")
    parser.add_argument("--start", help="capture window start, ISO-8601 UTC (-e)")
    parser.add_argument("--end", help="capture window end, ISO-8601 UTC (-e)")
    parser.add_argument("--dump", help="raw memory image path (-m)")
    parser.add_argument("--host-dir", help="KAPE 'C' tree for the host features (-H)")
    parser.add_argument("--label", default="unknown",
                        choices=("malicious", "benign", "unknown"),
                        help="ground-truth label for the evidence file (metadata only)")
    parser.add_argument("--output", help="output JSON (default data/results/<case>_engine_results.json)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing Volatility JSON")
    parser.add_argument("--no-detail", action="store_true",
                        help="skip the readable per-engine pipeline reports")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    for attribute in ("evtx_dir", "meta", "dump", "host_dir", "output"):
        value = getattr(args, attribute)
        if value:
            setattr(args, attribute, clean_path(value))

    selected = {
        "eventlog": args.eventlog,
        "memory": args.memory,
        "host": args.host,
    }
    if not any(selected.values()):
        parser.error("select at least one engine: -e, -m and/or -H")

    # Validate every input before running anything. A typo or an invisible
    # bidi character used to look like a successful zero-event score.
    if args.eventlog:
        if not args.evtx_dir:
            parser.error("-e/--eventlog requires --evtx-dir")
        evtx_dir = Path(args.evtx_dir)
        if not evtx_dir.is_dir():
            parser.error(f"--evtx-dir is not a directory: {evtx_dir}")
        evtx_files = sorted(evtx_dir.glob("*.evtx"))
        if not evtx_files:
            parser.error(f"no .evtx files in --evtx-dir: {evtx_dir}")
        if not (args.meta or (args.start and args.end)):
            parser.error(
                "-e requires --meta or both --start and --end; counting the "
                "whole log history is not a valid capture score"
            )
        if args.meta and not Path(args.meta).is_file():
            parser.error(f"--meta not found: {args.meta}")
        print(f"Event Log input: {len(evtx_files)} .evtx files in {evtx_dir}")

    if args.memory:
        if not args.dump:
            parser.error("-m/--memory requires --dump")
        dump_path = Path(args.dump)
        if not dump_path.is_absolute():
            dump_path = PROJECT_ROOT / dump_path
        if not dump_path.is_file():
            parser.error(f"--dump not found: {dump_path}")

    if args.host:
        if not args.host_dir:
            parser.error("-H/--host requires --host-dir")
        if not Path(args.host_dir).is_dir():
            parser.error(f"--host-dir is not a directory: {args.host_dir}")

    python = sys.executable
    case = args.case
    engines: dict[str, dict] = {}
    inputs: dict[str, object] = {}

    if args.eventlog:
        command = [
            python, str(PROJECT_ROOT / "scripts" / "build_eventlog_features.py"),
            "--case", case, "--evtx-dir", args.evtx_dir,
        ]
        if args.meta:
            command += ["--meta", args.meta]
        if args.start:
            command += ["--start", args.start]
        if args.end:
            command += ["--end", args.end]
        run_step("Event Log: build windowed features", command)

        if not args.no_detail:
            run_step(
                "Event Log: readable report",
                [python, str(PROJECT_ROOT / "scripts" / "run_eventlog_pipeline.py"), "--case", case],
            )

        engines["eventlog"] = score_eventlog(case)
        inputs["eventlog"] = {"evtx_dir": args.evtx_dir, "meta": args.meta,
                              "window": read_window(case)}

    if args.memory:
        if not args.dump:
            parser.error("-m/--memory requires --dump")
        dump = Path(args.dump)
        if not dump.is_absolute():
            dump = PROJECT_ROOT / dump
        command = [python, str(PROJECT_ROOT / "scripts" / "run_volatility.py"),
                   str(dump), "--case", case]
        if args.force:
            command.append("--force")
        run_step("Memory: Volatility 3 plugins", command)

        if not args.no_detail:
            run_step(
                "Memory: process-level report",
                [python, str(PROJECT_ROOT / "scripts" / "run_memory_pipeline.py"), "--case", case],
            )

        engines["memory"] = score_memory(case)
        inputs["memory"] = {"dump": str(dump)}

    if args.host:
        if not args.host_dir:
            parser.error("-H/--host requires --host-dir")
        print("\n--- Host: extract features and score ---")
        engines["host"] = score_host_dir(Path(args.host_dir), case)
        inputs["host"] = {"host_dir": args.host_dir}

    assessment = assess_case(engines)
    payload = {
        "schema_version": 1,
        "generated_at_utc": utc_now(),
        "case": case,
        "label": args.label,
        "inputs": inputs,
        "engines": engines,
        "case_assessment": assessment,
        "model_audit": model_audit(),
        "notes": (
            "Combined evidence from the selected engines. Event Log and Memory "
            "results come from the same engine classes used by "
            "score_test_samples.py; Host is scored from the supplied KAPE C "
            "tree. The case_assessment applies the corroboration policy: an "
            "aggregate-only high score (for example Host alone) is SUSPICIOUS, "
            "not MALICIOUS/CRITICAL. Raw images are read in place and never "
            "copied. The label field is metadata only; no accuracy is computed."
        ),
    }

    output = Path(args.output) if args.output else RESULTS_DIR / f"{case}_engine_results.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print("\n=== Combined result ===")
    print(f"case: {case}  label: {args.label}")
    for name in ("eventlog", "host", "memory"):
        result = engines.get(name)
        if result is None:
            continue
        if not result.get("available", True):
            print(f"  {name:8} unavailable: {result.get('reason')}")
            continue
        print(f"  {name:8} risk={result.get('risk_score')} "
              f"{result.get('verdict')} ({result.get('threat_level')})")
    print(f"  case     {assessment['verdict']} ({assessment['threat_level']}) "
          f"- {assessment['reason']}")
    print(f"\nWrote {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
