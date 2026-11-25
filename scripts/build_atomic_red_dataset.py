"""Validate Atomic Red Team captures against the MITRE reference and build rows.

For every capture under ``E:\\AI-dataset\\atomin red`` this script:

1. Parses ``mitre_att_ck_host_event_log_reference.txt`` into
   technique -> tactic + expected host features.
2. Checks each ``part_meta.json`` plan against that reference and against the
   six ready-to-run batches in Section 4 (missing / extra techniques).
3. Counts the 7 event log families with the same channel-aware parser used at
   inference time (``EvtxExport`` for malicious captures, the seven matching
   channels from KAPE for benign captures).
4. Extracts the 15 host features from ``KAPE_Out\\C``.
5. Writes ``eventlog_atomic_data.csv``, ``host_atomic_data.csv`` and a
   ``data/results/atomic_red_audit.json`` report.

Part 5 is kept for event logs (its EVTX export is complete) but excluded from
the host training rows by default because its KAPE copy stopped early
(315 MB vs ~1.1 GB, SRUDB.dat missing). Use ``--include-incomplete-host`` to
override.

Usage:
    python scripts\\build_atomic_red_dataset.py
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    build_features_from_files,
)
from build_host_features import FEATURE_FIELDS, extract_features  # noqa: E402

DATASET_ROOT = Path(r"E:\AI-dataset\atomin red")
REFERENCE = PROJECT_ROOT / "mitre_att_ck_host_event_log_reference.txt"
MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
EVENTLOG_OUT = MODELS_DIR / "eventlog_atomic_data.csv"
HOST_OUT = MODELS_DIR / "host_atomic_data.csv"
AUDIT_OUT = PROJECT_ROOT / "data" / "results" / "atomic_red_audit.json"

CASES = ["Part1", "Part2", "Part3", "Part4", "Part5", "Part6", "Benign_1_Busy", "Benign_2_Clean"]
BENIGN = {"Benign_1_Busy", "Benign_2_Clean"}

# The seven channels exported for the malicious captures. Benign captures only
# have the KAPE originals, so we pick the equivalent channels by name.
BENIGN_CHANNEL_MATCHERS = (
    "sysmon",
    "windows defender",
    "powershell%4operational",
    "taskscheduler%4operational",
)
BENIGN_CHANNEL_EXACT = ("security.evtx", "system.evtx", "application.evtx")

FEATURE_CODE_TO_NAME = {
    "EVTX": "evtx_count",
    "PF": "prefetch_count",
    "REG": "registry_count",
    "BRW": "browser_count",
    "NTFS": "ntfs_metadata_count",
    "FILE": "total_files",
    "SIZE": "total_size_mb",
}

SECTION_RE = re.compile(r"^\d+\.\s+(.+?)\s+\((TA\d{4})\)\s+-\s+(\d+)\s+Techniques")
TECH_RE = re.compile(r"^(T\d{4}(?:\.\d{3})?)\s+-\s+(.+?)\s*$")
FEATURE_RE = re.compile(r"^\s*\*\s+Features\s*:\s*(.+?)\s*$")
BATCH_RE = re.compile(
    r"^--- BATCH (\d+)(?:\s+\(OPTIONAL[^)]*\))?:\s+(.+?)(?:\s+\((.+?)\))?\s*---"
)
INVOKE_RE = re.compile(r"^Invoke-AtomicTest\s+(T\d{4}(?:\.\d{3})?)\s+-TestNumbers\s+([\d,]+)")


def parse_reference(path: Path) -> dict:
    """Parse Section 2 techniques and Section 4 batches."""
    techniques: dict[str, dict] = {}
    batches: dict[int, dict] = {}
    section = None
    current = None
    batch_number = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.rstrip()
        section_match = SECTION_RE.match(line)
        if section_match:
            section = {
                "tactic": section_match.group(1).strip(),
                "tactic_id": section_match.group(2),
            }
            current = None
            continue

        tech_match = TECH_RE.match(line)
        if tech_match:
            current = tech_match.group(1)
            techniques[current] = {
                "name": tech_match.group(2).strip(),
                "tactic": section["tactic"] if section else "",
                "tactic_id": section["tactic_id"] if section else "",
                "features": [],
            }
            continue

        feature_match = FEATURE_RE.match(line)
        if feature_match and current:
            codes = re.findall(r"\[([A-Z]+)\]", feature_match.group(1))
            techniques[current]["features"] = [
                FEATURE_CODE_TO_NAME[code] for code in codes if code in FEATURE_CODE_TO_NAME
            ]
            continue

        batch_match = BATCH_RE.match(line)
        if batch_match:
            batch_number = int(batch_match.group(1))
            batches[batch_number] = {
                "name": batch_match.group(2).strip(),
                "folder": (batch_match.group(3) or "").strip(),
                "techniques": {},
            }
            continue

        invoke_match = INVOKE_RE.match(line)
        if invoke_match and batch_number is not None:
            batches[batch_number]["techniques"][invoke_match.group(1)] = invoke_match.group(2)

    return {"techniques": techniques, "batches": batches}


def pick_benign_logs(logs_dir: Path) -> list[Path]:
    picked = []
    for path in sorted(logs_dir.glob("*.evtx")):
        name = path.name.lower()
        if name in BENIGN_CHANNEL_EXACT or any(marker in name for marker in BENIGN_CHANNEL_MATCHERS):
            picked.append(path)
    return picked


def case_paths(case: str) -> dict[str, Path]:
    root = DATASET_ROOT / case
    evtx_export = root / "EvtxExport"
    kape_c = root / "KAPE_Out" / "C"
    return {
        "root": root,
        "evtx_export": evtx_export,
        "kape_c": kape_c,
        "winevt": kape_c / "Windows" / "System32" / "winevt" / "Logs",
        "meta": root / "part_meta.json",
        "test_meta": root / "test_meta.json",
    }


def load_meta(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8-sig"))


KAPE_LOG_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2})_(\d{2})_(\d{2})")


def infer_kape_end(root: Path) -> datetime | None:
    """Read the acquisition time from a KAPE console-log filename.

    The embedded timestamp uses the same wall clock as the exported EVTX
    records, so it can close a capture window when the run metadata is
    truncated (Part 5) or absent (benign captures).
    """
    kape = root / "KAPE_Out"
    if not kape.is_dir():
        return None
    candidates = []
    for pattern in ("*ConsoleLog.txt", "*CopyLog.csv"):
        candidates.extend(sorted(kape.glob(pattern)))
    for path in candidates:
        match = KAPE_LOG_RE.match(path.name)
        if not match:
            continue
        date, hour, minute, second = match.groups()
        try:
            return datetime.fromisoformat(
                f"{date}T{hour}:{minute}:{second}+00:00"
            )
        except ValueError:
            continue
    return None


def validate_plan(meta: dict, reference: dict, batch_number: int | None) -> dict:
    planned = [item["technique"] for item in meta.get("plan", [])]
    known = reference["techniques"]
    missing = [tech for tech in planned if tech not in known]
    tactics = sorted({known[t]["tactic_id"] for t in planned if t in known})
    features = sorted({f for t in planned if t in known for f in known[t]["features"]})

    batch = reference["batches"].get(batch_number or 0)
    batch_techs = list(batch["techniques"]) if batch else []

    def _tests(value: str) -> list[str]:
        return sorted(
            {item.strip() for item in (value or "").split(",") if item.strip()},
            key=lambda item: int(item) if item.isdigit() else item,
        )

    test_mismatches = []
    if batch:
        for item in meta.get("plan", []):
            tech = item["technique"]
            if tech in batch["techniques"]:
                planned_tests = _tests(item.get("tests", ""))
                batch_tests = _tests(batch["techniques"][tech])
                if planned_tests != batch_tests:
                    test_mismatches.append({
                        "technique": tech,
                        "planned": planned_tests,
                        "reference_batch": batch_tests,
                    })

    return {
        "planned": planned,
        "planned_count": len(planned),
        "missing_from_reference": missing,
        "tactics": tactics,
        "expected_host_features": features,
        "reference_batch": batch["name"] if batch else None,
        "batch_only_techniques": [t for t in batch_techs if t not in planned],
        "plan_only_techniques": [t for t in planned if t and t not in batch_techs],
        "test_number_mismatches": test_mismatches,
    }


def dir_size_mb(path: Path) -> float:
    total = 0
    for item in path.rglob("*"):
        if item.is_file():
            total += item.stat().st_size
    return round(total / (1024 * 1024), 2)


def count_files(path: Path) -> int:
    return sum(1 for item in path.rglob("*") if item.is_file())


def main() -> None:
    global DATASET_ROOT
    parser = argparse.ArgumentParser(description="Validate Atomic Red captures and build rows.")
    parser.add_argument("--dataset-root", default=str(DATASET_ROOT))
    parser.add_argument("--include-incomplete-host", action="store_true")
    parser.add_argument(
        "--include-unwindowed-eventlog",
        action="store_true",
        help="also train on captures that have no complete start/end window",
    )
    parser.add_argument(
        "--benign-window-hours",
        type=float,
        default=4.0,
        help="pre-acquisition baseline window for benign captures without metadata",
    )
    parser.add_argument("--skip-eventlog", action="store_true")
    parser.add_argument("--skip-host", action="store_true")
    args = parser.parse_args()

    DATASET_ROOT = Path(args.dataset_root)

    reference = parse_reference(REFERENCE)
    print(f"Reference: {len(reference['techniques'])} techniques, "
          f"{len(reference['batches'])} batches")

    audit = {
        "reference": {
            "techniques": len(reference["techniques"]),
            "batches": len(reference["batches"]),
            "path": str(REFERENCE),
        },
        "cases": {},
    }
    eventlog_rows = []
    host_rows = []

    for index, case in enumerate(CASES, start=1):
        paths = case_paths(case)
        meta = load_meta(paths["meta"])
        # Malicious parts use part_meta.json; newly captured benign samples use
        # test_meta.json. Either one supplies the capture window.
        window_meta = meta or load_meta(paths["test_meta"])
        window_start = window_meta.get("start_utc")
        window_end = window_meta.get("end_utc")
        window_source = "metadata" if window_start and window_end else None
        if not (window_start and window_end):
            kape_end = infer_kape_end(paths["root"])
            if kape_end is not None:
                if case in BENIGN:
                    window_end = kape_end.isoformat()
                    window_start = (
                        kape_end - timedelta(hours=args.benign_window_hours)
                    ).isoformat()
                    window_source = (
                        f"KAPE acquisition timestamp minus "
                        f"{args.benign_window_hours:g}h"
                    )
                elif window_start:
                    window_end = kape_end.isoformat()
                    window_source = "KAPE acquisition timestamp (metadata end missing)"
        label = 0 if case in BENIGN else 1
        print(f"\n=== {case} (label={label}) ===")

        if paths["evtx_export"].exists():
            evtx_files = sorted(paths["evtx_export"].glob("*.evtx"))
            evtx_source = "EvtxExport"
        else:
            evtx_files = pick_benign_logs(paths["winevt"])
            evtx_source = "KAPE_Out/C/Windows/System32/winevt/Logs"

        case_audit = {
            "label": label,
            "capture": "benign" if case in BENIGN else "malicious",
            "part_meta": meta,
            "plan_check": validate_plan(meta, reference, index if index <= 6 else None),
            "artifacts": {
                "evtx_source": evtx_source,
                "evtx_files": [f.name for f in evtx_files],
                "kape_exists": paths["kape_c"].exists(),
            },
        }

        if paths["kape_c"].exists():
            case_audit["artifacts"].update({
                "kape_files_actual": count_files(paths["kape_c"]),
                "kape_mb_actual": dir_size_mb(paths["kape_c"]),
                "prefetch_count": sum(1 for f in (paths["kape_c"] / "Windows" / "Prefetch").glob("*") if f.is_file())
                if (paths["kape_c"] / "Windows" / "Prefetch").exists() else 0,
                "tasks_count": sum(1 for f in (paths["kape_c"] / "Windows" / "System32" / "Tasks").rglob("*") if f.is_file())
                if (paths["kape_c"] / "Windows" / "System32" / "Tasks").exists() else 0,
                "srum_present": (paths["kape_c"] / "Windows" / "System32" / "sru" / "SRUDB.dat").exists(),
            })
        else:
            case_audit["artifacts"].update({
                "kape_files_actual": 0,
                "kape_mb_actual": 0.0,
                "prefetch_count": 0,
                "tasks_count": 0,
                "srum_present": False,
            })

        if case in BENIGN:
            # Benign captures have no part_meta.json; they are complete when the
            # KAPE copy exists and the SRUM database (a routine artifact that a
            # truncated copy would drop) is present.
            complete = paths["kape_c"].exists() and case_audit["artifacts"]["srum_present"]
        else:
            complete = bool(meta.get("end_utc")) and meta.get("kape_files") is not None
        case_audit["capture_complete"] = complete

        if not args.skip_eventlog:
            has_window = bool(window_start and window_end)
            features = build_features_from_files(
                evtx_files, case, evtx_source,
                start_utc=window_start if has_window else None,
                end_utc=window_end if has_window else None,
            )
            window_note = (
                f"{features['window_start']} .. {features['window_end']} "
                f"[{window_source or 'metadata'}]"
                if features["windowed"] else "FULL LOG (no capture window)"
            )
            print(f"  EVTX: {features['events_scanned']:,} scanned, "
                  f"{features['total_events']:,} in window [{window_note}]")
            print(f"  Families: {features['family_totals']}")
            training_row = has_window or args.include_unwindowed_eventlog
            case_audit["eventlog"] = {
                "total_events": features["total_events"],
                "events_scanned": features["events_scanned"],
                "windowed": features["windowed"],
                "window_start": features["window_start"],
                "window_end": features["window_end"],
                "window_source": window_source,
                "unparsed_timestamps": features["unparsed_timestamps"],
                "training_row": training_row,
                "evtx_file_count": len(evtx_files),
                "failed_files": features["failed_files"],
                "family_totals": features["family_totals"],
                "signals": features["signals"],
                "baseline_start": features["baseline_start"],
                "baseline_end": features["baseline_end"],
                "baseline_total_events": features["baseline_total_events"],
                "baseline_family_totals": features["baseline_family_totals"],
                "baseline_signals": features["baseline_signals"],
                "missing_families": features["missing_families"],
            }
            if not training_row:
                case_audit["eventlog"]["exclusion_reason"] = (
                    "start_utc/end_utc missing; a full-log row is not comparable "
                    "with the windowed training rows"
                )
                print("  EVTX: excluded from training (no complete capture window)")
            else:
                eventlog_rows.append({
                    "case": case,
                    "window_start": window_start or "",
                    "window_minutes": features["window_minutes"] or "",
                    **features["family_totals"],
                    **features["signals"],
                    "label": label,
                    "total_events": features["total_events"],
                    "baseline_total_events": features["baseline_total_events"],
                    "baseline_minutes": features["baseline_minutes"] or "",
                    **{
                        f"baseline_{name}": value
                        for name, value in features["baseline_family_totals"].items()
                    },
                    **{
                        f"baseline_{name}": value
                        for name, value in features["baseline_signals"].items()
                    },
                    "source": evtx_source,
                    "evtx_files": len(evtx_files),
                })

        if not args.skip_host and paths["kape_c"].exists():
            host = extract_features(paths["kape_c"], label, case)
            case_audit["host"] = host
            include = complete or args.include_incomplete_host
            case_audit["host_training_row"] = include
            if not include:
                case_audit["host_exclusion_reason"] = (
                    "KAPE capture incomplete (end_utc/kape_files missing); "
                    "SRUDB.dat absent and only %s MB copied" % case_audit["artifacts"]["kape_mb_actual"]
                )
            print(f"  Host: {host['total_files']} files, {host['total_size_mb']} MB, "
                  f"evtx={host['evtx_count']}, pf={host['prefetch_count']}, "
                  f"lolbin_pf={host['lolbin_prefetch_count']}, tasks={host['scheduled_tasks_count']}")
            if include:
                host_rows.append(host)

        audit["cases"][case] = case_audit

    if eventlog_rows:
        EVENTLOG_OUT.parent.mkdir(parents=True, exist_ok=True)
        fields = [
            "case",
            "window_start",
            "window_minutes",
            *FAMILIES,
            "label",
            "total_events",
            *SIGNALS,
            "baseline_total_events",
            "baseline_minutes",
            *[f"baseline_{family}" for family in FAMILIES],
            *[f"baseline_{signal}" for signal in SIGNALS],
            "source",
            "evtx_files",
        ]
        with open(EVENTLOG_OUT, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(eventlog_rows)
        print(f"\nWrote {len(eventlog_rows)} eventlog rows to {EVENTLOG_OUT}")

    if host_rows:
        HOST_OUT.parent.mkdir(parents=True, exist_ok=True)
        with open(HOST_OUT, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FEATURE_FIELDS)
            writer.writeheader()
            writer.writerows(host_rows)
        print(f"Wrote {len(host_rows)} host rows to {HOST_OUT}")

    AUDIT_OUT.parent.mkdir(parents=True, exist_ok=True)
    planned_all = {
        tech
        for info in audit["cases"].values()
        for tech in info["plan_check"]["planned"]
    }
    reference_all = set(reference["techniques"])
    audit["coverage"] = {
        "planned_unique": len(planned_all),
        "reference_techniques": len(reference_all),
        "covered": sorted(planned_all & reference_all),
        "not_exercised": sorted(reference_all - planned_all),
        "tactics_exercised": sorted({
            reference["techniques"][tech]["tactic_id"]
            for tech in planned_all
            if tech in reference["techniques"]
        }),
    }
    AUDIT_OUT.write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(f"Wrote audit report to {AUDIT_OUT}")

    print("\n=== Reference checks ===")
    for case, info in audit["cases"].items():
        check = info["plan_check"]
        status = "OK" if not check["missing_from_reference"] else "MISSING"
        print(f"{case:16} planned={check['planned_count']:2} {status} "
              f"tactics={','.join(check['tactics'])}")
        if check["missing_from_reference"]:
            print(f"  missing from reference: {check['missing_from_reference']}")
        if check["batch_only_techniques"]:
            print(f"  in reference batch but not captured: {check['batch_only_techniques']}")
        if check["plan_only_techniques"]:
            print(f"  captured but not in reference batch: {check['plan_only_techniques']}")


if __name__ == "__main__":
    main()
