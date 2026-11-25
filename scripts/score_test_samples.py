"""Score a folder of triage captures with the Event Log, Host and Memory models.

Each capture directory is expected to look like the Atomic Red Team captures:

    <case>/test_meta.json          label, hostname, plan, capture hashes
    <case>/EvtxExport/*.evtx       Windows event logs
    <case>/KAPE_Out/C              KAPE triage tree used for the 15 host features
    <case>/Memory/mem.raw          raw memory image (Volatility JSON must already
                                   exist in data/parsed_json/<case>)

The script never copies or reads the raw memory image itself; it only reads the
Volatility JSON written by ``scripts/run_volatility.py``.

Usage:
    python scripts\\score_test_samples.py --root "E:\\test_sampiles"
    python scripts\\score_test_samples.py --root "E:\\test_sampiles" --skip-memory
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.engines.eventlog_engine import EventLogAnomalyEngine  # noqa: E402
from app.engines.memory_engine import MemoryAnomalyEngine, verdict_for  # noqa: E402
from app.parsers.memory_parser import MemoryParser  # noqa: E402
from build_host_features import extract_features  # noqa: E402

MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
PARSED_DIR = PROJECT_ROOT / "data" / "parsed_json"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "results" / "test_samples_results.json"
MEMORY_PLUGINS = (
    "pslist.json", "dlllist.json", "handles.json", "ldrmodules.json",
    "malfind.json", "psxview.json", "modules.json", "svcscan.json",
    "callbacks.json", "cmdline.json", "netscan.json",
)
HOST_FEATURES = [
    "evtx_count", "prefetch_count", "registry_count", "browser_count",
    "ntfs_metadata_count", "total_files", "total_size_mb",
    "lolbin_prefetch_count", "evtx_total_size_mb", "security_evtx_size_mb",
    "powershell_evtx_size_mb", "scheduled_tasks_count", "lnk_jumplist_count",
    "srum_size_mb", "amcache_size_mb",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_meta(case_dir: Path) -> dict:
    path = case_dir / "test_meta.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8-sig"))


def score_eventlog(case: str) -> dict:
    path = PARSED_DIR / case / "eventlogs" / "eventlog_features.json"
    if not path.exists():
        return {"available": False, "reason": f"missing {path}"}
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    totals = payload.get("family_totals", {})
    engine = EventLogAnomalyEngine()
    result = engine.score({**totals, "total_events": int(payload.get("total_events", 0))})
    return {
        "available": True,
        "total_events": int(payload.get("total_events", 0)),
        "events_scanned": payload.get("events_scanned"),
        "windowed": payload.get("windowed", False),
        "window_start": payload.get("window_start"),
        "window_end": payload.get("window_end"),
        "coverage": payload.get("coverage"),
        "missing_families": payload.get("missing_families", []),
        "features": totals,
        "probabilities": {"malicious": result["eventlog_probability"]},
        "risk_score": result["risk_score"],
        "verdict": result["verdict"],
        "threat_level": result["threat_level"],
        "model_used": result.get("model_used"),
    }


def load_host_model() -> tuple[xgb.XGBClassifier, list[str]]:
    stats = json.loads((MODELS_DIR / "host_feature_stats.json").read_text(encoding="utf-8"))
    features = stats["feature_names"]
    model = xgb.XGBClassifier()
    model.load_model(MODELS_DIR / "xgboost_host_model.json")
    return model, features


def score_host(case: str, case_dir: Path, label: int,
               model: xgb.XGBClassifier, features: list[str]) -> dict:
    kape_c = case_dir / "KAPE_Out" / "C"
    if not kape_c.exists():
        return {"available": False, "reason": f"missing {kape_c}"}
    extracted = extract_features(kape_c, label, case)
    values = pd.Series({name: float(extracted[name]) for name in features})
    probability = float(model.predict_proba(values.to_frame().T)[0, 1])
    risk = round(probability * 100.0, 2)
    verdict, level = verdict_for(risk)
    return {
        "available": True,
        "features": {name: extracted[name] for name in HOST_FEATURES},
        "probabilities": {"malicious": round(probability, 6)},
        "risk_score": risk,
        "verdict": verdict,
        "threat_level": level,
        "model_used": "xgboost_host_model.json (15 features)",
    }


def score_memory(case: str) -> dict:
    case_path = PARSED_DIR / case
    present = [name for name in MEMORY_PLUGINS if (case_path / name).exists()]
    if len(present) != len(MEMORY_PLUGINS):
        return {
            "available": False,
            "reason": (
                f"Volatility artifacts incomplete ({len(present)}/"
                f"{len(MEMORY_PLUGINS)}); run scripts/run_volatility.py"
            ),
            "plugins_present": present,
        }

    parser = MemoryParser(case_path)
    dump_features, process_records, malfind_by_pid = parser.parse()
    if process_records.empty:
        return {"available": False, "reason": "pslist.json yielded no processes"}

    engine = MemoryAnomalyEngine()
    engine.index_malfind_templates(
        [entry for entries in malfind_by_pid.values() for entry in entries]
    )
    dump_probability = engine.evaluate_dump(dump_features)
    engine.fit_process_baseline(process_records)
    diagnostics = engine.dump_diagnostics

    process_alerts = []
    for record in process_records.to_dict(orient="records"):
        analysis = engine.correlate_process(
            record, dump_probability, malfind_by_pid.get(int(record["pid"]), [])
        )
        injection = analysis.get("rwx_injection", {})
        process_alerts.append({
            "pid": int(record["pid"]),
            "process": record["process_name"],
            "memory_risk_score": analysis["risk_score"],
            "verdict": analysis["verdict"],
            "rwx_regions": injection.get("rwx_regions_count", 0),
            "artifact_score": injection.get("artifact_score", 0.0),
        })
    process_alerts.sort(key=lambda item: item["memory_risk_score"], reverse=True)

    risk = round(dump_probability * 100.0, 2)
    verdict, level = verdict_for(risk)
    return {
        "available": True,
        "dump_probability": round(dump_probability, 6),
        "risk_score": risk,
        "verdict": verdict,
        "threat_level": level,
        "feature_coverage": diagnostics.get("feature_coverage"),
        "missing_features": diagnostics.get("missing_features", []),
        "clamped_features": diagnostics.get("clamped_features", []),
        "process_count": len(process_records),
        "malfind_process_count": len(malfind_by_pid),
        "top_process_anomalies": process_alerts[:10],
        "model_used": diagnostics.get("model_used"),
    }


def matches(label: int, verdict: str) -> bool:
    malicious = verdict in {"MALICIOUS", "SUSPICIOUS"}
    return malicious == bool(label)


def summarize(cases: dict) -> dict:
    summary = {}
    for engine_name in ("eventlog", "host", "memory"):
        available = {
            name: data[engine_name]
            for name, data in cases.items()
            if data[engine_name].get("available")
        }
        flagged = {
            name: data["verdict"] in {"MALICIOUS", "SUSPICIOUS"}
            for name, data in available.items()
        }
        tp = sum(1 for name, hit in flagged.items()
                 if hit and cases[name]["capture"]["expected_class"] == 1)
        fn = sum(1 for name, hit in flagged.items()
                 if not hit and cases[name]["capture"]["expected_class"] == 1)
        fp = sum(1 for name, hit in flagged.items()
                 if hit and cases[name]["capture"]["expected_class"] == 0)
        tn = sum(1 for name, hit in flagged.items()
                 if not hit and cases[name]["capture"]["expected_class"] == 0)
        summary[engine_name] = {
            "scored": len(available),
            "true_positive": tp,
            "false_negative": fn,
            "false_positive": fp,
            "true_negative": tn,
            "accuracy": round((tp + tn) / len(available), 4) if available else None,
            "flagged_cases": [name for name, hit in flagged.items() if hit],
        }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Score test captures with all three engines.")
    parser.add_argument("--root", default=r"E:\test_sampiles")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--skip-memory", action="store_true")
    parser.add_argument("--skip-host", action="store_true")
    parser.add_argument("--skip-eventlog", action="store_true")
    args = parser.parse_args()

    root = Path(args.root)
    if not root.is_dir():
        raise FileNotFoundError(root)

    host_model, host_features = load_host_model()
    cases = {}
    for case_dir in sorted(path for path in root.iterdir() if path.is_dir()):
        meta = load_meta(case_dir)
        label_text = str(meta.get("label", "")).lower()
        if label_text not in {"malicious", "benign"}:
            print(f"skip {case_dir.name}: no usable test_meta.json")
            continue
        label = 1 if label_text == "malicious" else 0
        print(f"=== {case_dir.name} ({label_text}) ===")

        eventlog = (
            {"available": False, "reason": "skipped"}
            if args.skip_eventlog else score_eventlog(case_dir.name)
        )
        host = (
            {"available": False, "reason": "skipped"}
            if args.skip_host else score_host(case_dir.name, case_dir, label, host_model, host_features)
        )
        memory = (
            {"available": False, "reason": "skipped"}
            if args.skip_memory else score_memory(case_dir.name)
        )

        cases[case_dir.name] = {
            "capture": {
                "label": label_text,
                "expected_class": label,
                "hostname": meta.get("hostname"),
                "start_utc": meta.get("start_utc"),
                "end_utc": meta.get("end_utc"),
                "memory_sha256": meta.get("memory_sha256"),
                "kape_files": meta.get("kape_files"),
                "kape_mb": meta.get("kape_mb"),
                "plan": meta.get("plan", []),
            },
            "eventlog": eventlog,
            "host": host,
            "memory": memory,
            "engine_match": {
                name: matches(label, data["verdict"])
                for name, data in (("eventlog", eventlog), ("host", host), ("memory", memory))
                if data.get("available")
            },
        }

        for name in ("eventlog", "host", "memory"):
            data = cases[case_dir.name][name]
            if data.get("available"):
                probability = data.get("probabilities", {}).get("malicious")
                if probability is None:
                    probability = data.get("dump_probability")
                print(f"  {name:8} p={probability:.4f} risk={data['risk_score']:5.1f} "
                      f"{data['verdict']} ({data['threat_level']})")
            else:
                print(f"  {name:8} unavailable: {data.get('reason')}")

    summary = summarize(cases)
    payload = {
        "schema_version": 1,
        "generated_at_utc": utc_now(),
        "source_root": str(root),
        "models_dir": str(MODELS_DIR),
        "notes": (
            "Each capture is scored by the Event Log model (7 proportion features), "
            "the Host model (15 features) and the Memory dump model (Volatility-derived "
            "features). SUSPICIOUS is treated as a detection for engine_match/summary. "
            "Raw memory images are never copied; only Volatility JSON is read. "
            "Event Log features are counted only inside each capture's start_utc/end_utc "
            "window; the exported EVTX files contain months of unrelated history."
        ),
        "known_limitations": [
            "The Event Log model still flags TestBenign: 38% of its in-window events "
            "are auth (4624/4648/4672), while the benign training rows top out at 6%. "
            "The model has not seen a busy benign logon window.",
            "The Host model cannot separate captures from the same machine: "
            "scheduled_tasks_count and srum_size_mb dominate its SHAP output and are "
            "machine configuration, not attack evidence.",
            "Test3 memory could not be parsed by Volatility 3 2.28.0 "
            "(no kernel layer found); its SHA-256 matches test_meta.json, so the "
            "image needs to be re-acquired.",
        ],
        "summary": summary,
        "cases": cases,
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nWrote {output}")

    print("\n=== Detection summary ===")
    for name, stats in summary.items():
        print(f"{name:8} scored={stats['scored']} TP={stats['true_positive']} "
              f"FN={stats['false_negative']} FP={stats['false_positive']} "
              f"TN={stats['true_negative']} accuracy={stats['accuracy']}")
    print("Note: with such a small sample these counts are illustrative, not a benchmark.")


if __name__ == "__main__":
    main()
