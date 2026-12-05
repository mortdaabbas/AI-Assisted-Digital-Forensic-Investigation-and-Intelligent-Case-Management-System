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
    python scripts\\score_test_samples.py --repair-audit --output data\\results\\test_samples_results.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

# Scoring imports stay inside the functions that use them. ``--repair-audit``
# only rewrites the report's hash block and must work without the ML/parser
# stack installed.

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


def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def model_audit() -> dict:
    """Record the exact deployed artifacts so a report can be reproduced.

    The memory engine prefers ``xgboost_memory_full_model.json`` and
    ``memory_feature_stats_full.json`` when they exist, so both the full and
    partial pairs are hashed. The audit states which pair the engine selects.
    """
    artifacts = [
        "xgboost_eventlog_model.json",
        "eventlog_feature_stats.json",
        "xgboost_eventlog_model.manifest.json",
        "xgboost_host_model.json",
        "host_feature_stats.json",
        "xgboost_host_model.manifest.json",
        "xgboost_memory_model.json",
        "memory_feature_stats.json",
        "xgboost_memory_full_model.json",
        "memory_feature_stats_full.json",
    ]
    audit = {"artifacts": {}}
    for name in artifacts:
        path = MODELS_DIR / name
        audit["artifacts"][name] = {
            "present": path.exists(),
            "sha256": sha256_file(path),
        }
    full_model = MODELS_DIR / "xgboost_memory_full_model.json"
    audit["memory"] = {
        "model_selection": (
            "xgboost_memory_full_model.json"
            if full_model.exists()
            else "xgboost_memory_model.json"
        ),
        "selection_rule": (
            "MemoryAnomalyEngine loads the full model pair when the full model "
            "artifact exists; otherwise it falls back to the partial pair."
        ),
    }
    for engine in ("eventlog", "host"):
        manifest_path = MODELS_DIR / f"xgboost_{engine}_model.manifest.json"
        if not manifest_path.exists():
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        audit[engine] = {
            "feature_schema_version": manifest.get("features", {}).get("schema_version"),
            "features_mode": manifest.get("features", {}).get("mode"),
            "dataset_rows": manifest.get("dataset", {}).get("rows"),
            "dataset_label_counts": manifest.get("dataset", {}).get("label_counts"),
            "trained_at_utc": manifest.get("generated_at_utc"),
            "code_commit": manifest.get("code_commit"),
            "split": manifest.get("split"),
            "metrics": manifest.get("metrics"),
        }
    stats_path = MODELS_DIR / "eventlog_feature_stats.json"
    if stats_path.exists():
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        eventlog = audit.setdefault("eventlog", {})
        eventlog["decision_thresholds"] = stats.get("decision_thresholds")
        eventlog["benign_out_of_fold"] = stats.get("benign_out_of_fold")
    return audit


def _canonical_sha256(value) -> str:
    blob = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def repair_report_audit(path: Path) -> dict:
    """Replace a report's audit block without rescoring its cases.

    The correction is explicit and carries a hash of the block it replaced, so
    the change is verifiable rather than a silent rewrite.
    """
    if not path.is_file():
        raise FileNotFoundError(path)
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    previous = payload.get("model_audit")
    payload["model_audit"] = model_audit()
    payload["audit_correction"] = {
        "corrected_at_utc": utc_now(),
        "reason": (
            "The original audit hashed the partial memory model, but the engine "
            "loads xgboost_memory_full_model.json when it is present. The audit "
            "now hashes both memory pairs and names the selected one."
        ),
        "previous_model_audit_sha256": (
            _canonical_sha256(previous) if previous is not None else None
        ),
        "new_model_audit_sha256": _canonical_sha256(payload["model_audit"]),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload["audit_correction"]


def load_meta(case_dir: Path) -> dict:
    path = case_dir / "test_meta.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8-sig"))


def score_eventlog(case: str) -> dict:
    from app.engines.eventlog_engine import EventLogAnomalyEngine

    path = PARSED_DIR / case / "eventlogs" / "eventlog_features.json"
    if not path.exists():
        return {"available": False, "reason": f"missing {path}"}
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    engine = EventLogAnomalyEngine()
    result = engine.score(payload)
    totals = payload.get("family_totals", {})
    return {
        "available": True,
        "total_events": int(payload.get("total_events", 0)),
        "events_scanned": payload.get("events_scanned"),
        "windowed": payload.get("windowed", False),
        "window_start": payload.get("window_start"),
        "window_end": payload.get("window_end"),
        "window_minutes": payload.get("window_minutes"),
        "signals": payload.get("signals", {}),
        "baseline_start": payload.get("baseline_start"),
        "baseline_end": payload.get("baseline_end"),
        "baseline_minutes": payload.get("baseline_minutes"),
        "baseline_total_events": payload.get("baseline_total_events"),
        "baseline_family_totals": payload.get("baseline_family_totals", {}),
        "baseline_signals": payload.get("baseline_signals", {}),
        "coverage": payload.get("coverage"),
        "missing_families": payload.get("missing_families", []),
        "features": totals,
        "probabilities": {"malicious": result["eventlog_probability"]},
        "risk_score": result["risk_score"],
        "verdict": result["verdict"],
        "threat_level": result["threat_level"],
        "raw_verdict": result.get("raw_verdict"),
        "corroborated": result.get("corroborated"),
        "corroboration_reasons": result.get("corroboration_reasons", []),
        "flag_analysis": result.get("flag_analysis"),
        "policy_adjustment": result.get("policy_adjustment"),
        "model_used": result.get("model_used"),
    }


def load_host_model():
    import xgboost as xgb

    stats = json.loads((MODELS_DIR / "host_feature_stats.json").read_text(encoding="utf-8"))
    features = stats["feature_names"]
    model = xgb.XGBClassifier()
    model.load_model(MODELS_DIR / "xgboost_host_model.json")
    return model, features


def score_host(case: str, case_dir: Path, label: int,
               model, features: list[str]) -> dict:
    from app.engines.host_engine import HOST_FEATURES, HostAnomalyEngine
    from build_host_features import extract_features

    kape_c = case_dir / "KAPE_Out" / "C"
    if not kape_c.exists():
        return {"available": False, "reason": f"missing {kape_c}"}
    extracted = extract_features(kape_c, label, case)
    engine = HostAnomalyEngine()
    result = engine.score(extracted)
    return {
        "available": True,
        "features": {name: extracted[name] for name in HOST_FEATURES},
        "probabilities": {"malicious": result["host_probability"]},
        "risk_score": result["risk_score"],
        "configuration_risk_score": result["configuration_risk_score"],
        "verdict": result["verdict"],
        "threat_level": result["threat_level"],
        "raw_verdict": result["raw_verdict"],
        "verdict_cap": result["verdict_cap"],
        "aggregate_only": result["aggregate_only"],
        "corroborated": False,
        "corroboration_reasons": [],
        "flag_analysis": result["flag_analysis"],
        "model_used": result["model_used"],
        "note": result["note"],
    }


def score_memory(case: str) -> dict:
    from app.engines.memory_engine import MemoryAnomalyEngine, verdict_for
    from app.parsers.memory_parser import MemoryParser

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
    corroboration = [
        f"{item['process']} pid={item['pid']} rwx_regions={item['rwx_regions']}"
        for item in process_alerts
        if item["rwx_regions"] > 0
    ]

    risk = round(dump_probability * 100.0, 2)
    verdict, level = verdict_for(risk)
    return {
        "available": True,
        "dump_probability": round(dump_probability, 6),
        "risk_score": risk,
        "verdict": verdict,
        "threat_level": level,
        "corroborated": bool(corroboration),
        "corroboration_reasons": corroboration[:5],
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
    from app.engines.policy import assess_case

    parser = argparse.ArgumentParser(description="Score test captures with all three engines.")
    parser.add_argument("--root", default=r"E:\test_sampiles")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--skip-memory", action="store_true")
    parser.add_argument("--skip-host", action="store_true")
    parser.add_argument("--skip-eventlog", action="store_true")
    parser.add_argument(
        "--repair-audit",
        action="store_true",
        help="rewrite only the model_audit block of the --output report",
    )
    args = parser.parse_args()

    if args.repair_audit:
        correction = repair_report_audit(Path(args.output))
        print(f"Corrected audit in {args.output}")
        print(f"  previous block sha256: {correction['previous_model_audit_sha256']}")
        print(f"  new block sha256     : {correction['new_model_audit_sha256']}")
        return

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

        assessment = assess_case({
            "eventlog": eventlog, "host": host, "memory": memory,
        })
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
            "case_assessment": assessment,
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
        print(f"  case     {assessment['verdict']} ({assessment['threat_level']}) "
              f"— {assessment['reason']}")

    summary = summarize(cases)
    case_summary = {
        "malicious": sum(
            1 for data in cases.values()
            if data["case_assessment"]["verdict"] == "MALICIOUS"
        ),
        "suspicious": sum(
            1 for data in cases.values()
            if data["case_assessment"]["verdict"] == "SUSPICIOUS"
        ),
        "benign": sum(
            1 for data in cases.values()
            if data["case_assessment"]["verdict"] == "BENIGN"
        ),
        "false_positive": [
            name for name, data in cases.items()
            if data["case_assessment"]["verdict"] != "BENIGN"
            and data["capture"]["expected_class"] == 0
        ],
        "missed": [
            name for name, data in cases.items()
            if data["case_assessment"]["verdict"] == "BENIGN"
            and data["capture"]["expected_class"] == 1
        ],
    }
    payload = {
        "schema_version": 2,
        "generated_at_utc": utc_now(),
        "source_root": str(root),
        "models_dir": str(MODELS_DIR),
        "notes": (
            "Each capture is scored by the Event Log model (derived v2 features: "
            "family shares, rates, high-signal shares and pre-window deltas), the "
            "Host model (15 aggregate features) and the Memory dump model. "
            "Per-engine SUSPICIOUS counts as a detection; the case_assessment applies "
            "the corroboration policy, so an aggregate-only high score is SUSPICIOUS "
            "rather than MALICIOUS/CRITICAL. The Host engine is context-only: its "
            "verdict is capped at SUSPICIOUS and its configuration-only result is "
            "excluded from the case-level two-suspicious lift, because the 15 "
            "lifetime counts cannot distinguish an attack window from normal use of "
            "the same machine. Raw memory images are never copied; only "
            "Volatility JSON is read. Event Log features are counted only inside each "
            "capture's start_utc/end_utc window, with an equal-length pre-window "
            "baseline. A 1%-FPR calibration threshold is computed and stored in the "
            "model artifact but is not used to gate verdicts: on this dataset it "
            "collapses recall (see known_limitations). Each Event Log result also "
            "carries a flag_analysis block listing the concrete indicators (or the "
            "absence of them) behind the score, so the verdict is inspectable rather "
            "than a single opaque probability."
        ),
        "known_limitations": [
            "The Event Log probability is not separable at the case level. Grouped "
            "5-fold CV by host gives ROC AUC 0.9386 and PR AUC 0.7897, but the benign "
            "out-of-fold distribution reaches p99 = 0.8494 (p95 = 0.4410). A 1%-FPR "
            "threshold (84.94) has recall 0.3829, while the F1-optimal threshold has a "
            "high false-positive rate. The deployed gate stays at 80/65/55 and "
            "precision comes from the corroboration policy, not from the probability "
            "itself.",
            "Atomic leave-one-capture-out scoring still gives the two benign captures "
            "0.9278 and 0.6468, so the model has not learned a general benign pattern. "
            "TestBenign is consequently downgraded to SUSPICIOUS/HIGH rather than "
            "CRITICAL: its aggregate score is high (0.9240) but the flag analysis "
            "finds no concrete artefact, only one routine service install. Resolving "
            "this needs 10-20 benign captures from the same host and domain.",
            "A host-relative feature set (eventlog_features_v3: shares, share deltas, "
            "baseline log-ratios, new-signal flags, entropy) was evaluated as a way "
            "to remove the volume shortcut. It did not fix TestBenign (0.9922) and "
            "lost Windows-APT leave-one-source-out AUC, so it is not deployed. The "
            "engine now reports a flag_analysis block that names the indicators "
            "behind each score instead of hiding them behind one probability.",
            "The two benign Atomic captures have no pre-window EVTX history "
            "(baseline_total_events = 0), so their baseline deltas and rate ratio are "
            "zero. This is recorded explicitly, not imputed.",
            "The Host model cannot separate captures from the same machine: only 3 "
            "benign host rows exist, 8 of 15 training hosts lack window metadata, and "
            "scheduled_tasks_count/srum_size_mb dominate its SHAP output because they "
            "describe machine configuration rather than attack evidence. The engine "
            "is context-only (verdict capped at SUSPICIOUS, never corroborated, not "
            "counted toward the two-engine lift). A real Host detector needs distinct "
            "benign/malicious machines or per-window host snapshots; it cannot be "
            "recovered by relabelling configuration counts or by SMOTE with only 3 "
            "benign hosts.",
            "Test3 memory could not be parsed by Volatility 3 2.28.0 "
            "(no kernel layer found); its SHA-256 matches test_meta.json, so the "
            "image needs to be re-acquired.",
        ],
        "summary": summary,
        "case_summary": case_summary,
        "model_audit": model_audit(),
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
    print(f"case     malicious={case_summary['malicious']} "
          f"suspicious={case_summary['suspicious']} benign={case_summary['benign']} "
          f"FP={case_summary['false_positive']} missed={case_summary['missed']}")
    print("Note: with such a small sample these counts are illustrative, not a benchmark.")


if __name__ == "__main__":
    main()
