"""Score every Atomic Red Team capture with the retrained Event Log and Host models.

Reads the two atomic tables written by ``build_atomic_red_dataset.py`` and
prints one row per capture. The Event Log model is scored through
``EventLogAnomalyEngine`` (which applies the same proportion conversion used in
training). The Host model is scored directly because the project has no host
engine wrapper.

Usage:
    python scripts\\score_atomic_cases.py
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.engines.eventlog_engine import EventLogAnomalyEngine  # noqa: E402
from app.engines.memory_engine import verdict_for  # noqa: E402
from app.parsers.eventlog_parser import FAMILIES  # noqa: E402

MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
EVENTLOG_ATOMIC = MODELS_DIR / "eventlog_atomic_data.csv"
HOST_ATOMIC = MODELS_DIR / "host_atomic_data.csv"
REPORT = PROJECT_ROOT / "data" / "results" / "atomic_red_scoring.json"


def score_eventlog(path: Path) -> dict[str, dict]:
    engine = EventLogAnomalyEngine()
    results = {}
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            features = {family: int(row[family]) for family in FAMILIES}
            features["total_events"] = int(row["total_events"])
            result = engine.score(features)
            results[row["case"]] = {
                "label": int(row["label"]),
                "total_events": int(row["total_events"]),
                "window_start": row.get("window_start", ""),
                "features": {family: features[family] for family in FAMILIES},
                **result,
            }
    return results


def score_host(path: Path) -> dict[str, dict]:
    stats = json.loads((MODELS_DIR / "host_feature_stats.json").read_text(encoding="utf-8"))
    features = stats["feature_names"]
    model = xgb.XGBClassifier()
    model.load_model(MODELS_DIR / "xgboost_host_model.json")

    frame = pd.read_csv(path)
    results = {}
    for _, row in frame.iterrows():
        values = row[features].astype(float).fillna(0)
        probability = float(model.predict_proba(values.to_frame().T)[0, 1])
        risk = round(probability * 100.0, 2)
        verdict, level = verdict_for(risk)
        results[row["host"]] = {
            "label": int(row["label"]),
            "probability": round(probability, 4),
            "risk_score": risk,
            "verdict": verdict,
            "threat_level": level,
            "features": {name: float(values[name]) for name in features},
        }
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Score the Atomic Red Team captures.")
    parser.add_argument("--eventlog", default=str(EVENTLOG_ATOMIC))
    parser.add_argument("--host", default=str(HOST_ATOMIC))
    parser.add_argument("--output", default=str(REPORT))
    args = parser.parse_args()

    eventlog = score_eventlog(Path(args.eventlog))
    host = score_host(Path(args.host))

    print("=== Event Log model ===")
    for case, result in eventlog.items():
        print(f"{case:16} label={result['label']} events={result['total_events']:6} "
              f"p={result['eventlog_probability']:.4f} {result['verdict']} ({result['threat_level']})")

    print("\n=== Host model ===")
    for case, result in host.items():
        print(f"{case:16} label={result['label']} "
              f"p={result['probability']:.4f} {result['verdict']} ({result['threat_level']})")

    payload = {"eventlog": eventlog, "host": host}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nWrote {output}")


if __name__ == "__main__":
    main()
