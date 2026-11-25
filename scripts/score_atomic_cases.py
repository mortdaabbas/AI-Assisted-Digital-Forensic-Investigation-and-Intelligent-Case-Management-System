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
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.engines.eventlog_engine import EventLogAnomalyEngine  # noqa: E402
from app.engines.memory_engine import verdict_for  # noqa: E402
from app.parsers.eventlog_features import (  # noqa: E402
    MODEL_FEATURES,
    derive_model_features,
)
from app.parsers.eventlog_parser import FAMILIES, SIGNALS  # noqa: E402
from train_eventlog_xgb import model_params  # noqa: E402

MODELS_DIR = PROJECT_ROOT / "backend" / "app" / "models"
TRAINING_CSV = MODELS_DIR / "eventlog_training_data.csv"
EVENTLOG_ATOMIC = MODELS_DIR / "eventlog_atomic_data.csv"
HOST_ATOMIC = MODELS_DIR / "host_atomic_data.csv"
REPORT = PROJECT_ROOT / "data" / "results" / "atomic_red_scoring.json"


def score_eventlog(path: Path) -> dict[str, dict]:
    engine = EventLogAnomalyEngine()
    results = {}
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            features = {family: int(float(row.get(family, 0) or 0)) for family in FAMILIES}
            features["total_events"] = int(float(row.get("total_events", 0) or 0))
            result = engine.score(row)
            results[row["case"]] = {
                "label": int(row["label"]),
                "total_events": int(row["total_events"]),
                "window_start": row.get("window_start", ""),
                "window_minutes": row.get("window_minutes", ""),
                "signals": {
                    signal: int(float(row.get(signal, 0) or 0))
                    for signal in SIGNALS
                },
                "baseline_total_events": row.get("baseline_total_events", ""),
                "features": {family: features[family] for family in FAMILIES},
                **result,
            }
    return results


def leave_one_capture_out() -> dict[str, float]:
    """Honest estimate: retrain without the capture, then score it.

    The deployed model is refit on every training row, including the atomic
    captures. Scoring a capture with a model that already saw it measures
    memorisation, not generalisation, so this function is the number to trust
    for the atomic captures.
    """
    frame = pd.read_csv(TRAINING_CSV)
    matrix = pd.DataFrame([
        derive_model_features(row) for row in frame.to_dict(orient="records")
    ])[MODEL_FEATURES]
    labels = frame["label"].astype(int)
    params = model_params()
    probabilities: dict[str, float] = {}
    for index in frame.index[frame["source"] == "atomic-red-team"]:
        train_index = frame.index[frame.index != index]
        model = xgb.XGBClassifier(**params)
        model.fit(matrix.loc[train_index], labels.loc[train_index])
        probabilities[str(frame.loc[index, "host"])] = float(
            model.predict_proba(matrix.loc[[index]])[0, 1]
        )
    return probabilities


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
    loo = leave_one_capture_out()
    for case, probability in loo.items():
        if case in eventlog:
            eventlog[case]["leave_one_capture_out_probability"] = round(probability, 4)
            eventlog[case]["leave_one_capture_out_verdict"] = verdict_for(
                probability * 100.0
            )[0]
    host = score_host(Path(args.host))

    print("=== Event Log model ===")
    print("  (deployed/refit score is optimistic: the model saw these rows)")
    for case, result in eventlog.items():
        print(f"{case:16} label={result['label']} events={result['total_events']:6} "
              f"refit_p={result['eventlog_probability']:.4f} "
              f"LOO_p={result.get('leave_one_capture_out_probability', float('nan')):.4f} "
              f"{result.get('leave_one_capture_out_verdict', '?')} "
              f"[refit {result['verdict']}]")

    print("\n=== Host model ===")
    for case, result in host.items():
        print(f"{case:16} label={result['label']} "
              f"p={result['probability']:.4f} {result['verdict']} ({result['threat_level']})")

    payload = {
        "eventlog": eventlog,
        "host": host,
        "notes": (
            "eventlog_probability/verdict come from the deployed model, which "
            "was refit on all training rows including these atomic captures, so "
            "they are optimistic. leave_one_capture_out_probability retrains "
            "without the capture and is the honest generalisation estimate. "
            "The host model is also refit on these rows; its leave-one-out "
            "behaviour is recorded in host_feature_stats/manifest."
        ),
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nWrote {output}")


if __name__ == "__main__":
    main()
