"""Evaluate SMOTE on the tiny aggregate Host training set.

The Host table has 12 malicious and 3 benign hosts. SMOTE is applied only to
the *training* side of each leave-one-host-out fold, so the held-out original
row is never synthetic and the estimate stays honest. Synthetic rows never
enter the exported training CSV; this is an experiment, not a data export.

Usage:
    python scripts\\experiment_host_smote.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from smote_utils import smote  # noqa: E402
from train_host_xgb import FEATURE_COLUMNS, model_params  # noqa: E402

TRAINING_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "host_training_data.csv"
RESULTS_JSON = PROJECT_ROOT / "data" / "results" / "test_samples_results.json"


def leave_one_out(df: pd.DataFrame, use_smote: bool) -> tuple[np.ndarray, list[int]]:
    X = df[FEATURE_COLUMNS].to_numpy(dtype=float)
    y = df["label"].to_numpy(dtype=int)
    probabilities = np.zeros(len(df), dtype=float)
    synthetic_counts: list[int] = []
    for index in range(len(df)):
        train_mask = np.ones(len(df), dtype=bool)
        train_mask[index] = False
        X_train, y_train = X[train_mask], y[train_mask]
        if use_smote:
            X_train, y_train, synthetic = smote(X_train, y_train, seed=1000 + index)
            synthetic_counts.append(synthetic)
        model = xgb.XGBClassifier(**model_params())
        model.fit(X_train, y_train)
        probabilities[index] = float(model.predict_proba(X[index:index + 1])[0, 1])
    return probabilities, synthetic_counts


def capture_features() -> dict[str, dict]:
    if not RESULTS_JSON.exists():
        return {}
    payload = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    return {
        name: case["host"]["features"]
        for name, case in payload.get("cases", {}).items()
        if case.get("host", {}).get("available")
    }


def score_captures(df: pd.DataFrame, use_smote: bool) -> dict[str, float]:
    X = df[FEATURE_COLUMNS].to_numpy(dtype=float)
    y = df["label"].to_numpy(dtype=int)
    if use_smote:
        X, y, _ = smote(X, y, seed=7)
    model = xgb.XGBClassifier(**model_params())
    model.fit(X, y)
    scores = {}
    for name, features in capture_features().items():
        row = np.array([[float(features.get(c, 0) or 0) for c in FEATURE_COLUMNS]])
        scores[name] = float(model.predict_proba(row)[0, 1])
    return scores


def summarise(label: str, probabilities: np.ndarray, df: pd.DataFrame) -> None:
    y = df["label"].to_numpy(dtype=int)
    print(f"\n{label}")
    try:
        print(
            f"  LOO ROC AUC={roc_auc_score(y, probabilities):.4f}  "
            f"PR AUC={average_precision_score(y, probabilities):.4f}"
        )
    except ValueError:
        print("  (ROC/PR AUC not computable)")
    for host, truth, probability in zip(df["host"], y, probabilities):
        print(f"    {host:38s} label={truth} p={probability:.4f}")


def main() -> None:
    df = pd.read_csv(TRAINING_CSV)
    print(f"Hosts: {len(df)}  labels: {dict(df['label'].value_counts())}")

    baseline_probs, _ = leave_one_out(df, use_smote=False)
    smote_probs, synthetic = leave_one_out(df, use_smote=True)

    summarise("baseline (no SMOTE)", baseline_probs, df)
    summarise(
        f"SMOTE (k<=2, +{min(synthetic) if synthetic else 0}-{max(synthetic) if synthetic else 0} "
        "synthetic per fold, training folds only)",
        smote_probs,
        df,
    )

    print("\nEvaluation captures (full refit):")
    baseline_scores = score_captures(df, use_smote=False)
    smote_scores = score_captures(df, use_smote=True)
    for name in baseline_scores:
        print(
            f"  {name:14s} baseline={baseline_scores[name]:.4f}  "
            f"smote={smote_scores.get(name, float('nan')):.4f}"
        )

    print(
        "\nCaveat: 3 benign hosts is below SMOTE's useful range. Synthetic rows "
        "interpolate existing machines and are not new evidence, so this result "
        "must not be reported as a generalisation gain."
    )


if __name__ == "__main__":
    main()
