"""Evaluate SMOTE on the Event Log training table.

The Event Log minority is *malicious* (457 of 2,822), so this experiment answers
a different question from the Host one: does synthesising more attack windows
improve detection without worsening the benign tail? SMOTE is applied only to
the training side of each split (grouped by host for CV, by source for LOSO), so
no synthetic row is ever scored.

Usage:
    python scripts\\experiment_eventlog_smote.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.parsers.eventlog_features import (  # noqa: E402
    MODEL_FEATURES,
    derive_model_features,
)
from smote_utils import smote  # noqa: E402
from train_eventlog_xgb import model_params  # noqa: E402

TRAINING_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
ATOMIC_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_atomic_data.csv"
RESULTS_DIR = PROJECT_ROOT / "data" / "parsed_json"
CAPTURES = ["Test1", "Test2", "Test3", "Test4", "TestBenign"]


def build_matrix(df: pd.DataFrame) -> pd.DataFrame:
    rows = [derive_model_features(row) for row in df.to_dict(orient="records")]
    return pd.DataFrame(rows, columns=MODEL_FEATURES).fillna(0)


def fit_fold(
    X: pd.DataFrame, y: pd.Series, use_smote: bool, seed: int
) -> xgb.XGBClassifier:
    X_fit, y_fit = X, y
    if use_smote:
        X_values, y_values, _ = smote(
            X.to_numpy(dtype=float),
            y.to_numpy(dtype=int),
            seed=seed,
            k_neighbors=5,
        )
        X_fit = pd.DataFrame(X_values, columns=X.columns)
        y_fit = y_values
    model = xgb.XGBClassifier(**model_params())
    model.fit(X_fit, y_fit)
    return model


def grouped_cv(
    df: pd.DataFrame, X: pd.DataFrame, y: pd.Series, use_smote: bool
) -> dict:
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    probabilities = np.zeros(len(X), dtype=float)
    for fold, (train_idx, test_idx) in enumerate(
        splitter.split(X, y, df["host"].fillna("unknown")), start=1
    ):
        model = fit_fold(X.iloc[train_idx], y.iloc[train_idx], use_smote, 1000 + fold)
        probabilities[test_idx] = model.predict_proba(X.iloc[test_idx])[:, 1]
    truth = y.to_numpy()
    benign = probabilities[truth == 0]
    malicious = probabilities[truth == 1]
    return {
        "roc_auc": roc_auc_score(truth, probabilities),
        "pr_auc": average_precision_score(truth, probabilities),
        "benign_p95": float(np.percentile(benign, 95)),
        "benign_p99": float(np.percentile(benign, 99)),
        "fpr_at_80": float((benign >= 0.80).mean()),
        "recall_at_80": float((malicious >= 0.80).mean()),
    }


def leave_one_source_out(
    df: pd.DataFrame, X: pd.DataFrame, y: pd.Series, use_smote: bool
) -> dict[str, dict]:
    output = {}
    for index, source in enumerate(sorted(df["source"].unique()), start=1):
        test_mask = (df["source"] == source).to_numpy()
        train_mask = ~test_mask
        if len(set(y[test_mask].tolist())) < 2:
            continue
        model = fit_fold(X[train_mask], y[train_mask], use_smote, 2000 + index)
        probabilities = model.predict_proba(X[test_mask])[:, 1]
        truth = y[test_mask].to_numpy()
        benign = probabilities[truth == 0]
        malicious = probabilities[truth == 1]
        output[source] = {
            "roc_auc": roc_auc_score(truth, probabilities),
            "benign_p95": float(np.percentile(benign, 95)) if len(benign) else None,
            "malicious_median": float(np.median(malicious)) if len(malicious) else None,
            "fpr_at_80": float((benign >= 0.80).mean()) if len(benign) else None,
        }
    return output


def score_captures(model: xgb.XGBClassifier) -> dict[str, float]:
    scores = {}
    for capture in CAPTURES:
        path = RESULTS_DIR / capture / "eventlogs" / "eventlog_features.json"
        if not path.exists():
            scores[capture] = float("nan")
            continue
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        row = pd.DataFrame([derive_model_features(payload)], columns=MODEL_FEATURES)
        scores[capture] = float(model.predict_proba(row.fillna(0))[0, 1])
    return scores


def score_atomic(
    df: pd.DataFrame, X: pd.DataFrame, y: pd.Series, use_smote: bool
) -> list[dict]:
    atomic = pd.read_csv(ATOMIC_CSV)
    train_mask = (df["source"] != "atomic-red-team").to_numpy()
    model = fit_fold(X[train_mask], y[train_mask], use_smote, 3000)
    rows = []
    for record in atomic.to_dict(orient="records"):
        row = pd.DataFrame([derive_model_features(record)], columns=MODEL_FEATURES)
        rows.append({
            "case": record["case"],
            "label": int(record["label"]),
            "probability": float(model.predict_proba(row.fillna(0))[0, 1]),
        })
    return rows


def evaluate(label: str, df: pd.DataFrame, X: pd.DataFrame, y: pd.Series, use_smote: bool) -> None:
    cv = grouped_cv(df, X, y, use_smote)
    loso = leave_one_source_out(df, X, y, use_smote)
    full = fit_fold(X, y, use_smote, 42)
    captures = score_captures(full)
    atomic = score_atomic(df, X, y, use_smote)

    print(f"\n{'=' * 72}\n{label}\n{'=' * 72}")
    print(
        f"grouped CV  ROC AUC={cv['roc_auc']:.4f}  PR AUC={cv['pr_auc']:.4f}  "
        f"benign_p95={cv['benign_p95']:.4f}  benign_p99={cv['benign_p99']:.4f}  "
        f"FPR@80={cv['fpr_at_80'] * 100:.2f}%  recall@80={cv['recall_at_80'] * 100:.1f}%"
    )
    print("leave-one-source-out:")
    for source, metrics in loso.items():
        p95 = metrics["benign_p95"]
        fpr = metrics["fpr_at_80"]
        median = metrics["malicious_median"]
        print(
            f"  {source:22s} ROC AUC={metrics['roc_auc']:.4f}  "
            f"benign_p95={'n/a' if p95 is None else f'{p95:.4f}'}  "
            f"mal_median={'n/a' if median is None else f'{median:.4f}'}  "
            f"FPR@80={'n/a' if fpr is None else f'{fpr * 100:.1f}%'}"
        )
    print("evaluation captures (full model):")
    for capture, probability in captures.items():
        print(f"  {capture:12s} p={probability:.4f}  risk={probability * 100:.2f}")
    print("atomic captures (model never saw Atomic rows):")
    for row in atomic:
        print(f"  {row['case']:14s} label={row['label']} p={row['probability']:.4f}")


def main() -> None:
    df = pd.read_csv(TRAINING_CSV)
    X = build_matrix(df)
    y = df["label"].astype(int)
    print(f"Rows: {len(df):,}  labels: {dict(df['label'].value_counts())}")
    print(
        "SMOTE oversamples the minority (malicious) class only inside each "
        "training split; held-out rows are always original."
    )
    evaluate("baseline (no SMOTE)", df, X, y, use_smote=False)
    evaluate("SMOTE (k=5, training folds only)", df, X, y, use_smote=True)


if __name__ == "__main__":
    main()
