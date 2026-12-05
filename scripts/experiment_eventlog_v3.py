"""Compare the deployed derived-v2 features with the host-relative v3 set.

Reports, for both feature sets:

* grouped 5-fold CV (same protocol as training),
* leave-one-source-out transfer,
* full-model scores for the five evaluation captures,
* benign Atomic captures scored by a model that never saw Atomic rows.

Nothing is written to the model artifacts. Run:

    python scripts\\experiment_eventlog_v3.py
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
    MODEL_FEATURES as V2_FEATURES,
    derive_model_features,
)
from app.parsers.eventlog_features_v3 import (  # noqa: E402
    MODEL_FEATURES_V3,
    derive_model_features_v3,
)
from train_eventlog_xgb import model_params  # noqa: E402

TRAINING_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
ATOMIC_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_atomic_data.csv"
RESULTS_DIR = PROJECT_ROOT / "data" / "parsed_json"
CAPTURES = ["Test1", "Test2", "Test3", "Test4", "TestBenign"]


def build_matrix(df: pd.DataFrame, derive, names: list[str]) -> pd.DataFrame:
    rows = [derive(row) for row in df.to_dict(orient="records")]
    return pd.DataFrame(rows, columns=names).fillna(0)


def train_model(X: pd.DataFrame, y: pd.Series) -> xgb.XGBClassifier:
    model = xgb.XGBClassifier(**model_params())
    model.fit(X, y)
    return model


def grouped_cv(X: pd.DataFrame, y: pd.Series, groups: pd.Series) -> dict:
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    probabilities = np.zeros(len(X), dtype=float)
    for train_idx, test_idx in splitter.split(X, y, groups):
        model = train_model(X.iloc[train_idx], y.iloc[train_idx])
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
        "malicious_median": float(np.median(malicious)),
    }


def leave_one_source_out(
    df: pd.DataFrame, X: pd.DataFrame, y: pd.Series
) -> dict[str, dict]:
    output = {}
    for source in sorted(df["source"].unique()):
        test_mask = df["source"] == source
        train_mask = ~test_mask
        if len(set(y[test_mask].tolist())) < 2:
            continue
        model = train_model(X[train_mask], y[train_mask])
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


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def score_captures(model: xgb.XGBClassifier, derive, names: list[str]) -> dict[str, float]:
    scores = {}
    for capture in CAPTURES:
        path = RESULTS_DIR / capture / "eventlogs" / "eventlog_features.json"
        if not path.exists():
            scores[capture] = float("nan")
            continue
        payload = load_json(path)
        row = pd.DataFrame([derive(payload)], columns=names).fillna(0)
        scores[capture] = float(model.predict_proba(row)[0][1])
    return scores


def score_atomic(df: pd.DataFrame, derive, names: list[str]) -> list[dict]:
    atomic = pd.read_csv(ATOMIC_CSV)
    train_mask = df["source"] != "atomic-red-team"
    X = build_matrix(df[train_mask], derive, names)
    model = train_model(X, df.loc[train_mask, "label"].astype(int))
    rows = []
    for record in atomic.to_dict(orient="records"):
        row = pd.DataFrame([derive(record)], columns=names).fillna(0)
        rows.append({
            "case": record["case"],
            "label": int(record["label"]),
            "probability": float(model.predict_proba(row)[0][1]),
        })
    return rows


def evaluate(label: str, derive, names: list[str], df: pd.DataFrame) -> None:
    X = build_matrix(df, derive, names)
    y = df["label"].astype(int)
    groups = df["host"].fillna("unknown").astype(str)

    cv = grouped_cv(X, y, groups)
    loso = leave_one_source_out(df, X, y)
    full_model = train_model(X, y)
    captures = score_captures(full_model, derive, names)
    atomic = score_atomic(df, derive, names)

    print(f"\n{'=' * 72}\n{label} ({len(names)} features)\n{'=' * 72}")
    print(
        f"grouped CV  ROC AUC={cv['roc_auc']:.4f}  PR AUC={cv['pr_auc']:.4f}  "
        f"benign_p95={cv['benign_p95']:.4f}  benign_p99={cv['benign_p99']:.4f}  "
        f"FPR@80={cv['fpr_at_80'] * 100:.2f}%  recall@80={cv['recall_at_80'] * 100:.1f}%"
    )
    print("leave-one-source-out:")
    for source, metrics in loso.items():
        p95 = metrics["benign_p95"]
        fpr = metrics["fpr_at_80"]
        print(
            f"  {source:22s} ROC AUC={metrics['roc_auc']:.4f}  "
            f"benign_p95={p95 if p95 is None else f'{p95:.4f}'}  "
            f"mal_median={metrics['malicious_median']:.4f}  "
            f"FPR@80={'n/a' if fpr is None else f'{fpr * 100:.1f}%'}"
        )
    print("evaluation captures (full model):")
    for capture, probability in captures.items():
        print(f"  {capture:12s} p={probability:.4f}  risk={probability * 100:.2f}")
    print("atomic captures (model never saw Atomic rows):")
    for row in atomic:
        print(
            f"  {row['case']:14s} label={row['label']} "
            f"p={row['probability']:.4f}"
        )


def main() -> None:
    df = pd.read_csv(TRAINING_CSV)
    print(f"Rows: {len(df):,}  sources: {dict(df['source'].value_counts())}")
    evaluate("derived-v2 (deployed)", derive_model_features, V2_FEATURES, df)
    ablation = [
        name
        for name in V2_FEATURES
        if name
        not in {
            "log_events_per_minute",
            "log_signal_per_minute",
            "log_baseline_events_per_minute",
        }
    ]
    evaluate(
        "derived-v2 without absolute rates",
        derive_model_features,
        ablation,
        df,
    )
    evaluate("derived-v3 (host-relative)", derive_model_features_v3, MODEL_FEATURES_V3, df)


if __name__ == "__main__":
    main()
