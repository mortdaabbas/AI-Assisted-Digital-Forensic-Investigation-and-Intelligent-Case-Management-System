"""Training provenance manifests.

Each training script writes ``<model>.manifest.json`` beside the model it just
saved. The manifest records the dataset hash and label balance, the exact
train/test split, features, hyperparameters, metrics and code commit. The case
database ingests this file; row-level training data never enters SQLite.

The module intentionally imports only the standard library at module level so
``scripts/db_backfill.py`` can read manifests on machines without pandas or
xgboost.
"""
from __future__ import annotations

import hashlib
import json
import math
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

SCHEMA_VERSION = 1
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: str | Path | None, chunk_size: int = 1024 * 1024) -> str | None:
    """SHA-256 of a file, or None when the path is missing/unreadable."""
    if path is None:
        return None
    target = Path(path)
    if not target.is_file():
        return None
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def git_commit(project_root: str | Path | None = None) -> str | None:
    """Current Git commit, or None when Git is unavailable."""
    root = Path(project_root) if project_root else PROJECT_ROOT
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    commit = result.stdout.strip()
    return commit or None


def relative_path(path: str | Path | None, project_root: str | Path | None = None) -> str | None:
    if path is None:
        return None
    root = Path(project_root) if project_root else PROJECT_ROOT
    target = Path(path)
    try:
        return str(target.resolve().relative_to(root.resolve())).replace("\\", "/")
    except ValueError:
        return str(target.resolve()).replace("\\", "/")


def label_counts(labels: Any) -> dict[str, int]:
    """Count label values into JSON-safe string keys."""
    counts: dict[str, int] = {}
    for value in labels:
        key = str(value)
        counts[key] = counts.get(key, 0) + 1
    return counts


def classification_metrics(y_true: Any, y_pred: Any, y_prob: Any = None) -> dict[str, Any]:
    """Compact, JSON-safe metrics for a binary classifier.

    sklearn is imported lazily so the rest of this module (and the DB
    backfill) works without the training dependencies installed.
    """
    from sklearn.metrics import (
        average_precision_score,
        classification_report,
        confusion_matrix,
        roc_auc_score,
    )

    report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel())
    metrics: dict[str, Any] = {
        "test_rows": int(len(y_true)),
        "accuracy": float(report.get("accuracy", 0.0)),
        "macro_f1": float(report.get("macro avg", {}).get("f1-score", 0.0)),
        "weighted_f1": float(report.get("weighted avg", {}).get("f1-score", 0.0)),
        "precision_malicious": float(report.get("1", {}).get("precision", 0.0)),
        "recall_malicious": float(report.get("1", {}).get("recall", 0.0)),
        "f1_malicious": float(report.get("1", {}).get("f1-score", 0.0)),
        "precision_benign": float(report.get("0", {}).get("precision", 0.0)),
        "recall_benign": float(report.get("0", {}).get("recall", 0.0)),
        "f1_benign": float(report.get("0", {}).get("f1-score", 0.0)),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "roc_auc": None,
        "pr_auc": None,
    }
    if y_prob is not None:
        try:
            roc = float(roc_auc_score(y_true, y_prob))
            metrics["roc_auc"] = roc if math.isfinite(roc) else None
        except ValueError:
            pass
        try:
            pr = float(average_precision_score(y_true, y_prob))
            metrics["pr_auc"] = pr if math.isfinite(pr) else None
        except ValueError:
            pass
    return metrics


def split_record(
    strategy: str,
    *,
    train_rows: int | None = None,
    test_rows: int | None = None,
    test_size: float | None = None,
    random_state: int | None = None,
    stratified: bool | None = None,
    train_cases: Sequence[Any] | None = None,
    test_cases: Sequence[Any] | None = None,
    folds: int | None = None,
    fit_scope: str | None = None,
    case_aware: bool | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Describe the split actually used by a training script."""
    record: dict[str, Any] = {"strategy": strategy}
    if train_rows is not None:
        record["train_rows"] = int(train_rows)
    if test_rows is not None:
        record["test_rows"] = int(test_rows)
    if test_size is not None:
        record["test_size"] = float(test_size)
    if random_state is not None:
        record["random_state"] = int(random_state)
    if stratified is not None:
        record["stratified"] = bool(stratified)
    if train_cases is not None:
        record["train_cases"] = [str(value) for value in train_cases]
    if test_cases is not None:
        record["test_cases"] = [str(value) for value in test_cases]
    if folds is not None:
        record["folds"] = int(folds)
    if fit_scope is not None:
        record["fit_scope"] = fit_scope
    if case_aware is not None:
        record["case_aware"] = bool(case_aware)
    if notes:
        record["notes"] = notes
    return record


def manifest_path_for(model_path: str | Path) -> Path:
    """``xgboost_x_model.json`` -> ``xgboost_x_model.manifest.json``."""
    return Path(model_path).with_suffix(".manifest.json")


def read_manifest(model_path: str | Path) -> dict[str, Any] | None:
    """Read a model's manifest; None when absent or malformed."""
    path = manifest_path_for(model_path)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def write_manifest(
    model_path: str | Path,
    *,
    engine: str,
    dataset_name: str,
    dataset_path: str | Path | None,
    feature_names: Sequence[str],
    split: dict[str, Any],
    params: dict[str, Any] | None = None,
    metrics: dict[str, Any] | None = None,
    dataset_rows: int | None = None,
    dataset_label_counts: dict[str, int] | None = None,
    dataset_sha256: str | None = None,
    feature_schema_version: str | None = None,
    features_mode: str | None = None,
    code_commit: str | None = None,
    seed: int | None = None,
    notes: str | None = None,
    provenance_source: str = "training_run",
    trained_at_utc: str | None = None,
    extra: dict[str, Any] | None = None,
    project_root: str | Path | None = None,
) -> Path:
    """Write ``<model>.manifest.json`` and return its path."""
    model = Path(model_path)
    if not model.is_file():
        raise FileNotFoundError(f"model not saved yet: {model}")
    generated = utc_now()
    dataset = Path(dataset_path) if dataset_path is not None else None
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "engine": engine,
        "provenance_source": provenance_source,
        "generated_at_utc": generated,
        "code_commit": code_commit or git_commit(project_root),
        "model": {
            "path": relative_path(model, project_root),
            "sha256": sha256_file(model),
            "trained_at_utc": trained_at_utc or generated,
        },
        "dataset": {
            "name": dataset_name,
            "path": relative_path(dataset, project_root),
            "sha256": dataset_sha256 or sha256_file(dataset),
            "rows": int(dataset_rows) if dataset_rows is not None else None,
            "label_counts": dataset_label_counts,
        },
        "features": {
            "schema_version": feature_schema_version,
            "names": [str(name) for name in feature_names],
            "mode": features_mode,
        },
        "split": split,
        "params": params,
        "metrics": metrics,
        "seed": seed,
        "notes": notes,
    }
    if extra:
        manifest["extra"] = extra
    target = manifest_path_for(model)
    target.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )
    return target
