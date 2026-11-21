"""XGBoost scoring engine for Windows & Event Log forensics.

Completely separate from the memory engine. XGBoost only — no Isolation Forest,
no unsupervised. Loads xgboost_eventlog_model.json and eventlog_feature_stats.json.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import xgboost as xgb

from app.engines.memory_engine import verdict_for  # shared 80/65/55 thresholds


class EventLogAnomalyEngine:
    def __init__(
        self,
        model_path: Path | None = None,
        stats_path: Path | None = None,
    ):
        models_dir = Path(__file__).resolve().parent.parent / "models"
        self.model_path = model_path or models_dir / "xgboost_eventlog_model.json"
        self.stats_path = stats_path or models_dir / "eventlog_feature_stats.json"
        self.model: xgb.XGBClassifier | None = None
        self.features: list[str] = []
        self.stats: dict[str, dict[str, float]] = {}
        self.feature_mode = "count"
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(f"Event log model not found: {self.model_path}")
        self.model = xgb.XGBClassifier()
        self.model.load_model(self.model_path)
        self.features = list(self.model.get_booster().feature_names or [])

        self.feature_mode = "count"
        if self.stats_path.exists():
            payload = json.loads(self.stats_path.read_text(encoding="utf-8"))
            self.stats = payload.get("stats", {})
            self.feature_mode = payload.get("feature_mode", "count")

    def _feature_row(self, features: dict[str, float | int]) -> pd.DataFrame:
        """Build the model row, converting raw counts to proportions if needed.

        The model is trained on each family's share of all events, not on raw
        counts. Raw counts are not comparable across hosts or capture lengths
        (a busy benign host can produce more events than a short attack run).
        """
        values = {name: float(features.get(name, 0) or 0) for name in self.features}
        if self.feature_mode == "proportion":
            total = float(features.get("total_events", 0) or 0)
            if total <= 0:
                total = sum(values.values())
            if total > 0:
                values = {name: value / total for name, value in values.items()}
        return pd.DataFrame([values], columns=self.features).fillna(0)

    def score(self, features: dict[str, float | int]) -> dict[str, Any]:
        """Score a feature vector and return probability + verdict."""
        if self.model is None:
            raise RuntimeError("Event log model not loaded")

        row = self._feature_row(features)

        probability = float(self.model.predict_proba(row)[0][1]) if len(self.features) else 0.0
        risk_score = round(probability * 100.0, 2)
        verdict, level = verdict_for(risk_score)

        return {
            "eventlog_probability": round(probability, 4),
            "risk_score": risk_score,
            "verdict": verdict,
            "threat_level": level,
            "model_used": self.model_path.name,
            "features_scored": len(self.features),
        }
