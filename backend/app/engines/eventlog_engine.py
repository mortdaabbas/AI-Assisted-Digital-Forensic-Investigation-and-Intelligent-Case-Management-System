"""XGBoost scoring engine for Windows & Event Log forensics.

Completely separate from the memory engine. XGBoost only — no Isolation Forest,
no unsupervised. Loads xgboost_eventlog_model.json and eventlog_feature_stats.json.

The deployed model uses the derived v2 feature set (shares, rates, high-signal
shares and pre-window deltas). The legacy proportion mode is still supported so
an older model artifact can be loaded.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import xgboost as xgb

from app.engines.memory_engine import verdict_for  # shared 80/65/55 thresholds
from app.engines.policy import eventlog_corroboration
from app.parsers.eventlog_features import derive_model_features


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
        self.decision_thresholds: dict[str, float] = {}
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
            self.decision_thresholds = payload.get("decision_thresholds", {})

    def _feature_row(self, features: dict[str, Any]) -> pd.DataFrame:
        """Build the model row from raw family/signal/baseline counts."""
        if self.feature_mode in {"derived", "derived-v2"}:
            values = derive_model_features(features)
            values = {name: float(values.get(name, 0.0)) for name in self.features}
        else:
            values = {
                name: float(features.get(name, 0) or 0) for name in self.features
            }
            if self.feature_mode == "proportion":
                total = float(features.get("total_events", 0) or 0)
                if total <= 0:
                    total = sum(values.values())
                if total > 0:
                    values = {
                        name: value / total for name, value in values.items()
                    }
        return pd.DataFrame([values], columns=self.features).fillna(0)

    def _verdicts(self, risk_score: float) -> tuple[str, str]:
        """Use calibrated thresholds when the artifact provides them."""
        if not self.decision_thresholds:
            return verdict_for(risk_score)
        malicious = float(self.decision_thresholds.get("malicious", 80.0))
        suspicious = float(self.decision_thresholds.get("suspicious", 65.0))
        medium = float(self.decision_thresholds.get("medium", 55.0))
        if risk_score >= malicious:
            return "MALICIOUS", "CRITICAL"
        if risk_score >= suspicious:
            return "SUSPICIOUS", "HIGH"
        if risk_score >= medium:
            return "SUSPICIOUS", "MEDIUM"
        return "BENIGN", "LOW"

    def score(self, features: dict[str, Any]) -> dict[str, Any]:
        """Score a capture and apply the corroboration policy."""
        if self.model is None:
            raise RuntimeError("Event log model not loaded")

        row = self._feature_row(features)
        probability = (
            float(self.model.predict_proba(row)[0][1]) if len(self.features) else 0.0
        )
        risk_score = round(probability * 100.0, 2)
        raw_verdict, raw_level = self._verdicts(risk_score)
        corroborated, reasons = eventlog_corroboration(features)

        verdict, level = raw_verdict, raw_level
        policy_note = None
        if raw_verdict == "MALICIOUS" and not corroborated:
            verdict, level = "SUSPICIOUS", "HIGH"
            policy_note = (
                "downgraded from MALICIOUS/CRITICAL: the aggregate score has no "
                "concrete artefact (injection, log clear, Defender event or dense "
                "script-block logging) and no baseline-rate spike"
            )

        return {
            "eventlog_probability": round(probability, 4),
            "risk_score": risk_score,
            "verdict": verdict,
            "threat_level": level,
            "raw_verdict": raw_verdict,
            "raw_threat_level": raw_level,
            "corroborated": corroborated,
            "corroboration_reasons": reasons,
            "policy_adjustment": policy_note,
            "model_used": self.model_path.name,
            "features_scored": len(self.features),
            "feature_mode": self.feature_mode,
            "decision_thresholds": self.decision_thresholds,
        }
