"""XGBoost scoring engine for the aggregate Host triage features.

The Host model is intentionally aggregate-only: its 15 features are lifetime
configuration counts (file counts, EVTX sizes, scheduled tasks, SRUM/Amcache
presence), not per-window behaviour. It cannot corroborate an attack on its own,
so it never returns ``corroborated`` and the case policy can only lift it to
CRITICAL when Event Log or Memory supplies a concrete artefact.

This module exists so the Host result carries the same user-visible
``flag_analysis`` block as the Event Log and Memory engines: per-feature
deviations from the training distribution, the model's top gain drivers, and a
plain-language explanation of what did and did not contribute.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import xgboost as xgb

from app.engines.memory_engine import verdict_for

HOST_FEATURES = [
    "evtx_count",
    "prefetch_count",
    "registry_count",
    "browser_count",
    "ntfs_metadata_count",
    "total_files",
    "total_size_mb",
    "lolbin_prefetch_count",
    "evtx_total_size_mb",
    "security_evtx_size_mb",
    "powershell_evtx_size_mb",
    "scheduled_tasks_count",
    "lnk_jumplist_count",
    "srum_size_mb",
    "amcache_size_mb",
]

# Human-readable meaning for the indicators worth naming. Every one of these is
# machine configuration, so they are reported as weak/contextual evidence.
FEATURE_LABELS = {
    "lolbin_prefetch_count": "LOLBin prefetch artifacts",
    "powershell_evtx_size_mb": "PowerShell operational log size",
    "scheduled_tasks_count": "scheduled-task files",
    "lnk_jumplist_count": "LNK / JumpList entries",
    "srum_size_mb": "SRUM activity database",
    "amcache_size_mb": "Amcache execution history",
    "security_evtx_size_mb": "Security event log size",
    "prefetch_count": "prefetch files",
}

# Training-distribution bounds are used to flag values the model has never seen;
# they are not attack thresholds.
DEFAULT_BOUNDS = ("p01", "p99")


class HostAnomalyEngine:
    def __init__(
        self,
        model_path: Path | None = None,
        stats_path: Path | None = None,
    ):
        models_dir = Path(__file__).resolve().parent.parent / "models"
        self.model_path = model_path or models_dir / "xgboost_host_model.json"
        self.stats_path = stats_path or models_dir / "host_feature_stats.json"
        self.model: xgb.XGBClassifier | None = None
        self.features: list[str] = []
        self.stats: dict[str, dict[str, float]] = {}
        self.gains: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(f"Host model not found: {self.model_path}")
        self.model = xgb.XGBClassifier()
        self.model.load_model(self.model_path)
        self.features = list(self.model.get_booster().feature_names or HOST_FEATURES)
        if self.stats_path.exists():
            payload = json.loads(self.stats_path.read_text(encoding="utf-8"))
            self.stats = payload.get("stats", {})
            declared = payload.get("feature_names")
            if declared and list(declared) != self.features:
                self.features = list(declared)
        raw_gains = self.model.get_booster().get_score(importance_type="gain")
        total = sum(raw_gains.values()) or 1.0
        self.gains = {
            name: value / total for name, value in raw_gains.items()
        }

    def _row(self, features: dict[str, Any]) -> pd.DataFrame:
        values = {
            name: float(features.get(name, 0) or 0) for name in self.features
        }
        return pd.DataFrame([values], columns=self.features).fillna(0)

    def flag_analysis(self, features: dict[str, Any]) -> dict[str, Any]:
        indicators: dict[str, dict[str, Any]] = {}
        above: list[str] = []
        below: list[str] = []
        weak_flags: list[dict[str, Any]] = []

        for name in self.features:
            try:
                value = float(features.get(name, 0) or 0)
            except (TypeError, ValueError):
                value = 0.0
            bounds = self.stats.get(name, {})
            median = bounds.get("median")
            p01 = bounds.get("p01")
            p99 = bounds.get("p99")
            position = "within"
            if p99 is not None and value > float(p99):
                position = "above"
                above.append(name)
            elif p01 is not None and value < float(p01):
                position = "below"
                below.append(name)
            indicators[name] = {
                "label": FEATURE_LABELS.get(name, name),
                "value": value,
                "training_median": median,
                "training_p01": p01,
                "training_p99": p99,
                "position": position,
                "gain_share": round(self.gains.get(name, 0.0), 4),
            }

        for name in self.features:
            value = float(features.get(name, 0) or 0)
            if value <= 0 or name not in FEATURE_LABELS:
                continue
            # Flag only values outside the training range, plus the presence of
            # LOLBin prefetch artifacts (rare enough to be worth naming).
            # A merely above-median count stays in ``indicators`` and
            # ``top_drivers`` instead of being called a flag.
            if name not in above and name != "lolbin_prefetch_count":
                continue
            median = self.stats.get(name, {}).get("median")
            weak_flags.append({
                "feature": name,
                "label": FEATURE_LABELS[name],
                "value": value,
                "training_median": median,
                "reason": (
                    f"{FEATURE_LABELS[name]} = {value:g} "
                    f"(training median {float(median):g}, above training p99)"
                    if median is not None
                    else f"{FEATURE_LABELS[name]} = {value:g}"
                ),
                "severity": "weak",
            })

        drivers = sorted(
            (
                {
                    "feature": name,
                    "gain_share": round(self.gains.get(name, 0.0), 4),
                    "value": float(features.get(name, 0) or 0),
                    "training_median": self.stats.get(name, {}).get("median"),
                    "position": indicators[name]["position"],
                }
                for name in self.features
                if name in self.gains
            ),
            key=lambda item: item["gain_share"],
            reverse=True,
        )[:5]

        if weak_flags:
            summary = (
                "Host configuration indicators (context only): "
                + "; ".join(flag["reason"] for flag in weak_flags[:5])
                + ". Host features are lifetime configuration counts and cannot "
                "corroborate an attack on their own."
            )
        elif above or below:
            summary = (
                "Host features are outside the training range ("
                + ", ".join(above + below)
                + ") but no named configuration indicator is elevated. Host "
                "features are aggregate-only and cannot corroborate an attack."
            )
        else:
            summary = (
                "No host feature is outside the training distribution. Host "
                "features are lifetime configuration counts, not attack evidence."
            )

        return {
            # The Host model is aggregate-only and may never corroborate a case.
            "flagged": bool(weak_flags),
            "strong_flags": [],
            "weak_flags": weak_flags,
            "summary": summary,
            "indicators": indicators,
            "out_of_distribution": {"above_p99": above, "below_p01": below},
            "top_drivers": drivers,
            "thresholds": {
                "bounds": list(DEFAULT_BOUNDS),
                "note": "p01/p99 are the training distribution, not attack cuts",
            },
        }

    def score(self, features: dict[str, Any]) -> dict[str, Any]:
        if self.model is None:
            raise RuntimeError("Host model not loaded")
        row = self._row(features)
        probability = float(self.model.predict_proba(row)[0, 1])
        risk = round(probability * 100.0, 2)
        raw_verdict, _raw_level = verdict_for(risk)

        # A lifetime configuration snapshot cannot prove that an attack ran.
        # The same machine keeps the same vector before and after an intrusion,
        # so the classifier's high score is machine-configuration similarity,
        # not evidence. Never surface MALICIOUS from it: the best it can do is
        # raise configuration context. Event Log and Memory own corroboration.
        if raw_verdict == "MALICIOUS":
            verdict, level = "SUSPICIOUS", "HIGH"
        else:
            verdict, level = raw_verdict, _raw_level

        analysis = self.flag_analysis(features)
        return {
            "host_probability": round(probability, 6),
            "risk_score": risk,
            "configuration_risk_score": risk,
            "verdict": verdict,
            "threat_level": level,
            "raw_verdict": raw_verdict,
            "verdict_cap": "SUSPICIOUS",
            "aggregate_only": True,
            "corroborated": False,
            "corroboration_reasons": [],
            "flag_analysis": analysis,
            "model_used": f"{self.model_path.name} (15 features)",
            "note": (
                "Host features are lifetime aggregate counts, not windowed. The "
                "engine is aggregate-only and context-only: its verdict is capped "
                "at SUSPICIOUS and it never corroborates. Event Log or Memory must "
                "supply a concrete artefact before a case can become MALICIOUS."
            ),
        }
