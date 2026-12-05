"""XGBoost scoring engine for Windows & Event Log forensics.

Completely separate from the memory engine. XGBoost only — no Isolation Forest,
no unsupervised. Loads xgboost_eventlog_model.json and eventlog_feature_stats.json.

The deployed model uses the derived v2 feature set (shares, rates, high-signal
shares and pre-window deltas). The legacy proportion mode is still supported so
an older model artifact can be loaded.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pandas as pd
import xgboost as xgb

from app.engines.memory_engine import verdict_for  # shared 80/65/55 thresholds
from app.engines.policy import SCRIPT_BLOCK_PER_MINUTE, eventlog_corroboration
from app.parsers.eventlog_features import derive_model_features
from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS

# Strong indicators are concrete artefacts: a lone one is enough to corroborate.
STRONG_INDICATORS = ("injection", "log_clear", "defender")
# Weak indicators occur during routine administration, so they only add context.
WEAK_INDICATORS = (
    "process_access",
    "service_install",
    "task_register",
    "defender_config",
    "wmi",
)
# A family whose share moved by this much against the host's own baseline is
# reported as a composition change, not as proof of an attack.
FAMILY_DELTA_THRESHOLD = 0.15
# A log-rate spike this large (natural-log ratio) is shown as an activity flag.
RATE_SPIKE_LOG_RATIO = 0.69  # ~2x baseline
INDICATOR_LABELS = {
    "injection": "Sysmon process injection (8/10/25)",
    "process_access": "Sysmon process access (10)",
    "script_block": "PowerShell script block logging (4103/4104)",
    "service_install": "service installation (4697/7045/7040)",
    "task_register": "scheduled task registration (4698/4702)",
    "defender": "Defender detection (1116-1119)",
    "defender_config": "Defender configuration change (5001/5007/5010)",
    "wmi": "WMI activity",
    "log_clear": "audit log cleared (1102/104)",
}


def _count(payload: dict[str, Any], name: str) -> float:
    nested = payload.get("signals")
    source = nested if isinstance(nested, dict) else payload
    try:
        return float(source.get(name, 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def _rate(count: float, minutes: float) -> float:
    return count / minutes if minutes > 0 else 0.0


def flag_analysis(features: dict[str, Any]) -> dict[str, Any]:
    """Explain which indicators made this window look malicious.

    The model returns one probability; this block exposes the individual
    evidence behind it: each high-signal event, its rate, how it compares with
    the host's own preceding window, and the family-composition shifts. It is
    the event-log counterpart of the memory engine's ``evidence_contributions``
    so an analyst can see *why* a capture was flagged instead of trusting an
    opaque score.
    """
    derived = derive_model_features(features)
    try:
        minutes = float(features.get("window_minutes", 0) or 0)
    except (TypeError, ValueError):
        minutes = 0.0
    try:
        baseline_minutes = float(features.get("baseline_minutes", 0) or 0)
    except (TypeError, ValueError):
        baseline_minutes = 0.0
    total = float(features.get("total_events", 0) or 0)
    baseline_total = float(features.get("baseline_total_events", 0) or 0)

    indicators: dict[str, dict[str, Any]] = {}
    strong_flags: list[dict[str, Any]] = []
    weak_flags: list[dict[str, Any]] = []

    for signal in SIGNALS:
        count = _count(features, signal)
        baseline_count = 0.0
        nested = features.get("baseline_signals")
        if isinstance(nested, dict):
            try:
                baseline_count = float(nested.get(signal, 0) or 0)
            except (TypeError, ValueError):
                baseline_count = 0.0
        else:
            try:
                baseline_count = float(features.get(f"baseline_{signal}", 0) or 0)
            except (TypeError, ValueError):
                baseline_count = 0.0

        rate = _rate(count, minutes)
        baseline_rate = _rate(baseline_count, baseline_minutes or minutes)
        entry = {
            "label": INDICATOR_LABELS.get(signal, signal),
            "count": int(count),
            "per_minute": round(rate, 3),
            "baseline_count": int(baseline_count),
            "baseline_per_minute": round(baseline_rate, 3),
            "new_vs_baseline": count > 0 and baseline_count == 0,
            "flagged": False,
            "severity": None,
        }

        if signal in STRONG_INDICATORS and count > 0:
            entry.update(flagged=True, severity="strong")
            strong_flags.append({**entry, "reason": f"{entry['label']} present ({int(count)} event(s))"})
        elif signal == "script_block" and rate >= SCRIPT_BLOCK_PER_MINUTE:
            entry.update(flagged=True, severity="strong")
            strong_flags.append({
                **entry,
                "reason": (
                    f"{int(count)} PowerShell script blocks in {minutes:.1f} min "
                    f"({rate:.1f}/min, threshold {SCRIPT_BLOCK_PER_MINUTE:.1f}/min)"
                ),
            })
        elif signal in WEAK_INDICATORS and count > 0:
            entry.update(flagged=True, severity="weak")
            weak_flags.append({**entry, "reason": f"{entry['label']} present ({int(count)} event(s))"})
        indicators[signal] = entry

    # Activity spike relative to the host's own preceding window.
    activity: dict[str, Any] = {
        "total_events": int(total),
        "per_minute": round(_rate(total, minutes), 3),
        "baseline_total_events": int(baseline_total),
        "baseline_per_minute": round(_rate(baseline_total, baseline_minutes or minutes), 3),
        "baseline_available": bool(derived.get("baseline_available")),
        "rate_ratio": None,
        "flagged": False,
    }
    if derived.get("baseline_available"):
        activity["rate_ratio"] = round(
            math.exp(float(derived["rate_log_ratio"])), 2
        )
        if float(derived.get("rate_log_ratio", 0.0)) >= RATE_SPIKE_LOG_RATIO:
            activity["flagged"] = True
            strong_flags.append({
                "label": "event-rate spike",
                "reason": (
                    f"event rate {activity['rate_ratio']:.1f}x the host's "
                    "preceding window"
                ),
                "severity": "strong",
                "count": int(total),
                "baseline_count": int(baseline_total),
                "per_minute": activity["per_minute"],
                "baseline_per_minute": activity["baseline_per_minute"],
            })

    # Family-composition shifts against the same baseline.
    family_shifts = []
    for family in FAMILIES:
        share = 0.0
        baseline_share = 0.0
        nested = features.get("family_totals")
        source = nested if isinstance(nested, dict) else features
        try:
            share = float(source.get(family, 0) or 0) / (total or 1.0)
        except (TypeError, ValueError):
            share = 0.0
        nested_base = features.get("baseline_family_totals")
        if isinstance(nested_base, dict):
            try:
                baseline_share = float(nested_base.get(family, 0) or 0) / (
                    baseline_total or 1.0
                )
            except (TypeError, ValueError):
                baseline_share = 0.0
        else:
            try:
                baseline_share = float(features.get(f"baseline_{family}", 0) or 0) / (
                    baseline_total or 1.0
                )
            except (TypeError, ValueError):
                baseline_share = 0.0
        delta = share - baseline_share
        if abs(delta) >= FAMILY_DELTA_THRESHOLD and total >= 20:
            family_shifts.append({
                "family": family,
                "share": round(share, 3),
                "baseline_share": round(baseline_share, 3),
                "delta": round(delta, 3),
                "reason": (
                    f"{family} share {share:.0%} vs {baseline_share:.0%} in the "
                    f"host's preceding window"
                ),
            })

    flagged = bool(strong_flags or weak_flags)
    if strong_flags:
        summary = "Concrete indicators: " + "; ".join(
            flag["reason"] for flag in strong_flags
        )
    elif weak_flags:
        summary = (
            "Only routine/contextual indicators: "
            + "; ".join(flag["reason"] for flag in weak_flags)
            + " (no concrete artefact)"
        )
    else:
        summary = "No high-signal indicator fired in this window."

    return {
        "flagged": flagged,
        "strong_flags": strong_flags,
        "weak_flags": weak_flags,
        "summary": summary,
        "indicators": indicators,
        "activity": activity,
        "family_shifts": family_shifts,
        "thresholds": {
            "script_blocks_per_minute": SCRIPT_BLOCK_PER_MINUTE,
            "family_share_delta": FAMILY_DELTA_THRESHOLD,
            "rate_spike_log_ratio": RATE_SPIKE_LOG_RATIO,
        },
    }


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
            "flag_analysis": flag_analysis(features),
            "model_used": self.model_path.name,
            "features_scored": len(self.features),
            "feature_mode": self.feature_mode,
            "decision_thresholds": self.decision_thresholds,
        }
