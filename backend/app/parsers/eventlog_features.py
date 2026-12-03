"""Derive the eventlog model feature vector from window and baseline counts.

Training and inference must build the same vector, so both call
``derive_model_features`` instead of re-implementing the arithmetic. The input
may be the nested payload returned by ``build_features_from_files`` or a flat
CSV row; both shapes are supported.

Feature groups
--------------
* ``*_share``          - each family's share of in-window events (7)
* ``log_events_per_minute`` - activity rate, log1p-scaled
* ``*_share`` signals  - high-signal event shares (7)
* ``log_signal_per_minute`` - high-signal activity rate
* baseline block       - availability, baseline rate, rate ratio and four
                         family-share deltas against the preceding window
"""
from __future__ import annotations

import math
from typing import Any, Mapping

from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS

DELTA_FAMILIES = ("auth", "process", "scripting", "antiforensics")

MODEL_FEATURES = [
    *[f"{family}_share" for family in FAMILIES],
    "log_events_per_minute",
    *[f"{signal}_share" for signal in SIGNALS],
    "log_signal_per_minute",
    "baseline_available",
    "log_baseline_events_per_minute",
    "rate_log_ratio",
    *[f"{family}_delta" for family in DELTA_FAMILIES],
    "signal_rate_log_ratio",
]


def _value(payload: Mapping[str, Any], key: str, default: float = 0.0) -> float:
    raw = payload.get(key, default)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def _family_counts(payload: Mapping[str, Any]) -> dict[str, float]:
    nested = payload.get("family_totals")
    source = nested if isinstance(nested, Mapping) else payload
    return {family: _value(source, family) for family in FAMILIES}


def _signal_counts(payload: Mapping[str, Any]) -> dict[str, float]:
    nested = payload.get("signals")
    source = nested if isinstance(nested, Mapping) else payload
    return {signal: _value(source, signal) for signal in SIGNALS}


def _baseline_family_counts(payload: Mapping[str, Any]) -> dict[str, float]:
    nested = payload.get("baseline_family_totals")
    source = nested if isinstance(nested, Mapping) else payload
    if isinstance(nested, Mapping):
        return {family: _value(source, family) for family in FAMILIES}
    return {family: _value(source, f"baseline_{family}") for family in FAMILIES}


def _baseline_signal_counts(payload: Mapping[str, Any]) -> dict[str, float]:
    nested = payload.get("baseline_signals")
    source = nested if isinstance(nested, Mapping) else payload
    if isinstance(nested, Mapping):
        return {signal: _value(source, signal) for signal in SIGNALS}
    return {signal: _value(source, f"baseline_{signal}") for signal in SIGNALS}


def _minutes(payload: Mapping[str, Any], key: str) -> float:
    minutes = _value(payload, key)
    return minutes if minutes > 0 else 0.0


def derive_model_features(payload: Mapping[str, Any]) -> dict[str, float]:
    """Return the model feature vector for one capture or training row."""
    total = _value(payload, "total_events")
    window_minutes = _minutes(payload, "window_minutes")
    if window_minutes <= 0:
        window_minutes = 1.0

    families = _family_counts(payload)
    signals = _signal_counts(payload)
    denominator = total if total > 0 else 1.0

    shares = {family: families[family] / denominator for family in FAMILIES}
    signal_shares = {signal: signals[signal] / denominator for signal in SIGNALS}
    event_rate = total / window_minutes
    signal_rate = sum(signals.values()) / window_minutes

    baseline_total = _value(payload, "baseline_total_events")
    baseline_minutes = _minutes(payload, "baseline_minutes")
    if baseline_minutes <= 0:
        baseline_minutes = window_minutes
    baseline_available = 1.0 if baseline_total > 0 else 0.0

    baseline_families = _baseline_family_counts(payload)
    baseline_signals = _baseline_signal_counts(payload)
    baseline_denominator = baseline_total if baseline_total > 0 else 1.0
    baseline_shares = {
        family: baseline_families[family] / baseline_denominator
        for family in FAMILIES
    }
    baseline_rate = baseline_total / baseline_minutes
    baseline_signal_rate = sum(baseline_signals.values()) / baseline_minutes

    if baseline_available:
        rate_log_ratio = math.log((event_rate + 0.1) / (baseline_rate + 0.1))
        signal_rate_log_ratio = math.log(
            (signal_rate + 0.01) / (baseline_signal_rate + 0.01)
        )
        deltas = {
            family: shares[family] - baseline_shares[family]
            for family in DELTA_FAMILIES
        }
    else:
        rate_log_ratio = 0.0
        signal_rate_log_ratio = 0.0
        deltas = {family: 0.0 for family in DELTA_FAMILIES}

    features = {
        **{f"{family}_share": shares[family] for family in FAMILIES},
        "log_events_per_minute": math.log1p(event_rate),
        **{
            f"{signal}_share": signal_shares[signal]
            for signal in SIGNALS
        },
        "log_signal_per_minute": math.log1p(signal_rate),
        "baseline_available": baseline_available,
        "log_baseline_events_per_minute": math.log1p(baseline_rate),
        "rate_log_ratio": rate_log_ratio,
        **{f"{family}_delta": deltas[family] for family in DELTA_FAMILIES},
        "signal_rate_log_ratio": signal_rate_log_ratio,
    }
    return {name: float(features[name]) for name in MODEL_FEATURES}
