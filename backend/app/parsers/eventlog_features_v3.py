"""Experimental host-relative Event Log feature set (derived-v3).

The deployed derived-v2 vector mixes whole-environment properties (absolute
event rate, absolute signal rate) with a one-window baseline. A busy but benign
host produces the same volume profile the model learned to call malicious, so
the score tracks how chatty a machine is rather than whether it is attacked.
That is why leave-one-source-out AUC is only ~0.6.

This module keeps the same seven families and nine signals, but expresses the
window *relative to the host's own immediately preceding window*:

* composition shares and share deltas for every family and signal,
* log count ratios against the baseline rate,
* "new signal" flags (present now, absent in the baseline),
* scale-free summary features (family entropy, L1 share distance, distinct
  signals present).

Absolute event rate and absolute signal rate are deliberately absent. The
module is experimental: ``scripts/experiment_eventlog_v3.py`` compares it with
derived-v2 under grouped CV, leave-one-source-out and the evaluation captures
before anything is promoted to a model artifact.
"""
from __future__ import annotations

import math
from typing import Any, Mapping

from app.parsers.eventlog_taxonomy import FAMILIES, SIGNALS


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
    if isinstance(nested, Mapping):
        return {family: _value(nested, family) for family in FAMILIES}
    return {family: _value(payload, f"baseline_{family}") for family in FAMILIES}


def _baseline_signal_counts(payload: Mapping[str, Any]) -> dict[str, float]:
    nested = payload.get("baseline_signals")
    if isinstance(nested, Mapping):
        return {signal: _value(nested, signal) for signal in SIGNALS}
    return {signal: _value(payload, f"baseline_{signal}") for signal in SIGNALS}


def _minutes(payload: Mapping[str, Any], key: str) -> float:
    minutes = _value(payload, key)
    return minutes if minutes > 0 else 0.0


def _entropy(shares: Mapping[str, float]) -> float:
    """Shannon entropy of a share vector, normalised to [0, 1]."""
    values = [value for value in shares.values() if value > 0]
    if not values:
        return 0.0
    raw = -sum(value * math.log(value) for value in values)
    return raw / math.log(len(shares)) if len(shares) > 1 else 0.0


MODEL_FEATURES_V3 = [
    *[f"{family}_share" for family in FAMILIES],
    *[f"{family}_share_delta" for family in FAMILIES],
    *[f"{family}_log_ratio" for family in FAMILIES],
    *[f"{signal}_share" for signal in SIGNALS],
    *[f"{signal}_share_delta" for signal in SIGNALS],
    *[f"{signal}_log_ratio" for signal in SIGNALS],
    *[f"{signal}_new" for signal in SIGNALS],
    "baseline_available",
    "rate_log_ratio",
    "signal_rate_log_ratio",
    "family_entropy",
    "family_share_l1",
    "distinct_signals",
]


def derive_model_features_v3(payload: Mapping[str, Any]) -> dict[str, float]:
    """Return the host-relative v3 feature vector for one capture or row."""
    total = _value(payload, "total_events")
    window_minutes = _minutes(payload, "window_minutes") or 1.0
    families = _family_counts(payload)
    signals = _signal_counts(payload)
    denominator = total if total > 0 else 1.0

    shares = {family: families[family] / denominator for family in FAMILIES}
    signal_shares = {signal: signals[signal] / denominator for signal in SIGNALS}
    event_rate = total / window_minutes
    signal_rate = sum(signals.values()) / window_minutes

    baseline_total = _value(payload, "baseline_total_events")
    baseline_minutes = _minutes(payload, "baseline_minutes") or window_minutes
    baseline_available = 1.0 if baseline_total > 0 else 0.0
    baseline_families = _baseline_family_counts(payload)
    baseline_signals = _baseline_signal_counts(payload)
    baseline_denominator = baseline_total if baseline_total > 0 else 1.0

    baseline_shares = {
        family: baseline_families[family] / baseline_denominator
        for family in FAMILIES
    }
    baseline_signal_shares = {
        signal: baseline_signals[signal] / baseline_denominator
        for signal in SIGNALS
    }
    baseline_rate = baseline_total / baseline_minutes
    baseline_signal_rate = sum(baseline_signals.values()) / baseline_minutes

    if baseline_available:
        rate_log_ratio = math.log((event_rate + 0.1) / (baseline_rate + 0.1))
        signal_rate_log_ratio = math.log(
            (signal_rate + 0.01) / (baseline_signal_rate + 0.01)
        )
        family_ratios = {
            family: math.log(
                (families[family] / window_minutes + 0.1)
                / (baseline_families[family] / baseline_minutes + 0.1)
            )
            for family in FAMILIES
        }
        signal_ratios = {
            signal: math.log(
                (signals[signal] / window_minutes + 0.01)
                / (baseline_signals[signal] / baseline_minutes + 0.01)
            )
            for signal in SIGNALS
        }
    else:
        rate_log_ratio = signal_rate_log_ratio = 0.0
        family_ratios = {family: 0.0 for family in FAMILIES}
        signal_ratios = {signal: 0.0 for signal in SIGNALS}

    family_deltas = {
        family: shares[family] - baseline_shares[family] for family in FAMILIES
    }
    signal_deltas = {
        signal: signal_shares[signal] - baseline_signal_shares[signal]
        for signal in SIGNALS
    }
    family_share_l1 = sum(abs(value) for value in family_deltas.values())
    distinct_signals = float(sum(1 for value in signals.values() if value > 0))

    features = {
        **{f"{family}_share": shares[family] for family in FAMILIES},
        **{
            f"{family}_share_delta": family_deltas[family]
            for family in FAMILIES
        },
        **{f"{family}_log_ratio": family_ratios[family] for family in FAMILIES},
        **{
            f"{signal}_share": signal_shares[signal]
            for signal in SIGNALS
        },
        **{
            f"{signal}_share_delta": signal_deltas[signal]
            for signal in SIGNALS
        },
        **{
            f"{signal}_log_ratio": signal_ratios[signal]
            for signal in SIGNALS
        },
        **{
            f"{signal}_new": 1.0
            if signals[signal] > 0 and baseline_signals[signal] == 0
            else 0.0
            for signal in SIGNALS
        },
        "baseline_available": baseline_available,
        "rate_log_ratio": rate_log_ratio,
        "signal_rate_log_ratio": signal_rate_log_ratio,
        "family_entropy": _entropy(shares),
        "family_share_l1": family_share_l1,
        "distinct_signals": distinct_signals,
    }
    return {name: float(features[name]) for name in MODEL_FEATURES_V3}
