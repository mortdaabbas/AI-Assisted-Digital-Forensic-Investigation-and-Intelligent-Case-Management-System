"""Self-contained forensic feature, policy and scoring helpers for the sidecar.

The workstation sidecar must run without importing the project's ``backend``
package (the packaged EXE ships its own Python environment), so the small pure
Python parts of the event-log and command-line engines live here. The formulas
match ``backend/app/parsers/eventlog_features.py``, ``backend/app/engines/
policy.py`` and ``backend/app/engines/cmdline_engine.py``. Regression tests in
``engine/tests`` keep them aligned with the backend copies.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Mapping, Sequence

FAMILIES = [
    "auth",
    "process",
    "account",
    "persistence",
    "scripting",
    "lateral",
    "antiforensics",
]
SIGNALS = [
    "injection",
    "process_access",
    "script_block",
    "service_install",
    "task_register",
    "defender",
    "defender_config",
    "wmi",
    "log_clear",
]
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
EVENTLOG_DERIVED_SCHEMA = "eventlog-derived-v2"
EVENTLOG_RAW_SCHEMA = "eventlog-raw-v1"
SCRIPT_BLOCK_PER_MINUTE = 1.0
RATE_SPIKE_LOG_RATIO = 0.69

# Audited operating thresholds. Never lowered by the workstation.
ALERT_THRESHOLDS: tuple[tuple[float, str, str], ...] = (
    (80.0, "MALICIOUS", "CRITICAL"),
    (65.0, "SUSPICIOUS", "HIGH"),
    (55.0, "SUSPICIOUS", "MEDIUM"),
)
THRESHOLD_RECORD = {"malicious": 80.0, "suspicious": 65.0, "medium": 55.0}


def verdict_for(score: float) -> tuple[str, str]:
    for threshold, verdict, level in ALERT_THRESHOLDS:
        if score >= threshold:
            return verdict, level
    return "BENIGN", "LOW"


def _value(payload: Mapping[str, Any], key: str, default: float = 0.0) -> float:
    raw = payload.get(key, default)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# Event-log derived features (mirror of backend/app/parsers/eventlog_features)
# --------------------------------------------------------------------------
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
    """Return the 26-feature derived-v2 vector for one capture or dataset row."""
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


def looks_like_derived_vector(mapping: Mapping[str, Any] | None) -> bool:
    if not isinstance(mapping, Mapping) or not mapping:
        return False
    keys = {str(key) for key in mapping}
    return bool(
        keys & {"auth_share", "log_events_per_minute", "rate_log_ratio"}
        or sum(1 for key in keys if key.endswith(("_share", "_delta"))) >= 3
    )


def eventlog_payload_families(payload: Mapping[str, Any]) -> dict[str, float]:
    for candidate in (
        payload.get("family_totals"),
        payload.get("features") if isinstance(payload.get("features"), Mapping) else None,
        payload,
    ):
        if isinstance(candidate, Mapping) and any(family in candidate for family in FAMILIES):
            return {family: _value(candidate, family) for family in FAMILIES}
    return {family: 0.0 for family in FAMILIES}


def normalize_eventlog_payload(
    payload: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[str], dict[str, float] | None]:
    """Normalize a stored/training payload into the shape derive_model_features expects.

    Returns ``(normalized, warnings, direct_vector)``. ``direct_vector`` is set
    when the payload already carries a derived model vector. Missing fields are
    documented in warnings rather than silently presented as measurements.
    """
    payload = payload if isinstance(payload, Mapping) else {}
    warnings: list[str] = []

    nested_features = payload.get("features")
    if isinstance(nested_features, Mapping) and looks_like_derived_vector(nested_features):
        vector = {str(key): _value(nested_features, str(key)) for key in nested_features}
        normalized: dict[str, Any] = {
            "total_events": payload.get("total_events"),
            "window_minutes": payload.get("window_minutes"),
            "signals": payload.get("signals") if isinstance(payload.get("signals"), Mapping) else {},
        }
        if isinstance(payload.get("raw_features"), Mapping):
            normalized["family_totals"] = {
                family: _value(payload["raw_features"], family) for family in FAMILIES
            }
        return normalized, warnings, vector

    families = eventlog_payload_families(payload)
    if not any(families.values()):
        warnings.append("No event family counts were present in the feature payload.")

    signals_source: Mapping[str, Any]
    if isinstance(payload.get("signals"), Mapping):
        signals_source = payload["signals"]
    else:
        signals_source = payload
    signals = {signal: _value(signals_source, signal) for signal in SIGNALS}
    has_signals = isinstance(payload.get("signals"), Mapping) or any(
        signal in payload for signal in SIGNALS
    )
    if not has_signals:
        warnings.append(
            "High-signal event counts are absent from the payload; corroboration uses zero counts."
        )

    total = _value(payload, "total_events")
    if total <= 0:
        total = float(sum(families.values()))
    if total <= 0:
        warnings.append("total_events is missing or zero; feature ratios are not interpretable.")

    raw_minutes = payload.get("window_minutes")
    minutes = _value(payload, "window_minutes")
    if minutes <= 0:
        minutes = 1.0
        if raw_minutes in (None, ""):
            warnings.append(
                "window_minutes is missing; feature derivation normalized the window to 1 minute."
            )
        else:
            warnings.append(
                f"window_minutes={raw_minutes!r} is not positive; normalized to 1 minute."
            )

    baseline_total = _value(payload, "baseline_total_events")
    baseline_minutes = _minutes(payload, "baseline_minutes")
    baseline_families = _baseline_family_counts(payload)
    baseline_signals = _baseline_signal_counts(payload)
    has_flat_baseline_families = any(
        f"baseline_{family}" in payload for family in FAMILIES
    )
    baseline_breakdown_available = isinstance(
        payload.get("baseline_family_totals"), Mapping
    ) or has_flat_baseline_families
    if baseline_total > 0 and not baseline_breakdown_available:
        warnings.append(
            "Baseline total events were recorded without baseline family counts; the baseline "
            "was marked unavailable instead of inventing per-family deltas."
        )
        baseline_total = 0.0
        baseline_families = {family: 0.0 for family in FAMILIES}
        baseline_signals = {signal: 0.0 for signal in SIGNALS}

    normalized = {
        "total_events": total,
        "window_minutes": minutes,
        "family_totals": families,
        "signals": signals,
        "baseline_total_events": baseline_total,
        "baseline_minutes": baseline_minutes if baseline_minutes > 0 else minutes,
        "baseline_family_totals": baseline_families,
        "baseline_signals": baseline_signals,
    }
    return normalized, warnings, None


def eventlog_corroboration(payload: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Mirror of backend/app/engines/policy.py eventlog_corroboration."""
    derived = derive_model_features(payload)
    minutes = _value(payload, "window_minutes")
    signals_nested = payload.get("signals")
    source = signals_nested if isinstance(signals_nested, Mapping) else payload

    def count(name: str) -> float:
        return _value(source, name)

    reasons: list[str] = []
    if count("injection") > 0:
        reasons.append(f"Sysmon injection events={int(count('injection'))}")
    if count("log_clear") > 0:
        reasons.append(f"audit log cleared events={int(count('log_clear'))}")
    if count("defender") > 0:
        reasons.append(f"Defender detection/config events={int(count('defender'))}")

    script_blocks = count("script_block")
    if script_blocks and minutes > 0:
        rate = script_blocks / minutes
        if rate >= SCRIPT_BLOCK_PER_MINUTE:
            reasons.append(
                f"PowerShell script blocks={int(script_blocks)} ({rate:.1f}/min)"
            )
    if derived.get("baseline_available") and derived.get("rate_log_ratio", 0.0) >= 1.0:
        reasons.append(
            f"event rate {math.exp(derived['rate_log_ratio']):.1f}x baseline"
        )
    return bool(reasons), reasons


def eventlog_flags(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Explain which indicators in a feature payload are strong or routine."""
    normalized, _warnings, _vector = normalize_eventlog_payload(payload)
    derived = derive_model_features(normalized)
    minutes = _value(normalized, "window_minutes") or 1.0
    source = normalized["signals"]
    strong_labels = {
        "injection": "Sysmon process injection (8/10/25)",
        "log_clear": "audit log cleared (1102/104)",
        "defender": "Defender detection (1116-1119)",
    }
    weak_labels = {
        "process_access": "Sysmon process access (10)",
        "service_install": "service installation (4697/7045/7040)",
        "task_register": "scheduled task registration (4698/4702)",
        "defender_config": "Defender configuration change (5001/5007/5010)",
        "wmi": "WMI activity",
    }
    flags: list[dict[str, Any]] = []
    for signal in SIGNALS:
        count = float(source.get(signal, 0.0))
        if count <= 0:
            continue
        if signal in strong_labels:
            flags.append({
                "label": strong_labels[signal],
                "reason": f"{int(count)} event(s) in window",
                "severity": "strong",
                "count": int(count),
                "per_minute": round(count / minutes, 3),
            })
        elif signal == "script_block":
            rate = count / minutes
            if rate >= SCRIPT_BLOCK_PER_MINUTE:
                flags.append({
                    "label": "PowerShell script block logging (4103/4104)",
                    "reason": f"{int(count)} script blocks in {minutes:.1f} min ({rate:.1f}/min)",
                    "severity": "strong",
                    "count": int(count),
                    "per_minute": round(rate, 3),
                })
        elif signal in weak_labels:
            flags.append({
                "label": weak_labels[signal],
                "reason": f"{int(count)} event(s) in window",
                "severity": "weak",
                "count": int(count),
                "per_minute": round(count / minutes, 3),
            })
    if derived.get("baseline_available") and _value(normalized, "baseline_total_events") > 0:
        if derived.get("rate_log_ratio", 0.0) >= RATE_SPIKE_LOG_RATIO:
            flags.append({
                "label": "event-rate spike",
                "reason": (
                    f"event rate {math.exp(derived['rate_log_ratio']):.1f}x the "
                    "preceding baseline window"
                ),
                "severity": "strong",
                "count": int(_value(normalized, "total_events")),
                "baseline_count": int(_value(normalized, "baseline_total_events")),
            })
    return flags


def assess_case(engines: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Mirror of backend/app/engines/policy.py assess_case (no context-only engines)."""
    available = {
        name: result
        for name, result in engines.items()
        if result.get("available", True)
    }
    malicious = [
        name for name, result in available.items()
        if result.get("verdict") == "MALICIOUS"
    ]
    suspicious = [
        name for name, result in available.items()
        if result.get("verdict") == "SUSPICIOUS"
    ]
    corroborated = [
        name for name in malicious
        if available[name].get("corroborated")
    ]
    if not available:
        return {
            "verdict": None,
            "threat_level": None,
            "reason": "No evidence source was available; nothing was scored.",
            "context_only": {},
        }
    if malicious and corroborated:
        return {
            "verdict": "MALICIOUS",
            "threat_level": "CRITICAL",
            "reason": "corroborated by " + ", ".join(
                f"{name}: {'; '.join(available[name].get('corroboration_reasons', []))}"
                for name in corroborated
            ),
            "context_only": {},
        }
    if malicious or len(suspicious) >= 2:
        return {
            "verdict": "SUSPICIOUS",
            "threat_level": "HIGH",
            "reason": (
                "aggregate model(s) flagged the capture but no concrete artefact "
                f"corroborated it (malicious={malicious or 'none'}, "
                f"suspicious={suspicious or 'none'})"
            ),
            "context_only": {},
        }
    return {
        "verdict": "BENIGN",
        "threat_level": "LOW",
        "reason": "no corroborating engine flagged the capture",
        "context_only": {},
    }


# --------------------------------------------------------------------------
# Command-line features (mirror of backend/app/engines/cmdline_engine.py)
# --------------------------------------------------------------------------
CMD_FEATURE_NAMES = [
    "length",
    "entropy",
    "special_ratio",
    "token_hits",
    "upper_ratio",
    "has_b64",
    "is_system32_binary",
    "references_user_writable_dir",
    "has_script_extension_arg",
    "arg_count",
]
TOKEN_RE = re.compile(r'"[^"]*"|\S+')
SPECIAL_CHARS = set("$;\x60|^&[](){}+=!@#%*<>")
SCRIPT_EXTENSIONS = (".py", ".ps1", ".vbs", ".bat", ".cmd", ".js", ".hta", ".dll")
FLAG_RE = re.compile(
    r"(?i)^-(encodedcommand|enc|e|nop|noprofile|exec|executionpolicy|windowstyle|w|bypass|urlcache)\b"
)
KEYWORD_RE = re.compile(
    r"(?i)\b(iex|invoke-expression|downloadstring|frombase64string|webclient|downloadfile|reflection|start-process)\b"
)
HIDDEN_RE = re.compile(r"(?i)(?:^|[\s\"'])-w(?:indowstyle)?[\s\"']+hidden\b")
SCRIPT_URI_RE = re.compile(r"(?i)^(java|vb)script:")
LOLBIN_RE = re.compile(r"(?i)^(rundll32|regsvr32|mshta|bitsadmin|certutil)(\.exe)?$")
PURE_PATH_RE = re.compile(r"(?i)^(\"?[a-z]:\\|\\\\|%systemroot%|\?\?\\)")
USER_WRITABLE_MARKERS = (
    "\\users\\",
    "\\temp\\",
    "\\appdata\\",
    "\\desktop\\",
    "\\downloads\\",
    "\\public\\",
)
SYSTEM_MARKERS = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\system32\\",
    "%systemroot%",
    "\\systemroot%",
)
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
ENC_FLAG_RE = re.compile(r"(?i)^\S*powershell(\.exe)?\s.*\s-enc\b")


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    return -sum(
        (count / len(text)) * math.log2(count / len(text))
        for count in Counter(text).values()
    )


def tokenize(text: str) -> list[str]:
    return [raw.strip('"') for raw in TOKEN_RE.findall(text or "") if raw.strip('"')]


def leaf(token: str) -> str:
    return re.split(r"[\\/]", token.strip('"'))[-1].lower()


def is_pure_path(token: str) -> bool:
    return bool(PURE_PATH_RE.match(token)) and " " not in token.strip('"')


def behaviour_evidence(tokens: Sequence[str]) -> list[str]:
    evidence: list[str] = []
    seen: set[str] = set()

    def add(item: str) -> None:
        if item not in seen:
            seen.add(item)
            evidence.append(item)

    for token in tokens[1:]:
        if token.startswith("--") or is_pure_path(token):
            continue
        low = token.lower()
        if FLAG_RE.match(low) or HIDDEN_RE.search(token):
            add("hidden-or-bypass-flag" if HIDDEN_RE.search(token) else "encoded-or-policy-flag")
        if KEYWORD_RE.search(token):
            add("download-or-execute-keyword")
        if SCRIPT_URI_RE.match(low):
            add("script-uri")
        if LOLBIN_RE.match(leaf(token)):
            add("lolbin")
    if tokens and LOLBIN_RE.match(leaf(tokens[0])):
        add("lolbin")
    return evidence


def has_encoded_payload(text: str, arguments: Sequence[str]) -> int:
    if ENC_FLAG_RE.match(text):
        return 1
    for token in arguments:
        if token.startswith("--") or "=" in token or is_pure_path(token):
            continue
        if BASE64_RE.fullmatch(token):
            return 1
    return 0


def cmdline_features(text: str) -> dict[str, float]:
    text = text or ""
    tokens = tokenize(text)
    argv0 = tokens[0].lower() if tokens else ""
    arguments = tokens[1:]
    length = len(text)
    values = [
        length,
        calculate_entropy(text),
        sum(char in SPECIAL_CHARS for char in text) / length if length else 0.0,
        len(behaviour_evidence(tokens)),
        sum(char.isupper() for char in text) / length if length else 0.0,
        has_encoded_payload(text, arguments),
        int(any(marker in argv0 for marker in SYSTEM_MARKERS)),
        int(any(marker in token.lower() for token in arguments for marker in USER_WRITABLE_MARKERS)),
        int(any(leaf(token).endswith(SCRIPT_EXTENSIONS) for token in arguments)),
        len(tokens),
    ]
    return {name: float(value) for name, value in zip(CMD_FEATURE_NAMES, values)}


def normalize_label_series(values: Sequence[Any]) -> list[int]:
    labels: list[int] = []
    for value in values:
        if isinstance(value, bool):
            labels.append(int(value))
            continue
        text = str(value).strip().lower()
        if text in {"1", "malicious", "true", "attack", "malware"}:
            labels.append(1)
        elif text in {"0", "benign", "false", "normal", "clean"}:
            labels.append(0)
        else:
            try:
                number = int(float(text))
            except (TypeError, ValueError) as error:
                raise ValueError(f"Unsupported label value: {value!r}") from error
            if number not in (0, 1):
                raise ValueError(f"Labels must be binary (0/1); got {value!r}")
            labels.append(number)
    return labels
