"""Non-modifying live Machine Test acquisition on Windows.

Contract:
* Evidence is only ever acquired without modifying the host. Nothing on the host is deleted,
  remediated, stopped, configured or uploaded.
* Every file written lands in a fresh per-scan evidence directory under the
  workstation workspace and is recorded with its SHA-256.
* A requested source that is unavailable (wevtutil missing, channel access
  denied, Volatility missing, dump not found, PowerShell unavailable) is
  reported honestly in ``unavailable_sources`` and its engine block is marked
  ``available: false``. It is never counted as benign evidence.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from capabilities import _volatility_binary
from context import (
    MEMORY_PARTIAL_FEATURES,
    MEMORY_PARTIAL_SCHEMA,
    MODEL_FEATURES,
    JobContext,
    JobError,
    combine_engine_results,
    find_memory_model,
    parse_json_field,
    score_cmdline,
    score_eventlog_payload,
    score_memory_features,
    sha256_file,
    utc_now,
    _to_float,
)
from features import THRESHOLD_RECORD, derive_model_features, verdict_for
from taxonomy import FAMILIES, SIGNALS, event_signals, event_to_family

CMD_THRESHOLDS = {"malicious": 80.0, "suspicious": 55.0}


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def _decode_output(raw: bytes) -> str:
    if not raw:
        return ""
    if b"\x00" in raw[:200]:
        try:
            return raw.decode("utf-16", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    for encoding in ("utf-8-sig", "utf-8", "mbcs", "cp1252"):
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return cleaned.strip("._")[:60] or "channel"


def _write_artifact(
    ctx: JobContext,
    evidence_dir: Path,
    artifacts: list[dict[str, Any]],
    filename: str,
    data: bytes | str | Mapping[str, Any] | list[Any],
    kind: str,
    *,
    engine: str | None = None,
) -> dict[str, Any]:
    target = evidence_dir / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, (dict, list)):
        payload = json.dumps(data, indent=2, ensure_ascii=False, default=str).encode("utf-8")
    elif isinstance(data, str):
        payload = data.encode("utf-8")
    else:
        payload = data
    target.write_bytes(payload)
    digest = sha256_file(target)
    record: dict[str, Any] = {
        "name": filename,
        "path": str(target),
        "engine": engine,
        "kind": kind,
        "sha256": digest,
        "size_bytes": len(payload),
    }
    artifacts.append(record)
    ctx.emit.log(f"Evidence written: {filename} · sha256 {digest[:16]}… ({len(payload):,} bytes)")
    return record


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.upper().endswith(" UTC"):
            text = text[:-4].rstrip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # Trim sub-microsecond precision (pyevtx emits 7 fractional digits).
        match = re.match(r"^(.*?\.\d{6})\d+(.*)$", text)
        if match:
            text = match.group(1) + match.group(2)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _model_meta(ctx: JobContext, model: Mapping[str, Any]) -> dict[str, Any]:
    return ctx.model_metadata(model)


def _connect_readonly(ctx: JobContext):
    try:
        return ctx.connect()
    except JobError:
        return None


# ---------------------------------------------------------------------------
# Event Log acquisition
# ---------------------------------------------------------------------------
def _parse_evtx_files(
    files: list[tuple[Path, str]],
    *,
    scan_id: str,
    evidence_dir: Path,
    window_start: datetime,
    window_end: datetime,
    baseline_start: datetime,
    baseline_end: datetime,
    window_minutes: float,
) -> dict[str, Any] | None:
    from evtx import PyEvtxParser  # local import; capabilities reports if missing

    counts: dict[str, int] = {family: 0 for family in FAMILIES}
    counts["other"] = 0
    signals = {name: 0 for name in SIGNALS}
    baseline_counts: dict[str, int] = {family: 0 for family in FAMILIES}
    baseline_signals = {name: 0 for name in SIGNALS}
    total_events = 0
    baseline_total_events = 0
    events_scanned = 0
    unparsed_timestamps = 0
    failed_files: list[str] = []

    for path, fallback_channel in sorted(files, key=lambda item: item[0].name):
        try:
            parser = PyEvtxParser(str(path))
            for record in parser.records_json():
                events_scanned += 1
                timestamp = _parse_time(record.get("timestamp"))
                if timestamp is None:
                    unparsed_timestamps += 1
                    continue
                in_window = window_start <= timestamp <= window_end
                in_baseline = (
                    not in_window and baseline_start <= timestamp <= baseline_end
                )
                if not in_window and not in_baseline:
                    continue
                try:
                    payload = json.loads(record["data"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    continue
                system = (payload.get("Event") or {}).get("System") or {}
                raw_id = system.get("EventID")
                if isinstance(raw_id, dict):
                    raw_id = raw_id.get("#text")
                try:
                    event_id = int(raw_id)
                except (TypeError, ValueError):
                    event_id = -1
                channel = system.get("Channel") or ""
                if not isinstance(channel, str) or not channel:
                    channel = fallback_channel
                category = event_to_family(event_id, channel)
                hits = event_signals(event_id, channel)
                if in_window:
                    total_events += 1
                    counts[category if category in counts else "other"] += 1
                    for name in hits:
                        signals[name] += 1
                else:
                    baseline_total_events += 1
                    if category in baseline_counts:
                        baseline_counts[category] += 1
                    for name in hits:
                        baseline_signals[name] += 1
        except Exception:  # noqa: BLE001 - a malformed export must not abort other channels
            failed_files.append(path.name)

    if failed_files and len(failed_files) == len(files):
        return None

    family_totals = {family: counts[family] for family in FAMILIES}
    baseline_family_totals = {family: baseline_counts[family] for family in FAMILIES}
    baseline_minutes = round(window_minutes, 3)
    derived = derive_model_features({
        "total_events": total_events,
        "window_minutes": window_minutes,
        "family_totals": family_totals,
        "signals": signals,
        "baseline_total_events": baseline_total_events,
        "baseline_minutes": baseline_minutes,
        "baseline_family_totals": baseline_family_totals,
        "baseline_signals": baseline_signals,
    })
    return {
        "case": scan_id,
        "generated_at": utc_now(),
        "source": str(evidence_dir),
        "window_start": _iso(window_start),
        "window_end": _iso(window_end),
        "window_minutes": window_minutes,
        "windowed": True,
        "events_scanned": events_scanned,
        "unparsed_timestamps": unparsed_timestamps,
        "total_events": total_events,
        "evtx_files": [path.name for path, _ in sorted(files, key=lambda item: item[0].name)],
        "failed_files": failed_files,
        "family_totals": family_totals,
        "signals": signals,
        "baseline_start": _iso(baseline_start),
        "baseline_end": _iso(baseline_end),
        "baseline_minutes": baseline_minutes,
        "baseline_total_events": baseline_total_events,
        "baseline_family_totals": baseline_family_totals,
        "baseline_signals": baseline_signals,
        "baseline_available": baseline_total_events > 0,
        "coverage": f"{sum(1 for value in family_totals.values() if value > 0)}/{len(FAMILIES)}",
        "missing_families": [family for family, value in family_totals.items() if value == 0],
        "derived_features": derived,
    }


def _acquire_eventlog(
    ctx: JobContext,
    *,
    entries: list[dict[str, Any]],
    scan_id: str,
    evidence_dir: Path,
    artifacts: list[dict[str, Any]],
    unavailable: list[dict[str, str]],
    window_start: datetime,
    window_end: datetime,
    baseline_start: datetime,
    baseline_end: datetime,
    window_minutes: float,
) -> dict[str, Any]:
    def fail(reason: str, *, requested: bool = True) -> dict[str, Any]:
        if requested:
            unavailable.append({"source": "eventlog", "reason": reason})
        return {"available": False, "requested": requested, "reason": reason}

    if not entries:
        return fail("No event channels were requested for this scan.", requested=False)

    wevtutil = shutil.which("wevtutil") if os.name == "nt" else None
    if not wevtutil:
        return fail("wevtutil was not found on PATH; Windows event channels cannot be exported.")

    ctx.emit.phase("eventlog", f"Exporting {len(entries)} event channel(s) with wevtutil", 0.12)
    exported: list[tuple[Path, str, str]] = []
    failed_channels: list[dict[str, str]] = []
    for index, entry in enumerate(entries):
        channel = str(entry.get("channel") or entry.get("name") or entry.get("id") or "").strip()
        if not channel:
            continue
        label = str(entry.get("label") or entry.get("id") or channel)
        filename = f"ch_{index + 1:02d}_{_safe_name(str(entry.get('id') or channel))}.evtx"
        target = evidence_dir / filename
        try:
            completed = subprocess.run(
                [wevtutil, "epl", channel, str(target)],
                capture_output=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            failed_channels.append({"channel": channel, "reason": str(error)})
            ctx.emit.log(f"Channel {channel} export failed: {error}", "warn")
            continue
        if completed.returncode != 0 or not target.is_file() or target.stat().st_size == 0:
            detail = _decode_output(completed.stderr).strip() or _decode_output(completed.stdout).strip()
            reason = detail or f"wevtutil exited with code {completed.returncode} and produced no data"
            try:
                if target.exists():
                    target.unlink()
            except OSError:
                pass
            failed_channels.append({"channel": channel, "reason": reason})
            ctx.emit.log(f"Channel {channel} unavailable: {reason}", "warn")
            continue
        digest = sha256_file(target)
        artifacts.append({
            "name": filename,
            "path": str(target),
            "engine": "eventlog",
            "kind": "evtx",
            "sha256": digest,
            "size_bytes": target.stat().st_size,
            "channel": channel,
            "label": label,
        })
        ctx.emit.log(f"Channel exported: {label} ({channel}) · {target.stat().st_size:,} bytes · sha256 {digest[:16]}…")
        exported.append((target, channel, label))
        ctx.emit.progress(0.12 + 0.14 * (index + 1) / max(1, len(entries)), f"Exported {index + 1}/{len(entries)} channel(s)")

    if not exported:
        reasons = "; ".join(f"{item['channel']}: {item['reason']}" for item in failed_channels[:3])
        return fail(
            "No requested event channel could be exported"
            + (f" ({reasons})." if reasons else ".")
        )
    for item in failed_channels:
        unavailable.append({
            "source": f"eventlog:{item['channel']}",
            "reason": item["reason"],
        })

    _write_artifact(
        ctx,
        evidence_dir,
        artifacts,
        "eventlog_channels.json",
        {
            "requested": [
                {
                    "id": entry.get("id"),
                    "label": entry.get("label"),
                    "channel": entry.get("channel") or entry.get("name") or entry.get("id"),
                }
                for entry in entries
            ],
            "exported": [{"channel": channel, "label": label, "file": path.name} for path, channel, label in exported],
            "failed": failed_channels,
            "window_start": _iso(window_start),
            "window_end": _iso(window_end),
            "baseline_start": _iso(baseline_start),
            "baseline_end": _iso(baseline_end),
        },
        "json",
        engine="eventlog",
    )

    ctx.emit.phase("eventlog", f"Parsing {len(exported)} exported .evtx file(s) for the investigation window", 0.28)
    try:
        features = _parse_evtx_files(
            [(path, channel) for path, channel, _ in exported],
            scan_id=scan_id,
            evidence_dir=evidence_dir,
            window_start=window_start,
            window_end=window_end,
            baseline_start=baseline_start,
            baseline_end=baseline_end,
            window_minutes=window_minutes,
        )
    except ImportError as error:
        return fail("The evtx parser is not installed; raw .evtx artifacts were preserved but not scored: " + str(error))

    if features is None:
        return fail("All exported .evtx files failed to parse; raw artifacts were preserved but not scored.")

    _write_artifact(ctx, evidence_dir, artifacts, "eventlog_features.json", features, "features", engine="eventlog")
    ctx.emit.log(
        f"Event Log window: {features['total_events']} events in {window_minutes:g} min "
        f"(baseline {features['baseline_total_events']} events; {features['events_scanned']} scanned)"
    )

    model_meta: dict[str, Any] | None = None
    score: dict[str, Any] | None = None
    warnings: list[str] = []
    connection = _connect_readonly(ctx)
    try:
        if connection is None:
            warnings.append("Workstation database is unavailable; no active Event Log model could be loaded.")
        else:
            models = ctx.active_models(connection, "eventlog")
            if not models:
                warnings.append("No active Event Log model is registered; the capture was counted but not scored.")
            else:
                model = models[0]
                try:
                    booster, model_features, _path = ctx.load_model(model)
                    features_used = list(model_features) or list(MODEL_FEATURES)
                    score = score_eventlog_payload(booster, features_used, features, scan_id)
                    model_meta = _model_meta(ctx, model)
                    warnings.extend(ctx.validation_warnings(model))
                except JobError as error:
                    warnings.append(str(error))
    finally:
        if connection is not None:
            connection.close()

    for warning in warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    if score is not None:
        summary = (
            f"{features['total_events']} event(s) in the {window_minutes:g}-minute window "
            f"(baseline {features['baseline_total_events']} event(s) in the preceding {window_minutes:g} min); "
            f"score {score['risk']:.2f} → {score['verdict']} ({score['threat_level']})."
        )
    else:
        summary = (
            f"{features['total_events']} event(s) in the {window_minutes:g}-minute window "
            f"(baseline {features['baseline_total_events']} event(s)); the capture was not scored."
        )

    return {
        "available": True,
        "requested": True,
        "reason": None,
        "verdict": score.get("verdict") if score else None,
        "threat_level": score.get("threat_level") if score else None,
        "risk_score": score.get("risk") if score else None,
        "probability": score.get("probability") if score else None,
        "summary": summary,
        "corroboration_reasons": list(score.get("corroboration_reasons") or []) if score else [],
        "policy_adjustment": score.get("policy_adjustment") if score else None,
        "corroborated": bool(score.get("corroborated")) if score else False,
        "flags": score.get("flags") if score else [],
        "reasons": score.get("reasons") if score else None,
        "evidence": score.get("evidence") if score else None,
        "warnings": warnings,
        "model": model_meta,
        "thresholds": THRESHOLD_RECORD,
        "window_minutes": window_minutes,
        "window_start": features["window_start"],
        "window_end": features["window_end"],
        "baseline_start": features["baseline_start"],
        "baseline_end": features["baseline_end"],
        "events_scanned": features["events_scanned"],
        "total_events": features["total_events"],
        "baseline_total_events": features["baseline_total_events"],
        "family_totals": features["family_totals"],
        "signals": features["signals"],
        "baseline_family_totals": features["baseline_family_totals"],
        "baseline_signals": features["baseline_signals"],
        "derived_features": features["derived_features"],
        "features": features["derived_features"],
        "feature_schema": "eventlog-derived-v2",
        "channels_exported": [
            {"channel": channel, "label": label, "file": path.name}
            for path, channel, label in exported
        ],
        "failed_channels": failed_channels,
        "evtx_files": features["evtx_files"],
        "failed_files": features["failed_files"],
    }


# ---------------------------------------------------------------------------
# Command-line acquisition (PowerShell / CIM, non-modifying)
# ---------------------------------------------------------------------------
PS_CIM_COMMAND = (
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "Get-CimInstance Win32_Process | "
    # Exclude this non-modifying acquisition helper itself: its -NoProfile/-Command
    # invocation would otherwise be scored as a host process and self-flag.
    "Where-Object { $_.ProcessId -ne $PID } | "
    "Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | "
    "ConvertTo-Json -Compress -Depth 3"
)


def _parse_process_json(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return []
    parsed = json.loads(stripped)
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        raise ValueError("PowerShell returned an unexpected JSON shape for Win32_Process.")
    return [item for item in parsed if isinstance(item, dict)]


def _acquire_cmdline(
    ctx: JobContext,
    *,
    enabled: bool,
    scan_id: str,
    evidence_dir: Path,
    artifacts: list[dict[str, Any]],
    unavailable: list[dict[str, str]],
) -> dict[str, Any]:
    def fail(reason: str, *, requested: bool = True) -> dict[str, Any]:
        if requested:
            unavailable.append({"source": "cmdline", "reason": reason})
        return {"available": False, "requested": requested, "reason": reason}

    if not enabled:
        return fail("Command-line scanning was not requested for this scan.", requested=False)

    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        return fail("PowerShell was not found on PATH; Win32_Process command lines cannot be read.")

    ctx.emit.phase("cmdline", "Reading Win32_Process command lines via CIM", 0.48)
    try:
        completed = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", PS_CIM_COMMAND],
            capture_output=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return fail(f"PowerShell CIM query failed: {error}")

    if completed.returncode != 0:
        detail = _decode_output(completed.stderr).strip() or _decode_output(completed.stdout).strip()
        return fail("PowerShell CIM query failed" + (f": {detail[:400]}" if detail else f" (exit {completed.returncode})."))

    try:
        processes = _parse_process_json(_decode_output(completed.stdout))
    except (ValueError, json.JSONDecodeError) as error:
        return fail(f"Could not parse Win32_Process JSON from PowerShell: {error}")

    _write_artifact(
        ctx,
        evidence_dir,
        artifacts,
        "cmdline_cim.json",
        {"source": "Get-CimInstance Win32_Process", "captured_at": utc_now(), "processes": processes},
        "cim",
        engine="cmdline",
    )
    ctx.emit.log(f"Win32_Process returned {len(processes)} process(es) (workstation CIM helper excluded)")

    model_meta: dict[str, Any] | None = None
    booster = None
    model_features: list[str] = []
    warnings: list[str] = []
    connection = _connect_readonly(ctx)
    try:
        if connection is None:
            warnings.append("Workstation database is unavailable; no active Command Line model could be loaded.")
        else:
            models = ctx.active_models(connection, "cmdline")
            if not models:
                warnings.append("No active Command Line model is registered; processes were listed but not scored.")
            else:
                model = models[0]
                try:
                    booster, model_features, _path = ctx.load_model(model)
                    model_meta = _model_meta(ctx, model)
                    warnings.extend(ctx.validation_warnings(model))
                except JobError as error:
                    warnings.append(str(error))
                    booster = None
    finally:
        if connection is not None:
            connection.close()

    process_rows: list[dict[str, Any]] = []
    flagged: list[dict[str, Any]] = []
    top_score: dict[str, Any] | None = None
    scored_count = 0
    unscored_counts = {"no_command_line": 0, "model_unavailable": 0, "scoring_error": 0}
    if booster is not None:
        ctx.emit.phase("cmdline", f"Scoring command lines from {len(processes)} process(es)", 0.58)
    for index, process in enumerate(processes[:5000]):
        raw_command = process.get("CommandLine")
        command = "" if raw_command is None else str(raw_command).strip()
        pid = process.get("ProcessId")
        name = process.get("Name")
        row: dict[str, Any] = {
            "process_id": pid,
            "parent_process_id": process.get("ParentProcessId"),
            "name": name,
            "command": command,
            "scored": False,
            "unscored_reason": None,
        }
        if not command:
            row.update({
                "verdict": None,
                "risk": None,
                "probability": None,
                "flags": [],
                "unscored_reason": "no_command_line",
            })
            unscored_counts["no_command_line"] += 1
            process_rows.append(row)
            continue
        if booster is None:
            row.update({
                "verdict": None,
                "risk": None,
                "probability": None,
                "flags": [],
                "unscored_reason": "model_unavailable",
            })
            unscored_counts["model_unavailable"] += 1
            process_rows.append(row)
            continue
        capture = f"{name or 'process'} (PID {pid})"
        try:
            score = score_cmdline(booster, model_features, command, capture)
        except JobError as error:
            warnings.append(str(error))
            row.update({
                "verdict": None,
                "risk": None,
                "probability": None,
                "flags": [],
                "unscored_reason": "scoring_error",
            })
            unscored_counts["scoring_error"] += 1
            process_rows.append(row)
            continue
        scored_count += 1
        row.update({
            "verdict": score["verdict"],
            "risk": score["risk"],
            "probability": score["probability"],
            "threat_level": score["threat_level"],
            "flags": score.get("flags") or [],
            "scored": True,
            "unscored_reason": None,
        })
        process_rows.append(row)
        if score["verdict"] in {"MALICIOUS", "SUSPICIOUS"}:
            flagged.append({
                "process_id": pid,
                "parent_process_id": process.get("ParentProcessId"),
                "name": name,
                "command": command,
                "verdict": score["verdict"],
                "threat_level": score["threat_level"],
                "risk": score["risk"],
                "probability": score["probability"],
                "flags": score.get("flags") or [],
                "reasons": score.get("reasons"),
            })
        if top_score is None or float(score["risk"]) > float(top_score["risk"]):
            top_score = score
        if len(processes) and (index + 1) % 50 == 0:
            ctx.emit.progress(0.58 + 0.18 * (index + 1) / max(1, len(processes)), f"Scored {index + 1}/{len(processes)} process(es)")

    flagged.sort(key=lambda item: float(item.get("risk") or 0.0), reverse=True)
    for warning in warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")
    processes_not_scored = len(process_rows) - scored_count
    unscored_breakdown = {
        key: value for key, value in unscored_counts.items() if value > 0
    }

    if top_score is not None and booster is not None:
        risk = float(top_score["risk"])
        verdict, level = verdict_for(risk)
        probability = top_score["probability"]
        summary = (
            f"Scanned {len(processes)} process(es); {scored_count} had a command line and were scored; "
            f"{unscored_counts['no_command_line']} had no command line and were not scored; "
            f"{len(flagged)} flagged (highest risk {risk:.2f} → {verdict})."
        )
        flags = top_score.get("flags") or []
        reasons = top_score.get("reasons")
    elif booster is not None:
        verdict = level = None
        probability = risk = None
        summary = (
            f"Scanned {len(processes)} process(es), but none exposed a command line to score."
        )
        flags = []
        reasons = None
    else:
        verdict = level = None
        probability = risk = None
        summary = (
            f"Read {len(processes)} process(es) via CIM; no command-line model scored this capture. "
            + " ".join(warnings)
        ).strip()
        flags = []
        reasons = None

    scored_payload = {
        "scan_id": scan_id,
        "generated_at": utc_now(),
        "processes_scanned": len(processes),
        # Kept for compatibility with older readers; this is the scored count.
        "processes_with_command_line": scored_count,
        "processes_scored": scored_count,
        "processes_without_command_line": unscored_counts["no_command_line"],
        "processes_not_scored": processes_not_scored,
        "unscored_breakdown": unscored_breakdown,
        "flagged_count": len(flagged),
        "flagged": flagged[:100],
        "processes": process_rows,
        "warnings": warnings,
        "model": model_meta,
    }
    _write_artifact(ctx, evidence_dir, artifacts, "cmdline_scored.json", scored_payload, "scored", engine="cmdline")

    return {
        "available": True,
        "requested": True,
        "reason": None,
        "verdict": verdict,
        "threat_level": level,
        "risk_score": risk,
        "probability": probability,
        "summary": summary,
        "corroboration_reasons": [],
        "policy_adjustment": None,
        "corroborated": False,
        "flags": flags,
        "reasons": reasons,
        "evidence": {
            "source": "Get-CimInstance Win32_Process",
            "flagged_count": len(flagged),
            "processes_scanned": len(processes),
            "processes_scored": scored_count,
            "processes_not_scored": processes_not_scored,
            "unscored_breakdown": unscored_breakdown,
            "top_flagged": flagged[:10],
        },
        "warnings": warnings,
        "model": model_meta,
        "thresholds": CMD_THRESHOLDS,
        "processes_scanned": len(processes),
        # Kept for compatibility with older readers; this is the scored count.
        "processes_with_command_line": scored_count,
        "processes_scored": scored_count,
        "processes_without_command_line": unscored_counts["no_command_line"],
        "processes_not_scored": processes_not_scored,
        "unscored_breakdown": unscored_breakdown,
        "flagged_count": len(flagged),
        "flagged": flagged[:50],
        "processes": process_rows,
    }


# ---------------------------------------------------------------------------
# Memory image acquisition (optional Volatility 3, non-modifying)
# ---------------------------------------------------------------------------
def _run_volatility(
    vol_path: str,
    vol_prefix: list[str],
    dump_path: Path,
    plugin: str,
    timeout: int = 300,
    *,
    heartbeat: Callable[[float, int], None] | None = None,
    heartbeat_interval: float = 10.0,
) -> list[dict[str, Any]]:
    command = [vol_path, *vol_prefix, "-f", str(dump_path), "-r", "json", plugin]
    outcome: dict[str, Any] = {}

    def _invoke() -> None:
        try:
            outcome["completed"] = subprocess.run(
                command, capture_output=True, timeout=timeout, check=False
            )
        except Exception as error:  # noqa: BLE001 - re-raised on the calling thread
            outcome["error"] = error

    worker = threading.Thread(target=_invoke, name="volatility-plugin", daemon=True)
    started = time.monotonic()
    worker.start()
    if heartbeat is None:
        worker.join()
    else:
        interval = max(0.05, float(heartbeat_interval))
        next_heartbeat = started + interval
        while worker.is_alive():
            remaining = next_heartbeat - time.monotonic()
            worker.join(timeout=min(0.5, max(0.01, remaining)))
            if not worker.is_alive():
                break
            now = time.monotonic()
            if now >= next_heartbeat:
                try:
                    heartbeat(now - started, timeout)
                except Exception:  # noqa: BLE001 - progress reporting must not abort parsing
                    pass
                next_heartbeat = now + interval
        worker.join()

    if "error" in outcome:
        error = outcome["error"]
        if isinstance(error, subprocess.TimeoutExpired):
            raise RuntimeError(
                f"timed out after {timeout} seconds waiting for Volatility; the image may be "
                "large or symbol resolution may be slow. The image was not scored."
            ) from error
        raise error
    completed = outcome["completed"]
    stdout = _decode_output(completed.stdout)
    stderr = _decode_output(completed.stderr)
    if completed.returncode != 0:
        raise RuntimeError(
            (stderr.strip() or stdout.strip() or f"vol exited with code {completed.returncode}")[:400]
        )
    text = stdout.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            parsed = [parsed]
        if isinstance(parsed, list):
            return [row for row in parsed if isinstance(row, dict)]
    except json.JSONDecodeError:
        pass
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"Volatility {plugin} did not emit JSON: {error}") from error
        if isinstance(item, dict):
            rows.append(item)
        elif isinstance(item, list):
            rows.extend(row for row in item if isinstance(row, dict))
    return rows


def _ci(row: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    lower = {str(key).lower(): value for key, value in row.items()}
    for name in names:
        if name.lower() in lower and lower[name.lower()] is not None:
            return lower[name.lower()]
    return default


def _ci_int(row: Mapping[str, Any], *names: str, default: int = -1) -> int:
    value = _ci(row, *names)
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def _ci_number(value: Any) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if value is None:
        return 0.0
    try:
        number = float(str(value).strip())
        return number if math.isfinite(number) else 0.0
    except (TypeError, ValueError):
        return 0.0


def _partial_memory_features(
    pslist: list[Mapping[str, Any]], malfind: list[Mapping[str, Any]]
) -> dict[str, float]:
    """Mirror of the pslist+malfind partial vector in backend memory_parser."""
    pids = [_ci_int(row, "PID", "Pid") for row in pslist]
    ppids = [_ci_int(row, "PPID", "Ppid") for row in pslist]
    threads = [_ci_number(_ci(row, "Threads", "ThreadCount")) for row in pslist]
    handles = [_ci_number(_ci(row, "Handles", "HandleCount")) for row in pslist]
    nproc = len(pslist)
    mean = (lambda values: sum(values) / len(values) if values else None)

    protections = [str(_ci(row, "Protection", default="") or "").upper() for row in malfind]
    charges = [_ci_number(_ci(row, "CommitCharge")) for row in malfind]
    injections = float(len(malfind))
    avg_threads = mean(threads)
    avg_handlers = mean(handles)
    values = {
        "pslist.nproc": float(nproc),
        "pslist.nppid": float(len({ppid for ppid in ppids if ppid >= 0})),
        "pslist.avg_threads": avg_threads if avg_threads is not None else 0.0,
        "pslist.avg_handlers": avg_handlers if avg_handlers is not None else 0.0,
        "handles.nhandles": float(sum(handles)),
        "handles.avg_handles_per_proc": avg_handlers if avg_handlers is not None else 0.0,
        "malfind.ninjections": injections,
        "malfind.commitCharge": float(sum(charges)),
        "malfind.protection": float(sum("EXECUTE_READWRITE" in item for item in protections)),
        "malfind.uniqueInjections": float(
            len({_ci_int(row, "PID", "Pid") for row in malfind})
        ),
    }
    return {name: float(values[name]) for name in MEMORY_PARTIAL_FEATURES}


def _format_image_size(size: int | None) -> str:
    if size is None:
        return "unknown size"
    if size >= 1024 ** 3:
        return f"{size / (1024 ** 3):.2f} GiB"
    if size >= 1024 ** 2:
        return f"{size / (1024 ** 2):.2f} MiB"
    if size >= 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size} bytes"


def _acquire_memory(
    ctx: JobContext,
    *,
    dump_value: str | None,
    scan_id: str,
    evidence_dir: Path,
    artifacts: list[dict[str, Any]],
    unavailable: list[dict[str, str]],
    volatility_path: str | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    def fail(reason: str, *, requested: bool = True) -> dict[str, Any]:
        if requested:
            unavailable.append({"source": "memory", "reason": reason})
        return {"available": False, "requested": requested, "reason": reason}

    raw = (dump_value or "").strip()
    if not raw:
        return fail("No memory image was provided for this scan.", requested=False)

    dump_path = ctx.resolve_path(raw)
    if dump_path is None or not dump_path.is_file():
        return fail(
            f"Memory image not found: {raw}. The test trusts the path exactly; no dump is created automatically."
        )

    try:
        vol_path, vol_prefix = _volatility_binary(volatility_path)
    except RuntimeError as error:
        return fail(str(error))
    if not vol_path:
        if volatility_path:
            return fail(
                f"Volatility 3 was not found at the configured path: {volatility_path}. The existing "
                "memory image was not parsed and is reported as an unavailable source rather than "
                "scored or treated as benign."
            )
        return fail(
            "Volatility 3 (vol) is not installed on this host. The existing memory image was not parsed "
            "and is reported as an unavailable source rather than scored or treated as benign."
        )

    try:
        image_size = dump_path.stat().st_size
    except OSError:
        image_size = None
    size_note = _format_image_size(image_size)

    def run_plugin(plugin: str, stage: float) -> list[dict[str, Any]]:
        ctx.emit.phase(
            "memory",
            f"Parsing the existing memory image with Volatility {plugin} ({size_note}, timeout {timeout}s)",
            stage,
        )
        ctx.emit.log(
            f"Volatility {plugin} starting · image {size_note} · timeout {timeout}s. "
            "Standalone one-file builds may show a 0% CPU launcher process while a worker child does the work."
        )

        def heartbeat(elapsed: float, limit: int) -> None:
            seconds = int(elapsed)
            ctx.emit.log(
                f"Volatility {plugin} still running ({seconds}s elapsed; timeout {limit}s)",
                "info",
            )
            ctx.emit.progress(
                stage,
                f"Volatility {plugin} running · {seconds}s elapsed (timeout {limit}s)",
            )

        started_plugin = time.monotonic()
        rows = _run_volatility(
            vol_path,
            vol_prefix,
            dump_path,
            plugin,
            timeout=timeout,
            heartbeat=heartbeat,
        )
        ctx.emit.log(
            f"Volatility {plugin} finished in {time.monotonic() - started_plugin:.1f}s ({len(rows)} row(s))"
        )
        return rows

    try:
        pslist = run_plugin("windows.pslist", 0.66)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as error:
        return fail(f"Volatility windows.pslist failed on the provided image: {error}")
    if not pslist:
        return fail("Volatility windows.pslist returned no processes; the image could not be scored.")

    try:
        malfind = run_plugin("windows.malfind", 0.74)
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as error:
        return fail(f"Volatility windows.malfind failed on the provided image: {error}")

    _write_artifact(
        ctx,
        evidence_dir,
        artifacts,
        "memory_pslist.vol.json",
        {"plugin": "windows.pslist", "rows": pslist},
        "volatility",
        engine="memory",
    )
    _write_artifact(
        ctx,
        evidence_dir,
        artifacts,
        "memory_malfind.vol.json",
        {"plugin": "windows.malfind", "rows": malfind},
        "volatility",
        engine="memory",
    )
    features = _partial_memory_features(pslist, malfind)
    _write_artifact(
        ctx,
        evidence_dir,
        artifacts,
        "memory_features.json",
        {
            "schema": MEMORY_PARTIAL_SCHEMA,
            "features": features,
            "processes_scanned": len(pslist),
            "malfind_regions": len(malfind),
        },
        "features",
        engine="memory",
    )
    ctx.emit.log(
        f"Memory partial features: {len(pslist)} process(es), {len(malfind)} malfind region(s), "
        f"{int(features['malfind.uniqueInjections'])} injected PID(s)"
    )

    model_meta: dict[str, Any] | None = None
    score: dict[str, Any] | None = None
    warnings: list[str] = []
    connection = _connect_readonly(ctx)
    try:
        if connection is None:
            warnings.append("Workstation database is unavailable; no active Memory model could be loaded.")
        else:
            models = ctx.active_models(connection, "memory")
            found = find_memory_model(ctx, models, set(features.keys()))
            if found is None:
                warnings.append(
                    "No active Memory model matches the 10-feature partial (pslist+malfind) schema; "
                    "features were recorded but not scored."
                )
            else:
                model, booster, required, model_path = found
                try:
                    score = score_memory_features(
                        ctx, model, booster, required, model_path, features, scan_id
                    )
                    model_meta = _model_meta(ctx, model)
                    warnings.extend(ctx.validation_warnings(model))
                except JobError as error:
                    warnings.append(str(error))
    finally:
        if connection is not None:
            connection.close()

    for warning in warnings:
        ctx.emit.log(f"Warning: {warning}", "warn")

    injected_pids = sorted({
        _ci_int(row, "PID", "Pid") for row in malfind if _ci_int(row, "PID", "Pid") >= 0
    })
    if score is not None:
        summary = (
            f"Parsed {len(pslist)} process(es) and {len(malfind)} malfind region(s) "
            f"({len(injected_pids)} injected PID(s)); score {score['risk']:.2f} → "
            f"{score['verdict']} ({score['threat_level']})."
        )
    else:
        summary = (
            f"Parsed {len(pslist)} process(es) and {len(malfind)} malfind region(s) "
            f"({len(injected_pids)} injected PID(s)); the capture was not scored."
        )

    return {
        "available": True,
        "requested": True,
        "reason": None,
        "verdict": score.get("verdict") if score else None,
        "threat_level": score.get("threat_level") if score else None,
        "risk_score": score.get("risk") if score else None,
        "probability": score.get("probability") if score else None,
        "summary": summary,
        "corroboration_reasons": list(score.get("corroboration_reasons") or []) if score else [],
        "policy_adjustment": score.get("policy_adjustment") if score else None,
        "corroborated": bool(score.get("corroborated")) if score else False,
        "flags": score.get("flags") if score else [],
        "reasons": score.get("reasons") if score else None,
        "evidence": score.get("evidence") if score else None,
        "warnings": warnings,
        "model": model_meta,
        "thresholds": THRESHOLD_RECORD,
        "processes_scanned": len(pslist),
        "malfind_regions": len(malfind),
        "injected_processes": len(injected_pids),
        "features": features,
        "feature_schema": MEMORY_PARTIAL_SCHEMA,
        "memory_dump_path": str(dump_path),
        "volatility_plugins": ["windows.pslist", "windows.malfind"],
        "feature_completeness": 1.0,
    }


# ---------------------------------------------------------------------------
# Job entrypoint
# ---------------------------------------------------------------------------
def run_machine_scan(ctx: JobContext) -> dict[str, Any]:
    payload = ctx.job.get("payload") or {}
    try:
        window_minutes = float(payload.get("window_minutes") or 10)
    except (TypeError, ValueError):
        window_minutes = 10.0
    window_minutes = max(1.0, min(1440.0, window_minutes))

    raw_channels = payload.get("channels") or []
    entries = [
        item for item in raw_channels if isinstance(item, Mapping)
        and str(item.get("channel") or item.get("name") or item.get("id") or "").strip()
    ]
    scan_cmdline = bool(payload.get("scan_cmdline"))
    memory_dump_path = payload.get("memory_dump_path")
    memory_dump_path = str(memory_dump_path).strip() if memory_dump_path else None
    volatility_path = payload.get("volatility_path")
    volatility_path = str(volatility_path).strip() if volatility_path else None
    try:
        memory_timeout = int(payload.get("memory_timeout_seconds") or 300)
    except (TypeError, ValueError):
        memory_timeout = 300
    memory_timeout = max(30, min(3600, memory_timeout))

    if not entries and not scan_cmdline and not memory_dump_path:
        raise JobError(
            "Select at least one evidence source (event channels, command-line scan or an existing memory image)."
        )

    now = datetime.now(timezone.utc).replace(microsecond=0)
    window_end = now
    window_start = window_end - timedelta(minutes=window_minutes)
    baseline_end = window_start
    baseline_start = baseline_end - timedelta(minutes=window_minutes)

    scan_id = f"scan-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    started_at = _iso(now) or utc_now()
    evidence_dir = ctx.workspace / "evidence" / "machine_scans" / scan_id
    evidence_dir.mkdir(parents=True, exist_ok=False)

    artifacts: list[dict[str, Any]] = []
    unavailable: list[dict[str, str]] = []

    ctx.emit.phase("prepare", f"Prepared live capture {scan_id} · window {window_minutes:g} min", 0.05)
    ctx.emit.log(f"Evidence directory: {evidence_dir}")
    ctx.emit.log(
        f"Window {_iso(window_start)} → {_iso(window_end)}; baseline {_iso(baseline_start)} → {_iso(baseline_end)}"
    )
    ctx.emit.log("Host safety contract: nothing is modified, deleted, configured or uploaded.")

    eventlog_block = _acquire_eventlog(
        ctx,
        entries=entries,
        scan_id=scan_id,
        evidence_dir=evidence_dir,
        artifacts=artifacts,
        unavailable=unavailable,
        window_start=window_start,
        window_end=window_end,
        baseline_start=baseline_start,
        baseline_end=baseline_end,
        window_minutes=window_minutes,
    )
    cmdline_block = _acquire_cmdline(
        ctx,
        enabled=scan_cmdline,
        scan_id=scan_id,
        evidence_dir=evidence_dir,
        artifacts=artifacts,
        unavailable=unavailable,
    )
    memory_block = _acquire_memory(
        ctx,
        dump_value=memory_dump_path,
        scan_id=scan_id,
        evidence_dir=evidence_dir,
        artifacts=artifacts,
        unavailable=unavailable,
        volatility_path=volatility_path,
        timeout=memory_timeout,
    )

    ctx.emit.phase("combine", "Combining available engine assessments", 0.88)
    blocks = {"eventlog": eventlog_block, "cmdline": cmdline_block, "memory": memory_block}
    assess_input: dict[str, dict[str, Any]] = {}
    for name, block in blocks.items():
        if block.get("available"):
            assess_input[name] = {
                "available": True,
                "verdict": block.get("verdict"),
                "risk_score": block.get("risk_score"),
                "corroborated": bool(block.get("corroborated")),
                "corroboration_reasons": list(block.get("corroboration_reasons") or []),
            }
    assessed = combine_engine_results(assess_input)
    parts: list[str] = []
    for name, block in blocks.items():
        if not block.get("available"):
            continue
        if block.get("verdict") and block.get("risk_score") is not None:
            parts.append(f"{name} {block['verdict']} (risk {float(block['risk_score']):.2f})")
        else:
            parts.append(f"{name} captured/unscored")
    if not assess_input:
        combined_summary = "No evidence source was available; nothing was scored."
    else:
        combined_summary = f"{assessed.get('reason')}. " + "; ".join(parts) + "."
    combined = {
        "verdict": assessed.get("verdict"),
        "threat_level": assessed.get("threat_level"),
        "risk_score": assessed.get("risk_score"),
        "reason": assessed.get("reason"),
        "summary": combined_summary,
    }

    finished_at = utc_now()
    report: dict[str, Any] = {
        "scan_id": scan_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "status": "completed",
        "read_only": True,
        "window_minutes": window_minutes,
        "window_start": _iso(window_start),
        "window_end": _iso(window_end),
        "baseline_start": _iso(baseline_start),
        "baseline_end": _iso(baseline_end),
        "channels": [str(entry.get("channel") or entry.get("name") or entry.get("id")) for entry in entries],
        "combined": combined,
        "verdict": combined["verdict"],
        "threat_level": combined["threat_level"],
        "risk_score": combined["risk_score"],
        "summary": combined_summary,
        "eventlog": eventlog_block,
        "cmdline": cmdline_block,
        "memory": memory_block,
        "unavailable_sources": unavailable,
        "artifacts": list(artifacts),
        "evidence_dir": str(evidence_dir),
        "thresholds": THRESHOLD_RECORD,
    }
    _write_artifact(ctx, evidence_dir, artifacts, "scan_report.json", report, "report")

    result: dict[str, Any] = {
        **report,
        "combined": combined,
        "verdict": combined["verdict"],
        "threat_level": combined["threat_level"],
        "risk_score": combined["risk_score"],
        "summary": combined_summary,
        "eventlog": eventlog_block,
        "cmdline": cmdline_block,
        "memory": memory_block,
        "report": report,
        "artifacts": artifacts,
        "unavailable_sources": unavailable,
        "evidence_dir": str(evidence_dir),
        "model_meta": {
            name: block["model"]["version"]
            for name, block in blocks.items()
            if block.get("model") and block["model"].get("version")
        },
    }

    for item in unavailable:
        ctx.emit.log(f"Unavailable · {item['source']}: {item['reason']}", "warn")
    ctx.emit.log(
        f"Combined: verdict={combined['verdict']} threat={combined['threat_level']} "
        f"risk={combined['risk_score']} · {len(artifacts)} artefact(s) hashed"
    )
    ctx.emit.phase("complete", "Machine Test complete", 1.0)
    return result
