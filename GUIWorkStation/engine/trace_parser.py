"""Bounded parser for WinMET / MALVADA CAPEv2 JSON reports (pure stdlib).

This module turns one raw JSON report into:
  * a sample identity (``sample_sha256`` and raw-bytes ``report_sha256``),
  * a structured behaviour summary independent of labels,
  * the fixed 84-feature ``trace-behavior-v1`` vector, and
  * a pruned view tree for analyst inspection in Trace Lab.

It never scores, never uses labels as features and imports no ML packages.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping

from trace_features import (
    API_BUCKETS,
    SUMMARY_LISTS,
    TRACE_FEATURE_NAMES,
    TRACE_FEATURE_SCHEMA,
    api_bucket_for,
    features_from_summary,
)

MAX_REPORT_BYTES = 64 * 1024 * 1024
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_REPORT_MARKERS = ("target", "behavior", "detections", "avclass_detection", "CAPE", "procdump", "signatures")
_LABEL_SOURCES = ("auto", "avclass", "cape", "embedded")

_COMMAND_ENCODED = re.compile(r"(?:^|\s)-(?:e|ec|enc|encodedcommand)(?=\s|$)")
_COMMAND_CMD = re.compile(r"(?:^|[\\/\s\"'])cmd(?:\.exe)?(?:[\"'\s]|$)")
_COMMAND_POWERSHELL = ("powershell", "pwsh")
_COMMAND_DOWNLOAD = (
    "urlcache",
    "bitsadmin",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "downloadfile",
    "downloadstring",
    "downloaddata",
    "downloadfileasync",
    "iwr ",
    "wget ",
    "curl ",
    "http://",
    "https://",
    "ftp://",
    "certutil",
)
_AUTORUN_PATTERNS = (
    "currentversion\\run",
    "winlogon",
    "image file execution options",
    "currentversion\\windows\\load",
    "currentversion\\windows\\run",
    "policies\\explorer\\run",
    "shell\\open\\command",
    "startupapproved",
    "start menu\\programs\\startup",
    "\\startup\\",
)
_VIEW_PROCESS_LIMIT = 40
_VIEW_CALL_LIMIT = 10
_VIEW_SUMMARY_LIMIT = 12


class TraceParseError(ValueError):
    """Raised when a trace JSON file cannot be parsed as a bounded report."""


# ---------------------------------------------------------------------------
# Bounded loading and hashing
# ---------------------------------------------------------------------------
def report_sha256(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def read_report_file(path: str | Path, *, max_bytes: int = MAX_REPORT_BYTES) -> tuple[dict[str, Any], str]:
    """Read one JSON report with a hard byte cap; return (report, raw sha256)."""
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as error:
        raise TraceParseError(f"Could not stat report {file_path.name}: {error}") from error
    if size > max_bytes:
        raise TraceParseError(
            f"Report {file_path.name} is {size:,} bytes, above the {max_bytes:,}-byte trace parser bound."
        )
    try:
        raw = file_path.read_bytes()
    except OSError as error:
        raise TraceParseError(f"Could not read report {file_path.name}: {error}") from error
    if len(raw) > max_bytes:
        raise TraceParseError(
            f"Report {file_path.name} exceeds the {max_bytes:,}-byte trace parser bound."
        )
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise TraceParseError(f"Report {file_path.name} is not valid UTF-8: {error}") from error
    try:
        report = json.loads(text)
    except (json.JSONDecodeError, ValueError) as error:
        raise TraceParseError(f"Report {file_path.name} is not valid JSON: {error}") from error
    if not isinstance(report, dict):
        raise TraceParseError(f"Report {file_path.name} must be a JSON object.")
    if not any(marker in report for marker in _REPORT_MARKERS):
        raise TraceParseError(
            f"File {file_path.name} does not look like a WinMET/MALVADA CAPE report "
            "(none of target/behavior/detections/avclass_detection present)."
        )
    return report, digest


def load_consensus_labels(path: str | Path) -> dict[str, dict[str, str]]:
    """Load WinMET's consensus-label JSON, keeping only 64-hex sample keys."""
    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise TraceParseError(f"Could not read consensus labels {file_path.name}: {error}") from error
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as error:
        raise TraceParseError(f"Consensus labels {file_path.name} are not valid JSON: {error}") from error
    if not isinstance(payload, dict):
        raise TraceParseError(f"Consensus labels {file_path.name} must be a JSON object.")
    labels: dict[str, dict[str, str]] = {}
    for key, value in payload.items():
        if not isinstance(key, str) or not _HEX64.match(key):
            continue
        if not isinstance(value, Mapping):
            continue
        entry: dict[str, str] = {}
        for field in ("avclass", "cape"):
            raw_value = value.get(field)
            if isinstance(raw_value, str):
                entry[field] = raw_value.strip()
        labels[key.lower()] = entry
    return labels


def find_consensus_file(start: str | Path) -> Path | None:
    directory = Path(start)
    if directory.is_file():
        directory = directory.parent
    for candidate in (
        directory / "reports_consensus_label.json",
        directory.parent / "reports_consensus_label.json",
    ):
        if candidate.is_file():
            return candidate
    return None


# ---------------------------------------------------------------------------
# Identity and labels
# ---------------------------------------------------------------------------
def _clean_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip())


def canonical_family(value: Any) -> str | None:
    """Return the case-insensitive family identity, excluding empty/(n/a)."""
    if value is None:
        return None
    text = _clean_text(value)
    if not text:
        return None
    key = text.casefold()
    if key in {"(n/a)", "n/a"}:
        return None
    return key


def sample_sha256(report: Mapping[str, Any]) -> tuple[str, bool]:
    """Return (sample sha256, derived_from_report)."""
    target = report.get("target") if isinstance(report.get("target"), Mapping) else {}
    file_info = target.get("file") if isinstance(target.get("file"), Mapping) else {}
    raw = file_info.get("sha256")
    if isinstance(raw, str) and _HEX64.match(raw.strip()):
        return raw.strip().lower(), False
    return hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest(), True


def embedded_labels(report: Mapping[str, Any]) -> dict[str, Any]:
    """Extract embedded label hints without treating them as features."""
    raw_avclass = report.get("avclass_detection")
    avclass_display = _clean_text(raw_avclass) if isinstance(raw_avclass, str) else ""
    avclass = canonical_family(avclass_display)
    cape_canonical: list[str] = []
    cape_display: dict[str, str] = {}
    raw_detections = report.get("detections")
    if isinstance(raw_detections, list):
        for item in raw_detections:
            if not isinstance(item, Mapping):
                continue
            family = canonical_family(item.get("family"))
            if family is None or family in cape_canonical:
                continue
            cape_canonical.append(family)
            cape_display[family] = _clean_text(item.get("family"))
    return {
        "embedded_avclass": avclass,
        "embedded_avclass_display": avclass_display if avclass else None,
        "embedded_cape": cape_canonical,
        "embedded_cape_display": cape_display,
    }


def consensus_entry(
    consensus: Mapping[str, Any] | None, sample_hash: str
) -> dict[str, str] | None:
    if not isinstance(consensus, Mapping):
        return None
    entry = consensus.get(sample_hash.lower())
    if entry is None:
        # Accept an upper-case keyed mapping without rebuilding it.
        entry = consensus.get(sample_hash.upper())
    if not isinstance(entry, Mapping):
        return None
    return {
        "avclass": str(entry.get("avclass") or "").strip(),
        "cape": str(entry.get("cape") or "").strip(),
    }


def select_label(
    report: Mapping[str, Any],
    sample_hash: str,
    *,
    consensus: Mapping[str, Any] | None = None,
    label_source: str = "auto",
) -> dict[str, Any]:
    """Select one family label using the documented, configurable precedence.

    ``auto``: consensus ``avclass`` -> embedded ``avclass_detection`` ->
    embedded CAPE ``detections[].family`` -> consensus ``cape``.
    """
    source_mode = str(label_source or "auto").strip().lower()
    if source_mode not in _LABEL_SOURCES:
        raise ValueError(
            f"Unsupported label_source {label_source!r}; expected one of {', '.join(_LABEL_SOURCES)}."
        )
    embedded = embedded_labels(report)
    cons = consensus_entry(consensus, sample_hash) or {}
    cons_av_display = _clean_text(cons.get("avclass"))
    cons_cape_display = _clean_text(cons.get("cape"))
    cand = {
        "consensus_avclass": canonical_family(cons_av_display),
        "consensus_avclass_display": cons_av_display if canonical_family(cons_av_display) else None,
        "consensus_cape": canonical_family(cons_cape_display),
        "consensus_cape_display": cons_cape_display if canonical_family(cons_cape_display) else None,
        "embedded_avclass": embedded["embedded_avclass"],
        "embedded_avclass_display": embedded["embedded_avclass_display"],
        "embedded_cape": embedded["embedded_cape"],
        "embedded_cape_display": embedded["embedded_cape_display"],
        "embedded_cape_primary": embedded["embedded_cape"][0] if embedded["embedded_cape"] else None,
    }

    def cand_display(key: str) -> str | None:
        display = cand.get(f"{key}_display")
        if isinstance(display, str):
            return display
        if key == "embedded_cape_primary":
            primary = cand.get("embedded_cape_primary")
            return embedded["embedded_cape_display"].get(primary) if primary else None
        return None

    if source_mode == "avclass":
        order = ("consensus_avclass", "embedded_avclass")
    elif source_mode == "cape":
        order = ("consensus_cape", "embedded_cape_primary")
    elif source_mode == "embedded":
        order = ("embedded_avclass", "embedded_cape_primary")
    else:
        order = (
            "consensus_avclass",
            "embedded_avclass",
            "embedded_cape_primary",
            "consensus_cape",
        )
    selected_key: str | None = None
    for key in order:
        if cand.get(key):
            selected_key = key
            break
    label = cand.get(selected_key) if selected_key else None
    display = cand_display(selected_key) if selected_key and label else None
    return {
        "label": label,
        "label_display": display if label else None,
        "label_source": selected_key,
        "label_source_mode": source_mode,
        "candidates": cand,
    }


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------
def _to_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _to_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        if isinstance(value, str) and value.strip().lower().startswith("0x"):
            return int(value.strip(), 16)
        return int(value)
    except (TypeError, ValueError):
        return default


def _pid_key(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(int(float(text)))
    except (TypeError, ValueError):
        return text.lower()


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def _norm_path(value: str) -> str:
    return value.strip().lower().replace("/", "\\")


def _path_flags(value: Any) -> tuple[bool, bool, bool, bool, bool]:
    if not isinstance(value, str) or not value.strip():
        return False, False, False, False, False
    lower = value.strip().lower()
    norm = _norm_path(value)
    temp = any(
        token in norm
        for token in ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp", "%temp%", "%tmp%")
    ) or norm.endswith("\\temp") or norm.endswith("\\tmp")
    public = (
        "\\users\\public" in norm
        or "\\programdata" in norm
        or norm.startswith("\\programdata")
    )
    system = any(
        token in norm
        for token in (
            "\\windows\\system32",
            "\\windows\\syswow64",
            "\\windows\\sysnative",
            "\\windows\\winsxs",
            "\\windows\\system",
        )
    )
    user_profile = (
        ("\\users\\" in norm and "\\users\\public" not in norm)
        or "\\documents and settings\\" in norm
        or "\\appdata\\" in norm
        or "%userprofile%" in norm
        or "%appdata%" in norm
        or "%localappdata%" in norm
    )
    unc_url = (
        "http://" in lower
        or "https://" in lower
        or "ftp://" in lower
        or norm.startswith("\\\\")
        or lower.startswith("//")
    )
    return temp, public, system, user_profile, unc_url


def _is_system_process_path(value: str) -> bool:
    norm = _norm_path(value)
    return any(
        token in norm
        for token in (
            "\\windows\\system32\\",
            "\\windows\\syswow64\\",
            "\\windows\\sysnative\\",
            "\\windows\\winsxs\\",
        )
    ) or norm.startswith("\\systemroot\\")


def _is_user_writable_path(value: str) -> bool:
    norm = _norm_path(value)
    return any(
        token in norm
        for token in (
            "\\temp\\",
            "\\tmp\\",
            "\\appdata\\",
            "\\users\\",
            "\\programdata\\",
            "\\users\\public\\",
            "\\downloads\\",
            "\\desktop\\",
            "\\documents\\",
            "%temp%",
            "%appdata%",
            "%userprofile%",
            "/tmp/",
            "/var/tmp/",
        )
    )


def _safe_file_info(report: Mapping[str, Any]) -> dict[str, Any]:
    target = report.get("target") if isinstance(report.get("target"), Mapping) else {}
    file_info = target.get("file") if isinstance(target.get("file"), Mapping) else {}
    return {
        "name": str(file_info.get("name") or "").strip() or None,
        "path": str(file_info.get("path") or "").strip() or None,
        "sha256": str(file_info.get("sha256") or "").strip().lower() or None,
        "size": _to_int(file_info.get("size"), 0) if file_info.get("size") is not None else None,
        "type": str(file_info.get("type") or "").strip() or None,
        "target_category": str(target.get("category") or "").strip() or None,
    }


def _pe_summary(file_info: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (raw PE metrics for the feature summary, safe UI PE view)."""
    pe = file_info.get("pe")
    empty = {
        "present": 0,
        "section_count": 0,
        "max_section_entropy": 0.0,
        "mean_section_entropy": 0.0,
        "high_entropy_section_share": 0.0,
        "executable_section_share": 0.0,
        "write_exec_section_share": 0.0,
        "import_dll_count": 0,
        "import_function_count": 0,
        "digital_signer_present": 0,
        "has_overlay": 0,
        "resource_count": 0,
        "export_count": 0,
        "dotnet_present": 1 if file_info.get("dotnet") else 0,
    }
    if not isinstance(pe, Mapping):
        return empty, {"present": False, "dotnet_present": bool(file_info.get("dotnet"))}

    sections = pe.get("sections") if isinstance(pe.get("sections"), list) else []
    entropies: list[float] = []
    executable = 0
    write_exec = 0
    for raw_section in sections:
        if not isinstance(raw_section, Mapping):
            continue
        entropy = _to_float(raw_section.get("entropy"), 0.0)
        entropies.append(entropy)
        chars = str(raw_section.get("characteristics") or "").upper()
        raw_flags = _to_int(raw_section.get("characteristics_raw"), 0)
        is_exec = (
            "IMAGE_SCN_MEM_EXECUTE" in chars
            or "IMAGE_SCN_CNT_CODE" in chars
            or bool(raw_flags & 0x20000000)
            or bool(raw_flags & 0x20)
        )
        is_write = "IMAGE_SCN_MEM_WRITE" in chars or bool(raw_flags & 0x80000000)
        if is_exec:
            executable += 1
            if is_write:
                write_exec += 1
    section_count = len(sections)
    max_entropy = max(entropies) if entropies else 0.0
    mean_entropy = (sum(entropies) / len(entropies)) if entropies else 0.0
    high_entropy = sum(1 for value in entropies if value >= 7.0)

    imports = pe.get("imports")
    if isinstance(imports, Mapping):
        import_dll_count = len(imports)
        import_function_count = 0
        for entry in imports.values():
            if not isinstance(entry, Mapping):
                continue
            functions = entry.get("imports")
            if isinstance(functions, list):
                import_function_count += len(functions)
    elif isinstance(imports, list):
        import_dll_count = len(imports)
        import_function_count = 0
        for entry in imports:
            if not isinstance(entry, Mapping):
                continue
            functions = entry.get("imports")
            if isinstance(functions, list):
                import_function_count += len(functions)
    else:
        import_dll_count = max(0, _to_int(pe.get("imported_dll_count"), 0))
        import_function_count = 0

    digital = pe.get("digital_signers")
    guest = pe.get("guest_signers")
    guest_signers: list[Any] = []
    if isinstance(guest, Mapping) and isinstance(guest.get("aux_signers"), list):
        guest_signers = guest["aux_signers"]
    elif isinstance(guest, list):
        guest_signers = guest
    signer_present = bool(
        (isinstance(digital, list) and len(digital) > 0) or len(guest_signers) > 0
    )

    overlay = pe.get("overlay")
    overlay_size = 0
    if isinstance(overlay, Mapping):
        overlay_size = max(0, _to_int(overlay.get("size"), 0))
    elif isinstance(overlay, (int, float)) and not isinstance(overlay, bool):
        overlay_size = max(0, int(overlay))
    resources = pe.get("resources")
    exports = pe.get("exports")
    resource_count = len(resources) if isinstance(resources, list) else 0
    export_count = len(exports) if isinstance(exports, list) else 0
    dotnet_present = 1 if file_info.get("dotnet") else 0

    summary = {
        "present": 1,
        "section_count": section_count,
        "max_section_entropy": round(max_entropy, 4),
        "mean_section_entropy": round(mean_entropy, 4),
        "high_entropy_section_share": (high_entropy / section_count) if section_count else 0.0,
        "executable_section_share": (executable / section_count) if section_count else 0.0,
        "write_exec_section_share": (write_exec / section_count) if section_count else 0.0,
        "import_dll_count": import_dll_count,
        "import_function_count": import_function_count,
        "digital_signer_present": 1 if signer_present else 0,
        "has_overlay": 1 if overlay_size > 0 else 0,
        "resource_count": resource_count,
        "export_count": export_count,
        "dotnet_present": dotnet_present,
    }
    view = {
        "present": True,
        "section_count": section_count,
        "high_entropy_sections": high_entropy,
        "max_section_entropy": round(max_entropy, 2),
        "import_dll_count": import_dll_count,
        "import_function_count": import_function_count,
        "digital_signer_present": bool(signer_present),
        "has_overlay": overlay_size > 0,
        "overlay_size": overlay_size,
        "resource_count": resource_count,
        "export_count": export_count,
        "dotnet_present": bool(dotnet_present),
    }
    return summary, view


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------
def analyze_report(
    report: Mapping[str, Any],
    *,
    report_digest: str | None = None,
) -> dict[str, Any]:
    """Parse one report into summary, 84 features, pruned view and warnings."""
    if not isinstance(report, Mapping):
        raise TraceParseError("Report must be a JSON object.")
    warnings: list[str] = []
    sample_hash, derived_sha = sample_sha256(report)
    if derived_sha:
        warnings.append(
            "target.file.sha256 is missing or invalid; sample_sha256 was derived from canonical report content."
        )
    if report_digest is None:
        report_digest = hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest()
    file_info = _safe_file_info(report)
    target = report.get("target") if isinstance(report.get("target"), Mapping) else {}
    raw_file = target.get("file") if isinstance(target.get("file"), Mapping) else {}

    behavior = report.get("behavior") if isinstance(report.get("behavior"), Mapping) else {}
    processes = behavior.get("processes") if isinstance(behavior.get("processes"), list) else []
    summary_raw = behavior.get("summary") if isinstance(behavior.get("summary"), Mapping) else {}

    # ---- Processes and call aggregation -----------------------------------
    proc_rows: list[dict[str, Any]] = []
    pid_to_index: dict[str, int] = {}
    total_calls = 0
    failed_calls = 0
    repeated_calls = 0
    api_counts: Counter[str] = Counter()
    bucket_counts: Counter[str] = Counter({bucket: 0 for bucket in API_BUCKETS})
    categories_seen: set[str] = set()
    thread_ids: set[str] = set()
    caller_ids: set[str] = set()
    args_total = 0
    calls_with_args = 0
    calls_with_long_string = 0

    for raw_proc in processes:
        if not isinstance(raw_proc, Mapping):
            continue
        pid = _pid_key(raw_proc.get("process_id"))
        ppid = _pid_key(raw_proc.get("parent_id"))
        name = _clean_text(raw_proc.get("process_name"))
        module_path = _clean_text(raw_proc.get("module_path"))
        path_for_flags = module_path or name
        raw_calls = raw_proc.get("calls") if isinstance(raw_proc.get("calls"), list) else []
        calls = [call for call in raw_calls if isinstance(call, Mapping)]
        call_count = len(calls)
        total_calls += call_count
        proc_api_counts: Counter[str] = Counter()
        proc_category_counts: Counter[str] = Counter()
        sample_calls: list[dict[str, Any]] = []
        proc_failed = 0
        proc_repeated = 0

        for call in calls:
            api_raw = call.get("api")
            api = api_raw.strip() if isinstance(api_raw, str) else ""
            category_raw = call.get("category")
            category = category_raw.strip().lower() if isinstance(category_raw, str) else ""
            if category:
                categories_seen.add(category)
                proc_category_counts[category] += 1
            if api:
                api_key = api.casefold()
                api_counts[api_key] += 1
                proc_api_counts[api] += 1
            bucket = api_bucket_for(api, category) if (api or category) else "misc"
            bucket_counts[bucket] += 1

            status = call.get("status")
            failed = status is False or (
                isinstance(status, (int, float)) and not isinstance(status, bool) and status == 0
            )
            if failed:
                failed_calls += 1
                proc_failed += 1
            repeated = max(0, _to_int(call.get("repeated"), 0))
            if repeated > 0:
                repeated_calls += 1
                proc_repeated += 1
            thread_id = call.get("thread_id")
            if thread_id is not None and str(thread_id).strip():
                thread_ids.add(str(thread_id))
            caller = call.get("caller")
            if isinstance(caller, str) and caller.strip():
                caller_ids.add(caller.strip().casefold())

            raw_arguments = call.get("arguments")
            arguments = raw_arguments if isinstance(raw_arguments, list) else []
            args_total += len(arguments)
            if arguments:
                calls_with_args += 1
            has_long = False
            arg_view: list[dict[str, str]] = []
            for argument in arguments:
                if not isinstance(argument, Mapping):
                    continue
                arg_name = _clean_text(argument.get("name"))
                arg_value = argument.get("value")
                if isinstance(arg_value, str):
                    if len(arg_value) >= 32:
                        has_long = True
                    value_text = arg_value
                elif isinstance(arg_value, list):
                    value_text = ", ".join(str(item) for item in arg_value[:8])
                elif arg_value is None:
                    value_text = ""
                else:
                    value_text = str(arg_value)
                if len(arg_view) < 4:
                    arg_view.append({"name": arg_name[:64], "value": value_text[:180]})
            if has_long:
                calls_with_long_string += 1

            if len(sample_calls) < _VIEW_CALL_LIMIT:
                sample_calls.append({
                    "api": api[:120] or None,
                    "category": category or None,
                    "status": bool(status) if isinstance(status, bool) else None,
                    "repeated": repeated,
                    "thread_id": str(thread_id) if thread_id is not None else None,
                    "arguments": arg_view,
                })

        row = {
            "process_id": pid,
            "parent_id": ppid,
            "process_name": name or "(unnamed)",
            "module_path": module_path,
            "call_count": call_count,
            "failed_calls": proc_failed,
            "repeated_calls": proc_repeated,
            "path_flags": _path_flags(path_for_flags),
            "api_counts": proc_api_counts,
            "category_counts": proc_category_counts,
            "sample_calls": sample_calls,
        }
        proc_rows.append(row)
        if pid is not None and pid not in pid_to_index:
            pid_to_index[pid] = len(proc_rows) - 1

    proc_count = len(proc_rows)
    if proc_count == 0:
        warnings.append("No behavior.processes entries were found; process features default to zero.")
    if total_calls == 0:
        warnings.append("No API calls were found in behavior.processes; call features default to zero.")

    # Process tree shape.
    children: dict[int, list[int]] = {index: [] for index in range(proc_count)}
    parent_index: dict[int, int | None] = {}
    for index, row in enumerate(proc_rows):
        pid = row["process_id"]
        ppid = row["parent_id"]
        if pid is not None and pid in pid_to_index and pid_to_index[pid] != index:
            # A duplicate PID uses the first occurrence as the tree node.
            parent_index[index] = None
            continue
        parent_idx = pid_to_index.get(ppid) if ppid is not None else None
        if parent_idx == index or parent_idx is None:
            parent_index[index] = None
        else:
            parent_index[index] = parent_idx
            children[parent_idx].append(index)
    depths: dict[int, int] = {}

    def depth_of(index: int, stack: set[int]) -> int:
        if index in depths:
            return depths[index]
        parent = parent_index[index]
        if parent is None or parent in stack:
            depths[index] = 1
        else:
            depths[index] = depth_of(parent, stack | {index}) + 1
        return depths[index]

    for index in range(proc_count):
        depth_of(index, set())
    root_count = sum(1 for parent in parent_index.values() if parent is None)
    max_depth = max(depths.values()) if depths else 0
    max_children = max((len(items) for items in children.values()), default=0)
    call_counts = [row["call_count"] for row in proc_rows]
    empty_call_count = sum(1 for count in call_counts if count == 0)
    distinct_names = {
        (row["process_name"].replace("/", "\\").rsplit("\\", 1)[-1].casefold())
        for row in proc_rows
        if row["process_name"]
    }
    system_proc_count = sum(1 for row in proc_rows if _is_system_process_path(row["module_path"] or row["process_name"]))
    writable_proc_count = sum(1 for row in proc_rows if _is_user_writable_path(row["module_path"] or row["process_name"]))

    distinct_api_count = len(api_counts)
    if total_calls:
        sorted_counts = sorted(api_counts.values(), reverse=True)
        max_api_share = (sorted_counts[0] / total_calls) if sorted_counts else 0.0
        top10_api_share = (sum(sorted_counts[:10]) / total_calls) if sorted_counts else 0.0
        entropy = 0.0
        for count in api_counts.values():
            probability = count / total_calls
            entropy -= probability * math.log(probability)
        entropy_denominator = math.log(max(2, distinct_api_count))
        api_entropy_norm = min(1.0, entropy / entropy_denominator) if entropy_denominator > 0 else 0.0
        bucket_shares = {bucket: bucket_counts[bucket] / total_calls for bucket in API_BUCKETS}
    else:
        max_api_share = 0.0
        top10_api_share = 0.0
        api_entropy_norm = 0.0
        bucket_shares = {bucket: 0.0 for bucket in API_BUCKETS}

    # ---- CAPE behaviour summary lists -------------------------------------
    summary_lists: dict[str, int] = {}
    summary_strings: dict[str, list[str]] = {}
    for name in SUMMARY_LISTS:
        entries = _string_list(summary_raw.get(name))
        summary_strings[name] = entries
        summary_lists[name] = len(entries)
    summary_total = sum(summary_lists.values())
    write_delete = (
        summary_lists["write_files"]
        + summary_lists["delete_files"]
        + summary_lists["write_keys"]
        + summary_lists["delete_keys"]
    )
    summary_write_delete_share = (write_delete / summary_total) if summary_total else 0.0
    summary_command_share = (
        summary_lists["executed_commands"] / summary_total if summary_total else 0.0
    )

    # Path indicators across files + registry + command summary lists.
    path_entries: list[str] = []
    for name in (
        "files", "read_files", "write_files", "delete_files",
        "keys", "read_keys", "write_keys", "delete_keys", "executed_commands",
    ):
        path_entries.extend(summary_strings[name])
    path_counts = {"temp": 0, "public": 0, "system": 0, "user_profile": 0, "unc_url": 0}
    for entry in path_entries:
        temp, public, system, user_profile, unc_url = _path_flags(entry)
        path_counts["temp"] += int(temp)
        path_counts["public"] += int(public)
        path_counts["system"] += int(system)
        path_counts["user_profile"] += int(user_profile)
        path_counts["unc_url"] += int(unc_url)

    # Registry shares and autorun indicators.
    registry_entries: list[str] = []
    for name in ("keys", "read_keys", "write_keys", "delete_keys"):
        registry_entries.extend(summary_strings[name])
    hkcu = 0
    hklm = 0
    autorun_hits = 0
    for entry in registry_entries:
        norm = _norm_path(entry)
        if "hkey_current_user" in norm or "hkcu" in norm:
            hkcu += 1
        if "hkey_local_machine" in norm or "hklm" in norm:
            hklm += 1
        if any(pattern in norm for pattern in _AUTORUN_PATTERNS):
            autorun_hits += 1
    registry_total = len(registry_entries)

    # Command lines.
    commands = summary_strings["executed_commands"]
    command_count = len(commands)
    command_lowers = [item.lower() for item in commands]
    command_max_len = max((len(item) for item in commands), default=0)
    if command_count:
        powershell_share = sum(
            1 for item in command_lowers if any(token in item for token in _COMMAND_POWERSHELL)
        ) / command_count
        cmd_share = sum(1 for item in command_lowers if _COMMAND_CMD.search(item)) / command_count
        encoded_share = sum(
            1
            for item in command_lowers
            if _COMMAND_ENCODED.search(item) or "base64" in item or "frombase64string" in item
        ) / command_count
        download_share = sum(
            1 for item in command_lowers if any(token in item for token in _COMMAND_DOWNLOAD)
        ) / command_count
    else:
        powershell_share = cmd_share = encoded_share = download_share = 0.0

    # Extra behaviour arrays.
    def _collection_len(value: Any) -> int:
        if isinstance(value, list):
            return len(value)
        if isinstance(value, Mapping):
            return len(value)
        return 0

    behavior_counts = {
        "anomaly": _collection_len(behavior.get("anomaly")),
        "enhanced": _collection_len(behavior.get("enhanced")),
        "encryptedbuffers": _collection_len(behavior.get("encryptedbuffers")),
    }

    pe_metrics, pe_view = _pe_summary(raw_file)
    if not pe_view.get("present"):
        warnings.append("No target.file.pe object was found; PE features default to zero.")

    summary: dict[str, Any] = {
        "processes": {
            "count": proc_count,
            "root_count": root_count,
            "max_depth": max_depth,
            "max_children": max_children,
            "avg_calls_per_proc": (total_calls / proc_count) if proc_count else 0.0,
            "max_calls_per_proc": max(call_counts, default=0),
            "empty_call_share": (empty_call_count / proc_count) if proc_count else 0.0,
            "distinct_name_count": len(distinct_names),
            "system_path_share": (system_proc_count / proc_count) if proc_count else 0.0,
            "user_writable_path_share": (writable_proc_count / proc_count) if proc_count else 0.0,
        },
        "calls": {
            "total": total_calls,
            "distinct_api_count": distinct_api_count,
            "distinct_category_count": len(categories_seen),
            "failed_share": (failed_calls / total_calls) if total_calls else 0.0,
            "repeated_share": (repeated_calls / total_calls) if total_calls else 0.0,
            "distinct_thread_count": len(thread_ids),
            "distinct_caller_count": len(caller_ids),
            "max_api_share": max_api_share,
            "top10_api_share": top10_api_share,
            "api_entropy_norm": api_entropy_norm,
            "bucket_counts": {bucket: int(bucket_counts[bucket]) for bucket in API_BUCKETS},
            "bucket_shares": {bucket: round(bucket_shares[bucket], 8) for bucket in API_BUCKETS},
        },
        "summary_lists": summary_lists,
        "summary_total": summary_total,
        "summary_write_delete_share": summary_write_delete_share,
        "summary_command_share": summary_command_share,
        "path": path_counts,
        "registry": {
            "entries": registry_total,
            "hkcu_share": (hkcu / registry_total) if registry_total else 0.0,
            "hklm_share": (hklm / registry_total) if registry_total else 0.0,
            "autorun_hits": autorun_hits,
        },
        "command": {
            "count": command_count,
            "max_len": command_max_len,
            "powershell_share": powershell_share,
            "cmd_share": cmd_share,
            "encoded_share": encoded_share,
            "download_share": download_share,
        },
        "behavior": behavior_counts,
        "args": {
            "total": args_total,
            "avg_per_call": (args_total / total_calls) if total_calls else 0.0,
            "empty_call_share": ((total_calls - calls_with_args) / total_calls) if total_calls else 0.0,
            "long_string_call_share": (calls_with_long_string / total_calls) if total_calls else 0.0,
        },
        "pe": pe_metrics,
    }
    features = features_from_summary(summary)

    # ---- Pruned UI view ---------------------------------------------------
    view_processes: list[dict[str, Any]] = []
    ordered_indices = sorted(
        range(proc_count),
        key=lambda idx: (-proc_rows[idx]["call_count"], idx),
    )
    for index in ordered_indices[:_VIEW_PROCESS_LIMIT]:
        row = proc_rows[index]
        top_apis = [
            {"api": api[:120], "count": int(count)}
            for api, count in row["api_counts"].most_common(8)
        ]
        view_processes.append({
            "process_id": row["process_id"],
            "parent_id": row["parent_id"],
            "process_name": row["process_name"][:260],
            "module_path": row["module_path"][:520],
            "depth": depths.get(index, 1),
            "call_count": row["call_count"],
            "failed_calls": row["failed_calls"],
            "repeated_calls": row["repeated_calls"],
            "categories": dict(row["category_counts"].most_common(15)),
            "top_apis": top_apis,
            "sample_calls": row["sample_calls"],
        })
    summary_samples: dict[str, Any] = {}
    for name in SUMMARY_LISTS:
        entries = summary_strings[name]
        summary_samples[name] = {
            "total": len(entries),
            "samples": [entry[:260] for entry in entries[:_VIEW_SUMMARY_LIMIT]],
            "truncated": len(entries) > _VIEW_SUMMARY_LIMIT,
        }
    view = {
        "file": file_info,
        "process_count": proc_count,
        "call_count": total_calls,
        "omitted_processes": max(0, proc_count - len(view_processes)),
        "processes": view_processes,
        "api_buckets": {bucket: int(bucket_counts[bucket]) for bucket in API_BUCKETS},
        "summary": summary_samples,
        "behavior": behavior_counts,
        "pe": pe_view,
    }

    label_hints = embedded_labels(report)
    return {
        "feature_schema": TRACE_FEATURE_SCHEMA,
        "feature_names": list(TRACE_FEATURE_NAMES),
        "sample_sha256": sample_hash,
        "sample_sha_derived": derived_sha,
        "report_sha256": str(report_digest).lower(),
        "file": file_info,
        "summary": summary,
        "features": features,
        "view": view,
        "embedded_labels": label_hints,
        "warnings": warnings,
    }


def iter_report_paths(
    directory: str | Path,
    *,
    recursive: bool = True,
    excluded_names: Iterable[str] = ("reports_consensus_label.json",),
) -> list[Path]:
    """List candidate JSON report files in deterministic sorted order."""
    root = Path(directory)
    excluded = {name.casefold() for name in excluded_names}
    iterator = root.rglob("*") if recursive else root.glob("*")
    paths: list[Path] = []
    for path in iterator:
        try:
            if not path.is_file():
                continue
        except OSError:
            continue
        if path.suffix.lower() != ".json":
            continue
        if path.name.casefold() in excluded:
            continue
        paths.append(path)
    paths.sort(key=lambda item: str(item.relative_to(root)).casefold())
    return paths


__all__ = [
    "MAX_REPORT_BYTES",
    "TraceParseError",
    "analyze_report",
    "canonical_family",
    "canonical_json",
    "consensus_entry",
    "embedded_labels",
    "find_consensus_file",
    "iter_report_paths",
    "load_consensus_labels",
    "read_report_file",
    "report_sha256",
    "sample_sha256",
    "select_label",
]
