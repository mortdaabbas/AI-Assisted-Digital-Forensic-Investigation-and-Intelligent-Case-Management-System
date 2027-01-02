"""Probe what this host can honestly do (no fabricated availability)."""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import subprocess
import sys
from typing import Any

from ioc_layer import (
    IOC_QUERY_SCHEMA,
    IOC_STORE_SCHEMA_VERSION,
    _IMPORT_FILTER_KEYS,
)
from memory_plugins import parse_volatility_plugins, plugin_catalog_summary
from trace_features import TRACE_FEATURE_COUNT, TRACE_FEATURE_SCHEMA


def _which(*names: str) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    # Windows: also check Scripts folder next to the interpreter and pip-installed console scripts.
    scripts = os.path.join(os.path.dirname(sys.executable), "Scripts")
    for name in names:
        for suffix in ("", ".exe", ".bat", ".cmd"):
            candidate = os.path.join(scripts, name + suffix)
            if os.path.isfile(candidate):
                return candidate
    return None


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _python_for_volatility_script(script: str) -> tuple[str, list[str]]:
    """Return an interpreter command for a ``vol.py`` entrypoint.

    In a development runtime ``sys.executable`` is a real Python interpreter.
    In a packaged build it is the frozen ``forensic-engine.exe`` sidecar, so a
    ``.py`` script must be paired with an actual Python installation instead of
    recursively launching the sidecar.
    """
    if not getattr(sys, "frozen", False):
        return sys.executable, [script]

    script_dir = os.path.dirname(script)
    candidates: list[str] = []
    for key in ("FORENSIC_VOLATILITY_PYTHON", "VOLATILITY_PYTHON", "FORENSIC_PYTHON"):
        raw = (os.environ.get(key) or "").strip().strip("\"'")
        if raw:
            candidates.append(os.path.abspath(os.path.expandvars(os.path.expanduser(raw))))
    candidates.extend([
        os.path.join(script_dir, "python.exe"),
        os.path.join(script_dir, "Scripts", "python.exe"),
        os.path.join(os.path.dirname(script_dir), "Scripts", "python.exe"),
        os.path.join(os.path.dirname(script_dir), ".venv", "Scripts", "python.exe"),
        os.path.join(os.path.dirname(script_dir), "venv", "Scripts", "python.exe"),
    ])
    for name in ("python", "python3"):
        found = _which(name)
        if found:
            candidates.append(found)
    for candidate in candidates:
        if not candidate or not os.path.isfile(candidate):
            continue
        try:
            if os.path.normcase(os.path.abspath(candidate)) == os.path.normcase(os.path.abspath(sys.executable)):
                continue
        except OSError:
            pass
        return os.path.abspath(candidate), [script]
    launcher = _which("py")
    if launcher and os.path.isfile(launcher):
        return os.path.abspath(launcher), ["-3", script]
    raise RuntimeError(
        f"Volatility 3 script '{script}' requires a real Python interpreter, but this "
        "packaged workstation sidecar is a frozen executable. Select a vol.exe build "
        "or set FORENSIC_VOLATILITY_PYTHON to a python.exe that has volatility3 installed."
    )


def _volatility_binary(override: str | None = None) -> tuple[str | None, list[str]]:
    explicit = (override or "").strip().strip("\"'")
    if not explicit:
        explicit = (os.environ.get("FORENSIC_VOLATILITY_BIN") or os.environ.get("VOLATILITY_BIN") or "").strip()
        explicit = explicit.strip("\"'")
    if explicit:
        candidate = os.path.abspath(os.path.expandvars(os.path.expanduser(explicit)))
        if os.path.isfile(candidate):
            if candidate.lower().endswith(".py"):
                return _python_for_volatility_script(candidate)
            return candidate, []
    for name in ("vol", "vol.py", "vol3", "volatility3"):
        found = _which(name)
        if found:
            if found.lower().endswith(".py"):
                return _python_for_volatility_script(found)
            return found, []
    return None, []


def _decode_probe_output(raw: bytes) -> str:
    if not raw:
        return ""
    for encoding in ("utf-8-sig", "utf-8", "mbcs", "cp1252"):
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _volatility_probe(vol_path: str, vol_prefix: list[str]) -> tuple[str, list[str]]:
    """Confirm a resolved executable starts as Volatility 3 and list its plugins.

    One ``--help`` call yields both the version banner and the installed plugin
    catalog, which is parsed into the curated plugin availability contract.
    """
    try:
        completed = subprocess.run(
            [vol_path, *vol_prefix, "--help"],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(str(error)) from error
    output = "\n".join(
        part
        for part in (
            _decode_probe_output(completed.stdout or b""),
            _decode_probe_output(completed.stderr or b""),
        )
        if part
    )
    if completed.returncode != 0:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        detail = lines[-1] if lines else f"exit code {completed.returncode}"
        raise RuntimeError(detail[:300])
    version = next(
        (line.strip() for line in output.splitlines() if line.strip().lower().startswith("volatility 3")),
        None,
    )
    if version is None:
        raise RuntimeError("the executable did not respond like Volatility 3")
    return version, parse_volatility_plugins(output)


def _volatility_version(vol_path: str, vol_prefix: list[str]) -> str:
    """Confirm a resolved executable actually starts as Volatility 3."""
    version, _plugins = _volatility_probe(vol_path, vol_prefix)
    return version


def probe_capabilities(engine_root: str | None = None, run_probes: bool = True) -> dict[str, Any]:
    reasons: list[str] = []
    platform_name = f"{platform.system()} {platform.release()} ({platform.machine()})"
    is_windows = os.name == "nt"

    xgboost_available = _module_available("xgboost")
    pandas_available = _module_available("pandas")
    numpy_available = _module_available("numpy")
    sklearn_available = _module_available("sklearn")
    evtx_available = _module_available("evtx")
    backend_available = xgboost_available and pandas_available and numpy_available and sklearn_available

    if not xgboost_available:
        reasons.append("xgboost is not installed for this Python runtime.")
    if not pandas_available or not numpy_available:
        reasons.append("numpy/pandas are required for training and dataset scoring.")
    if not sklearn_available:
        reasons.append("scikit-learn is required for grouped out-of-fold validation.")
    if not evtx_available:
        reasons.append("python-evtx is not installed; exported .evtx files cannot be parsed.")

    wevtutil_path = shutil.which("wevtutil") if is_windows else None
    powershell_path = shutil.which("powershell") or (shutil.which("pwsh") if is_windows else None)
    wevtutil_available = bool(wevtutil_path)
    powershell_available = bool(powershell_path)
    if is_windows and not wevtutil_available:
        reasons.append("wevtutil is not on PATH; event channel export is unavailable.")
    if is_windows and not powershell_available:
        reasons.append("PowerShell is not on PATH; the optional command-line scan is unavailable.")

    vol_path, vol_prefix = None, []
    volatility_error: str | None = None
    try:
        vol_path, vol_prefix = _volatility_binary()
    except RuntimeError as error:
        volatility_error = str(error)
        reasons.append(volatility_error)
    volatility_available = bool(vol_path)
    volatility_version: str | None = None
    volatility_plugins: list[str] = []
    volatility_plugin_error: str | None = None
    if vol_path and run_probes:
        try:
            volatility_version, volatility_plugins = _volatility_probe(vol_path, vol_prefix)
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            volatility_plugin_error = f"Volatility 3 at {vol_path} could not be started: {error}."
            reasons.append(
                f"{volatility_plugin_error} "
                "Existing memory images are reported as an unavailable source."
            )
            vol_path = None
            vol_prefix = []
            volatility_available = False
    if not volatility_available and not volatility_error and not any(
        reason.startswith("Volatility 3") for reason in reasons
    ):
        if run_probes:
            volatility_plugin_error = (
                "Volatility 3 (vol) is not installed; existing memory images are reported as an unavailable source."
            )
        reasons.append(
            "Volatility 3 (vol) is not installed; existing memory images are reported as an unavailable source."
        )
    if volatility_available and run_probes:
        memory_plugins = plugin_catalog_summary(
            volatility_plugins,
            error=None if volatility_plugins else "Volatility --help did not list any plugins.",
        )
    elif volatility_available:
        memory_plugins = plugin_catalog_summary(
            [],
            error="Volatility plugin catalog was not probed (capability probes disabled).",
        )
    else:
        memory_plugins = plugin_catalog_summary(
            [],
            error=volatility_plugin_error
            or volatility_error
            or "Volatility 3 is unavailable; the plugin catalog could not be probed.",
        )

    if not is_windows:
        reasons.append("Live Windows event/command-line acquisition is only available on Windows.")

    capabilities: dict[str, Any] = {
        "platform": platform_name,
        "python_version": platform.python_version(),
        "backend_available": backend_available,
        "xgboost_available": xgboost_available,
        "evtx_available": evtx_available,
        "volatility_available": volatility_available,
        "volatility_version": volatility_version,
        "memory_plugins": memory_plugins,
        "wevtutil_available": wevtutil_available,
        "powershell_available": powershell_available,
        "memory_requires_volatility": True,
        "read_only": True,
        "trace": {
            "feature_schema": TRACE_FEATURE_SCHEMA,
            "feature_count": TRACE_FEATURE_COUNT,
            "family_only": True,
            "extract_requires_model": False,
            "scoring_requires_active_model": True,
            "label_source_modes": ["auto", "avclass", "cape", "embedded"],
            "auto_label_precedence": [
                "consensus_avclass",
                "embedded_avclass",
                "embedded_cape_primary",
                "consensus_cape",
            ],
        },
        "ioc": {
            "store_schema": IOC_STORE_SCHEMA_VERSION,
            "query_schema": IOC_QUERY_SCHEMA,
            "local_only": True,
            "network_calls": 0,
            "deterministic": True,
            "trains_models": False,
            "writes_integrated_db": False,
            "indicator_types": ["sha256"],
            "feed_formats": [
                "malwarebazaar_sha256",
                "malwarebazaar_recent",
                "generic_csv",
                "generic_json",
            ],
            "import_filters": list(_IMPORT_FILTER_KEYS),
            "scan_filters": [
                "include_patterns",
                "exclude_patterns",
                "scan_content",
                "hash_artifacts",
                "max_files",
                "families",
                "tags",
                "file_types",
                "min_confidence",
                "source_feed",
            ],
            "query_targets": ["indicators", "matches"],
            "read_only_actions": ["ioc_status", "ioc_query"],
        },
        "reasons": reasons,
        "tools": {
            "wevtutil": wevtutil_path,
            "powershell": powershell_path,
            "volatility": vol_path,
            "volatility_prefix": vol_prefix,
        },
    }

    if run_probes and xgboost_available:
        # Verify xgboost actually imports (binary/runtime compatibility).
        if getattr(sys, "frozen", False):
            try:
                import xgboost  # type: ignore

                capabilities["xgboost_version"] = getattr(xgboost, "__version__", "unknown")
            except Exception as error:  # noqa: BLE001
                capabilities["xgboost_available"] = False
                capabilities["backend_available"] = False
                reasons.append(f"xgboost failed to import: {error}")
        else:
            try:
                result = subprocess.run(
                    [sys.executable, "-c", "import xgboost; print(xgboost.__version__)"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if result.returncode == 0:
                    capabilities["xgboost_version"] = result.stdout.strip()
                else:
                    capabilities["xgboost_available"] = False
                    capabilities["backend_available"] = False
                    reasons.append(
                        "xgboost failed to import: "
                        + (result.stderr.strip().splitlines() or ["unknown error"])[-1]
                    )
            except (OSError, subprocess.SubprocessError) as error:
                capabilities["xgboost_available"] = False
                capabilities["backend_available"] = False
                reasons.append(f"xgboost import probe failed: {error}")

    return capabilities
