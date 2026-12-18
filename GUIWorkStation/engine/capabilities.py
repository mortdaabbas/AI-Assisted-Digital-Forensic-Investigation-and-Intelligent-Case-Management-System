"""Probe what this host can honestly do (no fabricated availability)."""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import subprocess
import sys
from typing import Any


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


def _volatility_binary() -> tuple[str | None, list[str]]:
    override = os.environ.get("FORENSIC_VOLATILITY_BIN") or os.environ.get("VOLATILITY_BIN")
    if override and os.path.isfile(override):
        return override, []
    for name in ("vol", "vol.py", "vol3", "volatility3"):
        found = _which(name)
        if found:
            if found.lower().endswith(".py"):
                return sys.executable, [found]
            return found, []
    return None, []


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

    vol_path, vol_prefix = _volatility_binary()
    volatility_available = bool(vol_path)
    if not volatility_available:
        reasons.append(
            "Volatility 3 (vol) is not installed; existing memory images are reported as an unavailable source."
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
        "wevtutil_available": wevtutil_available,
        "powershell_available": powershell_available,
        "memory_requires_volatility": True,
        "read_only": True,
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
