"""Freeze the Python engine sidecar with PyInstaller and smoke-test it.

Usage:
    python scripts/build_sidecar.py [--skip-probe] [--output-dir PATH]

Output:
    src-tauri/resources/engine/forensic-engine.exe   (Windows)
    src-tauri/resources/engine/forensic-engine       (other platforms)

The build runs in a temporary directory so no PyInstaller work/dist folders are
left in the repository. The frozen binary is then probed with ``--capabilities``
to prove it starts and reports honest runtime capabilities before it is bundled.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "engine"
SPEC_PATH = ENGINE_DIR / "forensic-engine.spec"
DEFAULT_OUTPUT = ROOT / "src-tauri" / "resources" / "engine"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_built_binary(distpath: Path) -> Path:
    expected = distpath / ("forensic-engine.exe" if os.name == "nt" else "forensic-engine")
    if expected.is_file():
        return expected
    candidates = sorted(
        path for path in distpath.rglob("forensic-engine*") if path.is_file() and path.suffix.lower() in ("", ".exe")
    )
    if not candidates:
        raise FileNotFoundError(f"PyInstaller produced no forensic-engine binary under {distpath}")
    return candidates[0]


def probe_binary(binary: Path) -> dict:
    completed = subprocess.run(
        [str(binary), "--capabilities"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        check=False,
    )
    result = None
    errors: list[str] = []
    for line in completed.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "result":
            result = event.get("data")
        elif event.get("type") == "error":
            errors.append(str(event.get("message", "")))
    if completed.returncode != 0 or not isinstance(result, dict):
        stderr_tail = " | ".join(completed.stderr.strip().splitlines()[-6:])
        raise RuntimeError(
            f"Frozen sidecar capability probe failed (exit {completed.returncode}). "
            f"Errors: {errors or 'none'}. stderr: {stderr_tail or 'none'}"
        )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--skip-probe", action="store_true", help="Skip the --capabilities smoke test")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT, help="Directory for the frozen binary")
    args = parser.parse_args(argv)

    try:
        import PyInstaller  # noqa: F401
    except Exception as error:  # noqa: BLE001
        print(
            "PyInstaller is not installed for this interpreter. Install the build requirements with:\n"
            f"  {sys.executable} -m pip install -r {ENGINE_DIR / 'requirements-build.txt'}\n"
            f"Import error: {error}",
            file=sys.stderr,
        )
        return 2

    if not SPEC_PATH.is_file():
        print(f"Spec file not found: {SPEC_PATH}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="forensic-sidecar-") as temp_dir:
        temp = Path(temp_dir)
        distpath = temp / "dist"
        workpath = temp / "work"
        config_dir = temp / "pyinstaller-config"
        env = os.environ.copy()
        env.setdefault("PYINSTALLER_CONFIG_DIR", str(config_dir))
        env.setdefault("PYTHONHASHSEED", "0")
        command = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--distpath",
            str(distpath),
            "--workpath",
            str(workpath),
            str(SPEC_PATH),
        ]
        print("Running:", " ".join(command))
        completed = subprocess.run(command, cwd=str(ROOT), env=env, check=False)
        if completed.returncode != 0:
            print(f"PyInstaller failed with exit code {completed.returncode}", file=sys.stderr)
            return completed.returncode or 1

        built = find_built_binary(distpath)
        output_dir: Path = args.output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        target = output_dir / built.name
        shutil.copy2(built, target)
        digest = sha256_file(target)
        print(f"Frozen sidecar: {target}")
        print(f"Size: {target.stat().st_size} bytes")
        print(f"SHA-256: {digest}")

    if not args.skip_probe:
        capabilities = probe_binary(target)
        summary = {
            "platform": capabilities.get("platform"),
            "python_version": capabilities.get("python_version"),
            "backend_available": capabilities.get("backend_available"),
            "xgboost_available": capabilities.get("xgboost_available"),
            "evtx_available": capabilities.get("evtx_available"),
            "volatility_available": capabilities.get("volatility_available"),
            "wevtutil_available": capabilities.get("wevtutil_available"),
            "powershell_available": capabilities.get("powershell_available"),
            "memory_requires_volatility": capabilities.get("memory_requires_volatility"),
            "read_only": capabilities.get("read_only"),
        }
        print("Capability probe:", json.dumps(summary, ensure_ascii=False))
        if not capabilities.get("read_only", False):
            print("Frozen sidecar did not report read_only=true", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
