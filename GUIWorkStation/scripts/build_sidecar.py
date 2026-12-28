"""Freeze the Python engine sidecar with PyInstaller and smoke-test it.

Usage:
    python scripts/build_sidecar.py [--skip-probe] [--output-dir PATH]

Output (one-folder layout, replaced on every build):
    src-tauri/resources/engine/forensic-engine.exe   (Windows)
    src-tauri/resources/engine/_internal/            (PyInstaller runtime and packages)
    src-tauri/resources/engine/forensic-engine       (other platforms)

The build runs in a temporary directory so no PyInstaller work/dist folders are
left in the repository. The frozen sidecar is then probed with ``--capabilities``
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
    executable = "forensic-engine.exe" if os.name == "nt" else "forensic-engine"
    expected = distpath / "forensic-engine" / executable
    if expected.is_file():
        return expected
    direct = distpath / executable
    if direct.is_file():
        return direct
    candidates = sorted(
        path for path in distpath.rglob("forensic-engine*") if path.is_file() and path.suffix.lower() in ("", ".exe")
    )
    if not candidates:
        raise FileNotFoundError(f"PyInstaller produced no forensic-engine binary under {distpath}")
    return candidates[0]


def copy_sidecar_output(source_binary: Path, output_dir: Path) -> Path:
    """Replace output_dir with the full one-folder PyInstaller output tree."""
    source_dir = source_binary.parent
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source_dir, output_dir)
    return output_dir / source_binary.name


def tree_stats(directory: Path) -> tuple[int, int]:
    files = [path for path in directory.rglob("*") if path.is_file()]
    return len(files), sum(path.stat().st_size for path in files)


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
        target = copy_sidecar_output(built, output_dir)
        digest = sha256_file(target)
        file_count, total_bytes = tree_stats(output_dir)
        print(f"Frozen sidecar folder: {output_dir}")
        print(f"Entrypoint: {target}")
        print(f"Files: {file_count} ({total_bytes} bytes total)")
        print(f"Entrypoint SHA-256: {digest}")

    if not args.skip_probe:
        capabilities = probe_binary(target)
        memory_plugins = capabilities.get("memory_plugins")
        profiles = memory_plugins.get("profiles") if isinstance(memory_plugins, dict) else None
        fast_profile = profiles.get("fast") if isinstance(profiles, dict) else None
        full_profile = profiles.get("full") if isinstance(profiles, dict) else None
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
            "memory_plugin_catalog": {
                "discovered": memory_plugins.get("discovered") if isinstance(memory_plugins, dict) else None,
                "discovered_count": memory_plugins.get("discovered_count") if isinstance(memory_plugins, dict) else None,
                "fast_available": fast_profile.get("available") if isinstance(fast_profile, dict) else None,
                "full_available": full_profile.get("available") if isinstance(full_profile, dict) else None,
                "full_missing_plugins": full_profile.get("missing_plugins") if isinstance(full_profile, dict) else None,
                "error": memory_plugins.get("error") if isinstance(memory_plugins, dict) else "missing",
            },
            "read_only": capabilities.get("read_only"),
        }
        print("Capability probe:", json.dumps(summary, ensure_ascii=False))
        if not capabilities.get("read_only", False):
            print("Frozen sidecar did not report read_only=true", file=sys.stderr)
            return 1
        if not isinstance(memory_plugins, dict) or not isinstance(memory_plugins.get("profiles"), dict):
            print("Frozen sidecar did not report the curated memory plugin catalog", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
