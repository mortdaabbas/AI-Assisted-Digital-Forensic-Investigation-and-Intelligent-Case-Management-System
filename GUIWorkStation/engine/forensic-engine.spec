# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-folder specification for the AI-Assisted Digital Forensic Investigation and Intelligent Case Management System engine sidecar.

The sidecar speaks JSON lines on stdin/stdout. It is intentionally built with
``console=True`` so stdout/stderr pipes remain available to the Rust host; the
host launches it with CREATE_NO_WINDOW so no console window is shown.

One-folder mode emits ``forensic-engine.exe`` plus an ``_internal/`` directory
instead of a self-extracting one-file bundle, so startup does not extract the
Python runtime to a temporary directory on every job or capability probe.
"""
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

engine_root = Path(SPECPATH)

datas = []
binaries = []
hiddenimports = [
    "capabilities",
    "context",
    "features",
    "ioc_layer",
    "machine_scan",
    "memory_plugins",
    "scoring",
    "taxonomy",
    "trace_features",
    "trace_parser",
    "trace_scoring",
    "trace_train",
    "train",
]

for package in ("xgboost", "evtx"):
    pkg_datas, pkg_binaries, pkg_hidden = collect_all(package)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hidden

a = Analysis(
    [str(engine_root / "__main__.py")],
    pathex=[str(engine_root)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "IPython", "jupyter", "notebook"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="forensic-engine",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="forensic-engine",
)
