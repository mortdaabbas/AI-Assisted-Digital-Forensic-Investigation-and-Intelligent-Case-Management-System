"""Extract real Volatility 3 dump-level feature rows for the new memory dumps.

The raw dumps in ``E:/AI-dataset/newmemorydataset`` are read in place by
Volatility 3 (see ``scripts/run_volatility.py`` / the temporary extraction
driver) and the plugin JSON outputs are stored outside the repository.  This
script converts those real outputs into the 55-column VolMemLyzer feature
schema used by ``memory_training_data.csv.gz`` and writes the small derived
table ``data/new_memory_dump_features.csv`` that
``scripts/build_malmem_dataset.py`` merges with ``MalMem2022.csv``.

Labels come only from the source datasets: the four benign raw dumps
(``10.raw``, ``4.raw``, ``5.raw``, ``base.raw``) and seven ransomware dumps
from Vedaang's collection, plus the Zenodo "Memory Forensics Attack
Simulation Dataset" dumps which are attack-only.  ``Win10_Unknown.mem.gz`` is
truncated locally and cannot be parsed by Volatility; it is excluded, not
imputed.  ``CobaltStrike_Injection_2.mem.gz`` is a 6.7 GB decompressed gzip
image that requires hours per plugin; it is included only when all nine
required plugin outputs exist and contain the 49 modeled features.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.memory_parser import MemoryParser  # noqa: E402

DEFAULT_VOL_ROOT = Path(
    os.environ.get(
        "NEW_MEMORY_VOL_OUTPUT",
        r"E:\AI-dataset\newmemorydataset\volatility3_output",
    )
)
OUTPUT_PATH = PROJECT_ROOT / "data" / "new_memory_dump_features.csv"

PLUGIN_FILES = (
    "pslist.json", "dlllist.json", "handles.json", "ldrmodules.json",
    "malfind.json", "psxview.json", "modules.json", "svcscan.json",
    "callbacks.json",
)

# case dir -> (dump filename, label, Class, Category)
CASES = {
    "newmem_10": ("10.raw", 0, "Benign", "Vedaang"),
    "newmem_4": ("4.raw", 0, "Benign", "Vedaang"),
    "newmem_5": ("5.raw", 0, "Benign", "Vedaang"),
    "newmem_base": ("base.raw", 0, "Benign", "Vedaang"),
    "newmem_blue_howl": ("blue_howl.raw", 1, "Malware", "Vedaang"),
    "newmem_cerber": ("cerber.raw", 1, "Malware", "Vedaang"),
    "newmem_GandCrab": ("GandCrab.raw", 1, "Malware", "Vedaang"),
    "newmem_Jigsaw1": ("Jigsaw1.raw", 1, "Malware", "Vedaang"),
    "newmem_Jigsaw2": ("Jigsaw2.raw", 1, "Malware", "Vedaang"),
    "newmem_ViraLock": ("ViraLock.raw", 1, "Malware", "Vedaang"),
    "newmem_WannaCry2": ("WannaCry2.raw", 1, "Malware", "Vedaang"),
    "newmem_AsyncRAT_Win10": ("AsyncRAT_Win10.mem", 1, "Malware", "Zenodo"),
    "newmem_attack2_process_Injection": (
        "attack2_process_Injection.mem", 1, "Malware", "Zenodo",
    ),
    "newmem_CobaltStrike_Injection_2": (
        "CobaltStrike_Injection_2.mem.gz", 1, "Malware", "Zenodo",
    ),
    "newmem_ColbaltStrike_memdump": (
        "ColbaltStrike_memdump.mem", 1, "Malware", "Zenodo",
    ),
    "newmem_MasonRATmemdump": (
        "MasonRATmemdump.mem", 1, "Malware", "Zenodo",
    ),
}


def _load_valid_json(path: Path):
    if not path.exists() or path.stat().st_size == 0:
        return None
    for encoding in ("utf-8", "utf-16", "utf-16-le", "latin-1"):
        try:
            text = path.read_text(encoding=encoding).strip()
            value = json.loads(text)
            return value if isinstance(value, list) else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
    return None


def build(vol_root: Path) -> tuple[pd.DataFrame, dict]:
    rows = []
    skipped = {}
    for case, (dump, label, class_name, category) in CASES.items():
        case_dir = vol_root / case
        missing_plugins = [
            name for name in PLUGIN_FILES
            if _load_valid_json(case_dir / name) is None
        ]
        if missing_plugins:
            skipped[case] = f"missing/invalid plugins: {', '.join(missing_plugins)}"
            continue
        parser = MemoryParser(case_dir)
        artifacts = parser.load_artifacts()
        if not artifacts["pslist"]:
            skipped[case] = "pslist has no rows"
            continue
        frame = parser.build_full_feature_vector(artifacts)
        row = frame.iloc[0].to_dict()
        missing_model = [
            name for name in MemoryParser.MODEL_FULL_FEATURE_NAMES
            if pd.isna(row.get(name))
        ]
        if missing_model:
            skipped[case] = f"missing modeled features: {', '.join(missing_model)}"
            continue
        record = {
            "Class": class_name,
            "Category": category,
            "case_id": case,
            "capture_id": case,
            "file": dump,
            "filename": dump,
            "source_file": f"newmemorydataset/{dump}",
            "label": label,
        }
        for name in MemoryParser.FULL_FEATURE_NAMES:
            value = row.get(name)
            record[name] = None if pd.isna(value) else float(value)
        rows.append(record)

    columns = [
        "Class", "Category", "case_id", "capture_id", "file", "filename",
        "source_file", "label", *MemoryParser.FULL_FEATURE_NAMES,
    ]
    frame = pd.DataFrame(rows, columns=columns)
    report = {
        "vol_root": str(vol_root),
        "cases": sorted(CASES),
        "included": sorted(row["case_id"] for row in rows),
        "excluded_or_incomplete": skipped,
        "rows": len(rows),
    }
    return frame, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vol-root", type=Path, default=DEFAULT_VOL_ROOT)
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    args = parser.parse_args()
    frame, report = build(args.vol_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(args.output, index=False)
    report["output"] = str(args.output)
    print(json.dumps(report, indent=2))
    print(f"Wrote {args.output} ({len(frame)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
