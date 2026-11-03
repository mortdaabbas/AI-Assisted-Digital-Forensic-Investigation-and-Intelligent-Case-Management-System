"""Build host_web_features.json for one case from extracted artifact files.

Usage:
    python scripts\\build_host_web_features.py --case Lab4

Reads extracted artifacts from data/parsed_json/<case>/host_web/ and writes
data/parsed_json/<case>/host_web/host_web_features.json.

The case folder should contain extracted Windows artifacts (Prefetch, NTUSER.DAT,
$MFT, browser profiles, etc.) copied from a mounted disk image or triage folder.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.host_web_parser import HostWebParser  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Build host & web features for a case.")
    parser.add_argument("--case", required=True, help="case directory under data/parsed_json")
    args = parser.parse_args()

    case_dir = PROJECT_ROOT / "data" / "parsed_json" / args.case
    artifact_dir = case_dir / "host_web"
    if not artifact_dir.exists():
        artifact_dir.mkdir(parents=True, exist_ok=True)
        print(f"Created empty artifact directory: {artifact_dir}")
        print("Drop extracted Windows artifacts here and re-run.")
        return

    out_dir = artifact_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    hp = HostWebParser(artifact_dir)
    feature_frame = hp.parse()

    payload = {
        "case": args.case,
        "feature_completeness": hp.feature_completeness,
        "missing_features": hp.missing_features,
        "availability": hp.availability,
        "features": feature_frame.iloc[0].to_dict(),
    }

    target = out_dir / "host_web_features.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Wrote {target}")
    print(f"Feature completeness: {hp.feature_completeness:.2%}")
    print(f"Families present: {hp.availability}")
    if hp.missing_features:
        print(f"Missing features: {', '.join(hp.missing_features[:10])}")


if __name__ == "__main__":
    main()
