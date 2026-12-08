r"""Registry-first Host experiment.

Builds a small registry feature table from:

  * the local same-machine captures (``Part1-6`` = campaign label 1,
    ``Benign_1_Busy`` / ``Benign_2_Clean`` = 0),
  * the LoneWolf forensic image (a second, distinct malicious machine, KAPE
    triaged; the same image is row ``I`` in the deployed Host CSV), and
  * the Mendeley ``ghkms3cgbg`` ``.reg`` exports (label 0, *assumed* normal:
    the dataset has no malicious/benign labels), once the files exist and match
    their published SHA-256.

The point is to test the user's hypothesis ("the extra benign machine snapshots
will fix the Host benign shortage") without hiding the confound:

  * there are only two malicious machines (MOMO + LoneWolf), so a high
    leave-one-out score can still reflect machine identity, not behaviour;
  * the extra benign rows come from several DIFFERENT machines;
  * the honest test is leave-one-machine-out, not leave-one-row-out.

No imputation, no synthetic rows, no relabelling. Missing keys stay NaN. The
deployed Host model and its 15-feature CSV are not touched.

Usage:
    python scripts\experiment_host_registry.py
    python scripts\experiment_host_registry.py --no-mendeley   # local only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path

try:  # KAPE zips in reghive use Deflate64 (method 9), which stdlib zipfile lacks.
    import zipfile_deflate64  # noqa: F401
except ImportError:  # pragma: no cover - environment guard
    zipfile_deflate64 = None

import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from build_host_registry_features import FEATURE_FIELDS, extract_from_hives, extract_from_reg  # noqa: E402

DATA_FEATURES = [f for f in FEATURE_FIELDS if f not in ("host", "label", "source_format")]

LOCAL_CAPTURES = [
    ("Part1", 1), ("Part2", 1), ("Part3", 1), ("Part4", 1),
    ("Part5", 1), ("Part6", 1),
    ("Benign_1_Busy", 0), ("Benign_2_Clean", 0),
]

# A second, distinct malicious machine. LoneWolf is a full forensic image
# (E:\AI-dataset\host and network\LoneWolf.e0*) triaged with KAPE; its
# SOFTWARE/SYSTEM hives were extracted from the mounted image. The label comes
# from the dataset's own "malicious" designation (user-declared), not from an
# independent ground-truth file.
EXTRA_CAPTURES = [
    ("LoneWolf", 1, r"E:\AI-dataset\malicious\I\Windows\System32\config"),
]

# filename, size, sha256, source PC id. registry4 is the transformed duplicate and
# is intentionally not used as an independent row.
MENDELEY_FILES = [
    ("registry1.reg", 239290684, "04fef41fca459821c1995562ffa70c3dffc6e0979f2e22c419eefc32a4d4282f", "Mendeley_PC1"),
    ("registry2.reg", 353163328, "6129d4ba5ea36eb3573b881b942edfe9ec3c85a0fca4e61e943ca3e38af54a7e", "Mendeley_PC2"),
    ("registry3.reg", 413578278, "d666a108d7fdb62ce0315096df1e0c993bb4551e02bd13c34798ce297df036a4", "Mendeley_PC3"),
]

# reghive = VanillaWindowsRegistryHives: a recursive KAPE registry dump of clean
# (vanilla) Windows installs, one snapshot per OS build. These are benign by
# construction (label_source=vanilla_clean_install), not by an external label.
# The win11 archives are sequential snapshots of one or two VMs, so we use the
# LATEST archive per OS version and group the whole corpus as one machine group
# to stop near-duplicates from dominating the benign class.
REGHIVE_EVAL_NAMES = ["Test1", "Test2", "Test3", "Test4", "TestBenign"]
REGHIVE_EVAL_LABELS = {"Test1": 1, "Test2": 1, "Test3": 1, "Test4": 1, "TestBenign": 0}


def _zip_version(name: str) -> int:
    match = re.search(r"(\d+)", name)
    return int(match.group(1)) if match else -1


def reghive_sources(root: Path):
    """Return ``(host, zip_path)`` for the latest clean snapshot per OS version."""
    sources = []
    win10 = root / "win10" / "VanillaWindowsRegistryHives" / "Windows10"
    if win10.exists():
        for version_dir in sorted(p for p in win10.iterdir() if p.is_dir()):
            candidates = [
                d / "RegistryHives.zip"
                for d in version_dir.iterdir()
                if d.is_dir() and (d / "RegistryHives.zip").exists()
            ]
            if not candidates:
                continue
            latest = sorted(candidates, key=lambda p: p.parent.name)[-1]
            sources.append((f"reghive_win10_{version_dir.name}", latest))

    win11 = root / "win11"
    if win11.exists():
        for version_dir in sorted(p for p in win11.iterdir() if p.is_dir()):
            zips = [
                z for z in version_dir.iterdir()
                if z.is_file() and re.fullmatch(r"RegistryHives\d+\.zip", z.name)
            ]
            if not zips:
                continue
            latest = sorted(zips, key=lambda p: _zip_version(p.name))[-1]
            sources.append((f"reghive_win11_{version_dir.name}", latest))
    return sources


def _extract_config_hives(zip_path: Path, dest: Path) -> Path:
    """Extract only SOFTWARE/SYSTEM from a KAPE zip into ``dest``."""
    if zipfile_deflate64 is None:
        raise RuntimeError(
            "reghive zips use Deflate64; install zipfile-deflate64 "
            "(python -m pip install zipfile-deflate64)"
        )
    dest.mkdir(parents=True, exist_ok=True)
    wanted = {
        "C/Windows/System32/config/SOFTWARE": dest / "SOFTWARE",
        "C/Windows/System32/config/SYSTEM": dest / "SYSTEM",
    }
    with zipfile.ZipFile(zip_path) as archive:
        for name, target in wanted.items():
            member = next(
                (m for m in archive.namelist() if m.lower() == name.lower()), None
            )
            if member is None:
                continue
            with archive.open(member) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
    return dest


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_rows(local_root: Path, reg_dir: Path, use_mendeley: bool,
               reghive_root: Path | None = None, use_reghive: bool = True):
    rows = []
    skipped = []
    verified = []
    for name, label in LOCAL_CAPTURES:
        config = local_root / name / "KAPE_Out" / "C" / "Windows" / "System32" / "config"
        if not (config / "SOFTWARE").exists() and not (config / "SYSTEM").exists():
            skipped.append({"host": name, "reason": "no SOFTWARE/SYSTEM hives"})
            continue
        features = extract_from_hives(config)
        rows.append({
            "host": name,
            "label": label,
            "label_source": "campaign_capture",
            "machine_group": "MOMO",
            "source_file": str(config),
            "source_format": "hive",
            **features,
        })

    for name, label, config_path in EXTRA_CAPTURES:
        config = Path(config_path)
        if not (config / "SOFTWARE").exists() and not (config / "SYSTEM").exists():
            skipped.append({"host": name, "reason": "no SOFTWARE/SYSTEM hives"})
            continue
        rows.append({
            "host": name,
            "label": label,
            "label_source": "user_declared_malicious",
            "machine_group": name,
            "source_file": str(config),
            "source_format": "hive",
            **extract_from_hives(config),
        })

    if use_mendeley:
        for filename, expected_size, expected_sha, host in MENDELEY_FILES:
            path = reg_dir / filename
            if not path.exists():
                skipped.append({"host": host, "reason": f"{filename} missing"})
                continue
            size = path.stat().st_size
            if size != expected_size:
                skipped.append({"host": host, "reason": f"{filename} size {size} != {expected_size}"})
                continue
            digest = sha256(path)
            if digest != expected_sha:
                skipped.append({"host": host, "reason": f"{filename} sha256 mismatch"})
                continue
            features = extract_from_reg(path)
            verified.append({"host": host, "file": filename, "bytes": size, "sha256": digest})
            rows.append({
                "host": host,
                "label": 0,
                "label_source": "assumed_normal_unlabelled",
                "machine_group": host,
                "source_file": str(path),
                "source_format": "reg",
                **features,
            })

    if use_reghive and reghive_root is not None:
        with tempfile.TemporaryDirectory(prefix="reghive_") as tmp:
            tmp_root = Path(tmp)
            for host, zip_path in reghive_sources(reghive_root):
                try:
                    config = _extract_config_hives(zip_path, tmp_root / host)
                except Exception as exc:  # corrupt/partial archive
                    skipped.append({"host": host, "reason": f"zip error: {exc}"})
                    continue
                if not (config / "SOFTWARE").exists() and not (config / "SYSTEM").exists():
                    skipped.append({"host": host, "reason": "zip lacks SOFTWARE/SYSTEM"})
                    continue
                rows.append({
                    "host": host,
                    "label": 0,
                    "label_source": "vanilla_clean_install",
                    "machine_group": "reghive_vanilla",
                    "source_file": str(zip_path),
                    "source_format": "hive",
                    **extract_from_hives(config),
                })
    return rows, skipped, verified



def fit_model(X_train, y_train):
    params = dict(
        n_estimators=100,
        max_depth=1,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.8,
        min_child_weight=0.05,
        reg_lambda=1.0,
        random_state=42,
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
    )
    model = xgb.XGBClassifier(**params)
    model.fit(X_train, y_train)
    return model


def fit_predict(X_train, y_train, X_test):
    model = fit_model(X_train, y_train)
    return float(model.predict_proba(X_test)[0, 1])


def build_eval_rows(eval_root: Path):
    """Registry features for the held-out evaluation captures (never trained on)."""
    rows = []
    skipped = []
    for name in REGHIVE_EVAL_NAMES:
        config = eval_root / name / "KAPE_Out" / "C" / "Windows" / "System32" / "config"
        if not (config / "SOFTWARE").exists() and not (config / "SYSTEM").exists():
            skipped.append({"host": name, "reason": "no SOFTWARE/SYSTEM hives"})
            continue
        rows.append({
            "host": name,
            "label": REGHIVE_EVAL_LABELS[name],
            "label_source": "evaluation_capture",
            "machine_group": "MOMO_eval",
            "source_file": str(config),
            "source_format": "hive",
            **extract_from_hives(config),
        })
    return rows, skipped


def score_eval(df: pd.DataFrame, eval_df: pd.DataFrame):
    """Refit on all training rows, then score the untouched evaluation captures."""
    X = df[DATA_FEATURES].astype(float)
    y = df["label"].astype(int).to_numpy()
    model = fit_model(X, y)
    rows = []
    for _, row in eval_df.iterrows():
        p = float(model.predict_proba(row[DATA_FEATURES].astype(float).to_frame().T)[0, 1])
        rows.append({
            "host": row["host"],
            "label": int(row["label"]),
            "label_source": row["label_source"],
            "p": round(p, 4),
            "verdict": "malicious" if p >= 0.5 else "benign",
        })
    return {"rows": rows, "at_0_5": summarize(rows)}



def safe_auc(y, p):
    try:
        return round(float(roc_auc_score(y, p)), 4)
    except ValueError:
        return None


def safe_ap(y, p):
    try:
        return round(float(average_precision_score(y, p)), 4)
    except ValueError:
        return None


def summarize(records):
    tp = fp = tn = fn = 0
    for r in records:
        p = r.get("p")
        if p is None:
            continue
        pred = 1 if p >= 0.5 else 0
        if r["label"] == 1 and pred == 1:
            tp += 1
        elif r["label"] == 1 and pred == 0:
            fn += 1
        elif r["label"] == 0 and pred == 1:
            fp += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    return {
        "threshold": 0.5,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": round((tp + tn) / total, 4) if total else None,
    }


def run(df: pd.DataFrame):
    X = df[DATA_FEATURES].astype(float)
    y = df["label"].astype(int).to_numpy()

    # Leave-one-out (same as the deployed trainer) -- optimistic here because the
    # only malicious rows all come from one machine.
    loo = []
    for i in range(len(df)):
        train = [j for j in range(len(df)) if j != i]
        p = fit_predict(X.iloc[train], y[train], X.iloc[[i]])
        loo.append({"host": df.iloc[i]["host"], "label": int(y[i]),
                    "machine_group": df.iloc[i]["machine_group"], "p": round(p, 4)})

    # Leave-one-machine-out: the honest test. Holding out MOMO leaves no
    # malicious training rows, so the fold cannot measure malicious recall on an
    # unseen machine.
    groups = []
    for group in df["machine_group"].unique():
        test_idx = df.index[df["machine_group"] == group].tolist()
        train_idx = [i for i in range(len(df)) if i not in test_idx]
        train_labels = sorted(set(int(y[i]) for i in train_idx))
        fold = {
            "held_out_machine": group,
            "test_rows": len(test_idx),
            "test_labels": sorted(set(int(y[i]) for i in test_idx)),
            "train_labels": train_labels,
            "predictions": [],
        }
        if len(train_labels) < 2:
            fold["note"] = (
                "training side has only one class; probabilities are the base rate, "
                "so this fold cannot measure the missing class"
            )
            base = float(y[train_idx].mean()) if train_idx else None
            for i in test_idx:
                fold["predictions"].append({
                    "host": df.iloc[i]["host"], "label": int(y[i]),
                    "p": round(base, 4) if base is not None else None,
                })
        else:
            for i in test_idx:
                p = fit_predict(X.iloc[train_idx], y[train_idx], X.iloc[[i]])
                fold["predictions"].append({
                    "host": df.iloc[i]["host"], "label": int(y[i]), "p": round(p, 4),
                })
        groups.append(fold)
        fold["at_0_5"] = summarize(fold["predictions"])

    loo_p = [r["p"] for r in loo]
    return {
        "features": DATA_FEATURES,
        "rows": len(df),
        "label_counts": {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()},
        "machine_groups": {g: int((df["machine_group"] == g).sum()) for g in df["machine_group"].unique()},
        "label_sources": df["label_source"].value_counts().to_dict(),
        "leave_one_out": {
            "per_host": loo,
            "roc_auc": safe_auc(y, loo_p),
            "pr_auc": safe_ap(y, loo_p),
            "at_0_5": summarize(loo),
        },
        "leave_one_machine_out": groups,
        "confound": (
            "There are only two malicious machines: the MOMO captures (campaign "
            "labels) and LoneWolf (the same image already present in the deployed "
            "Host CSV as row 'I'). All other rows are benign machines. A high LOO "
            "score still reflects machine identity, not attack behaviour: holding "
            "out LoneWolf makes it score 0.0, and holding out MOMO makes every MOMO "
            "row score 0.0. Two malicious machines are not enough to learn a "
            "cross-machine registry signature, and TestBenign (same MOMO machine) "
            "still scores malicious."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Registry-first Host benign experiment.")
    parser.add_argument("--local-root", default=r"E:\AI-dataset\atomin red")
    parser.add_argument("--reg-dir", default=r"E:\AI-dataset\mendeley_registry")
    parser.add_argument("--reghive-root", default=r"E:\AI-dataset\reghive")
    parser.add_argument("--eval-root", default=r"E:\test_sampiles")
    parser.add_argument("--output-csv", default=str(PROJECT_ROOT / "backend" / "app" / "models" / "host_registry_training_data.csv"))
    parser.add_argument("--results", default=str(PROJECT_ROOT / "data" / "results" / "host_registry_experiment.json"))
    parser.add_argument("--no-mendeley", action="store_true", help="build/evaluate local captures only")
    parser.add_argument("--no-reghive", action="store_true", help="do not ingest VanillaWindowsRegistryHives")
    parser.add_argument("--no-eval", action="store_true", help="skip scoring the Test1-4/TestBenign captures")
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="reuse --output-csv and the previous JSON provenance instead of re-parsing hives/.reg files",
    )
    args = parser.parse_args()

    out_csv = Path(args.output_csv)
    out_json = Path(args.results)

    if args.skip_build:
        if not out_csv.exists():
            raise SystemExit(f"--skip-build needs an existing {out_csv}")
        df = pd.read_csv(out_csv)
        rows = df.to_dict(orient="records")
        skipped, verified = [], []
        if out_json.exists():
            previous = json.loads(out_json.read_text(encoding="utf-8"))
            skipped = previous.get("skipped_sources", [])
            verified = previous.get("verified_sources", [])
        print(f"Reusing {len(df)} rows from {out_csv}")
    else:
        rows, skipped, verified = build_rows(
            Path(args.local_root),
            Path(args.reg_dir),
            not args.no_mendeley,
            Path(args.reghive_root),
            not args.no_reghive,
        )
        if not rows:
            raise SystemExit("No rows built; refusing to write an empty experiment.")
        df = pd.DataFrame(rows)
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out_csv, index=False)
        print(f"Wrote {len(df)} rows to {out_csv}")
    print(df[["host", "label", "label_source", "machine_group", "reg_services", "reg_run_values", "reg_ifeo_subkeys"]].to_string(index=False))
    if skipped:
        print("Skipped:")
        for item in skipped:
            print(f"  {item['host']}: {item['reason']}")

    result = run(df)

    if not args.no_eval:
        eval_rows, eval_skipped = build_eval_rows(Path(args.eval_root))
        if eval_rows:
            eval_df = pd.DataFrame(eval_rows)
            result["evaluation_captures"] = score_eval(df, eval_df)
            result["evaluation_captures"]["note"] = (
                "Test1-4/TestBenign registry hives are scored only; they are never "
                "added to the training CSV. All captures are the same physical MOMO "
                "machine as the training captures, so this is not a cross-machine test."
            )
        result["evaluation_skipped"] = eval_skipped

    result["dataset"] = df.to_dict(orient="records")
    result["verified_sources"] = verified
    result["skipped_sources"] = skipped
    result["mendeley_label_note"] = (
        "The Mendeley ghkms3cgbg description says the snapshots came from PCs "
        "that were not in active use; it does not provide benign/malicious labels. "
        "Rows from it are label 0 by assumption (label_source="
        "assumed_normal_unlabelled), not ground truth. registry4.reg is a "
        "transformed/key-value version and is not counted as an independent host."
    )
    result["reghive_label_note"] = (
        "VanillaWindowsRegistryHives is a recursive KAPE registry dump of clean "
        "(vanilla) Windows installs. label=0 is intrinsic to the corpus "
        "(label_source=vanilla_clean_install). Only the latest snapshot per OS "
        "version is used, and all of them share one machine_group "
        "(reghive_vanilla), because the win11 archives are sequential snapshots "
        "of one or two VMs rather than independent machines."
    )
    result["csv"] = str(out_csv)
    out_json = Path(args.results)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nWrote {out_json}")
    print(f"LOO ROC AUC: {result['leave_one_out']['roc_auc']}  PR AUC: {result['leave_one_out']['pr_auc']}")
    print(f"LOO @0.5: {result['leave_one_out']['at_0_5']}")
    for fold in result["leave_one_machine_out"]:
        print(f"  leave out {fold['held_out_machine']}: train_labels={fold['train_labels']} "
              f"test_labels={fold['test_labels']} @0.5={fold['at_0_5']}")
    if "evaluation_captures" in result:
        print("Evaluation captures (never trained on):")
        for row in result["evaluation_captures"]["rows"]:
            print(f"  {row['host']}: label={row['label']} p={row['p']} verdict={row['verdict']}")


if __name__ == "__main__":
    main()
