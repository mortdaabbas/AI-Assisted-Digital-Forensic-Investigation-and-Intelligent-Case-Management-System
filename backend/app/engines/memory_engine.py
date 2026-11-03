"""Evidence-weighted memory analysis with schema validation."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import xgboost as xgb

from app.parsers.memory_parser import MemoryParser

# Verdict thresholds are shared with scripts/run_memory_pipeline.py so the two
# layers can never disagree about the same score.
ALERT_THRESHOLDS = ((80.0, "MALICIOUS", "CRITICAL"), (65.0, "SUSPICIOUS", "HIGH"),
                    (55.0, "SUSPICIOUS", "MEDIUM"))


def verdict_for(score: float) -> tuple[str, str]:
    for threshold, verdict, level in ALERT_THRESHOLDS:
        if score >= threshold:
            return verdict, level
    return "BENIGN", "LOW"


class MemoryAnomalyEngine:
    PROCESS_FEATURES = ["threads", "handles", "rwx_count", "malfind_count", "lineage_valid"]
    EXPECTED_PARENTS = {
        "smss.exe": {"system"}, "wininit.exe": {"smss.exe"},
        "services.exe": {"wininit.exe"}, "lsass.exe": {"wininit.exe"},
        "svchost.exe": {"services.exe"},
    }
    # Bytes that indicate the region is real code rather than a stale/unused allocation.
    SHELLCODE_PROLOGUES = (
        b"\x48\x8b", b"\x48\x83", b"\x4c\x8b", b"\xff\x25", b"\xff\xe0",
        b"\xe8", b"\x55\x8b\xec", b"\x31\xc0", b"\x6a\x00", b"\xfc",
    )

    def __init__(self, model_path: Path | None = None, stats_path: Path | None = None,
                 enable_isolation_forest: bool = True):
        models_dir = Path(__file__).resolve().parent.parent / "models"
        self.models: dict[str, dict[str, Any]] = {}
        if model_path:
            self.models["partial"] = self._load_model(model_path, stats_path)
        else:
            self.models["partial"] = self._load_model(
                models_dir / "xgboost_memory_model.json", models_dir / "memory_feature_stats.json"
            )
            full_model = models_dir / "xgboost_memory_full_model.json"
            if full_model.exists():
                self.models["full"] = self._load_model(
                    full_model, models_dir / "memory_feature_stats_full.json"
                )
        self.enable_if = enable_isolation_forest
        self.iso_forest: IsolationForest | None = None
        self._outlier_scores: dict[int, float] = {}
        self._template_pids: dict[str, set[int]] = {}
        # Populated by evaluate_dump(); consumed by the case report.
        self.dump_diagnostics: dict[str, Any] = {}

    @staticmethod
    def _load_model(model_path: Path, stats_path: Path | None) -> dict[str, Any]:
        if not model_path.exists():
            raise FileNotFoundError(f"Memory model not found: {model_path}")
        model = xgb.XGBClassifier()
        model.load_model(model_path)
        features = model.get_booster().feature_names or []
        stats: dict[str, dict[str, float]] = {}
        if stats_path and Path(stats_path).exists():
            payload = json.loads(Path(stats_path).read_text(encoding="utf-8"))
            stats = payload.get("stats", {})
            stats_features = payload.get("feature_names")
            if stats_features and list(stats_features) != list(features):
                raise ValueError(f"{stats_path} does not match the feature order of {model_path}")
        return {"model": model, "features": list(features), "stats": stats, "path": model_path.name}

    # ------------------------------------------------------------------ dump level
    def _select_schema(self, dump_features: pd.DataFrame) -> tuple[str, dict[str, Any]]:
        """Prefer the 49-feature model, fall back to the 10-feature one.

        The full schema is only usable when every feature it needs is present in the
        case; a missing plugin is not a zero, it is a reason to use the smaller model.
        """
        for name in ("full", "partial"):
            entry = self.models.get(name)
            if not entry:
                continue
            columns = entry["features"]
            if all(column in dump_features.columns for column in columns) and not (
                dump_features[columns].isna().any().any()
            ):
                return name, entry
        missing = [
            column for column in self.models["partial"]["features"]
            if column not in dump_features.columns
            or dump_features[column].isna().any()
        ]
        raise ValueError(f"No model can score this case; missing required evidence: {missing}")

    def evaluate_dump(self, dump_features: pd.DataFrame) -> float:
        """Score the whole dump, clamped to the training distribution.

        Values far outside the population range would otherwise be extrapolated into
        confident nonsense (a single case with 100x the handles of any training dump),
        so they are winsorised and reported instead of silently trusted.
        """
        schema, entry = self._select_schema(dump_features)
        required = entry["features"]
        row = dump_features[required].iloc[[0]].copy()
        clamped: list[str] = []
        outliers: list[str] = []
        for name in required:
            bounds = entry["stats"].get(name)
            if not bounds:
                continue
            low, high = float(bounds["p01"]), float(bounds["p99"])
            value = float(row[name].iloc[0])
            if value < low:
                row[name] = low
                clamped.append(name)
            elif value > high:
                row[name] = high
                clamped.append(name)
            if value < low or value > high:
                outliers.append(name)
        probability = float(entry["model"].predict_proba(row)[0][1])
        observed = int(dump_features.notna().sum(axis=1).iloc[0])
        total = len(MemoryParser.FULL_FEATURE_NAMES)
        self.dump_diagnostics = {
            "dump_probability": round(probability, 4),
            "model_used": f"{schema} ({len(required)} features, {entry['path']})",
            "feature_coverage": f"{observed}/{total}",
            "missing_features": [
                name for name in MemoryParser.FULL_FEATURE_NAMES
                if name not in dump_features.columns or pd.isna(dump_features[name].iloc[0])
            ],
            "clamped_features": clamped,
            "out_of_distribution_features": outliers,
            "in_distribution": not outliers,
        }
        return probability

    # ------------------------------------------------------------------ processes
    def index_malfind_templates(self, entries: list[dict[str, Any]]) -> None:
        """Fingerprint region bytes so duplicates across processes can be detected.

        The same 64-byte stub appearing in four unrelated processes is infrastructure
        (a shim, a hook engine, a JIT stub), not four independent injections.
        """
        index: dict[str, set[int]] = defaultdict(set)
        for entry in entries:
            raw = self.decode_region(entry)
            if raw:
                index[raw[:16].hex()].add(int(entry.get("PID", -1)))
        self._template_pids = dict(index)

    def fit_process_baseline(self, records: pd.DataFrame) -> None:
        self._outlier_scores = {}
        if not self.enable_if or len(records) < 12:
            return
        matrix = records.reindex(columns=self.PROCESS_FEATURES).apply(pd.to_numeric, errors="coerce")
        matrix = matrix.fillna(matrix.median()).fillna(0.0)
        self.iso_forest = IsolationForest(
            n_estimators=200, contamination="auto", random_state=42
        ).fit(matrix)
        raw = self.iso_forest.decision_function(matrix)
        # Map the relative decision margin into a bounded evidence contribution.
        scores = np.clip((-raw) / (np.max(np.abs(raw)) or 1.0), 0.0, 1.0)
        self._outlier_scores = dict(zip(records["pid"].astype(int), scores.astype(float)))

    def validate_process_lineage(self, proc_name: str, parent_name: str) -> dict[str, Any]:
        name, parent = proc_name.lower(), parent_name.lower()
        if name == "system":
            return {"is_lineage_compromised": False, "expected_parents": [], "parent_name": parent_name}
        expected = self.EXPECTED_PARENTS.get(name)
        if expected is not None and parent == "unknown":
            return {
                "is_lineage_compromised": False, "lineage_observed": False,
                "expected_parents": sorted(expected), "parent_name": parent_name,
            }
        compromised = expected is not None and parent not in expected
        return {
            "is_lineage_compromised": compromised,
            "lineage_observed": expected is not None,
            "expected_parents": sorted(expected) if expected else [],
            "parent_name": parent_name,
        }

    # ------------------------------------------------------------------ malfind
    @staticmethod
    def decode_region(entry: dict[str, Any]) -> bytes:
        """Decode the bytes Volatility printed for the region (never the prose)."""
        for key in ("Hexdump", "Disasm"):
            raw = str(entry.get(key) or "").strip().strip('"')
            if not raw:
                continue
            try:
                data = bytes(int(part, 16) for part in raw.split() if part)
            except ValueError:
                continue
            if data:
                return data
        return b""

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return float(-sum((n / total) * np.log2(n / total) for n in counts.values()))

    def score_region(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Score one malfind hit from what its bytes and protections actually show."""
        data = self.decode_region(entry)
        protection = str(entry.get("Protection", "")).upper()
        signature = data[:16].hex() if data else ""
        entropy = round(self._entropy(data), 2)
        detail = {
            "protection": protection or None,
            "executable": "EXECUTE" in protection,
            "rwx": "EXECUTE_READWRITE" in protection,
            "pe_header": data[:2] == b"MZ",
            "shellcode_prologue": bool(data) and any(p in data[:8] for p in self.SHELLCODE_PROLOGUES),
            "entropy": entropy if entropy else 0.0,
            "signature": signature,
            "shared_by_pids": sorted(self._template_pids.get(signature, set())) if signature else [],
        }
        if not detail["executable"]:
            detail["score"] = 0.0
            return detail
        # A zero-filled page is reserved-but-unused memory, not injected code.
        if data and entropy < 0.5:
            detail["score"] = 0.0
            return detail
        score = 0.45 if detail["rwx"] else 0.25
        score += 0.25 * detail["pe_header"]
        score += 0.20 * detail["shellcode_prologue"]
        score += 0.20 if entropy >= 6.0 else 0.0
        # Shared stub across three or more processes is infrastructure, not injection.
        if len({pid for pid in detail["shared_by_pids"] if pid >= 0}) >= 3:
            score *= 0.25
            detail["demoted_shared_template"] = True
        detail["score"] = round(min(0.90, score), 4)
        return detail

    def analyze_malfind(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        regions = [self.score_region(entry) for entry in entries]
        if not regions:
            return {
                "has_rwx_injection": False, "rwx_regions_count": 0,
                "executable_regions_count": 0, "shellcode_like_regions": 0,
                "artifact_score": 0.0, "sample_addresses": [], "regions": [],
            }
        best = max(regions, key=lambda item: item["score"])
        addresses = []
        for entry in entries:
            address = entry.get("Start VPN", entry.get("Start", entry.get("CommitCharge")))
            if address is not None and len(addresses) < 3:
                addresses.append(str(address))
        return {
            "has_rwx_injection": any(item["rwx"] for item in regions),
            "rwx_regions_count": int(sum(item["rwx"] for item in regions)),
            "executable_regions_count": int(sum(item["executable"] for item in regions)),
            "shellcode_like_regions": int(sum(
                bool(item["shellcode_prologue"] or item["pe_header"] or item["entropy"] >= 6.0)
                for item in regions
            )),
            "artifact_score": best["score"],
            "strongest_region": best,
            "sample_addresses": addresses,
            "regions": regions,
        }

    # ------------------------------------------------------------------ fusion
    @staticmethod
    def fuse_evidence(malfind: float, dump: float, outlier: float, lineage: bool) -> tuple[float, dict[str, float]]:
        """Bounded noisy-OR over independent evidence sources.

        Direct memory artifacts are the strongest signal; the dump-level model is a
        prior trained on another corpus, so it is discounted by a root; behavioural
        outliers and lineage cannot alert on their own (each is capped).
        """
        m = min(0.90, max(0.0, malfind))
        d = min(0.95, max(0.0, dump))
        o = min(0.75, max(0.0, outlier))
        survived = (1.0 - m) * ((1.0 - d) ** 0.5) * ((1.0 - o) ** 0.30)
        risk = 100.0 * (1.0 - survived) + (10.0 if lineage else 0.0)
        contributions = {
            "malfind": round(100.0 * m, 2),
            "dump_model": round(100.0 * (1.0 - (1.0 - d) ** 0.5), 2),
            "outlier": round(100.0 * (1.0 - (1.0 - o) ** 0.30), 2),
            "lineage": 10.0 if lineage else 0.0,
        }
        return min(100.0, risk), contributions

    def correlate_process(
        self, record: dict[str, Any], dump_probability: float, malfind_entries: list[dict[str, Any]]
    ) -> dict[str, Any]:
        lineage = self.validate_process_lineage(record["process_name"], record["parent_name"])
        memory = self.analyze_malfind(malfind_entries)
        outlier = self._outlier_scores.get(int(record["pid"]), 0.0)
        risk, contributions = self.fuse_evidence(
            memory["artifact_score"], dump_probability, outlier, lineage["is_lineage_compromised"]
        )
        verdict, level = verdict_for(risk)
        return {
            "pid": int(record["pid"]), "process_name": record["process_name"],
            "ppid": int(record["ppid"]), "verdict": verdict, "threat_level": level,
            "risk_score": round(risk, 2), "xgb_confidence": round(dump_probability * 100, 2),
            "isolation_outlier_score": round(outlier * 100, 2),
            "lineage_analysis": lineage, "rwx_injection": memory,
            "evidence_contributions": contributions,
        }
