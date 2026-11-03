"""Evidence-weighted Host & Web analysis with schema validation.

Mirrors the memory engine design:
- Case-level XGBoost supervised classifier (benign vs malicious/suspicious).
- Optional Isolation Forest per-entity outlier scoring.
- Explicit rule/evidence scoring (timestomping, ADS executable, USB execution,
  LOLBin, executable download, temp-folder execution).
- Bounded noisy-OR fusion clamped to 0-100, then verdict_for() thresholds.
- Winsorization to p01/p99 from host_web_feature_stats.json.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import xgboost as xgb

from app.engines.memory_engine import verdict_for  # shared 80/65/55 thresholds

ALERT_THRESHOLDS = ((80.0, "MALICIOUS", "CRITICAL"), (65.0, "SUSPICIOUS", "HIGH"),
                    (55.0, "SUSPICIOUS", "MEDIUM"))


class HostWebAnomalyEngine:
    def __init__(self, model_path: Path | None = None, stats_path: Path | None = None,
                 enable_isolation_forest: bool = True):
        models_dir = Path(__file__).resolve().parent.parent / "models"
        self.models: dict[str, dict[str, Any]] = {}
        if model_path:
            self.models["partial"] = self._load_model(model_path, stats_path)
        else:
            self.models["partial"] = self._load_model(
                models_dir / "xgboost_host_web_model.json",
                models_dir / "host_web_feature_stats.json",
            )
            full_model = models_dir / "xgboost_host_web_full_model.json"
            if full_model.exists():
                self.models["full"] = self._load_model(
                    full_model,
                    models_dir / "host_web_feature_stats_full.json",
                )
        self.enable_if = enable_isolation_forest
        self.iso_forest: IsolationForest | None = None
        self._outlier_scores: dict[int, float] = {}
        # Populated by evaluate_case(); consumed by the case report.
        self.case_diagnostics: dict[str, Any] = {}

    @staticmethod
    def _load_model(model_path: Path, stats_path: Path | None) -> dict[str, Any]:
        if not model_path.exists():
            raise FileNotFoundError(f"Host & Web model not found: {model_path}")
        model = xgb.XGBClassifier()
        model.load_model(model_path)
        features = model.get_booster().feature_names or []
        stats: dict[str, dict[str, float]] = {}
        if stats_path and Path(stats_path).exists():
            payload = json.loads(Path(stats_path).read_text(encoding="utf-8"))
            stats = payload.get("stats", {})
            stats_features = payload.get("feature_names")
            if stats_features and list(stats_features) != list(features):
                raise ValueError(
                    f"{stats_path} does not match feature order of {model_path}"
                )
        return {"model": model, "features": list(features), "stats": stats,
                "path": model_path.name}

    # ------------------------------------------------------------------ case level
    def _select_schema(self, case_features: pd.DataFrame) -> tuple[str, dict[str, Any]]:
        """Prefer full schema, fall back to partial if features are missing."""
        for name in ("full", "partial"):
            entry = self.models.get(name)
            if not entry:
                continue
            columns = entry["features"]
            if all(column in case_features.columns for column in columns) and not (
                case_features[columns].isna().any().any()
            ):
                return name, entry
        missing = [
            column for column in self.models["partial"]["features"]
            if column not in case_features.columns
            or case_features[column].isna().any()
        ]
        raise ValueError(
            f"No model can score this case; missing required evidence: {missing}"
        )

    def evaluate_case(self, case_features: pd.DataFrame) -> float:
        """Score the whole case, clamped to training distribution."""
        schema, entry = self._select_schema(case_features)
        required = entry["features"]
        row = case_features[required].iloc[[0]].copy()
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
        observed = int(case_features.notna().sum(axis=1).iloc[0])
        total = len(required)
        self.case_diagnostics = {
            "case_probability": round(probability, 4),
            "model_used": f"{schema} ({len(required)} features, {entry['path']})",
            "feature_coverage": f"{observed}/{total}",
            "missing_features": [
                name for name in required
                if name not in case_features.columns or pd.isna(case_features[name].iloc[0])
            ],
            "clamped_features": clamped,
            "out_of_distribution_features": outliers,
            "in_distribution": not outliers,
        }
        return probability

    # ------------------------------------------------------------------ rules / evidence
    def score_execution_rules(self, features: dict[str, Any]) -> tuple[float, list[str]]:
        """Rule-based evidence for the execution family.

        Returns (score 0-1, list of reason strings).
        """
        score = 0.0
        reasons: list[str] = []

        if features.get("exec.lolbin_executions", 0) > 0:
            score += 0.30
            reasons.append("LOLBin execution detected (rundll32/regsvr32/mshta/certutil)")
        if features.get("exec.suspicious_exec_paths", 0) > 0:
            score += 0.25
            reasons.append("Execution from %TEMP%/Downloads/AppData (user-writable dir)")
        if features.get("exec.unsigned_binaries", 0) > 0:
            score += 0.20
            reasons.append("Unsigned binary executed")
        if features.get("exec.userassist_suspicious", 0) > 0:
            score += 0.15
            reasons.append("Suspicious UserAssist GUI application launches")
        if features.get("exec.prefetch_unique_binaries", 0) > 50:
            score += 0.10
            reasons.append("Unusually high unique binary execution count")

        return min(0.90, score), reasons

    def score_filesystem_rules(self, features: dict[str, Any]) -> tuple[float, list[str]]:
        """Rule-based evidence for filesystem family."""
        score = 0.0
        reasons: list[str] = []

        if features.get("fs.timestomp_suspected", 0) > 0:
            score += 0.35
            reasons.append("Timestomping suspected ($SI vs $FN mismatch)")
        if features.get("fs.ads_executable", 0) > 0:
            score += 0.30
            reasons.append("Executable content in alternate data stream")
        if features.get("fs.entropy_outliers", 0) > 0:
            score += 0.20
            reasons.append("High-entropy file (possible packed/encrypted payload)")
        if features.get("fs.deleted_files", 0) > 100:
            score += 0.15
            reasons.append("Large volume of deleted files")

        return min(0.90, score), reasons

    def score_browser_rules(self, features: dict[str, Any]) -> tuple[float, list[str]]:
        """Rule-based evidence for browser family."""
        score = 0.0
        reasons: list[str] = []

        if features.get("web.downloads_executables", 0) > 0:
            score += 0.35
            reasons.append("Executable downloaded via browser")
        if features.get("web.suspicious_domains", 0) > 0:
            score += 0.30
            reasons.append("Connection to known-suspicious domain")
        if features.get("web.typosquat_domains", 0) > 0:
            score += 0.25
            reasons.append("Typosquat / lookalike domain visited")
        if features.get("web.file_scheme_visits", 0) > 10:
            score += 0.10
            reasons.append("Unusual file:// scheme visits")
        if features.get("web.night_activity_ratio", 0.0) > 0.7:
            score += 0.10
            reasons.append("Predominantly off-hours browser activity")

        return min(0.90, score), reasons

    # ------------------------------------------------------------------ isolation forest
    def fit_entity_baseline(self, records: pd.DataFrame) -> None:
        """Fit Isolation Forest on per-entity records (files, URLs, shortcuts)."""
        self._outlier_scores = {}
        if not self.enable_if or len(records) < 12:
            return
        numeric = records.select_dtypes(include=[np.number]).fillna(0)
        if numeric.empty:
            return
        self.iso_forest = IsolationForest(
            n_estimators=200, contamination="auto", random_state=42
        ).fit(numeric)
        raw = self.iso_forest.decision_function(numeric)
        scores = np.clip((-raw) / (np.max(np.abs(raw)) or 1.0), 0.0, 1.0)
        self._outlier_scores = dict(zip(range(len(records)), scores.astype(float)))

    # ------------------------------------------------------------------ fusion
    @staticmethod
    def fuse_evidence(xgb_prob: float, execution_rules: float,
                      filesystem_rules: float, browser_rules: float,
                      outlier: float) -> tuple[float, dict[str, float]]:
        """Bounded noisy-OR over independent evidence sources."""
        m = min(0.90, max(0.0, xgb_prob))
        e = min(0.90, max(0.0, execution_rules))
        f = min(0.90, max(0.0, filesystem_rules))
        b = min(0.90, max(0.0, browser_rules))
        o = min(0.75, max(0.0, outlier))

        survived = (1.0 - m) * (1.0 - e) * (1.0 - f) * (1.0 - b) * ((1.0 - o) ** 0.30)
        risk = 100.0 * (1.0 - survived)
        contributions = {
            "xgb_model": round(100.0 * m, 2),
            "execution_rules": round(100.0 * e, 2),
            "filesystem_rules": round(100.0 * f, 2),
            "browser_rules": round(100.0 * b, 2),
            "outlier": round(100.0 * (1.0 - (1.0 - o) ** 0.30), 2),
        }
        return min(100.0, risk), contributions

    def correlate_case(
        self, case_features: pd.DataFrame, entity_records: pd.DataFrame | None = None
    ) -> dict[str, Any]:
        """Full case correlation: XGBoost + rules + outlier -> verdict."""
        xgb_prob = self.evaluate_case(case_features)
        diagnostics = self.case_diagnostics

        # Flatten first row to dict for rule scoring
        feature_row = case_features.iloc[0].to_dict()

        exec_score, exec_reasons = self.score_execution_rules(feature_row)
        fs_score, fs_reasons = self.score_filesystem_rules(feature_row)
        br_score, br_reasons = self.score_browser_rules(feature_row)

        outlier = 0.0
        if entity_records is not None and self.enable_if:
            self.fit_entity_baseline(entity_records)
            if self._outlier_scores:
                outlier = float(np.mean(list(self._outlier_scores.values())))

        risk, contributions = self.fuse_evidence(
            xgb_prob, exec_score, fs_score, br_score, outlier
        )
        verdict, level = verdict_for(risk)

        all_reasons = exec_reasons + fs_reasons + br_reasons

        return {
            "verdict": verdict,
            "threat_level": level,
            "risk_score": round(risk, 2),
            "xgb_probability": round(xgb_prob * 100, 2),
            "isolation_outlier_score": round(outlier * 100, 2),
            "evidence_contributions": contributions,
            "rule_reasons": all_reasons,
            "diagnostics": diagnostics,
        }
