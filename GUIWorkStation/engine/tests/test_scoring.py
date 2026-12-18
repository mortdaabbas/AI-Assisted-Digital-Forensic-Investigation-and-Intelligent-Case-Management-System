"""Test Bench scoring jobs: single capture, batch cases, batch datasets."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd
import xgboost as xgb

TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from support import (
    CMD_FEATURE_NAMES,
    MODEL_FEATURES,
    SIGNALS,
    CaptureEmitter,
    create_db,
    eventlog_payload,
    make_ctx,
    model_row,
    train_synthetic_model,
    write_csv,
)

from context import (
    EVENTLOG_DERIVED_SCHEMA,
    MEMORY_PARTIAL_FEATURES,
    JobError,
    finalize_memory_score,
    score_cmdline,
    score_eventlog_payload,
    score_memory_features,
)
from features import THRESHOLD_RECORD, derive_model_features, verdict_for
from scoring import run_test_batch, run_test_single, summarize_captures

MEMORY_COMMAND_PARTIAL = list(MEMORY_PARTIAL_FEATURES)
ENCODED_COMMAND = (
    "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="
)
BENIGN_COMMAND = "notepad.exe C:\\Windows\\System32\\drivers\\etc\\hosts"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def memory_features(injected: bool) -> dict[str, float]:
    values = {name: 4.0 for name in MEMORY_COMMAND_PARTIAL}
    values.update(
        {
            "pslist.nproc": 42.0,
            "pslist.nppid": 3.0,
            "pslist.avg_threads": 7.5,
            "pslist.avg_handlers": 120.0,
            "handles.nhandles": 5000.0,
            "handles.avg_handles_per_proc": 119.0,
            "malfind.ninjections": 2.0 if injected else 0.0,
            "malfind.commitCharge": 8192.0 if injected else 0.0,
            "malfind.protection": 1.0 if injected else 0.0,
            "malfind.uniqueInjections": 1.0 if injected else 0.0,
        }
    )
    return values


class SummaryTests(unittest.TestCase):
    def test_summarize_captures_confusion_and_unresolved(self):
        captures = [
            {"verdict": "MALICIOUS", "label": 1},
            {"verdict": "BENIGN", "label": 0},
            {"verdict": "MALICIOUS", "label": 0},
            {"verdict": "BENIGN", "label": 1},
            {"verdict": "SUSPICIOUS", "label": 0},
            {"verdict": "SUSPICIOUS", "label": None},
            {"verdict": None, "label": 1},
            {"verdict": "BENIGN", "label": 0},
        ]
        summary = summarize_captures(captures)
        self.assertEqual(summary["captures"], 8)
        self.assertEqual(summary["labelled"], 6)
        self.assertEqual(summary["correct"], 3)
        self.assertAlmostEqual(summary["accuracy"], 0.5)
        self.assertEqual(summary["confusion_matrix"], {"tn": 2, "fp": 1, "fn": 1, "tp": 1})
        self.assertEqual(summary["suspicious_unresolved"], 1)
        self.assertEqual(summary["verdict_counts"], {"MALICIOUS": 2, "SUSPICIOUS": 2, "BENIGN": 3})

    def test_summarize_empty(self):
        summary = summarize_captures([])
        self.assertEqual(summary["captures"], 0)
        self.assertEqual(summary["labelled"], 0)
        self.assertIsNone(summary["accuracy"])
        self.assertIsNone(summary["confusion_matrix"])


class ModelAndPayloadUnitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name).resolve()
        self.model_path = train_synthetic_model(
            self.workspace / "models" / "eventlog.json", MODEL_FEATURES
        )
        self.ctx = make_ctx(self.workspace)

    def test_score_eventlog_payload_structure_and_derived_counts(self):
        booster = xgb.XGBClassifier()
        booster.load_model(str(self.model_path))
        payload = eventlog_payload(
            total_events=300,
            signal_overrides={"injection": 2},
            baseline_signal_overrides={},
        )
        result = score_eventlog_payload(booster, list(MODEL_FEATURES), payload, "cap-1")
        self.assertIn(result["verdict"], ("MALICIOUS", "SUSPICIOUS", "BENIGN"))
        self.assertEqual(result["risk"], round(result["probability"] * 100.0, 2))
        expected_verdict = verdict_for(result["risk"])
        if expected_verdict == ("MALICIOUS", "CRITICAL") and not result["corroborated"]:
            expected_verdict = ("SUSPICIOUS", "HIGH")
        self.assertEqual((result["verdict"], result["threat_level"]), expected_verdict)
        self.assertEqual(result["reasons"]["thresholds"], THRESHOLD_RECORD)
        self.assertEqual(result["reasons"]["score_source"], "active_eventlog_model")
        self.assertEqual(result["evidence"]["feature_vector_mode"], "derived-from-counts")
        self.assertEqual(result["reasons"]["feature_source"], "derived-v2-counts")
        self.assertIsNotNone(result["evidence"]["derived_features"])
        self.assertTrue(result["corroborated"])
        self.assertIn("Sysmon injection events=2", result["corroboration_reasons"])
        self.assertEqual(result["warnings"], [])

    def test_score_eventlog_payload_stored_vector(self):
        booster = xgb.XGBClassifier()
        booster.load_model(str(self.model_path))
        payload = eventlog_payload(signal_overrides={"log_clear": 1}, baseline_signal_overrides={})
        payload["features"] = derive_model_features(payload)
        result = score_eventlog_payload(booster, list(MODEL_FEATURES), payload, "cap-direct")
        self.assertEqual(result["evidence"]["feature_vector_mode"], "stored-derived-vector")
        self.assertEqual(result["reasons"]["feature_source"], "stored-derived-vector")
        self.assertIsNone(result["evidence"]["derived_features"])
        self.assertEqual(result["warnings"], [])
        self.assertTrue(result["corroborated"])

    def test_incomplete_stored_vector_recomputes_with_warning(self):
        booster = xgb.XGBClassifier()
        booster.load_model(str(self.model_path))
        payload = eventlog_payload()
        vector = derive_model_features(payload)
        vector.pop("auth_share")
        payload["features"] = vector
        result = score_eventlog_payload(booster, list(MODEL_FEATURES), payload, "cap-partial-vector")
        self.assertEqual(result["evidence"]["feature_vector_mode"], "derived-from-counts")
        self.assertTrue(
            any("Stored model vector is missing required model features" in warning for warning in result["warnings"]),
            result["warnings"],
        )

    def test_sparse_eventlog_payload_reports_warnings(self):
        booster = xgb.XGBClassifier()
        booster.load_model(str(self.model_path))
        result = score_eventlog_payload(
            booster, list(MODEL_FEATURES), {"total_events": 5}, "sparse"
        )
        joined = " ".join(result["warnings"])
        self.assertIn("No event family counts", joined)
        self.assertIn("High-signal event counts are absent", joined)
        self.assertIn("window_minutes is missing", joined)

    def test_cmdline_scoring_thresholds(self):
        cmd_model_path = train_synthetic_model(
            self.workspace / "models" / "cmdline.json", CMD_FEATURE_NAMES
        )
        booster = xgb.XGBClassifier()
        booster.load_model(str(cmd_model_path))
        result = score_cmdline(booster, list(CMD_FEATURE_NAMES), ENCODED_COMMAND, "cmd-cap")
        self.assertIn(result["verdict"], ("MALICIOUS", "SUSPICIOUS", "BENIGN"))
        self.assertEqual(result["reasons"]["thresholds"], {"malicious": 80.0, "suspicious": 55.0})
        self.assertEqual(result["reasons"]["score_source"], "active_cmdline_model")
        self.assertEqual(result["evidence"]["command"], ENCODED_COMMAND)
        self.assertGreaterEqual(len(result["flags"]), 1)
        self.assertEqual(set(result["evidence"]["metrics"]), set(CMD_FEATURE_NAMES))
        self.assertEqual(result["policy_adjustment"], None)

    def test_memory_scoring_clamps_and_flags_injections(self):
        model_path = train_synthetic_model(
            self.workspace / "models" / "xgboost_memory_model.json",
            MEMORY_COMMAND_PARTIAL,
        )
        stats_path = model_path.parent / "memory_feature_stats.json"
        stats_path.write_text(
            json.dumps(
                {
                    "feature_names": MEMORY_COMMAND_PARTIAL,
                    "stats": {
                        "pslist.nproc": {"p01": 0.0, "median": 20.0, "p99": 10.0},
                        "malfind.ninjections": {"p01": 0.0, "median": 0.0, "p99": 5.0},
                    },
                }
            ),
            encoding="utf-8",
        )
        booster = xgb.XGBClassifier()
        booster.load_model(str(model_path))
        features = memory_features(injected=True)
        features["pslist.nproc"] = 999.0
        model = model_row(20, "memory", model_path)
        result = score_memory_features(
            self.ctx,
            model,
            booster,
            MEMORY_COMMAND_PARTIAL,
            model_path,
            features,
            "mem-cap",
        )
        self.assertEqual(result["evidence"]["clamped_features"], ["pslist.nproc"])
        self.assertEqual(result["evidence"]["model_features"]["pslist.nproc"], 10.0)
        self.assertEqual(result["evidence"]["stats_applied"], "memory_feature_stats.json")
        self.assertTrue(result["corroborated"])
        self.assertTrue(any("clamped" in warning for warning in result["warnings"]))
        labels = [flag["label"] for flag in result["flags"]]
        self.assertIn("feature clamping", labels)
        self.assertIn("malfind injected regions", labels)
        self.assertEqual(verdict_for(result["risk"]), (result["verdict"], result["threat_level"]))

    def test_memory_scoring_missing_feature_raises(self):
        model_path = train_synthetic_model(
            self.workspace / "models" / "memory_partial.json", MEMORY_COMMAND_PARTIAL
        )
        booster = xgb.XGBClassifier()
        booster.load_model(str(model_path))
        features = memory_features(injected=False)
        features.pop("pslist.nproc")
        with self.assertRaises(JobError) as context:
            score_memory_features(
                self.ctx,
                model_row(21, "memory", model_path),
                booster,
                MEMORY_COMMAND_PARTIAL,
                model_path,
                features,
                "missing",
            )
        self.assertIn("pslist.nproc", str(context.exception))

    def test_validation_warnings_are_honest(self):
        self.assertEqual(self.ctx.validation_warnings({"validation_status": "validated_oof"}), [])
        self.assertEqual(self.ctx.validation_warnings({"validation_status": "holdout_independent"}), [])
        unvalidated = self.ctx.validation_warnings(
            {"validation_status": "unvalidated", "validation_note": "No grouped split."}
        )
        self.assertEqual(len(unvalidated), 1)
        self.assertIn("not out-of-fold validated", unvalidated[0])
        self.assertIn("No grouped split.", unvalidated[0])
        failed = self.ctx.validation_warnings(
            {"validation_status": "failed_test", "validation_note": "ROC dropped."}, prefix="E: "
        )
        self.assertEqual(len(failed), 1)
        self.assertTrue(failed[0].startswith("E: "))
        self.assertIn("failed its held-out validation", failed[0])

    def test_missing_or_corrupt_model_raises_job_error(self):
        with self.assertRaises(JobError):
            self.ctx.load_model({"engine": "eventlog", "id": 1, "path": "does-not-exist.json"})
        corrupt = self.workspace / "models" / "corrupt.json"
        corrupt.write_text("not a model", encoding="utf-8")
        with self.assertRaises(JobError):
            self.ctx.load_model({"engine": "eventlog", "id": 2, "path": str(corrupt)})

    def test_finalize_memory_score_without_injections(self):
        features = memory_features(injected=False)
        result = finalize_memory_score(0.97, features, MEMORY_COMMAND_PARTIAL, features, [], None)
        self.assertEqual(result["verdict"], "MALICIOUS")
        self.assertEqual(result["threat_level"], "CRITICAL")
        self.assertFalse(result["corroborated"])
        self.assertEqual(result["flags"], [])

    def test_connection_is_query_only(self):
        db_path = create_db(self.workspace / "cases.db")
        ctx = make_ctx(self.workspace, db_path=db_path)
        connection = ctx.connect()
        try:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute(
                    "INSERT INTO cases(id, name) VALUES (1, 'blocked')"
                )
        finally:
            connection.close()

    def test_missing_db_raises_job_error(self):
        ctx = make_ctx(self.workspace, db_path=self.workspace / "missing.db")
        with self.assertRaises(JobError) as context:
            ctx.connect()
        self.assertIn("Workstation database not found", str(context.exception))


class ScoringJobFixture(unittest.TestCase):
    """Temp workspace with three active synthetic models and three cases."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workspace = Path(self._tmp.name).resolve() / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.db_path = self.workspace / "cases.db"
        models_dir = self.workspace / "models"

        self.eventlog_model = train_synthetic_model(
            models_dir / "eventlog_model.json", MODEL_FEATURES
        )
        self.memory_model = train_synthetic_model(
            models_dir / "memory_partial_model.json", MEMORY_COMMAND_PARTIAL
        )
        self.cmdline_model = train_synthetic_model(
            models_dir / "cmdline_model.json", CMD_FEATURE_NAMES
        )

        cases = [
            {"id": 1, "name": "MaliciousCapture", "label": 1, "source": "unit-test"},
            {"id": 2, "name": "BenignCapture", "label": 0, "source": "unit-test"},
            {"id": 3, "name": "NoFeatureCapture", "label": None, "source": "unit-test"},
        ]
        feature_rows = [
            {
                "id": 101,
                "case_id": 1,
                "engine": "eventlog",
                "schema_version": EVENTLOG_DERIVED_SCHEMA,
                "feature_status": "raw_counts",
                "payload_json": eventlog_payload(
                    total_events=300,
                    baseline_total_events=100,
                    signal_overrides={"injection": 2, "script_block": 2},
                    baseline_signal_overrides={},
                ),
            },
            {
                "id": 102,
                "case_id": 2,
                "engine": "eventlog",
                "schema_version": EVENTLOG_DERIVED_SCHEMA,
                "feature_status": "raw_counts",
                "payload_json": eventlog_payload(
                    total_events=100,
                    baseline_total_events=100,
                    signal_overrides={},
                    baseline_signal_overrides={},
                ),
            },
            {
                "id": 201,
                "case_id": 1,
                "engine": "memory",
                "payload_json": {"features": memory_features(injected=True)},
            },
            {
                "id": 202,
                "case_id": 2,
                "engine": "memory",
                "payload_json": {"features": memory_features(injected=False)},
            },
            {
                "id": 301,
                "case_id": 1,
                "engine": "cmdline",
                "payload_json": {"command": ENCODED_COMMAND},
            },
            {
                "id": 302,
                "case_id": 2,
                "engine": "cmdline",
                "payload_json": {"command": BENIGN_COMMAND},
            },
        ]
        models = [
            model_row(
                10,
                "eventlog",
                self.eventlog_model,
                version="eventlog-test-v2",
                validation_status="validated_oof",
                feature_schema_version=EVENTLOG_DERIVED_SCHEMA,
                metrics={"roc_auc": 0.9},
            ),
            model_row(
                20,
                "memory",
                self.memory_model,
                version="memory-test-partial",
                validation_status="unvalidated",
                validation_note="Synthetic model; not validated.",
            ),
            model_row(
                30,
                "cmdline",
                self.cmdline_model,
                version="cmdline-test-v1",
                validation_status="validated_oof",
            ),
        ]
        registry = [
            {"model_id": 10, "engine": "eventlog", "role": "default"},
            {"model_id": 20, "engine": "memory", "role": "default"},
            {"model_id": 30, "engine": "cmdline", "role": "default"},
        ]
        create_db(
            self.db_path,
            cases=cases,
            features=feature_rows,
            models=models,
            registry=registry,
        )

    def run_single(self, payload):
        emitter = CaptureEmitter("single-job")
        ctx = make_ctx(
            self.workspace,
            kind="test_single",
            payload=payload,
            db_path=self.db_path,
            emitter=emitter,
            job_id="single-job",
        )
        return run_test_single(ctx), emitter

    def run_batch(self, payload):
        emitter = CaptureEmitter("batch-job")
        ctx = make_ctx(
            self.workspace,
            kind="test_batch",
            payload=payload,
            db_path=self.db_path,
            emitter=emitter,
            job_id="batch-job",
        )
        return run_test_batch(ctx), emitter


class SingleCaptureTests(ScoringJobFixture):
    def test_eventlog_single(self):
        before = file_sha256(self.db_path)
        result, emitter = self.run_single({"engine": "eventlog", "case_id": 1})
        self.assertEqual(result["mode"], "single")
        self.assertEqual(result["engine"], "eventlog")
        self.assertEqual(result["model"]["id"], 10)
        self.assertEqual(result["thresholds"], THRESHOLD_RECORD)
        self.assertEqual(len(result["captures"]), 1)
        capture = result["captures"][0]
        self.assertEqual(capture["case_id"], 1)
        self.assertEqual(capture["capture"], "MaliciousCapture")
        self.assertEqual(capture["label"], 1)
        self.assertEqual(capture["engine"], "eventlog")
        self.assertIn(capture["verdict"], ("MALICIOUS", "SUSPICIOUS", "BENIGN"))
        self.assertTrue(capture["corroborated"])
        self.assertEqual(capture["evidence"]["signal_counts"]["injection"], 2.0)
        self.assertEqual(result["summary"]["captures"], 1)
        self.assertEqual(result["summary"]["labelled"], 1)
        self.assertEqual(result["warnings"], [])
        self.assertTrue(any(event["type"] == "phase" and event["phase"] == "complete" for event in emitter.events))
        self.assertEqual(file_sha256(self.db_path), before)

    def test_memory_single_unvalidated_warning(self):
        result, _ = self.run_single({"engine": "memory", "case_id": 1})
        self.assertEqual(result["engine"], "memory")
        self.assertEqual(result["model"]["id"], 20)
        self.assertEqual(result["thresholds"], THRESHOLD_RECORD)
        capture = result["captures"][0]
        self.assertEqual(capture["engine"], "memory")
        self.assertEqual(capture["model_feature_count"], 10)
        self.assertEqual(capture["evidence"]["malfind_injections"], 2.0)
        self.assertTrue(capture["corroborated"])
        self.assertEqual(len(result["warnings"]), 1)
        self.assertIn("not out-of-fold validated", result["warnings"][0])
        self.assertIn("Synthetic model; not validated.", result["warnings"][0])

    def test_cmdline_single(self):
        result, _ = self.run_single({"engine": "cmdline", "case_id": 1})
        self.assertEqual(result["engine"], "cmdline")
        self.assertEqual(result["thresholds"], {"malicious": 80.0, "suspicious": 55.0})
        capture = result["captures"][0]
        self.assertEqual(capture["engine"], "cmdline")
        self.assertEqual(capture["command"], ENCODED_COMMAND)
        self.assertGreaterEqual(len(capture["flags"]), 1)
        self.assertEqual(result["summary"]["labelled"], 1)

    def test_single_case_without_features_is_refused(self):
        for engine in ("eventlog", "memory", "cmdline"):
            with self.subTest(engine=engine):
                with self.assertRaises(JobError) as context:
                    self.run_single({"engine": engine, "case_id": 3})
                self.assertIn("no stored", str(context.exception).lower())

    def test_single_missing_case_and_bad_inputs(self):
        with self.assertRaises(JobError) as context:
            self.run_single({"engine": "eventlog", "case_id": 999})
        self.assertIn("not found", str(context.exception))
        with self.assertRaises(JobError):
            self.run_single({"engine": "eventlog", "case_id": "abc"})
        with self.assertRaises(JobError):
            self.run_single({"engine": "host", "case_id": 1})
        with self.assertRaises(JobError) as context:
            self.run_single({"engine": "eventlog"})
        self.assertIn("numeric case_id", str(context.exception))

    def test_missing_active_model_is_refused(self):
        empty_db = create_db(
            self.workspace / "empty.db",
            cases=[{"id": 1, "name": "Case", "label": 1}],
            features=[
                {
                    "case_id": 1,
                    "engine": "eventlog",
                    "schema_version": EVENTLOG_DERIVED_SCHEMA,
                    "payload_json": eventlog_payload(),
                }
            ],
        )
        emitter = CaptureEmitter("no-model")
        ctx = make_ctx(
            self.workspace,
            kind="test_single",
            payload={"engine": "eventlog", "case_id": 1},
            db_path=empty_db,
            emitter=emitter,
        )
        with self.assertRaises(JobError) as context:
            run_test_single(ctx)
        self.assertIn("No active Event Log model", str(context.exception))


class BatchCasesTests(ScoringJobFixture):
    def test_eventlog_batch_cases_with_missing_and_unscorable(self):
        result, emitter = self.run_batch(
            {"engine": "eventlog", "scope": "cases", "case_ids": [1, 2, 3, 999]}
        )
        self.assertEqual(result["mode"], "batch")
        self.assertEqual(result["scope"], "cases")
        self.assertEqual(result["requested_cases"], 4)
        self.assertEqual(len(result["captures"]), 4)
        by_case = {item.get("case_id"): item for item in result["captures"]}
        self.assertTrue(by_case[1]["corroborated"])
        self.assertIsNone(by_case[3]["verdict"])
        self.assertTrue(any("no Event Log feature payload" in warning for warning in by_case[3]["warnings"]))
        self.assertIsNone(by_case[999]["verdict"])
        self.assertTrue(any("not found" in warning for warning in by_case[999]["warnings"]))
        self.assertEqual(result["summary"]["captures"], 4)
        self.assertEqual(result["summary"]["labelled"], 2)
        self.assertEqual(result["models"][0]["id"], 10)
        self.assertEqual(result["model"]["id"], 10)
        self.assertTrue(any(event["type"] == "progress" for event in emitter.events))

    def test_memory_batch_cases(self):
        result, _ = self.run_batch({"engine": "memory", "scope": "cases", "case_ids": [1, 2]})
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual([item["engine"] for item in result["captures"]], ["memory", "memory"])
        self.assertEqual(result["models"][0]["id"], 20)
        self.assertTrue(any("not out-of-fold validated" in warning for warning in result["warnings"]))
        self.assertTrue(all(item["verdict"] for item in result["captures"]))

    def test_cmdline_batch_cases(self):
        result, _ = self.run_batch({"engine": "cmdline", "scope": "cases", "case_ids": [1, 2]})
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual(result["thresholds"], {"malicious": 80.0, "suspicious": 55.0})
        self.assertEqual(result["model"]["id"], 30)
        self.assertTrue(all(item.get("command") for item in result["captures"]))

    def test_batch_cases_validation(self):
        bad_payloads = [
            {"engine": "eventlog", "scope": "cases", "case_ids": []},
            {"engine": "eventlog", "scope": "cases", "case_ids": ["x"]},
            {"engine": "eventlog", "scope": "cases"},
            {"engine": "eventlog", "scope": "unknown", "case_ids": [1]},
            {"engine": "host", "scope": "cases", "case_ids": [1]},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(JobError):
                    self.run_batch(payload)


class BatchDatasetTests(ScoringJobFixture):
    def test_eventlog_dataset_derived_features(self):
        rows = []
        for index, label in enumerate((1, 0)):
            payload = eventlog_payload(
                total_events=260 if label else 80,
                baseline_total_events=100,
                signal_overrides={"injection": 2} if label else {},
                baseline_signal_overrides={},
            )
            derived = derive_model_features(payload)
            row = {name: derived[name] for name in MODEL_FEATURES}
            row.update({signal: payload["signals"][signal] for signal in SIGNALS})
            row.update(
                {
                    "label": label,
                    "capture": f"cap-{index}",
                    "source": "unit-test",
                    "window_minutes": 10.0,
                }
            )
            rows.append(row)
        dataset = write_csv(self.workspace / "eventlog_batch.csv", pd.DataFrame(rows))
        result, _ = self.run_batch(
            {
                "engine": "eventlog",
                "scope": "dataset",
                "dataset_path": str(dataset),
            }
        )
        self.assertEqual(result["mode"], "batch")
        self.assertEqual(result["dataset_rows"], 2)
        self.assertEqual(result["dataset_sha256"], file_sha256(dataset))
        self.assertEqual(result["dataset_path"], str(dataset))
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual([item["capture"] for item in result["captures"]], ["cap-0", "cap-1"])
        self.assertEqual([item["label"] for item in result["captures"]], [1, 0])
        self.assertEqual(result["summary"]["labelled"], 2)
        self.assertIn("eventlog", result["engine"])
        self.assertEqual(result["warnings"], [])

    def test_eventlog_dataset_raw_family_counts(self):
        rows = []
        for index, label in enumerate((1, 0)):
            payload = eventlog_payload(
                total_events=240 if label else 90,
                window_minutes=10,
                baseline_total_events=100,
                baseline_minutes=10,
                signal_overrides={"injection": 1} if label else {},
                baseline_signal_overrides={},
            )
            row = {
                "label": label,
                "capture": f"raw-{index}",
                "total_events": payload["total_events"],
                "window_minutes": payload["window_minutes"],
                "baseline_total_events": payload["baseline_total_events"],
                "baseline_minutes": payload["baseline_minutes"],
            }
            row.update(payload["family_totals"])
            row.update(payload["signals"])
            row.update({f"baseline_{k}": v for k, v in payload["baseline_family_totals"].items()})
            row.update({f"baseline_{k}": v for k, v in payload["baseline_signals"].items()})
            rows.append(row)
        dataset = write_csv(self.workspace / "eventlog_raw.csv", pd.DataFrame(rows))
        result, _ = self.run_batch(
            {"engine": "eventlog", "scope": "dataset", "dataset_path": str(dataset)}
        )
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual(result["captures"][0]["evidence"]["feature_vector_mode"], "derived-from-counts")
        self.assertTrue(result["captures"][0]["corroborated"])

    def test_memory_dataset_batch(self):
        rows = []
        for index, injected in enumerate((True, False)):
            row = {"case_id": f"case-{index}", "label": 1 if injected else 0}
            row.update(memory_features(injected=injected))
            rows.append(row)
        dataset = write_csv(self.workspace / "memory_batch.csv", pd.DataFrame(rows))
        result, _ = self.run_batch(
            {"engine": "memory", "scope": "dataset", "dataset_path": str(dataset)}
        )
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual([item["label"] for item in result["captures"]], [1, 0])
        self.assertEqual(result["model"]["id"], 20)
        self.assertTrue(
            any("No memory feature clamping statistics" in warning for warning in result["warnings"]),
            result["warnings"],
        )
        self.assertEqual(result["captures"][0]["capture"], "case-0")
        self.assertTrue(result["captures"][0]["corroborated"])
        self.assertFalse(result["captures"][1]["corroborated"])

    def test_cmdline_dataset_batch(self):
        dataset = write_csv(
            self.workspace / "cmdline_batch.csv",
            pd.DataFrame(
                [
                    {"command": ENCODED_COMMAND, "source": "unit", "label": 1},
                    {"command": BENIGN_COMMAND, "source": "unit", "label": 0},
                ]
            ),
        )
        result, _ = self.run_batch(
            {"engine": "cmdline", "scope": "dataset", "dataset_path": str(dataset)}
        )
        self.assertEqual(len(result["captures"]), 2)
        self.assertEqual(result["captures"][0]["command"], ENCODED_COMMAND)
        self.assertEqual(result["summary"]["labelled"], 2)
        self.assertEqual(result["model"]["id"], 30)

    def test_dataset_validation_errors(self):
        missing = self.workspace / "missing.csv"
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {"engine": "cmdline", "scope": "dataset", "dataset_path": str(missing)}
            )
        self.assertIn("not found", str(context.exception))

        with self.assertRaises(JobError) as context:
            self.run_batch({"engine": "cmdline", "scope": "dataset"})
        self.assertIn("requires a dataset_path", str(context.exception))

        empty_dataset = write_csv(
            self.workspace / "empty.csv", pd.DataFrame(columns=["command", "label"])
        )
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {"engine": "cmdline", "scope": "dataset", "dataset_path": str(empty_dataset)}
            )
        self.assertIn("no rows", str(context.exception).lower())

        bad_schema = write_csv(
            self.workspace / "bad_schema.csv",
            pd.DataFrame([{"label": 1, "capture": "x", "note": "missing features"}]),
        )
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {"engine": "eventlog", "scope": "dataset", "dataset_path": str(bad_schema)}
            )
        self.assertIn("schema validation failed", str(context.exception).lower())

        bad_numeric = write_csv(
            self.workspace / "bad_numeric.csv",
            pd.DataFrame(
                [
                    {
                        "label": 1,
                        **{
                            name: ("oops" if name == "auth_share" else 0.25)
                            for name in MODEL_FEATURES
                        },
                        **{signal: 0 for signal in SIGNALS},
                    }
                ]
            ),
        )
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {"engine": "eventlog", "scope": "dataset", "dataset_path": str(bad_numeric)}
            )
        self.assertIn("non-numeric", str(context.exception))

        cmd_missing_command = write_csv(
            self.workspace / "cmd_missing.csv",
            pd.DataFrame([{"source": "unit", "label": 1}]),
        )
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {
                    "engine": "cmdline",
                    "scope": "dataset",
                    "dataset_path": str(cmd_missing_command),
                }
            )
        self.assertIn("no 'command' column", str(context.exception))

        mem_bad = write_csv(
            self.workspace / "mem_bad.csv",
            pd.DataFrame([{"case_id": "c", "label": 1, "pslist.nproc": "bad"}]),
        )
        with self.assertRaises(JobError) as context:
            self.run_batch(
                {"engine": "memory", "scope": "dataset", "dataset_path": str(mem_bad)}
            )
        self.assertIn("schema validation failed", str(context.exception).lower())

    def test_dataset_scoring_does_not_modify_database(self):
        before = file_sha256(self.db_path)
        dataset = write_csv(
            self.workspace / "cmdline_batch_ro.csv",
            pd.DataFrame([{"command": BENIGN_COMMAND, "source": "unit", "label": 0}]),
        )
        result, _ = self.run_batch(
            {"engine": "cmdline", "scope": "dataset", "dataset_path": str(dataset)}
        )
        self.assertEqual(len(result["captures"]), 1)
        self.assertEqual(file_sha256(self.db_path), before)
        connection = sqlite3.connect(self.db_path)
        try:
            rows = connection.execute(
                "SELECT model_id, engine, role FROM model_registry ORDER BY model_id"
            ).fetchall()
        finally:
            connection.close()
        self.assertEqual(rows, [(10, "eventlog", "default"), (20, "memory", "default"), (30, "cmdline", "default")])


if __name__ == "__main__":
    unittest.main()
