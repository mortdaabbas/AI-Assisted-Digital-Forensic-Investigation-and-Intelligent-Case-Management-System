"""Candidate-only training jobs: schema validation, grouped OOF, manifests."""
from __future__ import annotations

import gzip
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from support import (
    CMD_FEATURE_NAMES,
    FAMILIES,
    MODEL_FEATURES,
    SIGNALS,
    CaptureEmitter,
    cmdline_training_frame,
    create_db,
    eventlog_payload,
    eventlog_training_frame,
    make_ctx,
    memory_training_frame,
    write_csv,
)

from context import (
    EVENTLOG_DERIVED_SCHEMA,
    MEMORY_FULL_FEATURES,
    MEMORY_FULL_SCHEMA,
    MEMORY_PARTIAL_FEATURES,
    MEMORY_PARTIAL_SCHEMA,
    JobError,
    sha256_file,
)
from features import derive_model_features
from train import (
    _build_folds,
    _class_balance_warning,
    _find_column,
    _merge_params,
    _oof_metrics,
    run_train,
)

FAST_PARAMS = {"n_estimators": 10, "max_depth": 2, "learning_rate": 0.3, "seed": 7}
CANDIDATE_ID_PATTERN = re.compile(r"^cand-(eventlog|memory|cmdline)-\d{8}T\d{6}Z-[0-9a-f]{8}$")


def derived_eventlog_frame(*, groups: int = 6, per_group: int = 4) -> pd.DataFrame:
    rows: list[dict[str, object]] = []
    for group_index in range(groups):
        for row_index in range(per_group):
            label = row_index % 2
            payload = eventlog_payload(
                total_events=220 if label else 80,
                baseline_total_events=100,
                signal_overrides=(
                    {"injection": 2, "log_clear": 1} if label else {"process_access": 1}
                ),
                baseline_signal_overrides={},
            )
            derived = derive_model_features(payload)
            row: dict[str, object] = {
                **{name: float(derived[name]) for name in MODEL_FEATURES},
                "label": label,
                "case_id": f"host-{group_index}",
            }
            rows.append(row)
    return pd.DataFrame(rows)


def raw_family_frame(
    labels: list[int], group_values: list[str], *, include_signals: bool = False
) -> pd.DataFrame:
    rows: list[dict[str, object]] = []
    for index, (label, group) in enumerate(zip(labels, group_values)):
        row: dict[str, object] = {
            "label": label,
            "case_id": group,
            "total_events": 100 + 10 * label + index,
            "window_minutes": 10,
            "baseline_total_events": 100,
            "baseline_minutes": 10,
        }
        for family_index, family in enumerate(FAMILIES):
            row[family] = 5 + family_index + (10 if label else 0)
        if include_signals:
            for signal in SIGNALS:
                row[signal] = 0
                row[f"baseline_{signal}"] = 0
            row["injection"] = 2 if label else 0
            row["log_clear"] = 1 if label else 0
            row["baseline_injection"] = 0
        for family in FAMILIES:
            row[f"baseline_{family}"] = 5 + (3 if label else 0)
        rows.append(row)
    return pd.DataFrame(rows)


class TrainFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # Normalize short 8.3 Windows temp paths (e.g. RUNNER~1) to match
        # the resolved paths returned by JobContext.
        self.root = Path(self._tmp.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)

    def run_training(self, engine: str, dataset_path: Path | str, **kwargs):
        payload = {"engine": engine, "dataset_path": str(dataset_path), "params": FAST_PARAMS}
        payload.update(kwargs.pop("payload_overrides", {}))
        emitter = kwargs.pop("emitter", None) or CaptureEmitter("train-job")
        ctx = make_ctx(
            self.workspace,
            kind="train",
            payload=payload,
            emitter=emitter,
            job_id=kwargs.pop("job_id", "train-job"),
            extra=kwargs.pop("extra", None),
        )
        if kwargs:
            raise TypeError(f"Unexpected arguments: {sorted(kwargs)}")
        result = run_train(ctx)
        return result, emitter, ctx


class CandidateOutputTests(TrainFixture):
    def test_cmdline_candidate_folder_manifest_and_model_reload(self):
        dataset = write_csv(
            self.workspace / "datasets" / "cmdline_train.csv", cmdline_training_frame()
        )
        emitter = CaptureEmitter("cmd-train-job")
        ctx = make_ctx(
            self.workspace,
            kind="train",
            payload={
                "engine": "cmdline",
                "dataset_path": "datasets/cmdline_train.csv",
                "params": FAST_PARAMS,
            },
            emitter=emitter,
            job_id="cmd-train-job",
            extra={"code_commit": "abc1234deadbeef"},
        )
        result = run_train(ctx)

        self.assertTrue(result["candidate_only"])
        self.assertEqual(result["engine"], "cmdline")
        self.assertRegex(result["candidate_id"], CANDIDATE_ID_PATTERN)
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertEqual(result["feature_schema"], "cmdline-behaviour-v1")
        self.assertEqual(result["rows"], 24)
        self.assertEqual(result["label_counts"], {"0": 12, "1": 12})
        self.assertEqual(result["dataset_path"], str(dataset.resolve()))
        self.assertEqual(result["dataset_sha256"], sha256_file(dataset))
        self.assertEqual(result["manifest"]["dataset"]["sha256"], sha256_file(dataset))
        self.assertTrue(result["name"].startswith("cmdline-candidate-"))

        candidate_dir = (self.workspace / "candidates" / result["candidate_id"]).resolve()
        model_path = candidate_dir / "xgboost_cmdline_candidate.json"
        manifest_path = candidate_dir / "manifest.json"
        self.assertEqual(Path(result["model_path"]), model_path)
        self.assertEqual(Path(result["manifest_path"]), manifest_path)
        self.assertTrue(model_path.is_file())
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(
            [path.name for path in (self.workspace / "candidates").iterdir()],
            [result["candidate_id"]],
        )

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["engine"], "cmdline")
        self.assertEqual(manifest["provenance_source"], "training_studio")
        self.assertEqual(manifest["code_commit"], "abc1234deadbeef")
        self.assertEqual(manifest["model"]["path"], str(model_path))
        self.assertEqual(manifest["model"]["sha256"], sha256_file(model_path))
        self.assertEqual(manifest["model"]["sha256"], result["manifest"]["model"]["sha256"])
        self.assertEqual(manifest["dataset"]["name"], "cmdline_train.csv")
        self.assertEqual(manifest["dataset"]["rows"], 24)
        self.assertEqual(manifest["dataset"]["label_counts"], {"0": 12, "1": 12})
        self.assertEqual(manifest["features"]["schema_version"], "cmdline-behaviour-v1")
        self.assertEqual(manifest["features"]["names"], list(CMD_FEATURE_NAMES))
        self.assertEqual(manifest["features"]["mode"], "cmdline-behaviour")
        self.assertEqual(manifest["seed"], 7)
        self.assertEqual(manifest["params"]["random_state"], 7)
        self.assertEqual(manifest["params"]["n_estimators"], 10)
        self.assertEqual(manifest["params"]["max_depth"], 2)
        self.assertEqual(manifest["params"]["learning_rate"], 0.3)
        self.assertEqual(manifest, result["manifest"])
        self.assertIn("Thresholds stay at 80 MALICIOUS / 65-55 SUSPICIOUS", manifest["notes"])
        self.assertTrue(
            any("never modifies or promotes an active model" in text for text in manifest["warnings"])
        )

        split = result["split"]
        self.assertTrue(split["case_aware"])
        self.assertIn(split["strategy"], ("stratified_group_kfold", "group_kfold"))
        self.assertGreaterEqual(split["folds"], 2)
        self.assertEqual(split["fit_scope"], "all_rows_refit")
        self.assertEqual(split["group_column"], "source")
        self.assertEqual(split["groups"], 6)
        self.assertIn("Folds are grouped", split["notes"])
        self.assertEqual(manifest["split"], split)

        metrics = result["metrics"]
        self.assertIsNotNone(metrics)
        for key in (
            "test_rows",
            "accuracy",
            "macro_f1",
            "weighted_f1",
            "precision_malicious",
            "recall_malicious",
            "f1_malicious",
            "precision_benign",
            "recall_benign",
            "f1_benign",
            "confusion_matrix",
            "roc_auc",
            "pr_auc",
        ):
            self.assertIn(key, metrics)
        self.assertEqual(metrics["test_rows"], 24)
        matrix = metrics["confusion_matrix"]
        self.assertEqual(sum(matrix.values()), 24)
        self.assertEqual(set(matrix), {"tn", "fp", "fn", "tp"})
        self.assertIsInstance(metrics["roc_auc"], float)
        self.assertGreaterEqual(metrics["accuracy"], 0.0)
        self.assertLessEqual(metrics["accuracy"], 1.0)

        # Reload the candidate and score a row with its own feature names.
        booster = xgb.XGBClassifier()
        booster.load_model(str(model_path))
        self.assertEqual(list(booster.get_booster().feature_names), list(CMD_FEATURE_NAMES))
        frame = pd.DataFrame(
            [[0.0] * len(CMD_FEATURE_NAMES)], columns=list(CMD_FEATURE_NAMES), dtype=float
        )
        probabilities = booster.predict_proba(frame)
        self.assertEqual(probabilities.shape, (1, 2))
        self.assertAlmostEqual(float(probabilities[0].sum()), 1.0, places=5)

        phases = [event["phase"] for event in emitter.of_type("phase")]
        self.assertEqual(
            phases, ["validate", "hash", "load", "validate", "validate_split", "fit", "write", "complete"]
        )
        self.assertTrue(all(event["job_id"] == "cmd-train-job" for event in emitter.events))
        self.assertTrue(any(event["type"] == "progress" for event in emitter.events))
        self.assertTrue(
            any(
                event["type"] == "log" and "Active model registry was not modified" in event["message"]
                for event in emitter.events
            )
        )
        self.assertTrue(
            any(
                event["type"] == "log" and "Candidate written" in event["message"]
                for event in emitter.events
            )
        )

    def test_training_never_touches_database_or_active_models(self):
        db_path = create_db(
            self.workspace / "workstation.db",
            cases=[{"id": 1, "name": "Existing", "label": 1}],
            models=[
                {
                    "id": 1,
                    "engine": "eventlog",
                    "version": "active-v1",
                    "path": "models/active.json",
                    "validation_status": "validated_oof",
                }
            ],
            registry=[{"model_id": 1, "engine": "eventlog", "role": "default"}],
        )
        models_dir = self.workspace / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        active_file = models_dir / "active.json"
        active_file.write_text('{"active": true}', encoding="utf-8")
        db_before = sha256_file(db_path)
        active_before = sha256_file(active_file)

        dataset = write_csv(self.workspace / "cmdline.csv", cmdline_training_frame())
        ctx = make_ctx(
            self.workspace,
            kind="train",
            payload={"engine": "cmdline", "dataset_path": str(dataset), "params": FAST_PARAMS},
            db_path=db_path,
        )
        result = run_train(ctx)
        self.assertTrue(result["candidate_only"])
        self.assertEqual(sha256_file(db_path), db_before)
        self.assertEqual(sha256_file(active_file), active_before)
        self.assertFalse((models_dir / "xgboost_cmdline_candidate.json").exists())


class EventlogTrainingTests(TrainFixture):
    def test_derived_v2_dataset_grouped_validation(self):
        dataset = write_csv(self.workspace / "eventlog_derived.csv", derived_eventlog_frame())
        result, emitter, _ctx = self.run_training("eventlog", dataset)
        self.assertEqual(result["feature_schema"], EVENTLOG_DERIVED_SCHEMA)
        self.assertEqual(result["manifest"]["features"]["names"], list(MODEL_FEATURES))
        self.assertEqual(result["manifest"]["features"]["mode"], "derived-v2")
        self.assertEqual(result["rows"], 24)
        self.assertEqual(result["label_counts"], {"0": 12, "1": 12})
        self.assertEqual(result["validation_status"], "validated_oof")
        split = result["split"]
        self.assertTrue(split["case_aware"])
        self.assertIn(split["strategy"], ("stratified_group_kfold", "group_kfold"))
        self.assertEqual(split["group_column"], "case_id")
        self.assertEqual(split["groups"], 6)
        self.assertGreaterEqual(split["folds"], 2)
        self.assertEqual(split["fit_scope"], "all_rows_refit")
        self.assertIsNotNone(result["metrics"])
        self.assertEqual(result["metrics"]["test_rows"], 24)
        joined = " ".join(result["warnings"])
        self.assertNotIn("Class imbalance", joined)
        self.assertNotIn("No group column found", joined)
        self.assertNotIn("Only 6 group(s)", joined)
        self.assertTrue(any("no independent machine/campaign holdout" in text for text in result["warnings"]))
        booster = xgb.XGBClassifier()
        booster.load_model(result["model_path"])
        self.assertEqual(list(booster.get_booster().feature_names), list(MODEL_FEATURES))
        self.assertIn("eventlog", result["candidate_id"])

    def test_raw_family_counts_dataset_is_derived(self):
        frame = eventlog_training_frame()
        self.assertFalse(all(name in frame.columns for name in MODEL_FEATURES))
        self.assertTrue(all(family in frame.columns for family in FAMILIES))
        dataset = write_csv(self.workspace / "eventlog_raw.csv", frame)
        result, _emitter, _ctx = self.run_training("eventlog", dataset)
        self.assertEqual(result["feature_schema"], EVENTLOG_DERIVED_SCHEMA)
        self.assertEqual(result["manifest"]["features"]["names"], list(MODEL_FEATURES))
        self.assertEqual(result["manifest"]["features"]["mode"], "derived-v2")
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertEqual(result["split"]["group_column"], "case_id")
        self.assertEqual(result["split"]["groups"], 6)
        joined = " ".join(result["warnings"])
        self.assertNotIn("No high-signal event columns", joined)
        self.assertNotIn("window_minutes column is absent", joined)
        self.assertNotIn("Baseline total events", joined)
        booster = xgb.XGBClassifier()
        booster.load_model(result["model_path"])
        self.assertEqual(list(booster.get_booster().feature_names), list(MODEL_FEATURES))

    def test_raw_family_counts_without_signals_or_window_warns(self):
        frame = raw_family_frame([0, 1, 0, 1, 0, 1], [f"host-{i // 2}" for i in range(6)])
        frame = frame.drop(columns=["window_minutes"])
        self.assertFalse(all(signal in frame.columns for signal in SIGNALS))
        dataset = write_csv(self.workspace / "eventlog_raw_min.csv", frame)
        result, emitter, _ctx = self.run_training("eventlog", dataset)
        joined = " ".join(result["warnings"])
        self.assertIn("No high-signal event columns", joined)
        self.assertIn("window_minutes column is absent", joined)
        self.assertEqual(result["feature_schema"], EVENTLOG_DERIVED_SCHEMA)
        self.assertEqual(result["split"]["strategy"], "stratified_group_kfold")
        self.assertEqual(result["validation_status"], "validated_oof")
        warnings_logged = [
            event["message"]
            for event in emitter.of_type("log")
            if event.get("level") == "warn"
        ]
        self.assertTrue(any("No high-signal event columns" in message for message in warnings_logged))

    def test_single_group_column_disables_grouped_validation(self):
        frame = raw_family_frame(
            [0, 1, 0, 1, 0, 1], ["only-case"] * 6, include_signals=True
        )
        dataset = write_csv(self.workspace / "eventlog_single_group.csv", frame)
        result, _emitter, _ctx = self.run_training("eventlog", dataset)
        self.assertEqual(result["validation_status"], "unvalidated")
        split = result["split"]
        self.assertFalse(split["case_aware"])
        self.assertEqual(split["strategy"], "random_stratified")
        self.assertIsNone(split["group_column"])
        self.assertIsNone(split["groups"])
        self.assertEqual(split["fit_scope"], "all_rows_refit")
        self.assertIsNotNone(result["metrics"])
        joined = " ".join(result["warnings"])
        self.assertIn("Group column 'case_id' has only 1 unique group(s)", joined)
        self.assertIn("No usable group column", joined)
        self.assertIn("row-level stratified split", joined)
        self.assertIn("Validation was not grouped by host/case", joined)
        self.assertIn("the candidate is registered as unvalidated", joined)
        self.assertIn("optimistic", split["notes"])

    def test_groups_without_both_classes_fall_back_to_row_level(self):
        frame = raw_family_frame(
            [0, 0, 1, 1], ["group-a", "group-a", "group-b", "group-b"], include_signals=True
        )
        dataset = write_csv(self.workspace / "eventlog_pure_groups.csv", frame)
        result, _emitter, _ctx = self.run_training("eventlog", dataset)
        self.assertEqual(result["validation_status"], "unvalidated")
        split = result["split"]
        self.assertFalse(split["case_aware"])
        self.assertEqual(split["strategy"], "random_stratified")
        self.assertEqual(split["group_column"], "case_id")
        self.assertEqual(split["groups"], 2)
        self.assertIsNotNone(result["metrics"])
        joined = " ".join(result["warnings"])
        self.assertIn("Grouped folds could not be constructed", joined)
        self.assertIn("falling back to row-level validation", joined)
        self.assertIn("Only 2 group(s) available for grouped validation", joined)
        self.assertIn("registered as unvalidated", joined)

    def test_too_few_examples_per_class_skips_oof(self):
        dataset = write_csv(
            self.workspace / "cmdline_tiny.csv",
            pd.DataFrame(
                [
                    {"source": "g0", "command": "notepad.exe", "label": 0},
                    {"source": "g1", "command": "powershell.exe -enc AAAA", "label": 1},
                ]
            ),
        )
        result, emitter, _ctx = self.run_training("cmdline", dataset)
        self.assertEqual(result["validation_status"], "unvalidated")
        self.assertIsNone(result["metrics"])
        split = result["split"]
        self.assertEqual(split["strategy"], "none")
        self.assertEqual(split["folds"], 0)
        self.assertFalse(split["case_aware"])
        self.assertEqual(split["fit_scope"], "all_rows_only")
        self.assertIn("Insufficient data for out-of-fold validation", split["notes"])
        joined = " ".join(result["warnings"])
        self.assertIn("too few examples per class", joined)
        self.assertIn("registered as unvalidated", joined)
        self.assertTrue(
            any(
                event["type"] == "log" and "Skipping out-of-fold validation" in event["message"]
                for event in emitter.events
            )
        )
        self.assertTrue(Path(result["model_path"]).is_file())


class MemoryTrainingTests(TrainFixture):
    def test_partial_memory_schema_and_warning(self):
        dataset = write_csv(
            self.workspace / "memory_partial.csv",
            memory_training_frame(MEMORY_PARTIAL_FEATURES),
        )
        result, _emitter, _ctx = self.run_training("memory", dataset)
        self.assertEqual(result["feature_schema"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(result["manifest"]["features"]["schema_version"], MEMORY_PARTIAL_SCHEMA)
        self.assertEqual(result["manifest"]["features"]["names"], list(MEMORY_PARTIAL_FEATURES))
        self.assertEqual(result["manifest"]["features"]["mode"], "partial")
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertEqual(result["split"]["strategy"], "stratified_group_kfold")
        self.assertEqual(result["split"]["group_column"], "case_id")
        self.assertTrue(
            any("only the 10 partial memory features" in text for text in result["warnings"])
        )
        self.assertNotIn("scale_pos_weight", result["params"])
        booster = xgb.XGBClassifier()
        booster.load_model(result["model_path"])
        self.assertEqual(list(booster.get_booster().feature_names), list(MEMORY_PARTIAL_FEATURES))
        self.assertIn("memory", result["candidate_id"])

    def test_full_memory_schema_preferred_when_all_columns_present(self):
        frame = memory_training_frame(MEMORY_FULL_FEATURES, groups=6, per_group=4)
        self.assertEqual(len(MEMORY_FULL_FEATURES), 49)
        dataset = write_csv(self.workspace / "memory_full.csv", frame)
        result, _emitter, _ctx = self.run_training("memory", dataset)
        self.assertEqual(result["feature_schema"], MEMORY_FULL_SCHEMA)
        self.assertEqual(result["manifest"]["features"]["names"], list(MEMORY_FULL_FEATURES))
        self.assertEqual(result["manifest"]["features"]["mode"], "full")
        self.assertEqual(result["validation_status"], "validated_oof")
        joined = " ".join(result["warnings"])
        self.assertNotIn("only the 10 partial memory features", joined)
        self.assertEqual(result["split"]["group_column"], "case_id")
        booster = xgb.XGBClassifier()
        booster.load_model(result["model_path"])
        self.assertEqual(list(booster.get_booster().feature_names), list(MEMORY_FULL_FEATURES))

    def test_partial_memory_missing_family_columns(self):
        frame = memory_training_frame(MEMORY_PARTIAL_FEATURES).drop(columns=["pslist.nproc"])
        dataset = write_csv(self.workspace / "memory_missing.csv", frame)
        with self.assertRaises(JobError) as context:
            self.run_training("memory", dataset)
        message = str(context.exception)
        self.assertIn("schema validation failed for Memory", message)
        self.assertIn("10 partial features", message)
        self.assertIn("pslist.nproc", message)


class CmdlineTrainingTests(TrainFixture):
    def test_gzip_dataset_and_label_aliases(self):
        frame = cmdline_training_frame()
        frame = frame.rename(columns={"command": "text", "label": "class"})
        frame["class"] = frame["class"].map({0: "benign", 1: "malicious"})
        gz_path = self.workspace / "datasets" / "cmdline_alias.csv.gz"
        gz_path.parent.mkdir(parents=True, exist_ok=True)
        frame.to_csv(gz_path, index=False, encoding="utf-8", compression="gzip")
        self.assertTrue(gz_path.is_file())
        with gzip.open(gz_path, "rt", encoding="utf-8") as handle:
            self.assertIn("class", handle.readline())

        result, _emitter, _ctx = self.run_training(
            "cmdline",
            gz_path,
            payload_overrides={"params": {"n_estimators": 2, "max_depth": 0, "learning_rate": 0.9, "seed": "bad"}},
        )
        self.assertEqual(result["feature_schema"], "cmdline-behaviour-v1")
        self.assertEqual(result["rows"], 24)
        self.assertEqual(result["label_counts"], {"0": 12, "1": 12})
        self.assertEqual(result["dataset_sha256"], sha256_file(gz_path))
        self.assertEqual(result["params"]["random_state"], 42)
        self.assertEqual(result["params"]["n_estimators"], 10)
        self.assertEqual(result["params"]["max_depth"], 1)
        self.assertEqual(result["params"]["learning_rate"], 0.5)
        self.assertEqual(result["manifest"]["seed"], 42)
        self.assertEqual(result["validation_status"], "validated_oof")
        self.assertTrue(Path(result["model_path"]).is_file())

    def test_cmdline_missing_command_column(self):
        dataset = write_csv(
            self.workspace / "cmdline_no_command.csv",
            pd.DataFrame([{"source": "unit", "label": 1}, {"source": "unit", "label": 0}]),
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", dataset)
        self.assertIn("no 'command' column found", str(context.exception))


class SchemaValidationErrorTests(TrainFixture):
    def test_unsupported_engine_and_missing_dataset(self):
        dataset = write_csv(self.workspace / "cmd.csv", cmdline_training_frame())
        with self.assertRaises(JobError) as context:
            self.run_training("host", dataset)
        self.assertIn("Unsupported training engine", str(context.exception))
        with self.assertRaises(JobError) as context:
            self.run_training("unknown", dataset)
        self.assertIn("Unsupported training engine", str(context.exception))

        ctx = make_ctx(self.workspace, payload={"engine": "cmdline"})
        with self.assertRaises(JobError) as context:
            run_train(ctx)
        self.assertIn("No dataset_path", str(context.exception))

        ctx = make_ctx(
            self.workspace,
            payload={"engine": "cmdline", "dataset_path": str(self.workspace / "absent.csv")},
        )
        with self.assertRaises(JobError) as context:
            run_train(ctx)
        self.assertIn("Training dataset not found", str(context.exception))

    def test_empty_dataset_and_bad_labels(self):
        empty = write_csv(
            self.workspace / "empty.csv", pd.DataFrame(columns=["source", "command", "label"])
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", empty)
        self.assertIn("contains no rows", str(context.exception))

        no_label = write_csv(
            self.workspace / "no_label.csv",
            pd.DataFrame([{"source": "s", "command": "notepad.exe"}]),
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", no_label)
        self.assertIn("no label column found", str(context.exception))

        invalid_label = write_csv(
            self.workspace / "invalid_label.csv",
            pd.DataFrame(
                [
                    {"source": "s0", "command": "a.exe", "label": "maybe"},
                    {"source": "s1", "command": "b.exe", "label": "malicious"},
                ]
            ),
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", invalid_label)
        self.assertIn("Unsupported label value", str(context.exception))

        single_class = write_csv(
            self.workspace / "single_class.csv",
            pd.DataFrame(
                [
                    {"source": "s0", "command": "a.exe", "label": 1},
                    {"source": "s1", "command": "b.exe", "label": 1},
                    {"source": "s2", "command": "c.exe", "label": 1},
                    {"source": "s3", "command": "d.exe", "label": 1},
                ]
            ),
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", single_class)
        self.assertIn("must contain both classes", str(context.exception))

        missing_label = write_csv(
            self.workspace / "missing_label.csv",
            pd.DataFrame(
                [
                    {"source": "s0", "command": "a.exe", "label": 1},
                    {"source": "s1", "command": "b.exe", "label": ""},
                ]
            ),
        )
        with self.assertRaises(JobError) as context:
            self.run_training("cmdline", missing_label)
        self.assertIn("schema validation failed", str(context.exception))

    def test_eventlog_partial_family_columns_rejected(self):
        frame = raw_family_frame([0, 1, 0, 1], ["g0", "g1", "g2", "g3"]).drop(
            columns=["lateral", "antiforensics"]
        )
        dataset = write_csv(self.workspace / "eventlog_missing_families.csv", frame)
        with self.assertRaises(JobError) as context:
            self.run_training("eventlog", dataset)
        message = str(context.exception)
        self.assertIn("schema validation failed for Event Log", message)
        self.assertIn("7 raw family columns", message)
        self.assertIn("lateral", message)
        self.assertIn("antiforensics", message)

    def test_non_numeric_and_infinite_eventlog_features_rejected(self):
        frame = derived_eventlog_frame(groups=2, per_group=2)
        frame["auth_share"] = frame["auth_share"].astype(object)
        frame.loc[0, "auth_share"] = "not-a-number"
        dataset = write_csv(self.workspace / "eventlog_non_numeric.csv", frame)
        with self.assertRaises(JobError) as context:
            self.run_training("eventlog", dataset)
        message = str(context.exception)
        self.assertIn("empty/non-numeric values", message)
        self.assertIn("auth_share", message)

        inf_frame = derived_eventlog_frame(groups=2, per_group=2)
        inf_frame.loc[0, "auth_share"] = float("inf")
        dataset_inf = write_csv(self.workspace / "eventlog_inf.csv", inf_frame)
        with self.assertRaises(JobError) as context:
            self.run_training("eventlog", dataset_inf)
        self.assertIn("NaN/Infinity", str(context.exception))

    def test_class_imbalance_warning_in_candidate(self):
        rows: list[dict[str, object]] = []
        for index in range(12):
            label = 1 if index < 2 else 0
            rows.append(
                {
                    "source": f"src-{index % 6}",
                    "command": "powershell.exe -enc AAAA" if label else "notepad.exe",
                    "label": label,
                }
            )
        dataset = write_csv(self.workspace / "imbalanced.csv", pd.DataFrame(rows))
        result, _emitter, _ctx = self.run_training("cmdline", dataset)
        self.assertEqual(result["label_counts"], {"0": 10, "1": 2})
        self.assertTrue(
            any("Class imbalance is 5.0:1 (10 benign vs 2 malicious)" in text for text in result["warnings"])
        )
        self.assertEqual(result["validation_status"], "validated_oof")

    def test_missing_workspace_candidates_dir_is_created(self):
        dataset = write_csv(self.workspace / "cmdline.csv", cmdline_training_frame())
        self.assertFalse((self.workspace / "candidates").exists())
        result, _emitter, _ctx = self.run_training("cmdline", dataset)
        self.assertTrue((self.workspace / "candidates").is_dir())
        self.assertTrue(Path(result["model_path"]).parent.parent == self.workspace / "candidates")


class HelperUnitTests(unittest.TestCase):
    def test_merge_params_clamps_and_ignores_invalid_values(self):
        params = _merge_params(
            "eventlog",
            {
                "n_estimators": 99999,
                "max_depth": 99,
                "learning_rate": 4.5,
                "seed": 1,
                "unknown": "ignored",
            },
            seed=7,
        )
        self.assertEqual(params["n_estimators"], 5000)
        self.assertEqual(params["max_depth"], 16)
        self.assertEqual(params["learning_rate"], 0.5)
        self.assertEqual(params["random_state"], 7)
        self.assertEqual(params["eval_metric"], "logloss")
        self.assertEqual(params["tree_method"], "hist")
        self.assertNotIn("unknown", params)
        self.assertEqual(params["seed"] if "seed" in params else None, None)

        minimums = _merge_params(
            "eventlog",
            {"n_estimators": -3, "max_depth": 0, "learning_rate": 0.0},
            seed=11,
        )
        self.assertEqual(minimums["n_estimators"], 10)
        self.assertEqual(minimums["max_depth"], 1)
        self.assertEqual(minimums["learning_rate"], 0.001)
        self.assertEqual(minimums["random_state"], 11)

        invalid = _merge_params(
            "eventlog",
            {"n_estimators": "many", "max_depth": None, "learning_rate": "fast"},
            seed=3,
        )
        self.assertEqual(invalid["n_estimators"], 300)
        self.assertEqual(invalid["max_depth"], 3)
        self.assertEqual(invalid["learning_rate"], 0.05)

        memory_params = _merge_params("memory", {}, seed=5)
        self.assertNotIn("scale_pos_weight", memory_params)
        self.assertEqual(memory_params["random_state"], 5)
        self.assertIn("scale_pos_weight", _merge_params("cmdline", {}, seed=5))
        with self.assertRaises(KeyError):
            _merge_params("host", {}, seed=1)

    def test_find_column_is_case_insensitive(self):
        frame = pd.DataFrame(columns=["Command_Line", "Label", "HostName"])
        self.assertEqual(_find_column(frame, ("command", "cmdline", "command_line")), "Command_Line")
        self.assertEqual(_find_column(frame, ("label", "class")), "Label")
        self.assertEqual(_find_column(frame, ("host", "hostname")), "HostName")
        self.assertIsNone(_find_column(frame, ("missing", "absent")))

    def test_class_balance_warning_thresholds(self):
        self.assertIsNone(_class_balance_warning({"0": 4, "1": 1}))
        self.assertIsNone(_class_balance_warning({"0": 0, "1": 5}))
        warning = _class_balance_warning({"0": 10, "1": 2})
        self.assertIsNotNone(warning)
        self.assertIn("5.0:1 (10 benign vs 2 malicious)", warning)
        reverse = _class_balance_warning({"0": 2, "1": 11})
        self.assertIn("5.5:1 (2 benign vs 11 malicious)", reverse)

    def test_oof_metrics_perfect_and_imperfect(self):
        perfect = _oof_metrics(
            np.array([0, 1, 0, 1]), np.array([0, 1, 0, 1]), np.array([0.1, 0.9, 0.2, 0.8])
        )
        self.assertEqual(perfect["test_rows"], 4)
        self.assertEqual(perfect["accuracy"], 1.0)
        self.assertEqual(perfect["roc_auc"], 1.0)
        self.assertEqual(perfect["pr_auc"], 1.0)
        self.assertEqual(perfect["confusion_matrix"], {"tn": 2, "fp": 0, "fn": 0, "tp": 2})
        self.assertEqual(perfect["macro_f1"], 1.0)
        mistaken = _oof_metrics(
            np.array([0, 1, 0, 1]), np.array([1, 0, 0, 1]), np.array([0.6, 0.4, 0.2, 0.7])
        )
        self.assertEqual(mistaken["accuracy"], 0.5)
        self.assertEqual(mistaken["confusion_matrix"], {"tn": 1, "fp": 1, "fn": 1, "tp": 1})
        self.assertEqual(mistaken["precision_malicious"], 0.5)
        self.assertEqual(mistaken["recall_malicious"], 0.5)
        self.assertEqual(mistaken["precision_benign"], 0.5)
        self.assertEqual(mistaken["recall_benign"], 0.5)
        self.assertIsNotNone(mistaken["roc_auc"])
        self.assertIsNotNone(mistaken["pr_auc"])

    def test_build_folds_no_group_column_warns(self):
        X = pd.DataFrame({"a": [0.0, 1.0, 2.0, 3.0]})
        y = pd.Series([0, 1, 0, 1])
        folds, strategy, case_aware, warnings = _build_folds(X, y, None, seed=7)
        self.assertEqual(strategy, "random_stratified")
        self.assertFalse(case_aware)
        self.assertEqual(len(folds), 2)
        self.assertTrue(any("No usable group column" in text for text in warnings))
        self.assertTrue(all(len(train_idx) > 0 and len(test_idx) > 0 for train_idx, test_idx in folds))


if __name__ == "__main__":
    unittest.main()
