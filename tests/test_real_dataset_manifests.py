"""Regression tests for the real MalMem2022 / Cerberus Trace datasets.

Run with::

    python -m unittest tests.test_real_dataset_manifests -v
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import build_cerberus_cmdline_dataset as cmdline_builder  # noqa: E402
from app.engines.cmdline_engine import CommandLineEngine  # noqa: E402
from app.parsers.memory_parser import MemoryParser  # noqa: E402

RESULTS = PROJECT_ROOT / "data" / "results"
MODELS = PROJECT_ROOT / "backend" / "app" / "models"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class ExportManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        manifest = load_json(RESULTS / "manifest.json")
        self.entries = {entry["dataset"]: entry for entry in manifest["files"]}

    def test_memory_export_manifest_matches_real_source(self) -> None:
        entry = self.entries["memory_training_data"]
        self.assertTrue(entry["source_path"].lower().endswith("malmem2022.csv"))
        self.assertEqual(entry["row_count"], 58596)
        self.assertEqual(entry["label_counts"], {"0": 29298, "1": 29298})
        self.assertEqual(len(entry["columns"]), 63)
        self.assertEqual(len(entry["feature_columns"]), 55)
        self.assertEqual(entry["identifier_columns"], [
            "Class", "Category", "case_id", "capture_id", "file", "filename",
            "source_file", "label",
        ])
        self.assertGreater(entry["capture_groups"], 1000)
        self.assertGreater(entry["malware_groups"], 1000)

    def test_cmdline_export_manifest_matches_real_source(self) -> None:
        entry = self.entries["cmdline_training_data"]
        self.assertTrue(entry["source_path"].lower().endswith("cerberus-trace-main.zip"))
        self.assertEqual(len(entry["source_paths"]), 3)
        self.assertTrue(entry["source_paths"][1].lower().endswith(
            "security-datasets-master.zip"))
        self.assertTrue(entry["source_paths"][2].lower().endswith(
            "attack_data-master.zip"))
        self.assertEqual(entry["row_count"], 153637)
        self.assertEqual(entry["label_counts"], {"0": 16176, "1": 137461})
        self.assertEqual(entry["source_row_counts"], {
            "cerberus-trace": 20956,
            "security-datasets": 7422,
            "splunk-attack-data": 125259,
        })
        self.assertEqual(entry["columns"], [
            "command", "label", "host", "case_id", "capture_id", "source",
            "source_file", "image", "process_guid", "event_time_utc",
        ])
        self.assertEqual(len(entry["hosts"]), 411)
        self.assertEqual(entry["capture_groups"], 1115)
        self.assertTrue(any(
            "attack-only label=1" in note for note in entry["notes"]
        ))

    def test_eventlog_manifest_entry_is_preserved(self) -> None:
        self.assertIn("eventlog_training_data", self.entries)


class ModelManifestTests(unittest.TestCase):
    def test_cmdline_manifest_records_grouped_host_holdout(self) -> None:
        manifest = load_json(MODELS / "xgboost_cmdline_model.manifest.json")
        self.assertEqual(manifest["engine"], "cmdline")
        self.assertEqual(manifest["dataset"]["name"], "cmdline_training_data")
        self.assertEqual(manifest["dataset"]["rows"], 153637)
        self.assertEqual(manifest["extra"]["attack_only_extra_rows"], 132681)
        self.assertEqual(manifest["features"]["schema_version"], "cmdline-nlme-v1")
        self.assertEqual(len(manifest["features"]["names"]), 10)
        split = manifest["split"]
        self.assertEqual(split["strategy"], "host_group_kfold_plus_holdout")
        self.assertTrue(split["case_aware"])
        self.assertEqual(split["fit_scope"], "all_rows_refit")
        self.assertNotIn(split["test_cases"][0], split["train_cases"])
        self.assertEqual(len(split["test_cases"]), 1)
        self.assertGreater(manifest["metrics"]["roc_auc"], 0.99)
        heldout = manifest["extra"]["heldout_test"]
        self.assertEqual(heldout["host"], split["test_cases"][0])
        self.assertEqual(heldout["host"], "WKSTN-5.COFFEE.LOCAL")
        self.assertGreater(heldout["metrics"]["roc_auc"], 0.99)
        self.assertEqual(manifest["extra"]["cerberus_only_oof"]["rows"], 20956)

    def test_memory_manifests_support_full_and_partial_contracts(self) -> None:
        expected = {
            "xgboost_memory_full_model.manifest.json": (
                49, "memory-full-v1", "xgboost_memory_full_model.json",
            ),
            "xgboost_memory_model.manifest.json": (
                10, "memory-partial-v1", "xgboost_memory_model.json",
            ),
        }
        for filename, (feature_count, schema, model_file) in expected.items():
            with self.subTest(filename=filename):
                manifest = load_json(MODELS / filename)
                self.assertEqual(manifest["engine"], "memory")
                self.assertEqual(manifest["dataset"]["name"], "memory_training_data")
                self.assertEqual(manifest["dataset"]["rows"], 58596)
                self.assertEqual(manifest["model"]["path"], f"backend/app/models/{model_file}")
                self.assertEqual(manifest["features"]["schema_version"], schema)
                self.assertEqual(len(manifest["features"]["names"]), feature_count)
                split = manifest["split"]
                self.assertEqual(split["strategy"], "stratified_group_kfold_plus_holdout")
                self.assertTrue(split["case_aware"])
                self.assertEqual(split["fit_scope"], "all_rows_refit")
                self.assertEqual(manifest["extra"]["group_column"], "case_id")
                self.assertEqual(manifest["extra"]["source_feature_count"], 55)
                self.assertGreater(manifest["metrics"]["roc_auc"], 0.99)
                heldout = manifest["extra"]["heldout_test"]
                self.assertEqual(heldout["fold"], 1)
                self.assertGreater(heldout["groups"], 1000)

        self.assertEqual(len(MemoryParser.MODEL_FULL_FEATURE_NAMES), 49)
        self.assertEqual(len(MemoryParser.PARTIAL_FEATURE_NAMES), 10)
        self.assertEqual(len(CommandLineEngine.FEATURE_NAMES), 10)


class CerberusLabelJoinTests(unittest.TestCase):
    def _archive(self, rows: list[str]) -> zipfile.ZipFile:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                cmdline_builder.CSV_MEMBER,
                "host_name,ProcessGuid,EventID,label\n" + "\n".join(rows) + "\n",
            )
        buffer.seek(0)
        return zipfile.ZipFile(buffer)

    def test_loads_event_id_1_labels_by_host_and_process_guid(self) -> None:
        with self._archive([
            "WKSTN-1.COFFEE.LOCAL,{ABC},1,0",
            "wkstn-1.coffee.local,{def},1,1",
            "WKSTN-1.COFFEE.LOCAL,{ABC},13,1",
        ]) as archive:
            labels = cmdline_builder._load_event_labels(archive)
        self.assertEqual(labels, {
            ("wkstn-1.coffee.local", "{ABC}"): 0,
            ("wkstn-1.coffee.local", "{DEF}"): 1,
        })

    def test_conflicting_labels_are_rejected(self) -> None:
        with self._archive([
            "WKSTN-1.COFFEE.LOCAL,{ABC},1,0",
            "wkstn-1.coffee.local,{abc},1,1",
        ]) as archive:
            with self.assertRaises(ValueError):
                cmdline_builder._load_event_labels(archive)


if __name__ == "__main__":
    unittest.main()
