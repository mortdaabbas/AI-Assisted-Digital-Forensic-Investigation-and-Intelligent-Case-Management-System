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
        self.assertEqual(entry["row_count"], 58611)
        self.assertEqual(entry["label_counts"], {"0": 29302, "1": 29309})
        self.assertEqual(len(entry["columns"]), 63)
        self.assertEqual(len(entry["feature_columns"]), 55)
        self.assertEqual(entry["identifier_columns"], [
            "Class", "Category", "case_id", "capture_id", "file", "filename",
            "source_file", "label",
        ])
        self.assertEqual(entry["additional_rows"], 15)
        self.assertGreater(entry["capture_groups"], 1000)
        self.assertGreater(entry["malware_groups"], 1000)

    def test_new_memory_dump_feature_table_matches_real_sources(self) -> None:
        import pandas as pd

        path = PROJECT_ROOT / "data" / "new_memory_dump_features.csv"
        self.assertTrue(path.is_file())
        frame = pd.read_csv(path)
        self.assertEqual(len(frame), 15)
        self.assertEqual(int((frame["label"] == 0).sum()), 4)
        self.assertEqual(int((frame["label"] == 1).sum()), 11)
        self.assertEqual(int(frame["case_id"].nunique()), 15)
        self.assertTrue(set(frame["Category"]) == {"Vedaang", "Zenodo"})
        self.assertFalse(frame["source_file"].duplicated().any())
        self.assertIn("newmem_MasonRATmemdump", set(frame["case_id"]))
        self.assertIn("newmem_ColbaltStrike_memdump", set(frame["case_id"]))

    def test_cmdline_export_manifest_matches_real_source(self) -> None:
        entry = self.entries["cmdline_training_data"]
        self.assertTrue(entry["source_path"].lower().endswith("cerberus-trace-main.zip"))
        self.assertEqual(entry["row_count"], 216793)
        self.assertEqual(entry["label_counts"], {"0": 106963, "1": 109830})
        self.assertEqual(entry["columns"], [
            "command", "label", "host", "case_id", "capture_id", "source",
            "source_file", "image", "process_guid", "event_time_utc",
        ])
        self.assertEqual(entry["capture_groups"], 3938)
        self.assertEqual(len(entry["hosts"]), 3938)
        self.assertEqual(entry["source_counts"], {
            "aau-maldata": 183738,
            "cerberus-trace": 20956,
            "echolake-art": 11251,
            "evtx-to-mitre": 848,
        })

    def test_eventlog_manifest_entry_is_preserved(self) -> None:
        entry = self.entries["eventlog_training_data"]
        self.assertEqual(entry["row_count"], 13546)
        self.assertEqual(entry["label_counts"], {"0": 5042, "1": 8504})
        self.assertEqual(len(entry["columns"]), 40)

    def test_neweventdataset_eventlog_csvs_match_contract(self) -> None:
        expected = {
            "eventlog_aau_maldata.csv": (4974, "aau-maldata"),
            "eventlog_sysrunlab_data.csv": (563, "sysrunlab-20261028"),
            "eventlog_echolake_art_data.csv": (1653, "echolake-art"),
            "eventlog_evtx_to_mitre_data.csv": (293, "evtx-to-mitre"),
            "eventlog_zenodo_data.csv": (14, "zenodo-ad-2026"),
        }
        import csv

        for filename, (row_count, source) in expected.items():
            with self.subTest(filename=filename):
                path = MODELS / filename
                self.assertTrue(path.is_file())
                with open(path, "r", encoding="utf-8", newline="") as handle:
                    rows = list(csv.DictReader(handle))
                self.assertEqual(len(rows), row_count)
                self.assertEqual({row["source"] for row in rows}, {source})
                self.assertEqual(len(rows[0]), 40)

    def test_neweventdataset_cmdline_sources_table(self) -> None:
        import pandas as pd

        path = RESULTS / "cmdline_neweventdataset_sources.csv.gz"
        self.assertTrue(path.is_file())
        frame = pd.read_csv(path)
        self.assertEqual(len(frame), 195837)
        self.assertEqual(frame["source"].value_counts().to_dict(), {
            "aau-maldata": 183738,
            "echolake-art": 11251,
            "evtx-to-mitre": 848,
        })
        self.assertTrue((frame["command"].astype(str).str.strip() != "").all())

    def test_data_cmd_derived_feature_table(self) -> None:
        import pandas as pd

        entry = self.entries["cmdline_data_cmd_features"]
        self.assertEqual(entry["row_count"], 30715)
        self.assertEqual(entry["label_counts"], {"0": 21748, "1": 8967})
        self.assertEqual(entry["source_counts"], {"data_cmd": 30715})
        self.assertEqual(len(entry["columns"]), 18)
        self.assertFalse(entry["raw_scripts_stored"])
        self.assertEqual(entry["missing_expected_shards"], [
            "train-00000-of-00010.parquet",
            "train-00001-of-00010.parquet",
            "test-00001-of-00007.parquet",
        ])
        path = RESULTS / "cmdline_data_cmd_features.csv.gz"
        self.assertTrue(path.is_file())
        frame = pd.read_csv(path)
        self.assertEqual(len(frame), 30715)
        self.assertEqual(frame["label"].value_counts().sort_index().to_dict(), {
            0: 21748, 1: 8967,
        })
        self.assertEqual(frame["source"].value_counts().to_dict(), {"data_cmd": 30715})
        self.assertNotIn("content", frame.columns)
        self.assertFalse(frame.isna().any().any())
        self.assertTrue(
            (frame["host"] == "data_cmd/" + frame["content_sha256"]).all()
        )
        self.assertEqual(frame["host"].nunique(), frame["content_sha256"].nunique())


class ModelManifestTests(unittest.TestCase):
    def test_cmdline_manifest_records_grouped_host_holdout(self) -> None:
        manifest = load_json(MODELS / "xgboost_cmdline_model.manifest.json")
        self.assertEqual(manifest["engine"], "cmdline")
        self.assertEqual(manifest["dataset"]["name"], "cmdline_training_data")
        self.assertEqual(manifest["dataset"]["rows"], 247508)
        self.assertEqual(manifest["dataset"]["label_counts"], {
            "0": 128711, "1": 118797,
        })
        self.assertEqual(manifest["features"]["schema_version"], "cmdline-nlme-v1")
        self.assertEqual(len(manifest["features"]["names"]), 10)
        split = manifest["split"]
        self.assertEqual(split["strategy"], "host_group_kfold_plus_holdout")
        self.assertTrue(split["case_aware"])
        self.assertEqual(split["fit_scope"], "all_rows_refit")
        self.assertNotIn(split["test_cases"][0], split["train_cases"])
        self.assertEqual(len(split["test_cases"]), 1)
        self.assertFalse(split["test_cases"][0].startswith("data_cmd/"))
        self.assertGreater(manifest["metrics"]["roc_auc"], 0.95)
        heldout = manifest["extra"]["heldout_test"]
        self.assertEqual(heldout["host"], split["test_cases"][0])
        self.assertGreater(heldout["metrics"]["roc_auc"], 0.98)
        self.assertEqual(manifest["extra"]["source_counts"], {
            "aau-maldata": 183738,
            "cerberus-trace": 20956,
            "data_cmd": 30715,
            "echolake-art": 11251,
            "evtx-to-mitre": 848,
        })
        derived = manifest["extra"]["derived_feature_tables"]
        self.assertEqual(len(derived), 1)
        self.assertEqual(derived[0]["source"], "data_cmd")
        self.assertEqual(derived[0]["rows"], 30715)
        self.assertEqual(derived[0]["group_column"], "content_sha256")
        self.assertFalse(derived[0]["raw_scripts_stored"])
        self.assertEqual(manifest["extra"]["oof_by_source"]["data_cmd"]["rows"], 30715)
        self.assertEqual(manifest["extra"]["oof_by_source"]["cerberus-trace"]["rows"], 20956)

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
                self.assertEqual(manifest["dataset"]["rows"], 58611)
                self.assertEqual(manifest["model"]["path"], f"backend/app/models/{model_file}")
                self.assertEqual(manifest["features"]["schema_version"], schema)
                self.assertEqual(len(manifest["features"]["names"]), feature_count)
                split = manifest["split"]
                self.assertEqual(split["strategy"], "stratified_group_kfold_plus_holdout")
                self.assertTrue(split["case_aware"])
                self.assertEqual(split["fit_scope"], "all_rows_refit")
                self.assertEqual(manifest["extra"]["group_column"], "case_id")
                self.assertEqual(manifest["extra"]["source_feature_count"], 55)
                self.assertEqual(manifest["extra"]["additional_real_dump_rows"], 15)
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
