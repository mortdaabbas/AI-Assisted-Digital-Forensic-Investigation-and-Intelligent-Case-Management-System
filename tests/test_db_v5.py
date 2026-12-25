"""Schema v6 tests: migration, model registry, scoring imports and provenance.

Run with::

    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from app.db import connect, init_db, store  # noqa: E402
import db_backfill  # noqa: E402
import db_index_outputs  # noqa: E402
import db_sync  # noqa: E402

LEGACY_SCHEMA = """
CREATE TABLE cases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    label       INTEGER,
    os_version  TEXT,
    source      TEXT,
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE models (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    engine      TEXT NOT NULL,
    version     TEXT,
    path        TEXT,
    sha256      TEXT,
    params_json TEXT,
    metrics_json TEXT,
    trained_at  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER,
    engine      TEXT,
    model_id    INTEGER,
    config_json TEXT,
    risk        REAL,
    verdict     TEXT,
    reasons_json TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO cases(name, label) VALUES ('legacy_case', 1);
INSERT INTO models(engine, version, path) VALUES (
    'eventlog', 'xgboost_eventlog_model',
    'backend/app/models/xgboost_eventlog_model.json'
);
INSERT INTO runs(case_id, engine, model_id, risk, verdict)
VALUES (1, 'eventlog', 1, 91.0, 'MALICIOUS');
"""


def columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


class TempDbTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        self.db_path = self.tmpdir / "cases.db"
        self.connections: list[sqlite3.Connection] = []

    def tearDown(self) -> None:
        for conn in self.connections:
            conn.close()
        self._tmp.cleanup()

    def init(self) -> sqlite3.Connection:
        init_db(self.db_path)
        conn = connect(self.db_path)
        self.connections.append(conn)
        return conn


class FreshSchemaTests(TempDbTestCase):
    def test_fresh_database_has_v6_schema(self) -> None:
        conn = self.init()

        versions = [
            row[0]
            for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        self.assertEqual(versions, [1, 2, 3, 4, 5, 6])

        self.assertIn("kind", columns(conn, "cases"))
        self.assertIn("split_role", columns(conn, "cases"))
        self.assertIn("metadata_json", columns(conn, "cases"))
        self.assertIn("retired_at", columns(conn, "models"))
        self.assertIn("provenance_note", columns(conn, "models"))
        self.assertIn("validation_status", columns(conn, "models"))
        self.assertIn("validation_note", columns(conn, "models"))
        self.assertIn("feature_status", columns(conn, "features"))
        for name in (
            "feature_id",
            "source_document_id",
            "external_id",
            "probability",
            "ground_truth_label",
            "evaluation_kind",
            "score_source",
            "holdout_kind",
            "holdout_probability",
            "holdout_risk",
            "holdout_verdict",
        ):
            self.assertIn(name, columns(conn, "runs"))
        self.assertIn(
            "model_registry",
            {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            },
        )

        indexes = {
            row[1] for row in conn.execute("PRAGMA index_list('runs')")
        }
        self.assertIn("idx_runs_external", indexes)
        self.assertIn("idx_runs_feature", indexes)
        self.assertIn("idx_runs_source_document", indexes)


class MigrationTests(TempDbTestCase):
    def test_v4_database_migrates_in_place(self) -> None:
        legacy = sqlite3.connect(str(self.db_path))
        try:
            legacy.executescript(LEGACY_SCHEMA)
            legacy.commit()
        finally:
            legacy.close()

        conn = self.init()

        versions = [
            row[0]
            for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        self.assertEqual(versions, [1, 2, 3, 4, 5, 6])
        self.assertIn("kind", columns(conn, "cases"))
        self.assertIn("split_role", columns(conn, "cases"))
        self.assertIn("retired_at", columns(conn, "models"))
        self.assertIn("validation_status", columns(conn, "models"))
        self.assertIn("feature_status", columns(conn, "features"))
        self.assertIn("external_id", columns(conn, "runs"))
        self.assertIn("ground_truth_label", columns(conn, "runs"))
        self.assertIn("evaluation_kind", columns(conn, "runs"))
        self.assertIn("holdout_probability", columns(conn, "runs"))

        case = conn.execute(
            "SELECT name, label, kind FROM cases WHERE name = 'legacy_case'"
        ).fetchone()
        self.assertEqual(dict(case), {
            "name": "legacy_case",
            "label": 1,
            "kind": "case",
        })
        run = conn.execute(
            "SELECT external_id, probability, ground_truth_label, verdict "
            "FROM runs WHERE id = 1"
        ).fetchone()
        self.assertEqual(dict(run), {
            "external_id": None,
            "probability": None,
            "ground_truth_label": None,
            "verdict": "MALICIOUS",
        })

    def test_init_is_idempotent(self) -> None:
        init_db(self.db_path)
        init_db(self.db_path)
        conn = connect(self.db_path)
        self.connections.append(conn)
        count = conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
        self.assertEqual(count, 6)


class ModelRegistryTests(TempDbTestCase):
    def test_registry_retires_history_and_keeps_full_role(self) -> None:
        conn = self.init()

        old_eventlog = store.record_model(
            conn, "eventlog", version="xgboost_eventlog_model", path="old.json"
        )
        new_eventlog = store.record_model(
            conn, "eventlog", version="xgboost_eventlog_model", path="new.json"
        )
        memory_default = store.record_model(
            conn, "memory", version="xgboost_memory_model", path="memory.json"
        )
        memory_full = store.record_model(
            conn,
            "memory",
            version="xgboost_memory_full_model",
            path="xgboost_memory_full_model.json",
        )

        counts = db_backfill.refresh_model_registry(conn)
        self.assertEqual(counts, {"models_active": 3, "models_retired": 1})

        registered = {
            (row["engine"], row["registry_role"]): row
            for row in store.list_model_registry(conn)
        }
        self.assertEqual(
            registered[("eventlog", "default")]["id"], new_eventlog
        )
        self.assertEqual(
            registered[("memory", "default")]["id"], memory_default
        )
        self.assertEqual(registered[("memory", "full")]["id"], memory_full)

        old = store.get_model(conn, old_eventlog)
        new = store.get_model(conn, new_eventlog)
        self.assertIsNotNone(old["retired_at"])
        self.assertIn(f"#{new_eventlog}", old["provenance_note"])
        self.assertIsNone(new["retired_at"])

        eventlog = store.get_registered_model(conn, "eventlog", "default")
        self.assertEqual(eventlog["id"], new_eventlog)

        # A second refresh must not move activation times or add retirements.
        before = {
            row["model_id"]: row["activated_at"]
            for row in conn.execute(
                "SELECT model_id, activated_at FROM model_registry"
            )
        }
        counts = db_backfill.refresh_model_registry(conn)
        after = {
            row["model_id"]: row["activated_at"]
            for row in conn.execute(
                "SELECT model_id, activated_at FROM model_registry"
            )
        }
        self.assertEqual(counts, {"models_active": 3, "models_retired": 1})
        self.assertEqual(before, after)

    def test_registry_prefers_artifact_hash_on_disk_over_newer_stale_row(self) -> None:
        conn = self.init()
        models_dir = self.tmpdir / "backend" / "app" / "models"
        models_dir.mkdir(parents=True)
        artifact = models_dir / "xgboost_cmdline_model.json"
        old_bytes = b'{"model": "old"}'
        new_bytes = b'{"model": "new"}'
        artifact.write_bytes(old_bytes)

        old_id = store.record_model(
            conn,
            "cmdline",
            version="xgboost_cmdline_model",
            path="backend/app/models/xgboost_cmdline_model.json",
            sha256=hashlib.sha256(old_bytes).hexdigest(),
        )
        new_id = store.record_model(
            conn,
            "cmdline",
            version="xgboost_cmdline_model",
            path="backend/app/models/xgboost_cmdline_model.json",
            sha256=hashlib.sha256(new_bytes).hexdigest(),
        )
        with mock.patch.object(db_backfill, "PROJECT_ROOT", self.tmpdir):
            db_backfill.refresh_model_registry(conn)

        registered = store.get_registered_model(conn, "cmdline", "default")
        self.assertEqual(registered["id"], old_id)
        self.assertIsNone(store.get_model(conn, old_id)["retired_at"])
        self.assertIsNotNone(store.get_model(conn, new_id)["retired_at"])

    def test_active_model_without_manifest_gets_gap_note(self) -> None:
        conn = self.init()
        model_id = store.record_model(
            conn, "memory", version="xgboost_memory_model", path="memory.json"
        )
        db_backfill.refresh_model_registry(conn)
        row = store.get_model(conn, model_id)
        self.assertEqual(
            row["provenance_note"],
            db_backfill.PROVENANCE_GAP_NOTE["memory"],
        )

    def test_removed_engine_rows_are_purged_not_retained(self) -> None:
        conn = self.init()
        removed_dataset = store.record_dataset(
            conn,
            "host_training_data",
            path="data/results/host_training_data.csv.gz",
            rows=15,
            label_counts={"status": "missing"},
        )
        model_id = store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            dataset_id=removed_dataset,
        )
        db_backfill.refresh_model_registry(conn)
        removed_model = store.record_model(
            conn, "host", version="xgboost_host_model", path="host.json"
        )
        removed_model2 = store.record_model(
            conn, "host_web", version="xgboost_host_web_model", path="hostweb.json"
        )
        store.upsert_model_registry(conn, "host", removed_model)

        removed_case = store.upsert_case(conn, "RemovedOnly", label=1)
        kept_case = store.upsert_case(conn, "SharedCase", label=1)
        store.record_features(conn, removed_case, "host", {"features": {"a": 1}})
        removed_feature = store.record_features(
            conn, kept_case, "host", {"features": {"a": 1}}
        )
        store.record_features(conn, kept_case, "eventlog", {"features": {"a": 1}})
        removed_run = store.record_run(
            conn, removed_case, "host", feature_id=removed_feature
        )
        store.record_run(conn, kept_case, "eventlog")
        conn.execute(
            "INSERT INTO alerts(run_id, severity, rule, message) VALUES (?, 'HIGH', 'x', 'y')",
            (removed_run,),
        )
        conn.execute(
            "INSERT INTO documents(name, path, kind, engine) VALUES (?, ?, 'dataset', ?)",
            ("host_training_data.csv.gz", "data/results/host_training_data.csv.gz", "host"),
        )
        conn.execute(
            "INSERT INTO sync_state(path, kind) VALUES (?, 'dataset')",
            ("data/results/host_training_data.csv.gz",),
        )
        kept_run = store.record_run(
            conn,
            kept_case,
            "eventlog",
            config={"engine": "eventlog", "case_assessment": {"context_only": {"host": "SUSPICIOUS"}}},
            reasons={"case_assessment": {"context_only": {"host": "SUSPICIOUS"}}},
        )
        conn.execute(
            "INSERT INTO documents(name, path, kind, payload_json) VALUES (?, ?, 'document', ?)",
            (
                "scores.json",
                "data/results/scores.json",
                '{"eventlog":{},"host":{"Part1":{"verdict":"SUSPICIOUS"}},"summary":{"host":{}},'
                '"cases":{"Part1":{"host":{},"engine_match":{"eventlog":true,"host":false}}},'
                '"model_audit":{"artifacts":{"xgboost_host_model.json":{}}},'
                '"notes":"Event log is scored. The host model is removed."}',
            ),
        )
        conn.commit()

        counts = db_backfill.refresh_model_registry(conn)
        self.assertEqual(counts, {"models_active": 1, "models_retired": 0})

        kept_config = json.loads(
            conn.execute("SELECT config_json FROM runs WHERE id = ?", (kept_run,)).fetchone()[0]
        )
        self.assertEqual(kept_config["case_assessment"]["context_only"], {})
        payload = json.loads(
            conn.execute(
                "SELECT payload_json FROM documents WHERE name = 'scores.json'"
            ).fetchone()[0]
        )
        self.assertNotIn("host", payload)
        self.assertNotIn("host", payload["summary"])
        self.assertNotIn("host", payload["cases"]["Part1"])
        self.assertNotIn("host", payload["cases"]["Part1"]["engine_match"])
        self.assertNotIn("xgboost_host_model.json", payload["model_audit"]["artifacts"])
        self.assertNotIn("host model", payload["notes"].lower())

        self.assertIsNone(store.get_model(conn, removed_model))
        self.assertIsNone(store.get_model(conn, removed_model2))
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM runs WHERE engine LIKE 'host%'").fetchone()[0],
            0,
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM features WHERE engine LIKE 'host%'").fetchone()[0],
            0,
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM datasets WHERE id = ?", (removed_dataset,)).fetchone()[0],
            0,
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM documents WHERE engine = 'host'").fetchone()[0],
            0,
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM sync_state").fetchone()[0], 0
        )
        # Empty case owned only by the removed engine is gone; the shared case remains.
        self.assertIsNone(
            conn.execute("SELECT id FROM cases WHERE id = ?", (removed_case,)).fetchone()
        )
        self.assertIsNotNone(
            conn.execute("SELECT id FROM cases WHERE id = ?", (kept_case,)).fetchone()
        )
        self.assertEqual(store.get_model(conn, model_id)["dataset_id"], None)

        again = db_backfill.purge_removed_engines(conn)
        self.assertEqual(again, 0)


class ScoringImportTests(TempDbTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.conn = self.init()

        self.dataset_id = store.record_dataset(
            self.conn,
            "eventlog_training_data",
            path="data/results/eventlog_training_data.csv.gz",
            rows=10,
        )
        self.eventlog_model = store.record_model(
            self.conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            feature_schema_version="eventlog_v1",
            dataset_id=self.dataset_id,
        )
        db_backfill.refresh_model_registry(self.conn)

        self.scoring_path = self.tmpdir / "atomic_red_scoring.json"
        self.payload = {
            "eventlog": {
                "Part1": {
                    "label": 1,
                    "risk_score": 88.5,
                    "probability": 0.885,
                    "verdict": "MALICIOUS",
                    "threat_level": "High",
                    "total_events": 120,
                    "model_used": "xgboost_eventlog_model.json",
                    "features": {"ps_encoded": 1, "logon_count": 3},
                    "leave_one_capture_out_probability": 0.91,
                    "leave_one_capture_out_verdict": "MALICIOUS",
                }
            },
        }
        self.write_scoring()

    def write_scoring(self) -> None:
        self.scoring_path.write_text(
            json.dumps(self.payload), encoding="utf-8"
        )

    def link_source_document(self) -> None:
        rel = db_backfill.relative(self.scoring_path)
        self.conn.execute(
            "INSERT INTO documents(name, path, kind) VALUES (?, ?, 'scoring')",
            (self.scoring_path.name, rel),
        )
        self.conn.commit()

    def test_imports_capture_cases_runs_and_features(self) -> None:
        self.link_source_document()
        counts = db_backfill.ingest_scoring(self.conn, self.scoring_path)
        self.assertEqual(
            counts,
            {"scoring_runs": 1, "scoring_updated": 0, "scoring_features": 1},
        )

        cases = {
            row["name"]: dict(row)
            for row in self.conn.execute(
                "SELECT name, label, kind, notes FROM cases ORDER BY name"
            )
        }
        self.assertEqual(set(cases), {"AtomicRed/Part1"})
        self.assertEqual(cases["AtomicRed/Part1"]["label"], 1)
        self.assertEqual(cases["AtomicRed/Part1"]["kind"], "capture")

        document_id = self.conn.execute(
            "SELECT id FROM documents WHERE path = ?",
            (db_backfill.relative(self.scoring_path),),
        ).fetchone()[0]
        runs = {
            row["external_id"]: dict(row)
            for row in self.conn.execute(
                "SELECT * FROM runs WHERE external_id IS NOT NULL ORDER BY id"
            )
        }
        self.assertEqual(set(runs), {"eventlog:Part1"})

        eventlog = runs["eventlog:Part1"]
        self.assertEqual(eventlog["model_id"], self.eventlog_model)
        self.assertEqual(eventlog["model_link"], "scoring_model_used")
        # The toy payload has no family counts, so it must not be labelled
        # with the model's derived-feature schema.
        self.assertEqual(eventlog["feature_version"], "eventlog-raw-v1")
        self.assertEqual(eventlog["evaluation_kind"], "in_sample")
        self.assertEqual(eventlog["score_source"], db_backfill.relative(self.scoring_path))
        self.assertEqual(eventlog["holdout_kind"], "leave_one_capture_out")
        self.assertAlmostEqual(eventlog["holdout_probability"], 0.91)
        self.assertAlmostEqual(eventlog["holdout_risk"], 91.0)
        self.assertEqual(eventlog["holdout_verdict"], "MALICIOUS")
        self.assertEqual(eventlog["ground_truth_label"], 1)
        self.assertAlmostEqual(eventlog["probability"], 0.885)
        self.assertAlmostEqual(eventlog["risk"], 88.5)
        self.assertEqual(eventlog["verdict"], "MALICIOUS")
        self.assertEqual(eventlog["source_document_id"], document_id)
        self.assertIsNotNone(eventlog["feature_id"])
        self.assertEqual(eventlog["dataset_id"], self.dataset_id)

        feature = self.conn.execute(
            "SELECT schema_version, feature_status FROM features WHERE id = ?",
            (eventlog["feature_id"],),
        ).fetchone()
        self.assertEqual(feature["schema_version"], "eventlog-raw-v1")
        self.assertEqual(feature["feature_status"], "raw_counts")
        self.assertEqual(
            self.conn.execute(
                "SELECT split_role FROM cases WHERE name = 'AtomicRed/Part1'"
            ).fetchone()[0],
            "train",
        )

        features = self.conn.execute(
            "SELECT COUNT(*) FROM features"
        ).fetchone()[0]
        self.assertEqual(features, 1)

        stats = store.stats(self.conn)
        self.assertEqual(stats["captures"], 1)
        self.assertEqual(stats["cases"], 0)
        self.assertEqual(stats["cases_total"], 1)
        self.assertEqual(stats["runs"], 1)
        self.assertEqual(stats["runs_with_external_id"], 1)
        self.assertEqual(stats["runs_with_ground_truth"], 1)
        self.assertEqual(stats["runs_in_sample"], 1)
        self.assertEqual(stats["runs_holdout"], 0)
        self.assertEqual(stats["runs_holdout_same_machine"], 0)
        self.assertEqual(stats["runs_holdout_independent"], 0)
        self.assertEqual(stats["models_validated"], 1)
        self.assertEqual(stats["models_unvalidated"], 0)

        stored = store.search_runs(self.conn, limit=10)
        by_external = {item["external_id"]: item for item in stored["items"]}
        self.assertEqual(by_external["eventlog:Part1"]["case_kind"], "capture")
        self.assertEqual(
            by_external["eventlog:Part1"]["source_document"],
            self.scoring_path.name,
        )

        self.assertEqual(
            store.search_runs(self.conn, case_kind="capture")["total"], 1
        )
        self.assertEqual(store.search_runs(self.conn, truth_label=0)["total"], 0)
        self.assertEqual(
            store.search_runs(
                self.conn, case_kind="capture", truth_label=1
            )["total"],
            1,
        )

    def test_reimport_is_idempotent(self) -> None:
        db_backfill.ingest_scoring(self.conn, self.scoring_path)
        counts = db_backfill.ingest_scoring(self.conn, self.scoring_path)
        self.assertEqual(
            counts,
            {"scoring_runs": 0, "scoring_updated": 0, "scoring_features": 0},
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM features").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM cases WHERE kind = 'capture'"
            ).fetchone()[0],
            1,
        )

    def test_changed_score_updates_existing_run(self) -> None:
        db_backfill.ingest_scoring(self.conn, self.scoring_path)
        self.payload["eventlog"]["Part1"].update(
            {"risk_score": 95.0, "probability": 0.95, "verdict": "MALICIOUS"}
        )
        self.write_scoring()

        counts = db_backfill.ingest_scoring(self.conn, self.scoring_path)
        self.assertEqual(
            counts,
            {"scoring_runs": 0, "scoring_updated": 1, "scoring_features": 0},
        )
        run = self.conn.execute(
            "SELECT risk, probability FROM runs WHERE external_id = 'eventlog:Part1'"
        ).fetchone()
        self.assertAlmostEqual(run["risk"], 95.0)
        self.assertAlmostEqual(run["probability"], 0.95)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1
        )

    def test_new_active_model_does_not_reassign_historic_scoring_run(self) -> None:
        db_backfill.ingest_scoring(self.conn, self.scoring_path)
        run = self.conn.execute(
            "SELECT model_id, model_link FROM runs "
            "WHERE external_id = 'eventlog:Part1'"
        ).fetchone()
        self.assertEqual(run["model_id"], self.eventlog_model)
        self.assertEqual(run["model_link"], "scoring_model_used")

        new_model = store.record_model(
            self.conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            feature_schema_version="eventlog_v2",
            dataset_id=self.dataset_id,
        )
        db_backfill.refresh_model_registry(self.conn)
        self.assertNotEqual(new_model, self.eventlog_model)

        counts = db_backfill.ingest_scoring(self.conn, self.scoring_path)
        self.assertEqual(
            counts,
            {"scoring_runs": 0, "scoring_updated": 0, "scoring_features": 0},
        )
        run = self.conn.execute(
            "SELECT model_id, model_link FROM runs "
            "WHERE external_id = 'eventlog:Part1'"
        ).fetchone()
        self.assertEqual(run["model_id"], self.eventlog_model)
        self.assertEqual(run["model_link"], "scoring_model_used")

    def test_missing_or_invalid_scoring_file_is_a_noop(self) -> None:
        counts = db_backfill.ingest_scoring(
            self.conn, self.tmpdir / "missing.json"
        )
        self.assertEqual(
            counts,
            {"scoring_runs": 0, "scoring_updated": 0, "scoring_features": 0},
        )
        bad = self.tmpdir / "bad.json"
        bad.write_text("not json", encoding="utf-8")
        counts = db_backfill.ingest_scoring(self.conn, bad)
        self.assertEqual(
            counts,
            {"scoring_runs": 0, "scoring_updated": 0, "scoring_features": 0},
        )


class DerivedOutputIndexTests(TempDbTestCase):
    def test_indexes_top_level_json_as_analysis_output(self) -> None:
        conn = self.init()
        store.upsert_case(conn, "LabX", label=1)
        case_dir = self.tmpdir / "LabX"
        case_dir.mkdir()
        (case_dir / "a.json").write_text('{"a": 1}', encoding="utf-8")
        (case_dir / "b.json").write_text('{"b": 2}', encoding="utf-8")
        (case_dir / "notes.txt").write_text("ignore", encoding="utf-8")

        eventlogs = case_dir / "eventlogs"
        eventlogs.mkdir()
        (eventlogs / "eventlog_features.json").write_text(
            '{"features": {}}', encoding="utf-8"
        )

        result = db_index_outputs.index_case_outputs(
            conn, case_dir, "LabX", hash_files=True
        )
        self.assertEqual(result, {"case": "LabX", "scanned": 3, "added": 3})

        rows = conn.execute(
            "SELECT family, type, name, path, ext, sha256, size_bytes, metadata_json "
            "FROM artifacts ORDER BY path"
        ).fetchall()
        self.assertEqual(
            [row["path"] for row in rows],
            ["a.json", "b.json", "eventlogs/eventlog_features.json"],
        )
        for row in rows:
            self.assertEqual(row["family"], "analysis_output")
            self.assertEqual(row["type"], "json")
            self.assertEqual(row["ext"], "json")
            self.assertEqual(len(row["sha256"]), 64)
            metadata = json.loads(row["metadata_json"])
            self.assertEqual(metadata["kind"], "derived_output")
            self.assertIn("not a raw host artifact", metadata["note"])

        again = db_index_outputs.index_case_outputs(
            conn, case_dir, "LabX", hash_files=True
        )
        self.assertEqual(again, {"case": "LabX", "scanned": 3, "added": 0})
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 3
        )

    def test_missing_case_is_skipped(self) -> None:
        conn = self.init()
        case_dir = self.tmpdir / "Missing"
        case_dir.mkdir()
        (case_dir / "a.json").write_text("{}", encoding="utf-8")
        self.assertIsNone(
            db_index_outputs.index_case_outputs(conn, case_dir, "Missing")
        )


class FamilyCoverageTests(TempDbTestCase):
    def test_empty_database_reports_every_family_as_missing(self) -> None:
        conn = self.init()

        stats = store.stats(conn)
        self.assertEqual(
            [row["family"] for row in stats["family_coverage"]],
            list(store.CANONICAL_FAMILIES),
        )
        self.assertTrue(
            all(row["count"] == 0 and not row["present"] for row in stats["family_coverage"])
        )
        self.assertEqual(stats["families"], [])

    def test_coverage_is_derived_from_real_artifact_rows(self) -> None:
        conn = self.init()
        case_id = store.upsert_case(conn, "LabX", label=1)
        store.add_artifacts(
            conn,
            case_id,
            [
                {"family": "eventlog", "type": "evtx", "name": "Security.evtx", "path": "C/Security.evtx"},
                {"family": "eventlog", "type": "evtx", "name": "System.evtx", "path": "C/System.evtx"},
                {"family": "analysis_output", "type": "json", "name": "cmdline.json", "path": "cmdline.json"},
                {"family": None, "type": "bin", "name": "mystery.bin", "path": "mystery.bin"},
            ],
        )

        stats = store.stats(conn)
        coverage = {row["family"]: row for row in stats["family_coverage"]}
        self.assertEqual(len(stats["family_coverage"]), len(store.CANONICAL_FAMILIES))
        self.assertEqual(coverage["eventlog"]["count"], 2)
        self.assertTrue(coverage["eventlog"]["present"])
        self.assertEqual(coverage["analysis_output"]["count"], 1)
        self.assertTrue(coverage["analysis_output"]["present"])
        self.assertEqual(coverage["registry"]["count"], 0)
        self.assertFalse(coverage["registry"]["present"])

        # Actual rows are still reported verbatim, including unclassified ones.
        families = {row["family"]: row["count"] for row in stats["families"]}
        self.assertEqual(families["eventlog"], 2)
        self.assertEqual(families["unknown"], 1)
        self.assertEqual(stats["artifacts"], 4)


class TestSamplesImportTests(TempDbTestCase):
    def _write_samples(self) -> Path:
        path = self.tmpdir / "test_samples_results.json"
        payload = {
            "schema_version": 2,
            "cases": {
                "Test1": {
                    "capture": {
                        "label": "malicious",
                        "expected_class": 1,
                        "hostname": "HOST1",
                    },
                    "eventlog": {
                        "available": True,
                        "features": {"auth_share": 0.5},
                        "probabilities": {"malicious": 0.9},
                        "risk_score": 90.0,
                        "verdict": "MALICIOUS",
                        "threat_level": "HIGH",
                        "model_used": "xgboost_eventlog_model.json",
                        "total_events": 10,
                        "windowed": True,
                    },
                    "memory": {"available": False, "reason": "no dump"},
                    "case_assessment": {
                        "verdict": "MALICIOUS",
                        "threat_level": "HIGH",
                        "reason": "test",
                    },
                },
                "TestBenign": {
                    "capture": {"label": "benign", "expected_class": 0},
                    "eventlog": {
                        "available": True,
                        "features": {"auth_share": 0.1},
                        "probabilities": {"malicious": 0.2},
                        "risk_score": 20.0,
                        "verdict": "BENIGN",
                        "model_used": "xgboost_eventlog_model.json",
                    },
                    "case_assessment": {
                        "verdict": "BENIGN",
                        "threat_level": "LOW",
                        "reason": "test",
                    },
                },
            },
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_imports_labelled_runs_and_features_idempotently(self) -> None:
        conn = self.init()
        eventlog_model = store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            feature_schema_version="eventlog_v2",
        )
        path = self._write_samples()

        counts = db_backfill.ingest_test_samples(conn, path)
        self.assertEqual(
            counts,
            {"test_runs": 2, "test_updated": 0, "test_features": 2},
        )

        cases = {
            row["name"]: row
            for row in conn.execute(
                "SELECT name, label, kind, split_role FROM cases "
                "WHERE name LIKE 'Test%'"
            )
        }
        self.assertEqual(cases["Test1"]["label"], 1)
        self.assertEqual(cases["TestBenign"]["label"], 0)
        self.assertEqual(cases["Test1"]["kind"], "case")
        self.assertEqual(
            cases["Test1"]["split_role"], "holdout_same_machine_suspected"
        )

        run = conn.execute(
            "SELECT * FROM runs WHERE external_id = 'test_samples:eventlog:Test1'"
        ).fetchone()
        self.assertEqual(run["model_id"], eventlog_model)
        self.assertEqual(run["model_link"], "test_sample_model_used")
        self.assertEqual(run["feature_version"], "eventlog-raw-v1")
        self.assertEqual(run["evaluation_kind"], "holdout_same_machine_suspected")
        self.assertEqual(run["verdict"], "MALICIOUS")
        self.assertEqual(run["ground_truth_label"], 1)
        self.assertAlmostEqual(run["risk"], 90.0)
        self.assertAlmostEqual(run["probability"], 0.9)
        thresholds = json.loads(run["thresholds_json"])
        self.assertEqual(thresholds["malicious"], 80.0)
        config = json.loads(run["config_json"])
        self.assertEqual(config["case_assessment"]["reason"], "test")

        self.assertIsNone(
            conn.execute(
                "SELECT id FROM runs WHERE external_id = 'test_samples:memory:Test1'"
            ).fetchone()
        )
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM runs WHERE external_id LIKE 'test_samples:%'"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM features WHERE case_id IN "
                "(SELECT id FROM cases WHERE name LIKE 'Test%')"
            ).fetchone()[0],
            2,
        )

        again = db_backfill.ingest_test_samples(conn, path)
        self.assertEqual(
            again,
            {"test_runs": 0, "test_updated": 0, "test_features": 0},
        )
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM runs WHERE external_id LIKE 'test_samples:%'"
            ).fetchone()[0],
            2,
        )

    def test_model_audit_hash_pins_the_scoring_model(self) -> None:
        conn = self.init()
        old_model = store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            sha256="a" * 64,
            feature_schema_version="eventlog-raw-v1",
        )
        store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            sha256="b" * 64,
            feature_schema_version="eventlog-raw-v1",
        )
        db_backfill.refresh_model_registry(conn)
        path = self._write_samples()
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["model_audit"] = {
            "artifacts": {
                "xgboost_eventlog_model.json": {
                    "present": True,
                    "sha256": "a" * 64,
                }
            }
        }
        path.write_text(json.dumps(payload), encoding="utf-8")

        db_backfill.ingest_test_samples(conn, path)
        run = conn.execute(
            "SELECT model_id, model_link FROM runs "
            "WHERE external_id = 'test_samples:eventlog:Test1'"
        ).fetchone()
        self.assertEqual(run["model_id"], old_model)
        self.assertEqual(run["model_link"], "test_sample_model_used")


class EvaluationProvenanceTests(TempDbTestCase):
    """The DB must say how each score was produced and what a feature row is."""

    def _record_eventlog_model(self, conn: sqlite3.Connection) -> int:
        dataset_id = store.record_dataset(
            conn,
            "eventlog_training_data",
            path="data/results/eventlog_training_data.csv.gz",
            rows=10,
        )
        model_id = store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            feature_schema_version="eventlog-derived-v2",
            dataset_id=dataset_id,
        )
        db_backfill.refresh_model_registry(conn)
        return model_id

    def _eventlog_entry(self) -> dict:
        families = {family: 10 for family in db_backfill.EVENTLOG_FAMILIES}
        baseline = {family: 5 for family in db_backfill.EVENTLOG_FAMILIES}
        return {
            "label": 1,
            "risk_score": 91.0,
            "eventlog_probability": 0.91,
            "verdict": "MALICIOUS",
            "threat_level": "HIGH",
            "total_events": 70,
            "window_minutes": 10.0,
            "signals": {"injection": 1},
            "features": families,
            "baseline_total_events": 35,
            "baseline_minutes": 10.0,
            "baseline_family_totals": baseline,
            "baseline_signals": {"injection": 1},
            "model_used": "xgboost_eventlog_model.json",
        }

    def test_eventlog_derives_exact_model_vector(self) -> None:
        conn = self.init()
        model_id = self._record_eventlog_model(conn)
        path = self.tmpdir / "atomic_red_scoring.json"
        path.write_text(
            json.dumps({"eventlog": {"Part1": self._eventlog_entry()}}),
            encoding="utf-8",
        )

        counts = db_backfill.ingest_scoring(conn, path)
        self.assertEqual(counts["scoring_runs"], 1)

        run = conn.execute(
            "SELECT * FROM runs WHERE external_id = 'eventlog:Part1'"
        ).fetchone()
        self.assertEqual(run["model_id"], model_id)
        self.assertEqual(run["feature_version"], "eventlog-derived-v2")
        self.assertEqual(run["evaluation_kind"], "in_sample")
        self.assertEqual(run["score_source"], db_backfill.relative(path))

        feature = conn.execute(
            "SELECT * FROM features WHERE id = ?", (run["feature_id"],)
        ).fetchone()
        self.assertEqual(feature["schema_version"], "eventlog-derived-v2")
        self.assertEqual(feature["feature_status"], "model_vector")
        payload = json.loads(feature["payload_json"])
        self.assertEqual(
            set(payload["features"]), set(db_backfill.EVENTLOG_MODEL_FEATURES)
        )
        self.assertEqual(payload["raw_features"], self._eventlog_entry()["features"])

        self.assertEqual(db_backfill.audit_provenance(conn), [])

    def test_raw_counts_are_not_labelled_as_model_vector(self) -> None:
        conn = self.init()
        self._record_eventlog_model(conn)
        path = self.tmpdir / "atomic_red_scoring.json"
        entry = self._eventlog_entry()
        entry.pop("baseline_family_totals")
        path.write_text(
            json.dumps({"eventlog": {"Part1": entry}}), encoding="utf-8"
        )

        db_backfill.ingest_scoring(conn, path)
        run = conn.execute(
            "SELECT * FROM runs WHERE external_id = 'eventlog:Part1'"
        ).fetchone()
        self.assertEqual(run["feature_version"], "eventlog-raw-v1")
        feature = conn.execute(
            "SELECT * FROM features WHERE id = ?", (run["feature_id"],)
        ).fetchone()
        self.assertEqual(feature["feature_status"], "raw_counts")

    def test_audit_flags_unlabelled_run_and_incomplete_vector(self) -> None:
        conn = self.init()
        case_id = store.upsert_case(
            conn, "BrokenCase", label=1, source="data/results/test_samples_results.json"
        )
        feature_id = store.record_features(
            conn,
            case_id,
            "eventlog",
            {"features": {"auth": 1}},
            schema_version="eventlog-derived-v2",
            feature_status="model_vector",
        )
        store.record_run(
            conn,
            case_id,
            "eventlog",
            feature_id=feature_id,
            feature_version="eventlog-derived-v2",
        )

        kinds = {issue["kind"] for issue in db_backfill.audit_provenance(conn)}
        self.assertIn("missing_evaluation_kind", kinds)
        self.assertIn("incomplete_model_vector", kinds)
        self.assertIn("missing_split_role", kinds)

    def test_audit_flags_holdout_host_seen_in_training(self) -> None:
        conn = self.init()
        (self.tmpdir / "train.csv").write_text(
            "host,label\nMOMO,1\n", encoding="utf-8"
        )
        dataset_id = store.record_dataset(
            conn, "eventlog_training_data", path="train.csv"
        )
        store.record_model(
            conn,
            "eventlog",
            version="xgboost_eventlog_model",
            path="backend/app/models/xgboost_eventlog_model.json",
            dataset_id=dataset_id,
        )
        db_backfill.refresh_model_registry(conn)
        store.upsert_case(
            conn,
            "Test1",
            source="data/results/test_samples_results.json",
            split_role="holdout_same_machine_suspected",
            metadata={"hostname": "momo"},
        )

        kinds = {
            issue["kind"]
            for issue in db_backfill.audit_provenance(conn, root=self.tmpdir)
        }
        self.assertIn("holdout_host_in_training", kinds)

    def test_missing_dataset_file_is_marked_missing(self) -> None:
        conn = self.init()
        present_path = self.tmpdir / "results" / "present.csv.gz"
        present_path.parent.mkdir(parents=True)
        present_path.write_bytes(b"placeholder")
        present_id = store.record_dataset(
            conn,
            "present_data",
            path="results/present.csv.gz",
            rows=12,
            label_counts={"status": "present", "rows": 12},
        )
        missing_id = store.record_dataset(
            conn,
            "missing_data",
            path="results/missing.csv.gz",
            rows=15,
            label_counts={"status": "present", "rows": 15, "0": 3, "1": 12},
        )

        counts = db_backfill.finalize_provenance(conn, root=self.tmpdir)

        self.assertEqual(counts["datasets_missing"], 1)
        present = conn.execute(
            "SELECT label_counts_json FROM datasets WHERE id = ?", (present_id,)
        ).fetchone()
        missing = conn.execute(
            "SELECT rows, label_counts_json FROM datasets WHERE id = ?", (missing_id,)
        ).fetchone()
        self.assertEqual(json.loads(present["label_counts_json"])["status"], "present")
        self.assertEqual(missing["rows"], 15)
        missing_counts = json.loads(missing["label_counts_json"])
        self.assertEqual(missing_counts["status"], "missing")
        self.assertEqual(missing_counts["1"], 12)

    def test_finalize_corrects_feature_metadata_and_versions(self) -> None:
        conn = self.init()
        case_id = store.upsert_case(conn, "Relabel")
        raw_payload = {
            "features": {family: 3 for family in db_backfill.EVENTLOG_FAMILIES}
        }
        raw_id = store.record_features(
            conn,
            case_id,
            "eventlog",
            raw_payload,
            schema_version="eventlog-derived-v2",
        )
        derived = {name: 0.5 for name in db_backfill.EVENTLOG_MODEL_FEATURES}
        derived_id = store.record_features(
            conn,
            case_id,
            "eventlog",
            {"features": derived},
            schema_version="eventlog_v1",
        )
        raw_run = store.record_run(
            conn,
            case_id,
            "eventlog",
            feature_id=raw_id,
            feature_version="eventlog-derived-v2",
        )

        result = db_backfill.finalize_provenance(conn)
        self.assertGreaterEqual(result["features_normalized"], 2)

        raw = conn.execute(
            "SELECT schema_version, feature_status FROM features WHERE id = ?",
            (raw_id,),
        ).fetchone()
        self.assertEqual(raw["schema_version"], "eventlog-raw-v1")
        self.assertEqual(raw["feature_status"], "raw_counts")
        full = conn.execute(
            "SELECT schema_version, feature_status FROM features WHERE id = ?",
            (derived_id,),
        ).fetchone()
        self.assertEqual(full["schema_version"], "eventlog-derived-v2")
        self.assertEqual(full["feature_status"], "model_vector")
        run = conn.execute(
            "SELECT feature_version FROM runs WHERE id = ?", (raw_run,)
        ).fetchone()
        self.assertEqual(run["feature_version"], "eventlog-raw-v1")


class SyncSummaryTests(TempDbTestCase):
    def _run_sync(self, skip_backfill: bool) -> str:
        init_db(self.db_path)
        results = {
            "scanned": 0, "imported": 0, "unchanged": 0, "failed": 0,
            "by_kind": {},
        }
        counts = {
            "features": 2, "runs": 1, "alerts": 0, "models": 1,
            "models_updated": 0, "scoring_runs": 0, "scoring_updated": 0,
            "test_runs": 0, "test_updated": 0, "datasets_added": 1,
            "datasets_updated": 0,
        }
        out = io.StringIO()
        with (
            mock.patch.object(
                db_sync.db_backfill, "run_backfill", return_value=counts
            ),
            mock.patch.object(db_sync.db_backfill, "link_models_to_datasets"),
            mock.patch.object(db_sync, "sync_results", return_value=results),
            mock.patch.object(
                db_sync.db_backfill, "ingest_scoring", return_value={}
            ),
            mock.patch.object(
                db_sync.db_backfill, "ingest_test_samples", return_value={}
            ),
            mock.patch.object(
                db_sync.db_backfill,
                "finalize_provenance",
                return_value={"features_normalized": 0},
            ),
            contextlib.redirect_stdout(out),
        ):
            db_sync.sync_once(
                db_path=str(self.db_path),
                skip_backfill=skip_backfill,
                quiet=False,
            )
        return out.getvalue()

    def test_sync_summary_omits_removed_artifacts_counter(self) -> None:
        text = self._run_sync(False)

        self.assertIn("features +2", text)
        self.assertIn("datasets +1/0", text)
        self.assertNotIn("artifacts", text)

    def test_skip_backfill_summary_uses_defaults(self) -> None:
        text = self._run_sync(True)

        self.assertIn("features +0", text)


if __name__ == "__main__":
    unittest.main()
