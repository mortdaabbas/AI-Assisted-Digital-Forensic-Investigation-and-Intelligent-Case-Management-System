"""Build the clean workstation seed DB and browser-preview data.

Input:  <repo>/data/cases.db (already synced and purged of removed engines)
Output: src-tauri/resources/seed.db   - clean seed for first launch
        public/dev-data.json          - metadata-only preview payload for `npm run dev`

No raw evidence, training rows, model blobs or removed-engine rows are copied
into the preview JSON. Only metadata already present in the case database and
small model manifests are included.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WS_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = WS_ROOT.parent
SOURCE_DB = REPO_ROOT / "data" / "cases.db"
SEED_DB = WS_ROOT / "src-tauri" / "resources" / "seed.db"
PUBLIC_DEV = WS_ROOT / "public" / "dev-data.json"
APP_VERSION = "1.2.0-beta.2"
DISPLAY_VERSION = "1.2.0beta.2"

sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

WORKSTATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS ws_scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL UNIQUE,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    status          TEXT NOT NULL DEFAULT 'running',
    window_minutes  INTEGER,
    channels_json   TEXT,
    verdict         TEXT,
    threat_level    TEXT,
    risk_score      REAL,
    summary         TEXT,
    report_json     TEXT,
    evidence_dir    TEXT,
    label           INTEGER,
    label_note      TEXT,
    labeled_by      TEXT,
    labeled_at      TEXT
);
CREATE TABLE IF NOT EXISTS ws_scan_artifacts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL REFERENCES ws_scans(scan_id) ON DELETE CASCADE,
    engine      TEXT,
    kind        TEXT,
    name        TEXT NOT NULL,
    path        TEXT,
    sha256      TEXT,
    size_bytes  INTEGER,
    metadata_json TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS ws_jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id       TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL,
    title        TEXT,
    status       TEXT NOT NULL DEFAULT 'queued',
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    started_at   TEXT,
    finished_at  TEXT,
    params_json  TEXT,
    result_json  TEXT,
    log_path     TEXT
);
CREATE TABLE IF NOT EXISTS ws_candidates (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id  TEXT NOT NULL UNIQUE,
    engine        TEXT NOT NULL,
    name          TEXT,
    model_path    TEXT,
    manifest_path TEXT,
    manifest_json TEXT,
    metrics_json  TEXT,
    warnings_json TEXT,
    dataset_path  TEXT,
    dataset_sha256 TEXT,
    validation_status TEXT,
    status        TEXT NOT NULL DEFAULT 'candidate',
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    activated_at  TEXT
);
CREATE TABLE IF NOT EXISTS ws_trace_analyses (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id    TEXT NOT NULL UNIQUE,
    created_at     TEXT NOT NULL,
    updated_at     TEXT,
    mode           TEXT,
    file_name      TEXT,
    input_path     TEXT,
    sample_sha256  TEXT,
    report_sha256  TEXT,
    label          TEXT,
    label_source   TEXT,
    feature_schema TEXT,
    payload_json   TEXT NOT NULL,
    score_json     TEXT,
    scored_at      TEXT
);
CREATE TABLE IF NOT EXISTS ws_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    subject     TEXT,
    detail_json TEXT,
    prev_hash   TEXT,
    entry_hash  TEXT
);
CREATE INDEX IF NOT EXISTS idx_ws_scan_artifacts_scan ON ws_scan_artifacts(scan_id);
CREATE INDEX IF NOT EXISTS idx_ws_trace_analyses_sample ON ws_trace_analyses(sample_sha256);
CREATE INDEX IF NOT EXISTS idx_ws_audit_kind ON ws_audit_log(kind);
"""

EXCLUDED_TABLES = {
    "sqlite_sequence",
    "artifact_fts",
    "artifact_fts_data",
    "artifact_fts_idx",
    "artifact_fts_content",
    "artifact_fts_docsize",
    "artifact_fts_config",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    counts: dict[str, int] = {}
    for (name,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ):
        if name in EXCLUDED_TABLES or name.startswith("sqlite_"):
            continue
        counts[name] = int(conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0])
    return counts


def create_seed() -> tuple[Path, str]:
    if not SOURCE_DB.is_file():
        raise SystemExit(f"Source DB not found: {SOURCE_DB}")
    SEED_DB.parent.mkdir(parents=True, exist_ok=True)
    if SEED_DB.exists():
        SEED_DB.unlink()
    src = sqlite3.connect(str(SOURCE_DB), timeout=30)
    dst = sqlite3.connect(str(SEED_DB))
    try:
        src.backup(dst)
        dst.executescript(WORKSTATION_SCHEMA)
        src_digest = sha256_file(SOURCE_DB) or ""
        meta = {
            "app_version": APP_VERSION,
            "display_version": DISPLAY_VERSION,
            "schema_version": "6",
            "seed_generated_at": utc_now(),
            "source_db_sha256": src_digest,
            "source_commit": git_commit(),
            "brand": "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System",
        }
        dst.executemany(
            "INSERT INTO ws_meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            list(meta.items()),
        )
        dst.commit()
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.execute("VACUUM")
        dst.commit()
    finally:
        dst.close()
        src.close()
    return SEED_DB, sha256_file(SEED_DB) or ""


def git_commit() -> str | None:
    try:
        import subprocess

        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return out.stdout.strip() or None
    except Exception:
        return None


def _graph_timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip().replace("T", " ")
    if normalized.endswith("Z"):
        normalized = normalized[:-1]
    truncated = normalized.strip()[:19]
    return truncated or None


def _graph_run_model_provenance(
    run: dict[str, Any], model: dict[str, Any] | None, model_id: int
) -> tuple[str, str | None]:
    if model is None:
        return (
            "missing_model",
            f"Run records model #{model_id}, but that model is not present in the model registry; no model link was drawn.",
        )
    run_ts = _graph_timestamp(run.get("created_at"))
    created = _graph_timestamp(model.get("created_at"))
    retired = _graph_timestamp(model.get("retired_at"))
    if run_ts and created and run_ts < created:
        return (
            "historical_unverified",
            f"Historical timing mismatch: this run is dated {run_ts}, before linked model #{model_id} was registered ({created}). The database records this model link, but it does not prove that this registry row scored the run at capture time.",
        )
    if run_ts and retired and run_ts > retired:
        return (
            "historical_unverified",
            f"Historical timing mismatch: this run is dated {run_ts}, after linked model #{model_id} was retired ({retired}). The recorded link is shown as historical attribution, not confirmed live scoring.",
        )
    return "recorded", None


def build_preview(seed_path: Path, seed_digest: str) -> dict[str, Any]:
    conn = sqlite3.connect(str(seed_path))
    conn.row_factory = sqlite3.Row
    try:
        counts = table_counts(conn)
        model_registry: dict[int, dict[str, Any]] = {}
        for row in conn.execute(
            "SELECT r.model_id, r.engine AS registry_engine, r.role, r.activated_at "
            "FROM model_registry r"
        ):
            model_registry[int(row["model_id"])] = {
                "engine": row["registry_engine"],
                "role": row["role"],
                "activated_at": row["activated_at"],
            }

        models: list[dict[str, Any]] = []
        for row in conn.execute("SELECT * FROM models ORDER BY id"):
            item = dict(row)
            item["params"] = load_json(item.pop("params_json", None), {})
            item["metrics"] = load_json(item.pop("metrics_json", None), {})
            item["split"] = load_json(item.pop("split_json", None), {})
            item["registry"] = model_registry.get(int(item["id"]))
            item["active"] = bool(item["registry"]) and not item.get("retired_at")
            manifest_path = item.get("manifest_path")
            manifest = None
            if manifest_path:
                candidate = REPO_ROOT / manifest_path
                if candidate.is_file():
                    manifest = load_json(candidate.read_text(encoding="utf-8"))
            item["manifest"] = manifest
            if manifest and not item["metrics"]:
                item["metrics"] = manifest.get("metrics") or {}
            if manifest and not item["params"]:
                item["params"] = manifest.get("params") or {}
            if manifest and not item["split"]:
                item["split"] = manifest.get("split") or {}
            artifact = REPO_ROOT / str(item.get("path") or "")
            item["artifact_exists"] = artifact.is_file()
            item["artifact_sha256_actual"] = sha256_file(artifact)
            models.append(item)

        datasets: list[dict[str, Any]] = []
        for row in conn.execute("SELECT * FROM datasets ORDER BY id"):
            item = dict(row)
            summary = load_json(item.pop("label_counts_json", None), {})
            item["summary"] = summary
            item["status"] = summary.get("status") or ("present" if item.get("path") else "unknown")
            item["label_counts"] = {
                key: value
                for key, value in summary.items()
                if str(key) not in {"status", "source", "imported_from", "local_path", "rows", "origin", "note"}
                and isinstance(value, (int, float))
            }
            datasets.append(item)

        documents: list[dict[str, Any]] = []
        for row in conn.execute("SELECT * FROM documents ORDER BY id"):
            item = dict(row)
            item["payload"] = load_json(item.pop("payload_json", None), None)
            item["metadata"] = load_json(item.pop("metadata_json", None), None)
            item["exists"] = (REPO_ROOT / str(item.get("path") or "")).is_file()
            documents.append(item)

        alerts: list[dict[str, Any]] = []
        for row in conn.execute(
            "SELECT a.*, r.engine, r.case_id, c.name AS case_name, r.verdict, r.risk "
            "FROM alerts a LEFT JOIN runs r ON r.id = a.run_id "
            "LEFT JOIN cases c ON c.id = r.case_id ORDER BY a.id"
        ):
            item = dict(row)
            item["evidence"] = load_json(item.pop("evidence_json", None), {})
            alerts.append(item)

        artifacts: list[dict[str, Any]] = []
        for row in conn.execute(
            "SELECT a.*, c.name AS case_name FROM artifacts a "
            "LEFT JOIN cases c ON c.id = a.case_id ORDER BY a.id LIMIT 500"
        ):
            item = dict(row)
            item["metadata"] = load_json(item.pop("metadata_json", None), {})
            artifacts.append(item)

        runs_by_case: dict[int, list[dict[str, Any]]] = {}
        all_runs: list[dict[str, Any]] = []
        for row in conn.execute(
            "SELECT r.*, m.version AS model_version, m.validation_status, "
            "m.retired_at AS model_retired_at, d.name AS dataset_name "
            "FROM runs r LEFT JOIN models m ON m.id = r.model_id "
            "LEFT JOIN datasets d ON d.id = r.dataset_id ORDER BY r.id"
        ):
            item = dict(row)
            item["config"] = load_json(item.pop("config_json", None), {})
            item["reasons"] = load_json(item.pop("reasons_json", None), {})
            item["thresholds"] = load_json(item.pop("thresholds_json", None), {})
            all_runs.append(item)
            if item.get("case_id") is not None:
                runs_by_case.setdefault(int(item["case_id"]), []).append(item)

        features_by_case: dict[int, list[dict[str, Any]]] = {}
        for row in conn.execute("SELECT * FROM features ORDER BY id"):
            item = dict(row)
            item["payload"] = load_json(item.pop("payload_json", None), {})
            item["missing"] = load_json(item.pop("missing_json", None), [])
            features_by_case.setdefault(int(item["case_id"]), []).append(item)

        cases: list[dict[str, Any]] = []
        for row in conn.execute("SELECT * FROM cases ORDER BY id"):
            item = dict(row)
            item["metadata"] = load_json(item.pop("metadata_json", None), {})
            item["runs"] = runs_by_case.get(int(item["id"]), [])
            item["features"] = features_by_case.get(int(item["id"]), [])
            # Case-level verdict: the worst decisive run verdict for the case.
            rank = {"BENIGN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
            verdicts = [r.get("verdict") or "" for r in item["runs"]]
            item["verdict"] = max(verdicts, key=lambda v: rank.get(v, -1)) if verdicts else None
            cases.append(item)

        # Graph for the Evidence Constellation.
        nodes: list[dict[str, Any]] = []
        links: list[dict[str, Any]] = []
        models_by_id = {int(model["id"]): model for model in models if model.get("id") is not None}
        dataset_ids = {int(dataset["id"]) for dataset in datasets if dataset.get("id") is not None}
        for case in cases:
            nodes.append({
                "id": f"case:{case['id']}", "kind": "case", "case_id": case["id"], "label": case["name"],
                "verdict": case.get("verdict"), "label_value": case.get("label"),
                "split_role": case.get("split_role"),
            })
        for model in models:
            active = bool(model.get("active"))
            nodes.append({
                "id": f"model:{model['id']}", "kind": "model", "model_id": model["id"],
                "label": model.get("version") or f"model {model['id']}",
                "engine": model.get("engine"),
                "validation": model.get("validation_status"),
                "active": active,
                "retired": not active,
                "created_at": model.get("created_at"),
                "trained_at": model.get("trained_at"),
                "retired_at": model.get("retired_at"),
                "sha256": model.get("sha256"),
                "dataset_id": model.get("dataset_id"),
            })
        for dataset in datasets:
            nodes.append({
                "id": f"dataset:{dataset['id']}", "kind": "dataset", "dataset_id": dataset["id"],
                "label": dataset.get("name"), "status": dataset.get("status"),
                "rows": dataset.get("rows"),
            })
        for run in all_runs:
            case_id = run.get("case_id")
            if case_id is None:
                continue
            model_id = run.get("model_id")
            dataset_id = run.get("dataset_id")
            if model_id is not None:
                model_id = int(model_id)
                model_attribution, provenance_warning = _graph_run_model_provenance(
                    run, models_by_id.get(model_id), model_id
                )
            else:
                model_attribution, provenance_warning = "none", None
            config = run.get("config") or {}
            raw_verdict = config.get("raw_verdict") if isinstance(config, dict) else None
            policy_adjustment = config.get("policy_adjustment") if isinstance(config, dict) else None
            policy_adjustment = policy_adjustment.strip() if isinstance(policy_adjustment, str) and policy_adjustment.strip() else None
            nodes.append({
                "id": f"run:{run['id']}", "kind": "run", "run_id": run["id"], "case_id": case_id,
                "engine": run.get("engine"),
                "verdict": run.get("verdict"), "risk": run.get("risk"),
                "probability": run.get("probability"),
                "label": f"{run.get('engine')} #{run['id']}",
                "created_at": run.get("created_at"),
                "evaluation_kind": run.get("evaluation_kind"),
                "model_id": model_id,
                "model_attribution": model_attribution,
                "provenance_warning": provenance_warning,
                "dataset_id": dataset_id,
                "raw_verdict": raw_verdict,
                "policy_adjustment": policy_adjustment,
            })
            links.append({"source": f"case:{case_id}", "target": f"run:{run['id']}", "kind": "has_run"})
            if model_id is not None and model_id in models_by_id:
                historical = model_attribution == "historical_unverified"
                links.append({
                    "source": f"run:{run['id']}",
                    "target": f"model:{model_id}",
                    "kind": "recorded_model_link" if historical else "scored_by",
                    "provenance": "historical_unverified" if historical else "recorded",
                })
            if dataset_id is not None and int(dataset_id) in dataset_ids:
                links.append({
                    "source": f"run:{run['id']}",
                    "target": f"dataset:{dataset_id}",
                    "kind": "uses_dataset",
                    "note": "training dataset of the run's scoring model; not a claim that the run trained a model",
                })
        for model in models:
            dataset_id = model.get("dataset_id")
            if dataset_id is None or int(dataset_id) not in dataset_ids:
                continue
            active = bool(model.get("active"))
            links.append({
                "source": f"model:{model['id']}",
                "target": f"dataset:{dataset_id}",
                "kind": "trained_on",
                "active": active,
                "retired": not active,
            })

        timeline: list[dict[str, Any]] = []
        for case in cases:
            meta = case.get("metadata") or {}
            w0, w1 = meta.get("start_utc") or meta.get("window_start"), meta.get("end_utc")
            if w0 or w1:
                timeline.append({
                    "id": f"case:{case['id']}:window", "kind": "capture", "case_id": case["id"],
                    "case_name": case["name"], "start": w0, "end": w1,
                    "verdict": case.get("verdict"), "label": case.get("label"),
                    "split_role": case.get("split_role"),
                })
        for run in all_runs:
            timeline.append({
                "id": f"run:{run['id']}", "kind": "run", "case_id": run.get("case_id"),
                "case_name": next((c["name"] for c in cases if c["id"] == run.get("case_id")), None),
                "timestamp": run.get("created_at"), "engine": run.get("engine"),
                "verdict": run.get("verdict"), "risk": run.get("risk"),
                "run_id": run["id"],
            })
        timeline.sort(key=lambda item: str(item.get("start") or item.get("timestamp") or ""))

        # Database explorer tables (bounded rows for preview).
        tables: list[dict[str, Any]] = []
        for (name,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ):
            if name in EXCLUDED_TABLES or name.startswith("sqlite_"):
                continue
            columns = [
                {"name": col["name"], "type": col["type"], "pk": bool(col["pk"]), "notnull": bool(col["notnull"])}
                for col in conn.execute(f'PRAGMA table_info("{name}")')
            ]
            rows = [
                [row[i] for i in range(len(columns))]
                for row in conn.execute(f'SELECT * FROM "{name}" LIMIT 250')
            ]
            tables.append({
                "name": name,
                "columns": columns,
                "rows": rows,
                "row_count": counts.get(name, len(rows)),
                "truncated": counts.get(name, len(rows)) > len(rows),
            })

        # Provenance/audit summary using the project's own audit rules.
        audit: list[dict[str, Any]] = []
        try:
            import db_backfill  # type: ignore

            audit = db_backfill.audit_provenance(conn, root=REPO_ROOT)
        except Exception as exc:  # pragma: no cover - preview helper only
            audit = [{"kind": "audit_unavailable", "detail": str(exc)}]

        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        fk_issues = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        migration_version = conn.execute(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
        ).fetchone()[0]
        ws_meta = {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM ws_meta")}

        scans = [
            {
                **{
                    key: value
                    for key, value in dict(row).items()
                    if key not in ("channels_json", "report_json")
                },
                "channels": load_json(row["channels_json"], []),
                "report": load_json(row["report_json"], None),
                "artifacts": [
                    {
                        **{
                            key: value
                            for key, value in dict(art).items()
                            if key != "metadata_json"
                        },
                        "metadata": load_json(art["metadata_json"], {}),
                    }
                    for art in conn.execute(
                        "SELECT * FROM ws_scan_artifacts WHERE scan_id = ? ORDER BY id",
                        (row["scan_id"],),
                    )
                ],
            }
            for row in conn.execute("SELECT * FROM ws_scans ORDER BY id DESC")
        ]
        candidates = [
            {
                **{
                    key: value
                    for key, value in dict(row).items()
                    if key not in ("manifest_json", "metrics_json", "warnings_json")
                },
                "manifest": load_json(row["manifest_json"], None),
                "metrics": load_json(row["metrics_json"], None),
                "warnings": load_json(row["warnings_json"], []),
            }
            for row in conn.execute("SELECT * FROM ws_candidates ORDER BY id DESC")
        ]
        trace_analyses = [
            {
                **{
                    key: value
                    for key, value in dict(row).items()
                    if key not in ("payload_json", "score_json")
                },
                "payload": load_json(row["payload_json"], None),
                "score": load_json(row["score_json"], None),
            }
            for row in conn.execute("SELECT * FROM ws_trace_analyses ORDER BY id DESC")
        ]
        jobs = [
            {
                **{
                    key: value
                    for key, value in dict(row).items()
                    if key not in ("params_json", "result_json")
                },
                "params": load_json(row["params_json"], {}),
                "result": load_json(row["result_json"], None),
            }
            for row in conn.execute("SELECT * FROM ws_jobs ORDER BY id DESC LIMIT 50")
        ]
        audit_log = [
            {
                **{
                    key: value
                    for key, value in dict(row).items()
                    if key != "detail_json"
                },
                "detail": load_json(row["detail_json"], {}),
            }
            for row in conn.execute(
                "SELECT * FROM ws_audit_log ORDER BY id DESC LIMIT 250"
            )
        ]

        return {
            "schema_version": 1,
            "generated_at": utc_now(),
            "preview": True,
            "workspace": {
                "name": REPO_ROOT.name,
                "path": str(REPO_ROOT),
                "db_path": str(SOURCE_DB),
                "mode": "preview",
            },
            "app": {
                "version": APP_VERSION,
                "display_version": DISPLAY_VERSION,
                "brand": "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System",
                "name": "Forensic Workstation",
                "meta": ws_meta,
            },
            "sync": {
                "state": "synced",
                "last_synced_at": utc_now(),
                "data_version": seed_digest[:16],
                "source_commit": ws_meta.get("source_commit"),
                "message": "Browser preview loaded from the clean seed snapshot.",
                "changed": 0,
            },
            "health": {
                "integrity": integrity,
                "foreign_key_issues": fk_issues,
                "schema_version": int(migration_version),
                "audit": audit,
                "audit_ok": len(audit) == 0,
                "seed_sha256": seed_digest,
            },
            "stats": {
                "cases": counts.get("cases", 0),
                "runs": counts.get("runs", 0),
                "models": counts.get("models", 0),
                "active_models": sum(1 for m in models if m["active"]),
                "registry": len(model_registry),
                "datasets": counts.get("datasets", 0),
                "documents": counts.get("documents", 0),
                "features": counts.get("features", 0),
                "alerts": counts.get("alerts", 0),
                "artifacts": counts.get("artifacts", 0),
                "feature_values": counts.get("feature_values", 0),
                "scans": counts.get("ws_scans", 0),
                "candidates": counts.get("ws_candidates", 0),
                "trace_analyses": counts.get("ws_trace_analyses", 0),
            },
            "models": models,
            "registry": [
                {"model_id": key, **value} for key, value in sorted(model_registry.items())
            ],
            "datasets": datasets,
            "cases": cases,
            "runs": all_runs,
            "alerts": alerts,
            "artifacts": artifacts,
            "documents": documents,
            "timeline": timeline,
            "graph": {"nodes": nodes, "links": links},
            "tables": tables,
            "scans": scans,
            "candidates": candidates,
            "trace_analyses": trace_analyses,
            "jobs": jobs,
            "audit_log": audit_log,
        }
    finally:
        conn.close()


def main() -> None:
    seed_path, digest = create_seed()
    payload = build_preview(seed_path, digest)
    PUBLIC_DEV.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_DEV.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
    print(f"seed   : {seed_path} ({seed_path.stat().st_size:,} bytes, sha256 {digest[:16]}...)")
    print(f"preview: {PUBLIC_DEV} ({PUBLIC_DEV.stat().st_size:,} bytes)")
    print("stats  :", json.dumps(payload["stats"]))
    print("audit  :", "ok" if payload["health"]["audit_ok"] else payload["health"]["audit"])


if __name__ == "__main__":
    main()
