"""Storage and search helpers for the case database.

The DB is an append-only evidence ledger: features, models, runs, alerts and
artifact metadata are recorded here, while the original JSON/CSV files remain
the primary outputs. Nothing in the forensic pipeline depends on this module.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Iterable

ARTIFACT_FIELDS = (
    "family",
    "type",
    "name",
    "path",
    "ext",
    "sha256",
    "size_bytes",
    "modified_at",
    "metadata_json",
)


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------
def upsert_case(
    conn: sqlite3.Connection,
    name: str,
    label: int | None = None,
    os_version: str | None = None,
    source: str | None = None,
    notes: str | None = None,
    kind: str | None = None,
) -> int:
    conn.execute(
        """
        INSERT INTO cases(name, label, kind, os_version, source, notes)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            label      = COALESCE(excluded.label, cases.label),
            kind       = COALESCE(?, cases.kind),
            os_version = COALESCE(excluded.os_version, cases.os_version),
            source     = COALESCE(excluded.source, cases.source),
            notes      = COALESCE(excluded.notes, cases.notes)
        """,
        (name, label, kind or "case", os_version, source, notes, kind),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM cases WHERE name = ?", (name,)).fetchone()
    return int(row["id"])


def add_artifacts(
    conn: sqlite3.Connection, case_id: int, rows: Iterable[dict[str, Any]]
) -> int:
    payload = [
        (
            case_id,
            row.get("family"),
            row.get("type"),
            row.get("name"),
            row.get("path"),
            row.get("ext"),
            row.get("sha256"),
            row.get("size_bytes"),
            row.get("modified_at"),
            row.get("metadata_json"),
        )
        for row in rows
    ]
    if not payload:
        return 0
    conn.executemany(
        """
        INSERT OR IGNORE INTO artifacts(
            case_id, family, type, name, path, ext, sha256,
            size_bytes, modified_at, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        payload,
    )
    conn.commit()
    return len(payload)


def record_features(
    conn: sqlite3.Connection,
    case_id: int,
    engine: str,
    payload: dict[str, Any],
    schema_version: str | None = None,
) -> int:
    """Store a feature payload and a flattened row per feature value."""
    if not isinstance(payload, dict):
        raise TypeError("feature payload must be a dict")

    features = payload.get("features")
    if not isinstance(features, dict):
        features = payload

    completeness = payload.get("feature_completeness")
    missing = payload.get("missing_features")
    if schema_version is None:
        schema_version = payload.get("schema_version")

    payload_json = _json_dumps(payload)
    existing = conn.execute(
        "SELECT id FROM features WHERE case_id = ? AND engine = ? AND payload_json = ?",
        (case_id, engine, payload_json),
    ).fetchone()
    if existing:
        return int(existing["id"])

    cursor = conn.execute(
        """
        INSERT INTO features(case_id, engine, schema_version, payload_json,
                             completeness, missing_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            engine,
            schema_version,
            payload_json,
            completeness,
            _json_dumps(missing) if missing is not None else None,
        ),
    )
    feature_id = int(cursor.lastrowid)

    values: list[tuple[int, str, float | None, str | None]] = []
    for name, value in features.items():
        if value is None:
            continue
        if isinstance(value, bool):
            values.append((feature_id, name, float(value), str(value).lower()))
        elif isinstance(value, (int, float)):
            values.append((feature_id, name, float(value), None))
        elif isinstance(value, str):
            values.append((feature_id, name, None, value))
        else:
            values.append((feature_id, name, None, _json_dumps(value)))

    if values:
        conn.executemany(
            "INSERT INTO feature_values(feature_id, name, value_num, value_text) "
            "VALUES (?, ?, ?, ?)",
            values,
        )
    conn.commit()
    return feature_id


def record_model(
    conn: sqlite3.Connection,
    engine: str,
    version: str | None = None,
    path: str | None = None,
    sha256: str | None = None,
    params: dict[str, Any] | None = None,
    metrics: dict[str, Any] | None = None,
    trained_at: str | None = None,
    dataset_id: int | None = None,
    dataset_name: str | None = None,
    dataset_sha256: str | None = None,
    feature_schema_version: str | None = None,
    split: dict[str, Any] | None = None,
    code_commit: str | None = None,
    train_rows: int | None = None,
    test_rows: int | None = None,
    manifest_path: str | None = None,
    provenance_source: str | None = None,
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO models(
            engine, version, path, sha256, params_json, metrics_json,
            trained_at, dataset_id, dataset_name, dataset_sha256,
            feature_schema_version, split_json, code_commit, train_rows,
            test_rows, manifest_path, provenance_source
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            engine,
            version,
            path,
            sha256,
            _json_dumps(params) if params is not None else None,
            _json_dumps(metrics) if metrics is not None else None,
            trained_at,
            dataset_id,
            dataset_name,
            dataset_sha256,
            feature_schema_version,
            _json_dumps(split) if split is not None else None,
            code_commit,
            train_rows,
            test_rows,
            manifest_path,
            provenance_source,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


MODEL_PROVENANCE_COLUMNS = {
    "dataset_id": "dataset_id",
    "dataset_name": "dataset_name",
    "dataset_sha256": "dataset_sha256",
    "feature_schema_version": "feature_schema_version",
    "split": "split_json",
    "code_commit": "code_commit",
    "train_rows": "train_rows",
    "test_rows": "test_rows",
    "manifest_path": "manifest_path",
    "provenance_source": "provenance_source",
    "params": "params_json",
    "metrics": "metrics_json",
}
_JSON_MODEL_FIELDS = {"split", "params", "metrics"}


def update_model_provenance(
    conn: sqlite3.Connection, model_id: int, **fields: Any
) -> bool:
    """Update only the provenance fields supplied (None values are skipped)."""
    updates: list[str] = []
    values: list[Any] = []
    for key, value in fields.items():
        column = MODEL_PROVENANCE_COLUMNS.get(key)
        if column is None or value is None:
            continue
        if key in _JSON_MODEL_FIELDS and not isinstance(value, str):
            value = _json_dumps(value)
        updates.append(f"{column} = ?")
        values.append(value)
    if not updates:
        return False
    conn.execute(
        "UPDATE models SET " + ", ".join(updates) + " WHERE id = ?",
        values + [model_id],
    )
    conn.commit()
    return True


def record_run(
    conn: sqlite3.Connection,
    case_id: int | None,
    engine: str,
    model_id: int | None = None,
    config: dict[str, Any] | None = None,
    risk: float | None = None,
    verdict: str | None = None,
    reasons: Any = None,
    dataset_id: int | None = None,
    feature_id: int | None = None,
    source_document_id: int | None = None,
    external_id: str | None = None,
    thresholds: dict[str, Any] | None = None,
    feature_version: str | None = None,
    model_link: str | None = None,
    probability: float | None = None,
    ground_truth_label: int | None = None,
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO runs(
            case_id, engine, model_id, dataset_id, feature_id,
            source_document_id, external_id, config_json, thresholds_json,
            feature_version, model_link, risk, probability,
            ground_truth_label, verdict, reasons_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            engine,
            model_id,
            dataset_id,
            feature_id,
            source_document_id,
            external_id,
            _json_dumps(config) if config is not None else None,
            _json_dumps(thresholds) if thresholds is not None else None,
            feature_version,
            model_link,
            risk,
            probability,
            ground_truth_label,
            verdict,
            _json_dumps(reasons) if reasons is not None else None,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


_RUN_PROVENANCE_COLUMNS = {
    "model_id": "model_id",
    "dataset_id": "dataset_id",
    "feature_id": "feature_id",
    "source_document_id": "source_document_id",
    "external_id": "external_id",
    "thresholds": "thresholds_json",
    "feature_version": "feature_version",
    "model_link": "model_link",
    "probability": "probability",
    "ground_truth_label": "ground_truth_label",
}


def update_run_provenance(
    conn: sqlite3.Connection, run_id: int, **fields: Any
) -> bool:
    """Link an existing run to its model/dataset without changing its verdict."""
    updates: list[str] = []
    values: list[Any] = []
    for key, value in fields.items():
        column = _RUN_PROVENANCE_COLUMNS.get(key)
        if column is None or value is None:
            continue
        if key == "thresholds" and not isinstance(value, str):
            value = _json_dumps(value)
        updates.append(f"{column} = ?")
        values.append(value)
    if not updates:
        return False
    conn.execute(
        "UPDATE runs SET " + ", ".join(updates) + " WHERE id = ?",
        values + [run_id],
    )
    conn.commit()
    return True


def record_alert(
    conn: sqlite3.Connection,
    run_id: int,
    severity: str | None = None,
    rule: str | None = None,
    message: str | None = None,
    evidence: Any = None,
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO alerts(run_id, severity, rule, message, evidence_json)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            run_id,
            severity,
            rule,
            message,
            _json_dumps(evidence) if evidence is not None else None,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


def record_dataset(
    conn: sqlite3.Connection,
    name: str,
    path: str | None = None,
    rows: int | None = None,
    label_counts: dict[str, Any] | None = None,
) -> int:
    cursor = conn.execute(
        "INSERT INTO datasets(name, path, rows, label_counts_json) "
        "VALUES (?, ?, ?, ?)",
        (
            name,
            path,
            rows,
            _json_dumps(label_counts) if label_counts is not None else None,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid)


def upsert_dataset(
    conn: sqlite3.Connection,
    name: str,
    path: str | None = None,
    rows: int | None = None,
    label_counts: dict[str, Any] | None = None,
) -> tuple[int, bool]:
    """Insert or update a dataset row keyed by (name, path).

    Returns ``(dataset_id, created)`` where ``created`` is True when a new row
    was inserted and False when an existing row was updated. Only metadata is
    stored here; file contents and model blobs never live in this table.
    """
    existing = conn.execute(
        "SELECT id FROM datasets WHERE name = ? AND path IS ?", (name, path)
    ).fetchone()
    payload = _json_dumps(label_counts) if label_counts is not None else None

    if existing:
        dataset_id = int(existing["id"])
        conn.execute(
            "UPDATE datasets SET rows = ?, label_counts_json = ? WHERE id = ?",
            (rows, payload, dataset_id),
        )
        conn.commit()
        return dataset_id, False

    cursor = conn.execute(
        "INSERT INTO datasets(name, path, rows, label_counts_json) "
        "VALUES (?, ?, ?, ?)",
        (name, path, rows, payload),
    )
    conn.commit()
    return int(cursor.lastrowid), True


# ---------------------------------------------------------------------------
# Search
# ---------------------------------------------------------------------------
def _fts_query(query: str) -> str | None:
    tokens = re.findall(r"\w+", query, flags=re.UNICODE)
    if not tokens:
        return None
    return " AND ".join(f'"{token}"*' for token in tokens)


def _paged(
    conn: sqlite3.Connection,
    select_sql: str,
    count_sql: str,
    params: list[Any],
    limit: int,
    offset: int,
) -> dict[str, Any]:
    total = conn.execute(count_sql, params).fetchone()[0]
    rows = conn.execute(
        select_sql + " LIMIT ? OFFSET ?", params + [limit, offset]
    ).fetchall()
    return {
        "items": [_row_to_dict(row) for row in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


def search_cases(
    conn: sqlite3.Connection,
    q: str | None = None,
    label: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if q:
        where.append("(name LIKE ? OR source LIKE ? OR notes LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])
    if label is not None:
        where.append("label = ?")
        params.append(label)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT * FROM cases" + where_sql + " ORDER BY id DESC",
        "SELECT COUNT(*) FROM cases" + where_sql,
        params,
        limit,
        offset,
    )


def get_case(conn: sqlite3.Connection, case_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return _row_to_dict(row) if row else None


def search_artifacts(
    conn: sqlite3.Connection,
    q: str | None = None,
    family: str | None = None,
    ext: str | None = None,
    case: str | None = None,
    label: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []

    if q:
        fts = _fts_query(q)
        if fts:
            where.append(
                "a.id IN (SELECT rowid FROM artifact_fts "
                "WHERE artifact_fts MATCH ?)"
            )
            params.append(fts)
        else:
            where.append("(a.name LIKE ? OR a.path LIKE ?)")
            like = f"%{q}%"
            params.extend([like, like])
    if family:
        where.append("a.family = ?")
        params.append(family)
    if ext:
        where.append("LOWER(a.ext) = LOWER(?)")
        params.append(ext.lstrip("."))
    if case:
        where.append("c.name = ?")
        params.append(case)
    if label is not None:
        where.append("c.label = ?")
        params.append(label)

    base = " FROM artifacts a JOIN cases c ON c.id = a.case_id"
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT a.*, c.name AS case_name, c.label AS case_label"
        + base
        + where_sql
        + " ORDER BY a.id DESC",
        "SELECT COUNT(*)" + base + where_sql,
        params,
        limit,
        offset,
    )


def get_artifact(conn: sqlite3.Connection, artifact_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT a.*, c.name AS case_name, c.label AS case_label
        FROM artifacts a JOIN cases c ON c.id = a.case_id
        WHERE a.id = ?
        """,
        (artifact_id,),
    ).fetchone()
    return _row_to_dict(row) if row else None


def search_features(
    conn: sqlite3.Connection,
    case: str | None = None,
    engine: str | None = None,
    name: str | None = None,
    min_value: float | None = None,
    max_value: float | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []

    if case:
        where.append("c.name = ?")
        params.append(case)
    if engine:
        where.append("f.engine = ?")
        params.append(engine)
    if name:
        sub = ["fv.feature_id = f.id", "fv.name = ?"]
        sub_params: list[Any] = [name]
        if min_value is not None:
            sub.append("fv.value_num >= ?")
            sub_params.append(min_value)
        if max_value is not None:
            sub.append("fv.value_num <= ?")
            sub_params.append(max_value)
        where.append("EXISTS (SELECT 1 FROM feature_values fv WHERE "
                     + " AND ".join(sub) + ")")
        params.extend(sub_params)

    base = " FROM features f JOIN cases c ON c.id = f.case_id"
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    result = _paged(
        conn,
        "SELECT f.*, c.name AS case_name, c.label AS case_label"
        + base
        + where_sql
        + " ORDER BY f.id DESC",
        "SELECT COUNT(*)" + base + where_sql,
        params,
        limit,
        offset,
    )
    for item in result["items"]:
        try:
            item["payload"] = json.loads(item.pop("payload_json"))
        except (TypeError, ValueError):
            item["payload"] = None
    return result


def get_feature(conn: sqlite3.Connection, feature_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT f.*, c.name AS case_name, c.label AS case_label
        FROM features f JOIN cases c ON c.id = f.case_id
        WHERE f.id = ?
        """,
        (feature_id,),
    ).fetchone()
    if not row:
        return None
    item = _row_to_dict(row)
    try:
        item["payload"] = json.loads(item.pop("payload_json"))
    except (TypeError, ValueError):
        item["payload"] = None
    values = conn.execute(
        "SELECT name, value_num, value_text FROM feature_values "
        "WHERE feature_id = ? ORDER BY name",
        (feature_id,),
    ).fetchall()
    item["values"] = [_row_to_dict(value) for value in values]
    return item


def search_runs(
    conn: sqlite3.Connection,
    case: str | None = None,
    engine: str | None = None,
    verdict: str | None = None,
    min_risk: float | None = None,
    case_kind: str | None = None,
    truth_label: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if case:
        where.append("c.name = ?")
        params.append(case)
    if engine:
        where.append("r.engine = ?")
        params.append(engine)
    if verdict:
        where.append("UPPER(r.verdict) = UPPER(?)")
        params.append(verdict)
    if min_risk is not None:
        where.append("r.risk >= ?")
        params.append(min_risk)
    if case_kind:
        where.append("COALESCE(c.kind, 'case') = ?")
        params.append(case_kind)
    if truth_label is not None:
        where.append("r.ground_truth_label = ?")
        params.append(truth_label)

    base = (
        " FROM runs r LEFT JOIN cases c ON c.id = r.case_id "
        "LEFT JOIN models m ON m.id = r.model_id "
        "LEFT JOIN documents d ON d.id = r.source_document_id"
    )
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT r.*, c.name AS case_name, c.kind AS case_kind, "
        "m.version AS model_version, m.retired_at AS model_retired_at, "
        "m.feature_schema_version AS model_feature_schema_version, "
        "d.name AS source_document"
        + base
        + where_sql
        + " ORDER BY r.id DESC",
        "SELECT COUNT(*)" + base + where_sql,
        params,
        limit,
        offset,
    )


def search_alerts(
    conn: sqlite3.Connection,
    severity: str | None = None,
    rule: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if severity:
        where.append("UPPER(a.severity) = UPPER(?)")
        params.append(severity)
    if rule:
        where.append("a.rule = ?")
        params.append(rule)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT a.*, r.case_id, r.engine, r.risk, r.verdict "
        "FROM alerts a LEFT JOIN runs r ON r.id = a.run_id"
        + where_sql
        + " ORDER BY a.id DESC",
        "SELECT COUNT(*) FROM alerts a" + where_sql,
        params,
        limit,
        offset,
    )


def search_models(
    conn: sqlite3.Connection,
    engine: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if engine:
        where.append("m.engine = ?")
        params.append(engine)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT m.*, r.role AS registry_role, r.activated_at AS activated_at "
        "FROM models m LEFT JOIN model_registry r ON r.model_id = m.id"
        + where_sql
        + " ORDER BY m.id DESC",
        "SELECT COUNT(*) FROM models m" + where_sql,
        params,
        limit,
        offset,
    )


def get_model(conn: sqlite3.Connection, model_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM models WHERE id = ?", (model_id,)).fetchone()
    return _row_to_dict(row) if row else None


def upsert_model_registry(
    conn: sqlite3.Connection,
    engine: str,
    model_id: int,
    role: str = "default",
) -> None:
    """Point an engine/role at a model, preserving its original activate time."""
    conn.execute(
        """
        INSERT INTO model_registry(model_id, engine, role)
        VALUES (?, ?, ?)
        ON CONFLICT(engine, role) DO UPDATE SET
            model_id = excluded.model_id,
            activated_at = CASE
                WHEN model_registry.model_id = excluded.model_id
                THEN model_registry.activated_at
                ELSE datetime('now')
            END
        """,
        (model_id, engine, role),
    )
    conn.commit()


def get_registered_model(
    conn: sqlite3.Connection, engine: str, role: str = "default"
) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT m.*
        FROM model_registry r
        JOIN models m ON m.id = r.model_id
        WHERE r.engine = ? AND r.role = ?
        """,
        (engine, role),
    ).fetchone()
    return _row_to_dict(row) if row else None


def list_model_registry(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT m.*, r.role AS registry_role, r.activated_at AS activated_at
        FROM model_registry r
        JOIN models m ON m.id = r.model_id
        ORDER BY r.engine, r.role
        """
    ).fetchall()
    return [_row_to_dict(row) for row in rows]


def search_datasets(
    conn: sqlite3.Connection,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    return _paged(
        conn,
        "SELECT * FROM datasets ORDER BY id DESC",
        "SELECT COUNT(*) FROM datasets",
        [],
        limit,
        offset,
    )


def get_dataset(conn: sqlite3.Connection, dataset_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,)).fetchone()
    return _row_to_dict(row) if row else None


def get_dataset_by_name(conn: sqlite3.Connection, name: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM datasets WHERE name = ? ORDER BY id LIMIT 1", (name,)
    ).fetchone()
    return _row_to_dict(row) if row else None


# ---------------------------------------------------------------------------
# Imported results/documents
# ---------------------------------------------------------------------------
def upsert_document(
    conn: sqlite3.Connection,
    name: str,
    path: str,
    kind: str,
    engine: str | None = None,
    case_id: int | None = None,
    size_bytes: int | None = None,
    sha256: str | None = None,
    modified_at: str | None = None,
    payload: Any = None,
    metadata: Any = None,
) -> tuple[int, bool]:
    """Insert or update an imported result keyed by its path.

    Only metadata and small JSON payloads belong here. Parsers, raw images and
    model blobs are never copied into the database.
    """
    payload_json = _json_dumps(payload) if payload is not None else None
    metadata_json = _json_dumps(metadata) if metadata is not None else None
    existing = conn.execute(
        "SELECT id FROM documents WHERE path = ?", (path,)
    ).fetchone()
    if existing:
        document_id = int(existing["id"])
        conn.execute(
            """
            UPDATE documents
               SET name = ?, kind = ?, engine = ?, case_id = ?, size_bytes = ?,
                   sha256 = ?, modified_at = ?, imported_at = datetime('now'),
                   payload_json = ?, metadata_json = ?
             WHERE id = ?
            """,
            (
                name, kind, engine, case_id, size_bytes, sha256, modified_at,
                payload_json, metadata_json, document_id,
            ),
        )
        conn.commit()
        return document_id, False

    cursor = conn.execute(
        """
        INSERT INTO documents(name, path, kind, engine, case_id, size_bytes,
                              sha256, modified_at, payload_json, metadata_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            name, path, kind, engine, case_id, size_bytes, sha256,
            modified_at, payload_json, metadata_json,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid), True


def search_documents(
    conn: sqlite3.Connection,
    q: str | None = None,
    kind: str | None = None,
    engine: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if q:
        where.append("(name LIKE ? OR path LIKE ? OR metadata_json LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])
    if kind:
        where.append("kind = ?")
        params.append(kind)
    if engine:
        where.append("engine = ?")
        params.append(engine)
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    return _paged(
        conn,
        "SELECT id, name, path, kind, engine, case_id, size_bytes, sha256, "
        "modified_at, imported_at, metadata_json FROM documents"
        + where_sql
        + " ORDER BY id DESC",
        "SELECT COUNT(*) FROM documents" + where_sql,
        params,
        limit,
        offset,
    )


def get_document(conn: sqlite3.Connection, document_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM documents WHERE id = ?", (document_id,)).fetchone()
    if not row:
        return None
    item = _row_to_dict(row)
    for raw_key, parsed_key in (
        ("payload_json", "payload"),
        ("metadata_json", "metadata"),
    ):
        raw = item.pop(raw_key, None)
        if raw is None:
            item[parsed_key] = None
            continue
        try:
            item[parsed_key] = json.loads(raw)
        except (TypeError, ValueError):
            item[parsed_key] = raw
    return item


# ---------------------------------------------------------------------------
# Scoring evaluation
# ---------------------------------------------------------------------------
SCORING_THRESHOLDS = {
    "malicious": 80.0,
    "suspicious_high": 65.0,
    "suspicious_medium": 55.0,
}
SCORING_VERDICTS = ("MALICIOUS", "SUSPICIOUS", "BENIGN")


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def _threshold_verdict(risk: float | None) -> str | None:
    if risk is None:
        return None
    if risk >= SCORING_THRESHOLDS["malicious"]:
        return "MALICIOUS"
    if risk >= SCORING_THRESHOLDS["suspicious_medium"]:
        return "SUSPICIOUS"
    return "BENIGN"


def _binary_metrics(
    rows: list[dict[str, Any]], positive_verdicts: set[str], policy: str
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for row in rows:
        predicted = row["threshold_verdict"]
        if predicted is None:
            continue
        positive = predicted in positive_verdicts
        if row["truth_label"] == 1 and positive:
            tp += 1
        elif row["truth_label"] == 1:
            fn += 1
        elif positive:
            fp += 1
        else:
            tn += 1

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    f1 = None
    if precision is not None and recall is not None and precision + recall > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)

    return {
        "policy": policy,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1": f1,
        "accuracy": _ratio(tp + tn, tp + tn + fp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
    }


def _scope_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    stored = {verdict: 0 for verdict in (*SCORING_VERDICTS, "UNKNOWN")}
    derived = {verdict: 0 for verdict in SCORING_VERDICTS}
    matrix = {
        "malicious": {verdict: 0 for verdict in SCORING_VERDICTS},
        "benign": {verdict: 0 for verdict in SCORING_VERDICTS},
    }
    truth = {"malicious": 0, "benign": 0}
    mismatch = 0

    for row in rows:
        truth_key = "malicious" if row["truth_label"] == 1 else "benign"
        truth[truth_key] += 1
        stored_verdict = row["stored_verdict"] or "UNKNOWN"
        stored[stored_verdict] = stored.get(stored_verdict, 0) + 1
        predicted = row["threshold_verdict"]
        if predicted is None:
            continue
        derived[predicted] += 1
        matrix[truth_key][predicted] += 1
        if stored_verdict != "UNKNOWN" and stored_verdict != predicted:
            mismatch += 1

    return {
        "n": len(rows),
        "truth": truth,
        "stored_verdicts": stored,
        "threshold_verdicts": derived,
        "verdict_matrix": matrix,
        "strict": _binary_metrics(rows, {"MALICIOUS"}, "MALICIOUS"),
        "alert": _binary_metrics(
            rows, {"MALICIOUS", "SUSPICIOUS"}, "MALICIOUS+SUSPICIOUS"
        ),
        "stored_threshold_mismatches": mismatch,
    }


def evaluate_scoring(conn: sqlite3.Connection) -> dict[str, Any]:
    """Evaluate imported scoring runs against their ground-truth labels.

    Verdicts are derived from each run's risk with the project thresholds so
    the reported metrics describe the actual operating policy. Ground truth
    comes only from the imported scoring exports. This is a benchmark view,
    not a substitute for training metrics.
    """
    raw_rows = conn.execute(
        """
        SELECT r.id AS run_id, r.external_id, r.engine, r.risk, r.probability,
               r.verdict, r.ground_truth_label, r.model_link,
               c.name AS case_name, c.kind AS case_kind,
               m.version AS model_version, d.name AS source_document
        FROM runs r
        LEFT JOIN cases c ON c.id = r.case_id
        LEFT JOIN models m ON m.id = r.model_id
        LEFT JOIN documents d ON d.id = r.source_document_id
        WHERE r.external_id IS NOT NULL
          AND r.ground_truth_label IN (0, 1)
        ORDER BY r.engine, r.external_id, r.id
        """
    ).fetchall()

    rows: list[dict[str, Any]] = []
    for raw in raw_rows:
        risk = raw["risk"]
        if risk is None and raw["probability"] is not None:
            risk = round(float(raw["probability"]) * 100.0, 2)
        risk = float(risk) if risk is not None else None
        external_id = raw["external_id"] or ""
        capture = external_id.split(":", 1)[1] if ":" in external_id else external_id
        stored_verdict = str(raw["verdict"] or "").upper() or None
        rows.append(
            {
                "run_id": int(raw["run_id"]),
                "external_id": external_id,
                "capture": capture,
                "case_name": raw["case_name"],
                "case_kind": raw["case_kind"],
                "engine": raw["engine"],
                "risk": risk,
                "probability": raw["probability"],
                "stored_verdict": stored_verdict,
                "threshold_verdict": _threshold_verdict(risk),
                "truth_label": int(raw["ground_truth_label"]),
                "truth": (
                    "malicious" if int(raw["ground_truth_label"]) == 1 else "benign"
                ),
                "model_version": raw["model_version"],
                "model_link": raw["model_link"],
                "source_document": raw["source_document"],
            }
        )

    evaluable = [row for row in rows if row["threshold_verdict"] is not None]
    engines: dict[str, list[dict[str, Any]]] = {}
    for row in evaluable:
        engines.setdefault(row["engine"] or "unknown", []).append(row)

    captures = {
        row["case_name"]
        for row in rows
        if row["case_name"]
    }
    source_documents = sorted(
        {
            row["source_document"]
            for row in rows
            if row["source_document"]
        }
    )
    labelled_runs = len(rows)
    note = (
        "Threshold evaluation on a small labelled benchmark "
        f"({labelled_runs} runs from {len(captures)} captures). "
        "Do not treat it as a general model-quality claim."
        if labelled_runs
        else "No labelled scoring runs imported yet."
    )

    return {
        "thresholds": dict(SCORING_THRESHOLDS),
        "method": (
            "Verdicts are derived from run risk using the project thresholds; "
            "ground truth comes from the imported scoring export."
        ),
        "sample": {
            "labelled_runs": labelled_runs,
            "evaluated_runs": len(evaluable),
            "captures": len(captures),
            "engines": sorted(engines),
            "truth": {
                "malicious": sum(1 for row in rows if row["truth_label"] == 1),
                "benign": sum(1 for row in rows if row["truth_label"] == 0),
            },
            "source_documents": source_documents,
            "note": note,
        },
        "overall": _scope_summary(evaluable),
        "engines": {
            engine: _scope_summary(items)
            for engine, items in sorted(engines.items())
        },
        "mismatches": [
            row for row in evaluable
            if row["stored_verdict"]
            and row["stored_verdict"] != row["threshold_verdict"]
        ],
        "items": rows,
    }


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
def stats(conn: sqlite3.Connection, db_path: str | None = None) -> dict[str, Any]:
    def count(table: str) -> int:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def count_where(sql: str) -> int:
        return int(conn.execute(f"SELECT COUNT(*) FROM {sql}").fetchone()[0])

    labels = {"malicious": 0, "benign": 0, "unlabeled": 0}
    for row in conn.execute(
        "SELECT label, COUNT(*) AS n FROM cases "
        "WHERE COALESCE(kind, 'case') != 'capture' GROUP BY label"
    ):
        if row["label"] == 1:
            labels["malicious"] = int(row["n"])
        elif row["label"] == 0:
            labels["benign"] = int(row["n"])
        else:
            labels["unlabeled"] = int(row["n"])

    verdicts: dict[str, int] = {}
    for row in conn.execute(
        "SELECT COALESCE(verdict, 'UNKNOWN') AS v, COUNT(*) AS n "
        "FROM runs GROUP BY v ORDER BY n DESC"
    ):
        verdicts[row["v"]] = int(row["n"])

    families = [
        {"family": row["family"] or "unknown", "count": int(row["n"])}
        for row in conn.execute(
            "SELECT family, COUNT(*) AS n FROM artifacts "
            "GROUP BY family ORDER BY n DESC LIMIT 12"
        )
    ]

    return {
        "db_path": db_path,
        "cases": count_where("cases WHERE COALESCE(kind, 'case') != 'capture'"),
        "captures": count_where("cases WHERE kind = 'capture'"),
        "cases_total": count("cases"),
        "artifacts": count("artifacts"),
        "features": count("features"),
        "runs": count("runs"),
        "alerts": count("alerts"),
        "models": count("models"),
        "models_active": count_where("models WHERE retired_at IS NULL"),
        "datasets": count("datasets"),
        "results": count("documents"),
        "models_with_manifest": int(conn.execute(
            "SELECT COUNT(*) FROM models WHERE manifest_path IS NOT NULL"
        ).fetchone()[0]),
        "models_with_metrics": int(conn.execute(
            "SELECT COUNT(*) FROM models WHERE metrics_json IS NOT NULL"
        ).fetchone()[0]),
        "runs_with_model": int(conn.execute(
            "SELECT COUNT(*) FROM runs WHERE model_id IS NOT NULL"
        ).fetchone()[0]),
        "runs_with_thresholds": int(conn.execute(
            "SELECT COUNT(*) FROM runs WHERE thresholds_json IS NOT NULL"
        ).fetchone()[0]),
        "runs_with_external_id": int(conn.execute(
            "SELECT COUNT(*) FROM runs WHERE external_id IS NOT NULL"
        ).fetchone()[0]),
        "runs_with_ground_truth": int(conn.execute(
            "SELECT COUNT(*) FROM runs WHERE ground_truth_label IS NOT NULL"
        ).fetchone()[0]),
        "labels": labels,
        "verdicts": verdicts,
        "families": families,
    }
