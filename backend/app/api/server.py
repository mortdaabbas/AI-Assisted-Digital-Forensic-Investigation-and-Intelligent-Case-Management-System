"""Tiny read-only HTTP API + UI server for the case database (stdlib only).

Run:
    python scripts/run_db_ui.py
"""
from __future__ import annotations

import json
import mimetypes
import re
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from app.db import db as db_module
from app.db import store

STATIC_DIR = Path(__file__).resolve().parent / "static"
PARSED_ROOT = db_module.PROJECT_ROOT / "data" / "parsed_json"
MAX_DOCUMENT_BYTES = 32 * 1024 * 1024


class DocumentTooLarge(ValueError):
    pass

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


def _one(query: dict[str, list[str]], key: str) -> str | None:
    values = query.get(key)
    if not values:
        return None
    value = values[0].strip()
    return value or None


def _int(query: dict[str, list[str]], key: str, default: int) -> int:
    value = _one(query, key)
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _float(query: dict[str, list[str]], key: str) -> float | None:
    value = _one(query, key)
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


def _label(query: dict[str, list[str]], key: str = "label") -> int | None:
    value = _one(query, key)
    if value in ("0", "1"):
        return int(value)
    return None


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _document_kind(name: str) -> str:
    lower = name.lower()
    if "features" in lower:
        return "features"
    if "summary" in lower:
        return "summary"
    return "parsed"


def _documents(
    q: str | None = None,
    case: str | None = None,
    kind: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """List JSON documents under data/parsed_json (read-only)."""
    if not PARSED_ROOT.exists():
        return {"items": [], "total": 0, "limit": limit, "offset": offset}

    items = []
    for path in PARSED_ROOT.rglob("*.json"):
        if not path.is_file():
            continue
        rel = path.relative_to(PARSED_ROOT)
        rel_text = str(rel).replace("\\", "/")
        case_name = rel.parts[0] if len(rel.parts) > 1 else "root"
        item_kind = _document_kind(path.name)
        if q and q.lower() not in rel_text.lower():
            continue
        if case and case_name != case:
            continue
        if kind and item_kind != kind:
            continue
        stat = path.stat()
        items.append(
            {
                "name": path.name,
                "path": rel_text,
                "case": case_name,
                "kind": item_kind,
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(
                    timespec="seconds"
                ),
            }
        )

    items.sort(key=lambda row: row["modified_at"], reverse=True)
    total = len(items)
    return {
        "items": items[offset : offset + limit],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _read_document(rel_path: str) -> dict:
    """Read one JSON document, refusing paths outside data/parsed_json."""
    root = PARSED_ROOT.resolve()
    target = (root / rel_path).resolve()
    if root not in target.parents:
        raise PermissionError("document path is outside data/parsed_json")
    if target.suffix.lower() != ".json" or not target.is_file():
        raise FileNotFoundError(f"JSON document not found: {rel_path}")
    if target.stat().st_size > MAX_DOCUMENT_BYTES:
        raise DocumentTooLarge(
            f"document is too large ({target.stat().st_size} bytes); "
            f"limit is {MAX_DOCUMENT_BYTES}"
        )
    return {
        "name": target.name,
        "path": str(target.relative_to(root)).replace("\\", "/"),
        "size_bytes": target.stat().st_size,
        "modified_at": datetime.fromtimestamp(target.stat().st_mtime).isoformat(
            timespec="seconds"
        ),
        "data": json.loads(target.read_text(encoding="utf-8-sig")),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "ForensicDB/1.0"

    # -- responses ---------------------------------------------------------
    def _send_json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json({"error": message}, status=status)

    def _serve_static(self, url_path: str) -> None:
        relative = "index.html" if url_path in ("", "/") else url_path.lstrip("/")
        target = (STATIC_DIR / relative).resolve()
        if STATIC_DIR not in target.parents or not target.is_file():
            self._send_error_json(404, "not found")
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header(
            "Content-Type",
            MIME_TYPES.get(target.suffix.lower())
            or mimetypes.guess_type(target.name)[0]
            or "application/octet-stream",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # -- routing -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        conn = None
        try:
            conn = db_module.connect(getattr(self.server, "db_path", None))
            payload, status = self._route_api(conn, path, query)
        except Exception as exc:  # pragma: no cover - local tool
            payload, status = {"error": str(exc)}, 500
        finally:
            if conn is not None:
                conn.close()

        self._send_json(payload, status=status)

    def _route_api(self, conn, path: str, query: dict[str, list[str]]):
        limit = _clamp(_int(query, "limit", 50), 1, 500)
        offset = max(0, _int(query, "offset", 0))

        if path == "/api/health":
            return {"ok": True}, 200

        if path == "/api/stats":
            stats = store.stats(
                conn, db_path=str(getattr(self.server, "db_path", ""))
            )
            return stats, 200

        if path == "/api/cases":
            return (
                store.search_cases(
                    conn,
                    q=_one(query, "q"),
                    label=_label(query),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/artifacts":
            return (
                store.search_artifacts(
                    conn,
                    q=_one(query, "q"),
                    family=_one(query, "family"),
                    ext=_one(query, "ext"),
                    case=_one(query, "case"),
                    label=_label(query),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/features":
            return (
                store.search_features(
                    conn,
                    case=_one(query, "case"),
                    engine=_one(query, "engine"),
                    name=_one(query, "name"),
                    min_value=_float(query, "min"),
                    max_value=_float(query, "max"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/runs":
            return (
                store.search_runs(
                    conn,
                    case=_one(query, "case"),
                    engine=_one(query, "engine"),
                    verdict=_one(query, "verdict"),
                    min_risk=_float(query, "min_risk"),
                    case_kind=_one(query, "kind"),
                    truth_label=_label(query, "truth"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path in ("/api/scoring", "/api/scoring/summary"):
            return store.evaluate_scoring(conn), 200

        if path == "/api/alerts":
            return (
                store.search_alerts(
                    conn,
                    severity=_one(query, "severity"),
                    rule=_one(query, "rule"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/models":
            return (
                store.search_models(
                    conn,
                    engine=_one(query, "engine"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/datasets":
            return (
                store.search_datasets(conn, limit=limit, offset=offset),
                200,
            )

        if path == "/api/results":
            return (
                store.search_documents(
                    conn,
                    q=_one(query, "q"),
                    kind=_one(query, "kind"),
                    engine=_one(query, "engine"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/documents":
            return (
                _documents(
                    q=_one(query, "q"),
                    case=_one(query, "case"),
                    kind=_one(query, "kind"),
                    limit=limit,
                    offset=offset,
                ),
                200,
            )

        if path == "/api/documents/read":
            rel_path = _one(query, "path")
            if not rel_path:
                return {"error": "missing path parameter"}, 400
            try:
                return _read_document(rel_path), 200
            except PermissionError as exc:
                return {"error": str(exc)}, 403
            except FileNotFoundError as exc:
                return {"error": str(exc)}, 404
            except DocumentTooLarge as exc:
                return {"error": str(exc)}, 413
            except json.JSONDecodeError as exc:
                return {"error": f"invalid JSON: {exc}"}, 422
            except ValueError as exc:
                return {"error": str(exc)}, 400

        match = re.fullmatch(r"/api/cases/(\d+)", path)
        if match:
            item = store.get_case(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "case not found"}, 404)

        match = re.fullmatch(r"/api/artifacts/(\d+)", path)
        if match:
            item = store.get_artifact(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "artifact not found"}, 404)

        match = re.fullmatch(r"/api/features/(\d+)", path)
        if match:
            item = store.get_feature(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "feature not found"}, 404)

        match = re.fullmatch(r"/api/models/(\d+)", path)
        if match:
            item = store.get_model(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "model not found"}, 404)

        match = re.fullmatch(r"/api/datasets/(\d+)", path)
        if match:
            item = store.get_dataset(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "dataset not found"}, 404)

        match = re.fullmatch(r"/api/results/(\d+)", path)
        if match:
            item = store.get_document(conn, int(match.group(1)))
            return (item, 200) if item else ({"error": "result not found"}, 404)

        return {"error": "unknown endpoint"}, 404

    # -- quiet logging -----------------------------------------------------
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def run(
    host: str = "127.0.0.1",
    port: int = 8765,
    db_path=None,
) -> None:
    resolved = db_module.init_db(db_path)
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.db_path = resolved
    print(f"Case DB : {resolved}")
    print(f"UI      : http://{host}:{port}")
    print("Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
