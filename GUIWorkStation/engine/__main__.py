"""Stdio JSON-lines entrypoint for the AI-Assisted Digital Forensic Investigation and Intelligent Case Management System Python sidecar.

The Rust host spawns this process once per job (or once for a capability
probe), writes a single JSON request line to stdin, and reads JSON event lines
from stdout. Every event carries the ``job_id`` supplied by the host.

Protocol (one JSON object per stdout line):
  {"type": "phase", "job_id", "phase", "label", "progress"?}
  {"type": "progress", "job_id", "progress", "label"?}
  {"type": "log", "job_id", "level", "message"}
  {"type": "result", "job_id", "data": <result>}
  {"type": "error", "job_id", "message"}
  {"type": "done", "job_id", "ok": true|false}

Nothing is ever written to stdout except protocol lines; diagnostics go to
stderr so a crash still leaves the stream parseable.
"""
from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))


def _configure_stdio() -> None:
    """Keep the JSON-lines protocol valid UTF-8 regardless of Windows locale."""
    for stream, errors in (
        (sys.stdin, "replace"),
        (sys.stdout, "backslashreplace"),
        (sys.stderr, "backslashreplace"),
    ):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors=errors, newline="\n")
            except (AttributeError, OSError, ValueError):
                pass


_configure_stdio()


def _emit_line(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=True, default=str) + "\n")
    sys.stdout.flush()


def _emit_capabilities(job_id: str) -> int:
    from capabilities import probe_capabilities
    from context import Emitter

    emitter = Emitter(job_id)
    try:
        capabilities = probe_capabilities(run_probes=True)
        emitter.result(capabilities)
        emitter.done(True)
        return 0
    except Exception as error:  # noqa: BLE001
        traceback.print_exc(file=sys.stderr)
        emitter.error(f"Capability probe failed: {error}")
        emitter.done(False)
        return 1


def _dispatch(request: dict[str, Any]) -> int:
    from context import Emitter, JobContext, JobError
    from ioc_layer import (
        run_ioc_import,
        run_ioc_query,
        run_ioc_scan,
        run_ioc_status,
    )
    from machine_scan import run_machine_scan
    from scoring import run_test_batch, run_test_single
    from trace_scoring import run_trace_extract, run_trace_test
    from trace_train import run_train_trace
    from train import run_train

    job_id = str(request.get("job_id") or "job")
    action = str(request.get("action") or "").strip().lower()
    if action == "capabilities" or request.get("kind") == "capabilities":
        return _emit_capabilities(job_id)

    emitter = Emitter(job_id)
    kind = str(request.get("kind") or "").strip().lower()
    handlers: dict[str, Callable[[JobContext], dict[str, Any]]] = {
        "train": run_train,
        "test_single": run_test_single,
        "test_batch": run_test_batch,
        "machine_scan": run_machine_scan,
        "trace_extract": run_trace_extract,
        "trace_train": run_train_trace,
        "trace_test": run_trace_test,
        "ioc_import": run_ioc_import,
        "ioc_scan": run_ioc_scan,
        "ioc_status": run_ioc_status,
        "ioc_query": run_ioc_query,
    }
    handler = handlers.get(kind)
    if handler is None:
        emitter.error(f"Unsupported job kind: {kind!r}")
        emitter.done(False)
        return 2

    try:
        ctx = JobContext(request, emitter)
        result = handler(ctx)
    except JobError as error:
        emitter.error(str(error))
        emitter.done(False)
        return 1
    except Exception as error:  # noqa: BLE001
        traceback.print_exc(file=sys.stderr)
        emitter.error(f"{type(error).__name__}: {error}")
        emitter.done(False)
        return 1
    emitter.result(result)
    emitter.done(True)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--capabilities" in args:
        return _emit_capabilities("capabilities")
    raw = sys.stdin.readline()
    if not raw or not raw.strip():
        sys.stderr.write("forensic-engine: expected one JSON request line on stdin\n")
        return 2
    try:
        request = json.loads(raw)
    except json.JSONDecodeError as error:
        sys.stderr.write(f"forensic-engine: invalid JSON request: {error}\n")
        return 2
    if not isinstance(request, dict):
        sys.stderr.write("forensic-engine: request must be a JSON object\n")
        return 2
    return _dispatch(request)


if __name__ == "__main__":
    raise SystemExit(main())
