"""Offline builder for the Behavior Trace ``trace-behavior-v1`` feature store.

Streams extracted WinMET/MALVADA CAPE JSON report folders (or single report
files) through the pure-stdlib ``trace_parser`` + ``trace_features`` modules
and writes compact feature-store rows (``.jsonl`` / ``.jsonl.gz`` /
``.csv`` / ``.csv.gz``) that Training Studio's trace engine can train on
directly.  This developer script is NOT shipped in the installer and no raw
report data or feature store is ever committed to the repository.

Resume behaviour
----------------
By default the output file is appended to.  Rows already present are indexed
by ``sample_sha256`` (the required dedupe key); a file that was already
imported at the same ``source`` path with the same raw ``report_sha256`` is
skipped without parsing again, which makes resuming after an interruption on
a ~154 GB extracted WinMET volume cheap.  Within a run the first occurrence
of a ``sample_sha256`` wins and later duplicates are counted and skipped.

Extract the WinMET ``.7z`` archives first (Zenodo password: ``infected``);
``.7z`` files are never read directly.

Examples
--------
    python scripts\\build_trace_dataset.py D:\\winmet\\extracted\\reports ^
        -o D:\\datasets\\trace_feature_store.jsonl

    python scripts\\build_trace_dataset.py D:\\winmet\\volume1\\reports ^
        D:\\winmet\\volume2\\reports ^
        --consensus-labels D:\\winmet\\reports_consensus_label.json ^
        --label-source avclass ^
        --max-files 5000 ^
        -o D:\\datasets\\trace_feature_store.csv.gz
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = PROJECT_ROOT / "GUIWorkStation" / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from trace_features import TRACE_FEATURE_NAMES, TRACE_FEATURE_SCHEMA  # noqa: E402
from trace_parser import (  # noqa: E402
    MAX_REPORT_BYTES,
    TraceParseError,
    analyze_report,
    canonical_family,
    find_consensus_file,
    iter_report_paths,
    load_consensus_labels,
    read_report_file,
    select_label,
)

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_LABEL_COLUMNS = ("label", "family", "family_label", "class", "family_name")
_SAMPLE_COLUMNS = ("sample_sha256", "sample_sha", "sha256")
_FORMATS = {".jsonl": ("jsonl", False), ".jsonl.gz": ("jsonl", True), ".csv": ("csv", False), ".csv.gz": ("csv", True)}
META_COLUMNS = ("sample_sha256", "label", "label_source", "report_sha256", "source")
CSV_COLUMNS = list(META_COLUMNS) + list(TRACE_FEATURE_NAMES)
_FLUSH_EVERY = 25
_MAX_ERRORS = 25


class BuildError(RuntimeError):
    """Fatal configuration or output-state error (nothing safe to continue)."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _output_format(path: Path) -> tuple[str, bool]:
    name = path.name.lower()
    for suffix in (".jsonl.gz", ".csv.gz", ".jsonl", ".csv"):
        if name.endswith(suffix):
            fmt, gz = _FORMATS[suffix]
            return fmt, gz
    raise BuildError(
        f"Unsupported output name {path.name!r}; use a .jsonl, .jsonl.gz, .csv or .csv.gz suffix."
    )


def _open_text_read(path: Path):
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8-sig", newline="")
    return path.open("r", encoding="utf-8-sig", newline="")


def _open_text_append(path: Path, gz: bool, *, new_file: bool):
    mode = "wt" if new_file else "at"
    if gz:
        return gzip.open(path, mode, encoding="utf-8", newline="")
    return path.open(mode, encoding="utf-8", newline="")


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value.strip()))


def _canonical_sha(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    return text if _HEX64.match(text) else None


def _is_na_only(entry: Any) -> bool:
    if not isinstance(entry, Mapping):
        return False
    values = [
        str(entry.get("avclass") or "").strip().casefold(),
        str(entry.get("cape") or "").strip().casefold(),
    ]
    return all(value in {"", "(n/a)", "n/a"} for value in values)


def _load_records_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        with _open_text_read(path) as handle:
            for line_number, line in enumerate(handle, start=1):
                text = line.strip()
                if not text:
                    continue
                try:
                    item = json.loads(text)
                except (json.JSONDecodeError, ValueError) as error:
                    raise BuildError(f"{path.name} line {line_number} is not valid JSON: {error}") from error
                if not isinstance(item, dict):
                    raise BuildError(f"{path.name} line {line_number} must be a JSON object.")
                records.append(item)
    except (OSError, UnicodeDecodeError, EOFError) as error:
        raise BuildError(f"Could not read {path.name}: {error}") from error
    return records


# ---------------------------------------------------------------------------
# Existing output (resume index)
# ---------------------------------------------------------------------------
class ExistingOutput:
    """Index of rows already written to the output feature store."""

    def __init__(self) -> None:
        self.hashes: dict[str, str] = {}  # sample_sha256 -> canonical label
        self.file_pairs: set[tuple[str, str]] = set()  # (source, report_sha256)
        self.sources: set[str] = set()
        self.row_count = 0


def _load_existing_jsonl(path: Path) -> ExistingOutput:
    existing = ExistingOutput()
    try:
        with _open_text_read(path) as handle:
            for line_number, line in enumerate(handle, start=1):
                text = line.strip()
                if not text:
                    continue
                try:
                    record = json.loads(text)
                except (json.JSONDecodeError, ValueError) as error:
                    raise BuildError(
                        f"Existing output {path.name} line {line_number} is not valid JSON ({error}). "
                        "Use --no-resume to rebuild the file."
                    ) from error
                if not isinstance(record, Mapping):
                    raise BuildError(f"Existing output {path.name} line {line_number} is not an object.")
                sha = _canonical_sha(record.get("sample_sha256"))
                label = canonical_family(record.get("label"))
                features = record.get("features")
                if sha is None or label is None or not isinstance(features, Mapping):
                    raise BuildError(
                        f"Existing output {path.name} line {line_number} does not carry sample_sha256/label/features. "
                        "Use --no-resume to rebuild the file."
                    )
                missing = [name for name in TRACE_FEATURE_NAMES if name not in features]
                if missing:
                    raise BuildError(
                        f"Existing output {path.name} line {line_number} is missing {len(missing)} trace-behavior-v1 "
                        "feature(s). Use --no-resume to rebuild the file."
                    )
                existing.hashes.setdefault(sha, label)
                existing.row_count += 1
                source = record.get("source")
                digest = _canonical_sha(record.get("report_sha256"))
                if isinstance(source, str) and source and digest:
                    existing.file_pairs.add((source, digest))
                    existing.sources.add(source)
    except (OSError, UnicodeDecodeError, EOFError) as error:
        raise BuildError(f"Could not read existing output {path.name}: {error}") from error
    return existing


def _load_existing_csv(path: Path) -> ExistingOutput:
    existing = ExistingOutput()
    try:
        with _open_text_read(path) as handle:
            reader = csv.DictReader(handle)
            columns = list(reader.fieldnames or [])
            if columns != CSV_COLUMNS:
                raise BuildError(
                    f"Existing CSV output {path.name} does not match the {TRACE_FEATURE_SCHEMA} column layout. "
                    "Use --no-resume to rebuild the file."
                )
            for row_number, row in enumerate(reader, start=2):
                if not any((value or "").strip() for value in row.values()):
                    continue
                sha = _canonical_sha(row.get("sample_sha256"))
                label = canonical_family(row.get("label"))
                if sha is None or label is None:
                    raise BuildError(
                        f"Existing CSV output {path.name} row {row_number} has an invalid sample_sha256/label. "
                        "Use --no-resume to rebuild the file."
                    )
                existing.hashes.setdefault(sha, label)
                existing.row_count += 1
                source = (row.get("source") or "").strip()
                digest = _canonical_sha(row.get("report_sha256"))
                if source and digest:
                    existing.file_pairs.add((source, digest))
                    existing.sources.add(source)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise BuildError(f"Could not read existing CSV output {path.name}: {error}") from error
    return existing


def load_existing_output(path: Path, fmt: str) -> ExistingOutput:
    if not path.exists() or path.stat().st_size == 0:
        return ExistingOutput()
    return _load_existing_jsonl(path) if fmt == "jsonl" else _load_existing_csv(path)


# ---------------------------------------------------------------------------
# Release labels (consensus / external label map)
# ---------------------------------------------------------------------------
def load_external_label_map(path: Path, label_source_mode: str) -> dict[str, str]:
    """Load explicit SHA-256 -> family labels from JSON (object) or JSONL."""
    lower_name = path.name.lower()
    if not path.is_file():
        raise BuildError(f"Labels file not found: {path}")
    try:
        if lower_name.endswith(".jsonl") or lower_name.endswith(".jsonl.gz"):
            labels: dict[str, str] = {}
            for record in _load_records_jsonl(path):
                sha = _canonical_sha(
                    record.get("sample_sha256", record.get("sample_sha", record.get("sha256")))
                )
                if sha is None:
                    continue
                raw_label = None
                for column in _LABEL_COLUMNS:
                    if column in record:
                        raw_label = record.get(column)
                        break
                canonical = canonical_family(raw_label)
                if canonical:
                    labels[sha] = canonical
            return labels
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except BuildError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise BuildError(f"Could not read labels file {path.name}: {error}") from error
    if not isinstance(payload, dict):
        raise BuildError(f"Labels file {path.name} must be a JSON object keyed by sample SHA-256 or JSONL.")
    labels = {}
    for raw_key, value in payload.items():
        sha = _canonical_sha(raw_key)
        if sha is None:
            continue
        canonical: str | None = None
        if isinstance(value, Mapping):
            for field in ("label", "family", "family_label", "class"):
                if field in value:
                    canonical = canonical_family(value.get(field))
                    break
            else:
                av = canonical_family(value.get("avclass"))
                cape = canonical_family(value.get("cape"))
                canonical = (cape or av) if label_source_mode == "cape" else (av or cape)
        elif isinstance(value, str):
            canonical = canonical_family(value)
        if canonical:
            labels[sha] = canonical
    return labels


# ---------------------------------------------------------------------------
# Input plan
# ---------------------------------------------------------------------------
class InputPlan:
    def __init__(self, root: Path, files: list[Path], prefix: str | None) -> None:
        self.root = root
        self.files = files
        self.prefix = prefix
        self.consensus_path: Path | None = None
        self.consensus: dict[str, dict[str, str]] = {}
        self.archives_found = 0

    def source_key(self, path: Path) -> str:
        if self.prefix is None:
            return path.name if self.root.is_file() else path.relative_to(self.root).as_posix()
        relative = path.name if self.root.is_file() else path.relative_to(self.root).as_posix()
        return f"{self.prefix}/{relative}"


def build_input_plans(inputs: list[str], explicit_consensus: Path | None, explicit_labels: Path | None) -> list[InputPlan]:
    missing = [value for value in inputs if not Path(value).exists()]
    if missing:
        raise BuildError("Input path(s) not found: " + ", ".join(missing))
    directories = [Path(value) for value in inputs if Path(value).is_dir()]
    multi = len(inputs) > 1
    plans: list[InputPlan] = []
    for raw in inputs:
        root = Path(raw)
        if root.is_file() and (root.suffix.lower() == ".7z" or root.name.lower().endswith(".7z")):
            raise BuildError(
                f"Cannot read 7z archive directly: {root}. Extract the WinMET/MALVADA archive first "
                "(Zenodo password: 'infected'); this script only reads extracted. JSON report folders."
            )
        if root.is_file():
            if root.suffix.lower() != ".json":
                raise BuildError(
                    f"Unsupported input file {root.name!r}; provide an extracted folder of CAPE JSON reports "
                    "or a single .json report."
                )
            plan = InputPlan(root, [root], root.parent.name if multi else None)
        else:
            files = iter_report_paths(root)
            plan = InputPlan(root, files, root.name if multi else None)
            plan.archives_found = sum(1 for item in root.rglob("*.7z") if item.is_file())
            if not files:
                raise BuildError(
                    f"No JSON report files were found under {root}. Extract .7z archives first if needed "
                    "(Zenodo password: 'infected')."
                )
        # Consensus labels: explicit file applies to every input; otherwise auto-discover per input.
        consensus_path = explicit_consensus
        if consensus_path is None and explicit_labels is None:
            consensus_path = find_consensus_file(root if root.is_dir() else root.parent)
        if consensus_path is not None:
            if not consensus_path.is_file():
                raise BuildError(f"Consensus labels file not found: {consensus_path}")
            try:
                plan.consensus = load_consensus_labels(consensus_path)
            except TraceParseError as error:
                raise BuildError(str(error)) from error
            plan.consensus_path = consensus_path
        plans.append(plan)
    return plans


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------
class FeatureStoreWriter:
    def __init__(self, path: Path, fmt: str, gz: bool, *, resume: bool) -> None:
        self.path = path
        self.fmt = fmt
        self.gz = gz
        path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not resume or not path.exists() or path.stat().st_size == 0
        self._handle = _open_text_append(path, gz, new_file=fresh)
        self._csv = csv.writer(self._handle) if fmt == "csv" else None
        self._pending = 0
        if fmt == "csv" and fresh:
            self._csv.writerow(CSV_COLUMNS)
            self._handle.flush()

    def write(self, row: Mapping[str, Any]) -> None:
        if self.fmt == "jsonl":
            record = {
                "sample_sha256": row["sample_sha256"],
                "label": row["label"],
                "label_source": row["label_source"],
                "report_sha256": row["report_sha256"],
                "source": row["source"],
                "features": row["features"],
            }
            self._handle.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
        else:
            features = row["features"]
            self._csv.writerow(
                [row["sample_sha256"], row["label"], row["label_source"], row["report_sha256"], row["source"]]
                + [repr(float(features[name])) for name in TRACE_FEATURE_NAMES]
            )
        self._pending += 1
        if self._pending >= _FLUSH_EVERY:
            self._flush()

    def _flush(self) -> None:
        self._handle.flush()
        self._pending = 0

    def close(self) -> None:
        try:
            self._flush()
        finally:
            self._handle.close()


# ---------------------------------------------------------------------------
# Streaming build
# ---------------------------------------------------------------------------
def _load_consensus_union(plans: list[InputPlan]) -> dict[str, dict[str, str]]:
    merged: dict[str, dict[str, str]] = {}
    seen: set[Path] = set()
    for plan in plans:
        if plan.consensus_path is None or plan.consensus_path in seen:
            continue
        seen.add(plan.consensus_path)
        merged.update(plan.consensus)
    return merged


def build_dataset(
    plans: list[InputPlan],
    output: Path,
    *,
    label_source: str = "auto",
    labels_path: Path | None = None,
    max_files: int = 0,
    resume: bool = True,
    progress_every: int = 250,
    progress_stream=None,
) -> dict[str, Any]:
    stream = progress_stream or sys.stderr
    fmt, gz = _output_format(output)
    existing = load_existing_output(output, fmt) if resume else ExistingOutput()
    external_labels: dict[str, str] = {}
    if labels_path is not None:
        external_labels = load_external_label_map(labels_path, label_source)
    consensus_union = _load_consensus_union(plans)

    existing_hashes = dict(existing.hashes)
    existing_pair_set = set(existing.file_pairs)
    existing_sources = set(existing.sources)
    existing_row_count = existing.row_count if existing.row_count else len(existing_hashes)
    new_hashes: dict[str, str] = {}

    counters = {
        "processed": 0,
        "resumed_files": 0,
        "skipped_existing_rows": 0,
        "skipped_duplicate_rows": 0,
        "unlabeled": 0,
        "excluded_label": 0,
        "failed_parse": 0,
        "skipped_oversized": 0,
        "conflicting_labels": 0,
        "not_examined": 0,
    }
    label_counts: Counter[str] = Counter()
    label_source_counts: Counter[str] = Counter()
    errors: list[str] = []
    warnings: list[str] = []
    started = time.monotonic()
    total_files = sum(len(plan.files) for plan in plans)
    examined = 0
    parsed_attempts = 0
    limit_reached = False

    for plan in plans:
        if plan.archives_found:
            warnings.append(
                f"{plan.root}: {plan.archives_found} .7z archive(s) are present and were ignored; "
                "extract them first (WinMET Zenodo password: 'infected')."
            )

    writer = FeatureStoreWriter(output, fmt, gz, resume=resume)
    try:
        for plan in plans:
            if limit_reached:
                counters["not_examined"] += len(plan.files)
                continue
            for path in plan.files:
                if max_files and parsed_attempts >= max_files:
                    counters["not_examined"] += 1
                    limit_reached = True
                    continue
                source_key = plan.source_key(path)
                # Fast resume: same source path + identical raw bytes was already imported.
                if source_key in existing_sources:
                    try:
                        digest = _sha256_file(path)
                    except OSError as error:
                        counters["failed_parse"] += 1
                        if len(errors) < _MAX_ERRORS:
                            errors.append(f"{source_key}: {str(error)[:300]}")
                        parsed_attempts += 1
                        examined += 1
                        continue
                    if (source_key, digest) in existing_pair_set:
                        counters["resumed_files"] += 1
                        examined += 1
                        if progress_every and examined % progress_every == 0:
                            _progress(stream, examined, total_files, counters, label_counts, started)
                        continue
                parsed_attempts += 1
                examined += 1
                try:
                    if path.stat().st_size > MAX_REPORT_BYTES:
                        counters["skipped_oversized"] += 1
                        if len(errors) < _MAX_ERRORS:
                            errors.append(f"{source_key}: exceeds the 64 MiB report size bound")
                        continue
                    report, raw_sha = read_report_file(path)
                    parsed = analyze_report(report, report_digest=raw_sha)
                except (TraceParseError, OSError) as error:
                    counters["failed_parse"] += 1
                    if len(errors) < _MAX_ERRORS:
                        errors.append(f"{source_key}: {str(error)[:300]}")
                    continue

                sample_hash = parsed["sample_sha256"]
                consensus = plan.consensus if plan.consensus else (consensus_union or None)
                override = external_labels.get(sample_hash)
                if override:
                    label, label_source_key = override, "external_labels"
                else:
                    try:
                        choice = select_label(report, sample_hash, consensus=consensus, label_source=label_source)
                    except ValueError as error:
                        raise BuildError(str(error)) from error
                    label = choice["label"]
                    label_source_key = choice["label_source"]

                if label is None:
                    if _label_is_excluded(report, sample_hash, consensus):
                        counters["excluded_label"] += 1
                    else:
                        counters["unlabeled"] += 1
                    if progress_every and examined % progress_every == 0:
                        _progress(stream, examined, total_files, counters, label_counts, started)
                    continue

                # Dedupe by sample_sha256: existing output rows first, then earlier rows in this run.
                known_label = existing_hashes.get(sample_hash)
                if known_label is not None:
                    counters["skipped_existing_rows"] += 1
                    if known_label != label:
                        counters["conflicting_labels"] += 1
                    continue
                known_label = new_hashes.get(sample_hash)
                if known_label is not None:
                    counters["skipped_duplicate_rows"] += 1
                    if known_label != label:
                        counters["conflicting_labels"] += 1
                    continue

                writer.write({
                    "sample_sha256": sample_hash,
                    "label": label,
                    "label_source": label_source_key or "unknown",
                    "report_sha256": parsed["report_sha256"],
                    "source": source_key,
                    "features": parsed["features"],
                })
                new_hashes[sample_hash] = label
                label_counts[label] += 1
                label_source_counts[label_source_key or "unknown"] += 1
                counters["processed"] += 1
                if progress_every and examined % progress_every == 0:
                    _progress(stream, examined, total_files, counters, label_counts, started)
    finally:
        writer.close()

    if counters["failed_parse"] or counters["skipped_oversized"]:
        warnings.append(
            f"{counters['failed_parse']} report(s) failed to parse and {counters['skipped_oversized']} exceeded "
            f"the size bound; first errors: {'; '.join(errors[:3])}"
        )
    if counters["conflicting_labels"]:
        warnings.append(
            f"{counters['conflicting_labels']} duplicate sample_sha256 row(s) carried a different family label; "
            "the first-seen label was kept."
        )
    if labels_path is None and not _any_consensus(plans):
        warnings.append(
            "No consensus labels file or external label map was found; labels come from embedded "
            "avclass/CAPE fields only and may be single-source."
        )
    if counters["not_examined"]:
        warnings.append(
            f"{counters['not_examined']:,} file(s) were not examined because --max-files={max_files:,} was reached; "
            "re-run the same command to resume."
        )
    label_counts_sorted = dict(sorted(label_counts.items(), key=lambda pair: (-pair[1], pair[0])))
    summary = {
        "feature_schema": TRACE_FEATURE_SCHEMA,
        "feature_count": len(TRACE_FEATURE_NAMES),
        "output": str(output),
        "format": fmt,
        "gzip": gz,
        "resume": resume,
        "label_source_mode": label_source,
        "label_source_counts": dict(label_source_counts),
        "consensus_files": sorted({str(plan.consensus_path) for plan in plans if plan.consensus_path}),
        "external_labels_used": bool(external_labels),
        "external_label_count": len(external_labels),
        "total_files": total_files,
        "files_examined": examined,
        "existing_rows_before": existing_row_count,
        "rows_written_this_run": counters["processed"],
        "rows_in_output": len(existing_hashes) + counters["processed"],
        "label_counts": label_counts_sorted,
        **{key: value for key, value in counters.items() if key != "processed"},
        "errors": errors,
        "warnings": warnings,
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }
    return summary


def _any_consensus(plans: list[InputPlan]) -> bool:
    return any(plan.consensus_path is not None for plan in plans)


def _label_is_excluded(report: Mapping[str, Any], sample_hash: str, consensus: Mapping[str, Any] | None) -> bool:
    """Distinguish explicit (n/a) labels from genuinely unlabeled reports."""
    try:
        candidates = select_label(report, sample_hash, consensus=consensus, label_source="embedded")
    except ValueError:
        candidates = {}
    hints = candidates.get("candidates", {})
    has_embedded_hint = bool(hints.get("embedded_avclass")) or bool(hints.get("embedded_cape"))
    raw_cons = consensus.get(sample_hash) if isinstance(consensus, Mapping) else None
    if raw_cons is None and isinstance(consensus, Mapping):
        raw_cons = consensus.get(sample_hash.upper())
    if isinstance(consensus, Mapping) and raw_cons is not None and _is_na_only(raw_cons):
        return True
    if has_embedded_hint:
        return True
    return False


def _progress(stream, examined: int, total: int, counters: Mapping[str, int], label_counts: Counter, started: float) -> None:
    elapsed = max(1e-6, time.monotonic() - started)
    rate = examined / elapsed
    remaining = max(0, total - examined)
    eta = remaining / rate if rate > 0 else 0.0
    print(
        f"[trace] {examined:,}/{total:,} examined · written={counters['processed']:,} · "
        f"resumed={counters['resumed_files']:,} · skipped={sum(v for k, v in counters.items() if k not in {'processed', 'resumed_files', 'not_examined'}):,} · "
        f"families={len(label_counts):,} · {rate:.1f} files/s · ETA {eta / 60:.1f} min",
        file=stream,
        flush=True,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build a trace-behavior-v1 feature store (JSONL/CSV) from extracted WinMET/MALVADA CAPE JSON reports. "
            "Developer tool — not shipped in the installer."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("inputs", nargs="+", metavar="PATH", help="Extracted report folder(s) or single CAPE .json report(s).")
    parser.add_argument("-o", "--output", default="trace_feature_store.jsonl",
                        help="Output path (.jsonl, .jsonl.gz, .csv or .csv.gz). Default: trace_feature_store.jsonl")
    parser.add_argument("--consensus-labels", default=None,
                        help="Explicit reports_consensus_label.json path (otherwise auto-discovered per input folder).")
    parser.add_argument("--labels", default=None,
                        help="Explicit SHA-256 -> family label map (JSON object or JSONL); overrides consensus/embedded labels.")
    parser.add_argument("--label-source", default="auto", choices=("auto", "avclass", "cape", "embedded"),
                        help="Family label precedence mode. Default: auto.")
    parser.add_argument("--max-files", type=int, default=0,
                        help="Process at most N new report files this run (0 = no limit); re-run to resume.")
    parser.add_argument("--no-resume", action="store_true",
                        help="Overwrite an existing output instead of resuming by sample_sha256.")
    parser.add_argument("--progress-every", type=int, default=250,
                        help="Progress line interval in examined files (0 = quiet). Default: 250.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    output = Path(args.output)
    labels_path = Path(args.labels) if args.labels else None
    consensus_path = Path(args.consensus_labels) if args.consensus_labels else None
    try:
        plans = build_input_plans(args.inputs, consensus_path, labels_path)
        summary = build_dataset(
            plans,
            output,
            label_source=args.label_source,
            labels_path=labels_path,
            max_files=max(0, int(args.max_files or 0)),
            resume=not args.no_resume,
            progress_every=max(0, int(args.progress_every or 0)),
        )
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted; rows written so far are kept — re-run the same command to resume.", file=sys.stderr)
        return 130
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    print(
        f"Wrote {summary['rows_written_this_run']:,} new row(s) to {summary['output']} "
        f"({summary['rows_in_output']:,} total rows, {len(summary['label_counts']):,} families).",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
