"""Build the Windows Event Log training table from Windows-APT 2025 + Atomic Red + AInception.

Three sources are merged into one table with the same 7-family contract that the
inference pipeline uses (``backend/app/parsers/eventlog_parser.py``):

1. Windows-APT 2025 ``combined.csv`` - aggregated per host per time window.
   Features are counted from real event IDs through the channel-aware
   ``event_to_family`` map, exactly like inference. Labels come from the
   dataset's MITRE technique/tactic tags.
2. Atomic Red Team captures - one row per capture (``eventlog_atomic_data.csv``
   produced by ``build_atomic_red_dataset.py``).
3. Atomic-EVTX archive rows - pre-built by
   ``build_atomic_evtx_main_dataset.py`` from the ZIP read in place
   (``eventlog_atomic_evtx_main_data.csv``).
4. AInception SL300 rows - pre-built by ``build_ainception_eventlog_data.py``
   from variant 7 and variant 10 ``.ecslogs`` (``eventlog_ainception_data.csv``).
5. Splunk ``attack_data`` rows - pre-built by
   ``build_splunk_attack_data_eventlog.py`` from ``attack_data-master.zip``
   read in place (``eventlog_splunk_attack_data.csv``). Attack telemetry only
   (label=1 per capture-host), negative-control captures excluded.
6. OTRF Security-Datasets rows - pre-built by
   ``build_security_datasets_eventlog.py`` from ``Security-Datasets-master.zip``
   read in place (``eventlog_security_datasets_data.csv``). Windows host
   captures only, attack telemetry (label=1 per capture-host), duplicate inner
   logs counted once.
7. neweventdataset rows - pre-built by ``build_neweventdataset_sources.py``
   from archives under ``E:\\AI-dataset\\neweventdataset`` read in place:
   AAU MalData Sysmon/ELK JSON (Contagious label 1, Pure label 0, Synthetic
   benign session label 0), SysRunLab quality-pass reduced Sysmon runs
   (ransomware label 1, benign label 0, grouped by sample group_id), EchoLake
   ART native Windows Event XML (label 1), EVTX-to-MITRE raw EVTX (label 1)
   and Zenodo 24h AD baseline windows (benign, label 0).

The rows store raw family counts plus ``total_events``; ``train_eventlog_xgb.py``
converts them to proportions (the model's ``feature_mode``).

Usage:
    python scripts\\process_eventlog_dataset.py
    python scripts\\process_eventlog_dataset.py --input "E:\\AI-dataset\\Windows-APT 2025 A Dataset for APT-Inspired Attack.zip"
"""
from __future__ import annotations

import argparse
import ast
import csv
import io
import sys
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.parsers.eventlog_parser import (  # noqa: E402
    FAMILIES,
    SIGNALS,
    event_signals,
    event_to_family,
)

OUTPUT_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_training_data.csv"
ATOMIC_CSV = PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_atomic_data.csv"
ATOMIC_EVTX_CSV = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_atomic_evtx_main_data.csv"
)
AINCEPTION_CSV = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_ainception_data.csv"
)
SPLUNK_CSV = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_splunk_attack_data.csv"
)
SECURITY_CSV = (
    PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_security_datasets_data.csv"
)
NEWEVENT_CSVS = {
    "aau-maldata": PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_aau_maldata.csv",
    "sysrunlab-20261028": PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_sysrunlab_data.csv",
    "echolake-art": PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_echolake_art_data.csv",
    "evtx-to-mitre": PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_evtx_to_mitre_data.csv",
    "zenodo-ad-2026": PROJECT_ROOT / "backend" / "app" / "models" / "eventlog_zenodo_data.csv",
}

INPUT_CANDIDATES = [
    PROJECT_ROOT / "dataset" / "windows-apt-2025" / "Windows-APT 2025 A Dataset for APT-Inspired Attack.zip",
    Path(r"E:\AI-dataset\Windows-APT 2025 A Dataset for APT-Inspired Attack.zip"),
    Path(r"E:\AI-dataset\windows-apt-2025\Windows-APT 2025 A Dataset for APT-Inspired Attack\combined.csv"),
]

WINDOW_HOURS = 4
OUTPUT_FIELDS = [
    "host",
    "window_start",
    "window_minutes",
    *FAMILIES,
    "label",
    "total_events",
    *SIGNALS,
    "baseline_total_events",
    "baseline_minutes",
    *[f"baseline_{family}" for family in FAMILIES],
    *[f"baseline_{signal}" for signal in SIGNALS],
    "source",
]


def find_input(explicit: str | None) -> tuple[Path, str]:
    """Return (path, kind) where kind is 'zip' or 'csv'."""
    candidates = [Path(explicit)] if explicit else INPUT_CANDIDATES
    for path in candidates:
        if not path.exists():
            continue
        if path.suffix.lower() == ".zip":
            return path, "zip"
        try:
            with open(path, "rb") as handle:
                handle.read(16)
            return path, "csv"
        except OSError:
            continue
    raise FileNotFoundError(
        "Could not open a Windows-APT combined.csv or ZIP copy. "
        "Pass --input <path-to-combined.csv-or-zip>."
    )


def open_rows(path: Path, kind: str):
    """Yield DictReader rows from a CSV or the combined.csv inside a ZIP."""
    if kind == "zip":
        archive = zipfile.ZipFile(path)
        entry = next(
            (n for n in archive.namelist() if n.lower().endswith("combined.csv")), None
        )
        if entry is None:
            archive.close()
            raise FileNotFoundError(f"No combined.csv inside {path}")
        raw = archive.open(entry)
        text = io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="")
        yield from csv.DictReader(text)
        text.detach()
        raw.close()
        archive.close()
        return

    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        yield from csv.DictReader(handle)


def parse_timestamp(value: str) -> datetime | None:
    text = (value or "").strip()
    for fmt in ("%b %d, %Y @ %H:%M:%S.%f", "%b %d, %Y @ %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def parse_mitre_list(value: str) -> list[str]:
    if not value or value.strip() in ("", "[]", "nan", "None"):
        return []
    try:
        parsed = ast.literal_eval(value)
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    except (ValueError, SyntaxError):
        pass
    return [item.strip().strip('"').strip("'") for item in value.split(",") if item.strip()]


def window_start(ts: datetime, hours: int) -> datetime:
    return ts.replace(
        hour=ts.hour - ts.hour % hours, minute=0, second=0, microsecond=0
    )


def build_apt_rows(path: Path, kind: str, hours: int) -> tuple[list[dict], dict]:
    windows: dict[tuple[str, datetime], dict] = {}
    stats = {"events": 0, "with_timestamp": 0, "malicious_events": 0, "unmapped": 0}

    for row in open_rows(path, kind):
        stats["events"] += 1
        ts = parse_timestamp(row.get("_source.@timestamp", ""))
        if ts is None:
            continue
        stats["with_timestamp"] += 1

        channel = (row.get("_source.data.win.system.channel") or "").strip()
        raw_id = (row.get("_source.data.win.system.eventID") or "").strip()
        try:
            event_id = int(raw_id)
        except ValueError:
            event_id = -1
        family = event_to_family(event_id, channel)
        if family == "other":
            stats["unmapped"] += 1

        tactics = parse_mitre_list(row.get("_source.rule.mitre.tactic", ""))
        techniques = parse_mitre_list(row.get("_source.rule.mitre.technique", ""))
        malicious = bool(tactics or techniques)
        if malicious:
            stats["malicious_events"] += 1

        host = (
            (row.get("_source.data.win.system.computer") or "").strip()
            or (row.get("_source.agent.name") or "").strip()
            or "unknown"
        )
        key = (host, window_start(ts, hours))
        entry = windows.setdefault(
            key,
            {
                **{fam: 0 for fam in FAMILIES},
                **{signal: 0 for signal in SIGNALS},
                "label": 0,
                "total_events": 0,
            },
        )
        if family in entry:
            entry[family] += 1
        for signal in event_signals(event_id, channel):
            entry[signal] += 1
        entry["label"] = 1 if malicious else entry["label"]
        entry["total_events"] += 1

    empty = {
        **{fam: 0 for fam in FAMILIES},
        **{signal: 0 for signal in SIGNALS},
        "total_events": 0,
    }
    by_host: dict[str, dict[datetime, dict]] = {}
    for (host, start), entry in windows.items():
        by_host.setdefault(host, {})[start] = entry

    rows = []
    for (host, start), entry in sorted(windows.items()):
        previous = by_host[host].get(start - timedelta(hours=hours))
        baseline = previous or empty
        rows.append({
            "host": host,
            "window_start": start.isoformat(timespec="seconds"),
            "window_minutes": hours * 60,
            **{fam: entry[fam] for fam in FAMILIES},
            "label": entry["label"],
            "total_events": entry["total_events"],
            **{signal: entry[signal] for signal in SIGNALS},
            "baseline_total_events": baseline["total_events"],
            "baseline_minutes": hours * 60 if previous else 0,
            **{f"baseline_{fam}": baseline[fam] for fam in FAMILIES},
            **{
                f"baseline_{signal}": baseline[signal]
                for signal in SIGNALS
            },
            "source": "windows-apt-2025",
        })
    return rows, stats


def _int(row: dict, key: str, default: int = 0) -> int:
    try:
        return int(float(row.get(key, default) or default))
    except (TypeError, ValueError):
        return default


def _float(row: dict, key: str, default: float = 0.0) -> float:
    try:
        return float(row.get(key, default) or default)
    except (TypeError, ValueError):
        return default


def load_atomic_rows(path: Path, source: str = "atomic-red-team") -> list[dict]:
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                label = int(row["label"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "host": row.get("case") or row.get("host") or "atomic",
                "window_start": row.get("window_start", ""),
                "window_minutes": row.get("window_minutes", ""),
                **{fam: _int(row, fam) for fam in FAMILIES},
                "label": label,
                "total_events": _int(row, "total_events"),
                **{signal: _int(row, signal) for signal in SIGNALS},
                "baseline_total_events": _int(row, "baseline_total_events"),
                "baseline_minutes": row.get("baseline_minutes", ""),
                **{
                    f"baseline_{fam}": _int(row, f"baseline_{fam}")
                    for fam in FAMILIES
                },
                **{
                    f"baseline_{signal}": _int(row, f"baseline_{signal}")
                    for signal in SIGNALS
                },
                "source": source,
            })
    return rows


def load_ainception_rows(path: Path) -> list[dict]:
    """Load the pre-built AInception rows, preserving their source tag."""
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                label = int(row["label"])
            except (KeyError, ValueError):
                continue
            source = (row.get("source") or "").strip()
            if not source.startswith("ainception"):
                continue
            rows.append({
                "host": row.get("host", "ainception"),
                "window_start": row.get("window_start", ""),
                "window_minutes": row.get("window_minutes", ""),
                **{fam: _int(row, fam) for fam in FAMILIES},
                "label": label,
                "total_events": _int(row, "total_events"),
                **{signal: _int(row, signal) for signal in SIGNALS},
                "baseline_total_events": _int(row, "baseline_total_events"),
                "baseline_minutes": row.get("baseline_minutes", ""),
                **{
                    f"baseline_{fam}": _int(row, f"baseline_{fam}")
                    for fam in FAMILIES
                },
                **{
                    f"baseline_{signal}": _int(row, f"baseline_{signal}")
                    for signal in SIGNALS
                },
                "source": source,
            })
    return rows


def load_splunk_rows(path: Path) -> list[dict]:
    """Load the pre-built Splunk attack_data rows, keeping their source tag."""
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if (row.get("source") or "").strip() != "splunk-attack-data":
                continue
            try:
                label = int(row["label"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "host": row.get("host", "splunk-attack-data"),
                "window_start": row.get("window_start", ""),
                "window_minutes": row.get("window_minutes", ""),
                **{fam: _int(row, fam) for fam in FAMILIES},
                "label": label,
                "total_events": _int(row, "total_events"),
                **{signal: _int(row, signal) for signal in SIGNALS},
                "baseline_total_events": _int(row, "baseline_total_events"),
                "baseline_minutes": row.get("baseline_minutes", ""),
                **{
                    f"baseline_{fam}": _int(row, f"baseline_{fam}")
                    for fam in FAMILIES
                },
                **{
                    f"baseline_{signal}": _int(row, f"baseline_{signal}")
                    for signal in SIGNALS
                },
                "source": "splunk-attack-data",
            })
    return rows


def load_security_rows(path: Path) -> list[dict]:
    """Load the pre-built OTRF Security-Datasets rows, keeping their source."""
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if (row.get("source") or "").strip() != "security-datasets":
                continue
            try:
                label = int(row["label"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "host": row.get("host", "security-datasets"),
                "window_start": row.get("window_start", ""),
                "window_minutes": row.get("window_minutes", ""),
                **{fam: _int(row, fam) for fam in FAMILIES},
                "label": label,
                "total_events": _int(row, "total_events"),
                **{signal: _int(row, signal) for signal in SIGNALS},
                "baseline_total_events": _int(row, "baseline_total_events"),
                "baseline_minutes": row.get("baseline_minutes", ""),
                **{
                    f"baseline_{fam}": _int(row, f"baseline_{fam}")
                    for fam in FAMILIES
                },
                **{
                    f"baseline_{signal}": _int(row, f"baseline_{signal}")
                    for signal in SIGNALS
                },
                "source": "security-datasets",
            })
    return rows


def load_newevent_rows(paths: dict[str, Path]) -> dict[str, list[dict]]:
    """Load pre-built neweventdataset rows, preserving their source tag."""
    loaded: dict[str, list[dict]] = {}
    for expected_source, path in paths.items():
        rows: list[dict] = []
        if not path.exists():
            loaded[expected_source] = rows
            continue
        with open(path, "r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                source = (row.get("source") or "").strip()
                if source != expected_source:
                    continue
                try:
                    label = int(row["label"])
                except (KeyError, ValueError):
                    continue
                rows.append({
                    "host": row.get("host", expected_source),
                    "window_start": row.get("window_start", ""),
                    "window_minutes": row.get("window_minutes", ""),
                    **{fam: _int(row, fam) for fam in FAMILIES},
                    "label": label,
                    "total_events": _int(row, "total_events"),
                    **{signal: _int(row, signal) for signal in SIGNALS},
                    "baseline_total_events": _int(row, "baseline_total_events"),
                    "baseline_minutes": row.get("baseline_minutes", ""),
                    **{
                        f"baseline_{fam}": _int(row, f"baseline_{fam}")
                        for fam in FAMILIES
                    },
                    **{
                        f"baseline_{signal}": _int(row, f"baseline_{signal}")
                        for signal in SIGNALS
                    },
                    "source": expected_source,
                })
        loaded[expected_source] = rows
    return loaded


def process(
    input_path: Path,
    kind: str,
    output_csv: Path,
    hours: int,
    atomic_csv: Path,
    ainception_csv: Path | None = None,
    atomic_evtx_csv: Path | None = None,
    splunk_csv: Path | None = None,
    security_csv: Path | None = None,
    newevent_csvs: dict[str, Path] | None = None,
) -> None:
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    apt_rows, stats = build_apt_rows(input_path, kind, hours)
    atomic_rows = load_atomic_rows(atomic_csv)
    atomic_evtx_rows = (
        load_atomic_rows(atomic_evtx_csv, source="atomic-evtx-main")
        if atomic_evtx_csv
        else []
    )
    ainception_rows = load_ainception_rows(ainception_csv) if ainception_csv else []
    splunk_rows = load_splunk_rows(splunk_csv) if splunk_csv else []
    security_rows = load_security_rows(security_csv) if security_csv else []
    newevent_rows = load_newevent_rows(newevent_csvs) if newevent_csvs else {}

    all_rows = (
        apt_rows
        + atomic_rows
        + atomic_evtx_rows
        + ainception_rows
        + splunk_rows
        + security_rows
        + [row for rows in newevent_rows.values() for row in rows]
    )
    with open(output_csv, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(all_rows)

    malicious = sum(1 for row in all_rows if row["label"] == 1)
    benign = len(all_rows) - malicious
    print("\n=== Event log training data ===")
    print(f"Input              : {input_path} ({kind})")
    print(f"Windows-APT events : {stats['events']:,} ({stats['with_timestamp']:,} timestamped)")
    print(f"Unmapped events    : {stats['unmapped']:,}")
    print(f"Window size        : {hours} h")
    print(f"APT windows        : {len(apt_rows):,}")
    print(f"Atomic captures    : {len(atomic_rows):,}")
    print(f"Atomic-EVTX rows   : {len(atomic_evtx_rows):,}")
    print(f"AInception rows    : {len(ainception_rows):,}")
    print(f"Splunk attack rows : {len(splunk_rows):,}")
    print(f"Security-DS rows   : {len(security_rows):,}")
    for source in sorted(newevent_rows):
        print(f"NewEvent {source:<14}: {len(newevent_rows[source]):,}")
    print(f"Total rows         : {len(all_rows):,} (label=1: {malicious:,}, label=0: {benign:,})")
    print(f"Output             : {output_csv}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build event log training data.")
    parser.add_argument("--input", help="combined.csv or the dataset ZIP")
    parser.add_argument("--output", default=str(OUTPUT_CSV))
    parser.add_argument("--atomic-csv", default=str(ATOMIC_CSV))
    parser.add_argument("--atomic-evtx-csv", default=str(ATOMIC_EVTX_CSV))
    parser.add_argument("--ainception-csv", default=str(AINCEPTION_CSV))
    parser.add_argument("--splunk-csv", default=str(SPLUNK_CSV))
    parser.add_argument("--security-csv", default=str(SECURITY_CSV))
    parser.add_argument("--hours", type=int, default=WINDOW_HOURS)
    args = parser.parse_args()

    path, kind = find_input(args.input)
    process(
        path,
        kind,
        Path(args.output),
        args.hours,
        Path(args.atomic_csv),
        Path(args.ainception_csv),
        Path(args.atomic_evtx_csv),
        Path(args.splunk_csv),
        Path(args.security_csv),
        NEWEVENT_CSVS,
    )


if __name__ == "__main__":
    main()
