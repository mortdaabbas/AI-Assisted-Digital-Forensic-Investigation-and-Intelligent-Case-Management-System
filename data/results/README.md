# data/results — results inbox

Drop exported training/results files here. `scripts/db_sync.py` classifies each
file and records it in the case database (metadata only; contents are never
stored except small JSON documents).

## Expected exports

| File | Dataset | Columns |
|------|---------|---------|
| `memory_training_data.csv.gz` | `memory_training_data` | 57 model features + `label` |
| `cmdline_training_data.csv.gz` | `cmdline_training_data` | `command`/10 features + `label` |
| `host_web_training_data.csv.gz` | `host_web_training_data` | 59 features + `case_id` + `label` |
| `eventlog_training_data.csv.gz` | `eventlog_training_data` | 7 family counts + `total_events` + `label` |
| `host_training_data.csv.gz` | `host_training_data` | 15 host features + `label` |
| `manifest.json` | — | row/label counts, columns, SHA-256 |
| `atomic_red_audit.json` | — | MITRE reference check per Atomic Red capture |
| `atomic_red_scoring.json` | — | retrained model scores for the Atomic Red captures |
| `test_samples_results.json` | — | Event Log / Host / Memory scores for an external capture folder |

The Event Log table stores raw family counts and `total_events`; the trainer
converts them to proportions (`feature_mode: "proportion"`) because raw counts
are not comparable across hosts or capture lengths. Event Log rows are built
from the capture window only: the exported EVTX files contain months of channel
history, so counting every record would measure log age rather than the activity
under investigation. Captures without a complete `start_utc`/`end_utc` pair are
excluded unless `--include-unwindowed-eventlog` is passed. Benign captures
without metadata use a 4-hour pre-acquisition window ending at the KAPE
acquisition timestamp (`--benign-window-hours`).

The Host table uses the original 7 features plus the 8 extras from
`mitre_att_ck_host_event_log_reference.txt` Section 3 Part B. Part 5 is absent
from the host row set because its KAPE copy stopped early (315 MB, `SRUDB.dat`
missing); its event log row is still valid and its end time comes from the KAPE
`CopyLog.csv` because `part_meta.json` has no `end_utc`.

`atomic_red_audit.json` records, per capture, the planned technique/tactic set,
whether each technique exists in the reference, techniques present in the
reference batch but not captured (and vice versa), `test_number_mismatches`
between the plan and the reference `Invoke-AtomicTest` lines, observed artifact
counts, the capture window and its source, and a top-level `coverage` block
(56 of 111 reference techniques exercised, with the not-exercised list).

`test_samples_results.json` scores an external triage folder with all three
engines. It records the capture window, per-engine probabilities/verdicts,
Event Log family counts, Host features and the top memory process anomalies,
plus a `known_limitations` list. It is a diagnostic report, not a benchmark.

Gzip is optional: `.json`, `.jsonl`, `.jsonl.gz`, `.csv`, `.csv.gz` are all
supported. Raw images and archives are not imported.

## Import

```
python scripts\db_sync.py --once
```

Watch mode:

```
python scripts\db_sync.py --watch
```

One-off file:

```
python scripts\db_sync.py --import data\results\memory_training_data.csv.gz --engine memory
```

Unchanged files are skipped using `sync_state`; use `--force` to re-import.
