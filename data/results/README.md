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
| `manifest.json` | — | row/label counts, columns, SHA-256 |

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
