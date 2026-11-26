# Training and scoring provenance

The case database is a metadata ledger. It never stores row-level training data,
raw evidence, or model blobs; those stay in `data/results/*.csv.gz`,
`backend/app/models/*.json` and the original case directories.

`data/cases.db` is tracked in Git so a normal `git pull` updates the reader's
database. The `-wal` and `-shm` sidecars are never tracked. Because the file is
binary, each refresh appears as a binary change; the JSON exports and scripts
remain the audit trail. If a clone has an older *untracked* `data/cases.db`,
back it up and remove it before pulling, otherwise Git will refuse to overwrite
it. Running `db_sync.py --once` and `db_index_outputs.py --all --hash`
reproduces the same contents from source files.

## Model manifests

Every training script writes a manifest beside the model it saves:

```
backend/app/models/xgboost_eventlog_model.json
backend/app/models/xgboost_eventlog_model.manifest.json
```

A manifest records:

- model path, SHA-256 and training timestamp
- dataset name, path, SHA-256, row count and label counts
- feature names, schema version and feature mode
- the split actually used (`strategy`, train/test rows or cases, folds,
  `fit_scope`, `case_aware`)
- hyperparameters, seed and code commit
- held-out metrics (`roc_auc`, `pr_auc`, precision/recall/F1, confusion matrix)

`scripts/db_backfill.py` and `scripts/db_sync.py` ingest manifests into the
`models` table. If a manifest is absent, the model row is still registered but
its provenance fields stay `NULL`; nothing is guessed.

## Columns added in schema v4

`models`:

| Column | Meaning |
|---|---|
| `dataset_id` / `dataset_name` | dataset used for training |
| `dataset_sha256` | hash of the exact training file |
| `feature_schema_version` | contract shared with the inference engine |
| `split_json` | actual split strategy and row/case counts |
| `code_commit` | Git commit that produced the model |
| `train_rows` / `test_rows` | split sizes |
| `manifest_path` | manifest on disk |
| `provenance_source` | `training_run`, `reconstructed_config`, or another explicit source |

`runs`:

| Column | Meaning |
|---|---|
| `model_id` | model that produced the score |
| `dataset_id` | dataset linked through that model |
| `thresholds_json` | verdict thresholds used (80 / 65 / 55) |
| `feature_version` | feature schema used by the model |
| `model_link` | `summary_model_used` / `scoring_model_used` when the export names the model, `active_model_registry` when resolved through the registry, `inferred_latest` only as a last resort |

## Columns added in schema v5

`runs`:

| Column | Meaning |
|---|---|
| `external_id` | stable key such as `eventlog:Part1`; unique per engine |
| `source_document_id` | imported JSON that produced the run |
| `feature_id` | feature set scored by this run |
| `probability` | model probability before thresholding |
| `ground_truth_label` | 0/1 label carried by the scoring export |

`cases`:

| Column | Meaning |
|---|---|
| `kind` | `case` for investigations, `capture` for Atomic Red captures |

`models`:

| Column | Meaning |
|---|---|
| `retired_at` | set when a newer artifact supersedes this one |
| `provenance_note` | explicit explanation when a manifest or input is missing |

`model_registry`:

| Column | Meaning |
|---|---|
| `engine`, `role` | active model per engine; `role=full` for memory/host_web full variants |
| `model_id` | model artifact currently used for new scoring |
| `activated_at` | when this artifact became active |

Historical models stay in `models` with `retired_at` set; they are never deleted,
so old runs keep resolving to the artifact that actually produced them.

## Scoring imports

`scripts/db_backfill.py` normalizes `data/results/atomic_red_scoring.json` into
one case per capture (`AtomicRed/Part1`, `AtomicRed/Benign_1_Busy`, ...) and one
run per engine. Each run records risk, probability, verdict, thresholds,
ground-truth label, model, dataset, feature schema and its feature vector. The
source JSON remains in `documents` for audit. Re-imports are idempotent on
`(engine, external_id)`.

Scores are never used to change model metrics or training provenance.

## Test sample scoring imports

`data/results/test_samples_results.json`, produced by
`scripts/score_test_samples.py`, is imported by `db_backfill.py` and
`db_sync.py`. Each capture becomes a labelled case (`kind=case`) using
`capture.expected_class`, and each available engine gets one run with its
verdict, risk, probability, model link and feature vector. Unavailable engines
(such as a memory dump Volatility could not parse) are skipped rather than
recorded as zero. Re-imports are idempotent on `(engine, external_id)`.

## Artifact families

The reader uses a fixed family catalog:

| Family | Typical files |
|---|---|
| `eventlog` | `.evtx` |
| `execution` | Prefetch `.pf`, Amcache |
| `registry` | `NTUSER.DAT`, `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `UsrClass.dat` |
| `browser` | History, Cookies, WebCache, Login Data, `places.sqlite` |
| `file_activity` | `.lnk`, Recent, Jump Lists |
| `filesystem` | `$MFT`, `$UsnJrnl` |
| `analysis_output` | derived JSON/CSV produced by this system |
| `other` | files whose type could not be inferred |

`/api/stats` exposes `family_coverage`: every canonical family with its real
row count and a `present` flag. Families that have not been collected yet show
`count=0, present=false`; they are never inserted as placeholder rows. The
existing `families` list still reports only families that actually have rows,
including `unknown` when an imported row has no family.

## Derived output indexing

When raw host artifacts are unavailable, the case's JSON outputs can be
indexed as artifact metadata. Subfolders such as `eventlogs/` are included:

```powershell
python scripts\db_index_outputs.py --case Lab2 --case Lab3 --hash
python scripts\db_index_outputs.py --all
```

These rows use `family=analysis_output` and a metadata note stating that they
are derived analysis outputs, not raw host artifacts. Only metadata is stored;
the JSON files themselves stay in `data/parsed_json/<case>/`. The command is
idempotent on `(case_id, path)`, and it deliberately skips `host_web/` so real
artifacts can still be ingested with their proper families.

## Regenerating

```powershell
python scripts\db_init.py
python scripts\train_eventlog_xgb.py
python scripts\train_host_xgb.py
python scripts\db_backfill.py
```

`db_backfill.py` also:

- picks the active model per engine/role and retires older artifacts
- imports Atomic Red scores into capture cases and runs
- links runs to models, datasets, features and source documents

Re-running `db_sync.py --once` refreshes all of the above after new exports are
imported.
