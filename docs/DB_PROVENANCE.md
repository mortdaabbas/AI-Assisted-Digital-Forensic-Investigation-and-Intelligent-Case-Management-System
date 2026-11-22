# Training and scoring provenance

The case database is a metadata ledger. It never stores row-level training data,
raw evidence, or model blobs; those stay in `data/results/*.csv.gz`,
`backend/app/models/*.json` and the original case directories.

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

## Scoring evaluation

`store.evaluate_scoring()` and `scripts/report_scoring.py` compare imported
runs with their ground-truth labels using the actual project thresholds:

- `MALICIOUS` at risk >= 80
- `SUSPICIOUS` at risk >= 55
- `BENIGN` below 55

The report shows a per-engine and combined confusion matrix for both operating
points:

- **strict** — only `MALICIOUS` is treated as an alert
- **alert** — `MALICIOUS` or `SUSPICIOUS` is treated as an alert

The JSON also records stored-verdict versus threshold-verdict mismatches. This
is a benchmark view of the imported captures, not training evidence, and the
sample size is reported explicitly. Small capture sets must not be presented as
general model quality.

```powershell
python scripts\report_scoring.py
python scripts\report_scoring.py --json data\results\scoring_report.json
```

The same data is available at `/api/scoring/summary` and in the UI scoring
panel.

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
