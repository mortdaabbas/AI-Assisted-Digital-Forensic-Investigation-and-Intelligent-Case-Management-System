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
| `model_link` | `summary_model_used` when the summary names the model, `inferred_latest` when it does not |

## Regenerating

```powershell
python scripts\db_init.py
python scripts\train_eventlog_xgb.py
python scripts\train_host_xgb.py
python scripts\db_backfill.py
```

Re-running `db_sync.py --once` also refreshes model provenance and resolves
model → dataset links after new exports are imported.
