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
| `engine`, `role` | active model per engine; `role=full` for memory full variants |
| `model_id` | model artifact currently used for new scoring |
| `activated_at` | when this artifact became active |

Historical models stay in `models` with `retired_at` set; they are never deleted,
so old runs keep resolving to the artifact that actually produced them. If an
engine is removed from the repository, every row belonging to it (models, runs,
features, feature values, alerts, registry entries, dataset/document metadata,
and sync state) is purged instead of being shown as history. Cases that become
empty are removed as well; shared cases keep their remaining engine data.
Dataset rows whose local source file disappears are marked `status="missing"`
without erasing their recorded row/label metadata.

## Columns added in schema v6

`runs`:

| Column | Meaning |
|---|---|
| `evaluation_kind` | how the primary score was produced: `in_sample`, `holdout_same_machine_suspected`, another `holdout_*` value, or `unknown` |
| `score_source` | file that supplied the score |
| `holdout_kind` | separate generalisation estimate carried by the export, for example `leave_one_capture_out` |
| `holdout_probability` / `holdout_risk` / `holdout_verdict` | that estimate; never overwrites the primary score |

`cases`:

| Column | Meaning |
|---|---|
| `split_role` | `train`, `holdout_same_machine_suspected`, `holdout_independent`, or `NULL` when unverified |
| `metadata_json` | capture metadata used for the split decision (hostname, window, hashes) |

`features`:

| Column | Meaning |
|---|---|
| `feature_status` | what the payload contains: `model_vector` (exact model input), `raw_counts` (source counts that cannot reproduce the score), or `unclassified` |

`models`:

| Column | Meaning |
|---|---|
| `validation_status` | `validated_oof`, `holdout_independent`, `unvalidated`, or `failed_test` |
| `validation_note` | why that status was assigned |

## Evaluation honesty

An in-sample score is not a generalisation estimate. The schema keeps the
original score and labels it instead of deleting or silently replacing it:

- Atomic Red `Part1`-`Part6` are training rows for the Event Log model.
  Their deployed scores are `evaluation_kind='in_sample'` and their
  cases have `split_role='train'`. The Event Log export also carries a
  leave-one-capture-out probability; it is stored in the `holdout_*` columns
  and the UI shows it beside the primary score.
- `Test1`-`TestBenign` are external captures, but they came from the same host
  environment as the training data. They are recorded as
  `holdout_same_machine_suspected`, not `independent`. They are five windows
  from one machine, not a benchmark.
- Current active-model validation is explicit: Event Log is `validated_oof`
  (grouped 5-fold by host only; after adding OTRF Security-Datasets attack-only
  Windows captures the grouped OOF ROC AUC is 0.9891, external Test3 recovered
  to 87.06 MALICIOUS/CRITICAL, and TestBenign rose to 88.28 SUSPICIOUS with a
  BENIGN case verdict under corroboration), Memory is `failed_test`
  (grouped OOF is near perfect on MalMem2022, but 0/3 parseable external
  malicious captures were detected), and Cmdline is `validated_oof` (grouped
  5-fold by capture/host `case_id` plus a same-dataset held-out Cerberus host;
  no external command-line capture yet). Cmdline now includes 132,681
  attack-only `label=1` rows from Security-Datasets and Splunk attack_data:
  all-row OOF ROC AUC is 0.9936, but the Cerberus-only OOF ROC AUC fell from
  0.9960 to 0.9899 and benign false positives rose; the extra captures supply
  no benign examples.
- In the UI, a validated model's `validation_note` is shown as a neutral
  "Validation scope" caveat, while `unvalidated`/`failed_test` notes remain
  amber validation warnings. Verdict-policy adjustments (such as the Event Log
  corroboration downgrade) are shown as labelled policy notices, not model
  warnings or scoring errors.

Raw feature counts are never labelled with a derived-model schema. Atomic
Event Log captures whose export lacks the pre-window family breakdown stay
`eventlog-raw-v1` / `raw_counts`; captures with enough inputs store the exact
26-feature `eventlog-derived-v2` vector and are marked `model_vector`.

## Provenance invariants

`python scripts\db_backfill.py --audit` fails when:

- a run has no `evaluation_kind`
- a holdout kind is declared without a holdout probability
- `runs.feature_version` differs from the linked `features.schema_version`
- the linked feature belongs to a different case or engine
- a `model_vector` feature row is missing any feature the model requires
- an active registry model has no validation status
- an imported test case has no split role
- a holdout case records a hostname that is present in the active Event Log
  training dataset (the check reads the local CSV transiently; row data is
  never stored)

`db_backfill.py` and `db_sync.py` run the normalisation pass at the end of every
import, so the audit is checking final state rather than intermediate rows.

## Scoring imports

`scripts/db_backfill.py` normalizes `data/results/atomic_red_scoring.json` into
one case per capture (`AtomicRed/Part1`, `AtomicRed/Benign_1_Busy`, ...) and one
run per engine. Each run records risk, probability, verdict, thresholds,
ground-truth label, model, dataset, feature schema and its feature vector. The
source JSON remains in `documents` for audit. Re-imports are idempotent on
`(engine, external_id)`.

Every imported capture is marked `evaluation_kind='in_sample'` and
`split_role='train'` because these captures are in the training set. If the
source export has a `leave_one_capture_out_probability`, it is stored as a
separate holdout estimate; the primary `probability` is left unchanged.

Scores are never used to change model metrics or training provenance.

## Test sample scoring imports

`data/results/test_samples_results.json`, produced by
`scripts/score_test_samples.py`, is imported by `db_backfill.py` and
`db_sync.py`. Each capture becomes a labelled case (`kind=case`) using
`capture.expected_class`, and each available engine gets one run with its
verdict, risk, probability, model link and feature vector. Unavailable engines
(such as a memory dump Volatility could not parse) are skipped rather than
recorded as zero. Re-imports are idempotent on `(engine, external_id)`.

These cases are tagged `split_role='holdout_same_machine_suspected'` and their
runs use the same `evaluation_kind`. The export contains host metadata but no
proof that the captures are independent of training, so the reader must not
present them as an independent benchmark.

The report's `model_audit` hashes both the partial and full Memory model pairs
and names the pair the engine selected. An old report can be corrected without
rescoring:

```powershell
python scripts\score_test_samples.py --repair-audit --output data\results\test_samples_results.json
```

The correction replaces only `model_audit` and records the SHA-256 of the block
it replaced under `audit_correction`.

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
idempotent on `(case_id, path)`.

## Regenerating

```powershell
python scripts\db_init.py
python scripts\train_eventlog_xgb.py
python scripts\db_backfill.py
```

`db_backfill.py` also:

- picks the active model per engine/role and retires older artifacts
- imports Atomic Red scores into capture cases and runs
- links runs to models, datasets, features and source documents

Re-running `db_sync.py --once` refreshes all of the above after new exports are
imported.
