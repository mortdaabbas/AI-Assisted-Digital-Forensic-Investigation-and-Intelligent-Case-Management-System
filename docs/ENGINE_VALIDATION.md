# All-Engine Validation Report

Validation run: `2027-01-02T09:22:28Z`
Runner: `scripts/validate_all_engines.py`
Full evidence: `data/results/all_engine_validation.json`

Environment: Python 3.14.0, XGBoost 3.4.1, pandas 3.1.1, NumPy 2.5.5.

This run validates each engine against its real training dataset in place. It
does not train or overwrite models, relabel or impute rows, fabricate data, or
copy raw evidence. Fold-based metrics are recomputed from the dataset using the
manifest's split strategy and parameters and compared with the metrics recorded
in each manifest. Saved-model rescoring is reported separately as an **in-sample
sanity check**, not a generalisation estimate.

Reproduce:

```powershell
python scripts\validate_all_engines.py
python scripts\validate_all_engines.py --engines eventlog cmdline
python scripts\validate_all_engines.py --engines trace --skip-oof
```

## Result summary

All integrity, schema, artifact and recomputed-OOF checks passed.

| Engine | Artifact | Dataset rows | Checks | Recomputed OOF accuracy | Recomputed OOF macro F1 | Manifest matches |
|---|---|---:|---:|---:|---:|---|
| Event Log | deployed | 13,546 | 13/13 | 0.967223 | 0.964864 | OOF yes |
| Command Line | deployed | 247,508 | 17/17 | 0.929170 | 0.929170 | OOF and holdout yes |
| Memory (full) | deployed | 58,611 | 27/27 combined | 0.999642 | 0.999642 | OOF and holdout yes |
| Memory (partial) | deployed | 58,611 | 27/27 combined | 0.998277 | 0.998277 | OOF and holdout yes |
| Behavior Trace | candidate | 24,007 | 22/22 | 0.734994 | 0.560943 | OOF yes |

> **Activation note (after this validation run):** the validated Behavior
> Trace candidate was explicitly promoted to trace model **#23**
> (`xgboost_trace_model`) in the `1.2.0-beta.2` release. The
> model JSON and manifest were copied byte-identically to `backend/app/models/`
> and `src-tauri/resources/models/` (model SHA-256
> `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`),
> registered in `data/cases.db` and baked into `seed.db` / `public/dev-data.json`.
> The validation results below are unchanged and remain candidate/OOF evidence
> only: there is no independent campaign holdout and rare families remain weak
> (31 families F1 = 0, 126 below 0.5). Raw WinMET/MALVADA reports and feature
> stores remain outside the repository, installer, seed and data packs.

### Event Log

- Model: `backend/app/models/xgboost_eventlog_model.json`
- Dataset: `backend/app/models/eventlog_training_data.csv`
- Feature contract: 26 `eventlog-derived-v2` features from
  `derive_model_features`; all finite; 7,130 host groups.
- Recomputed host-grouped 5-fold OOF: accuracy 0.967223, macro F1 0.964864,
  ROC AUC 0.995105, PR AUC 0.997050.
- OOF operating points (malicious threshold / benign FPR):
  - 0.50: recall 0.976717, FPR 0.048790, precision 0.971235
  - 0.65: recall 0.964487, FPR 0.030940, precision 0.981335
  - 0.80: recall 0.936383, FPR 0.012693, precision 0.992027
- In-sample saved-model rescore: accuracy 0.975343, macro F1 0.973584 (sanity
  only).

### Command Line

- Model: `backend/app/models/xgboost_cmdline_model.json`
- Datasets: `data/results/cmdline_training_data.csv.gz` (216,793 command lines)
  plus `data/results/cmdline_data_cmd_features.csv.gz` (30,715 derived rows);
  247,508 combined rows (118,797 malicious / 128,711 benign).
- Feature contract: 10 `cmdline-nlme-v1` features from
  `CommandLineEngine.extract_features`; all finite.
- Recomputed host/case/content-grouped 5-fold OOF: accuracy 0.929170, macro F1
  0.929170, ROC AUC 0.972626, PR AUC 0.965448.
- Recomputed OOF by source at threshold 0.50:

  | Source | Rows | Accuracy | Macro F1 | ROC AUC | PR AUC |
  |---|---:|---:|---:|---:|---:|
  | `aau-maldata` | 183,738 | 0.926825 | 0.926518 | 0.964610 | 0.956353 |
  | `cerberus-trace` | 20,956 | 0.918782 | 0.894798 | 0.988468 | 0.954865 |
  | `data_cmd` | 30,715 | 0.960540 | 0.951497 | 0.985738 | 0.976175 |
  | `echolake-art` | 11,251 | 0.905875 | 0.475307 | n/a (single class) | 1.000000 |
  | `evtx-to-mitre` | 848 | 0.866745 | 0.464308 | n/a (single class) | 1.000000 |

- Recomputed held-out host `WKSTN-5.COFFEE.LOCAL` (4,482 rows): accuracy
  0.916778, macro F1 0.908515, ROC AUC 0.988512, PR AUC 0.971993; recall
  0.989964, precision 0.793678, benign FPR 0.116294 at 0.50.
- In-sample saved-model rescore: accuracy 0.933436, macro F1 0.933436 (sanity
  only).

### Memory

- Full model: `backend/app/models/xgboost_memory_full_model.json`, 49
  `memory-full-v1` features.
- Partial model: `backend/app/models/xgboost_memory_model.json`, 10
  `memory-partial-v1` features.
- Dataset: `data/results/memory_training_data.csv.gz` (58,611 rows; 29,302
  benign / 29,309 malicious; 60 features; 90 missing cells and 534 duplicate
  rows present in the raw dataset, not imputed or removed).
- Recomputed `case_id`-grouped 5-fold OOF:

  | Schema | Accuracy | Macro F1 | ROC AUC | PR AUC |
  |---|---:|---:|---:|---:|
  | Full | 0.999642 | 0.999642 | 0.999997748 | 0.999997694 |
  | Partial | 0.998277 | 0.998277 | 0.999990088 | 0.999989938 |

- Recomputed fold-1 holdout (11,722 rows): full accuracy 1.000000; partial
  accuracy 0.998720, ROC AUC 0.999995866.
- In-sample saved-model rescore: full accuracy 1.000000; partial accuracy
  0.999232 (sanity only).

### Behavior Trace (validated candidate; activated as model #23 in 1.2.0-beta.2)

- Model: `candidates/cand-trace-20270101T202317Z-16557f12/xgboost_trace_candidate.json`
- Dataset: external feature store `trace_feature_store_min5.jsonl` (24,007
  rows, 301 families, minimum 5 samples per family, 84 `trace-behavior-v1`
  features). Raw WinMET reports and feature store stay outside the repository.
- Artifact checks: candidate-only, family-only, dataset SHA-256 matches
  manifest, 0 duplicate samples, 0 conflicting labels, 301 classes.
- Recomputed stratified 5-fold OOF by `sample_sha256`: accuracy 0.734994, macro
  F1 0.560943, weighted F1 0.722855, top-3 accuracy 0.886200.
- Family-only output: no benign/malicious verdict, risk score or threat level is
  produced or validated here.
- Manifest warnings: 887:1 class imbalance (largest 4,435 vs smallest 5);
  several rare families have zero OOF F1; there is no independent campaign
  holdout.
- In-sample saved-candidate rescore: accuracy 0.956346, macro F1 0.988753
  (sanity only).
- Activation: explicitly promoted to trace model #23 in the `1.2.0-beta.2`
  release (see the activation note above); the reviewed candidate
  remains at `candidates/cand-trace-20270101T202317Z-16557f12/`.

## Limitations and known failures

- External capture directory `E:\test_sampiles` is absent. The
  `Test1`-`Test4`/`TestBenign` captures were not rescored; historical
  `data/results/test_samples_results.json` is old-model evidence and is not
  claimed as current validation.
- Memory models remain `validation_status: failed_test` in their manifests:
  near-perfect MalMem2022 OOF scores do not clear the historical external
  capture failure, which was not re-tested here.
- `scripts/validate_detection.py` currently fails 5 of 17 command-line
  behaviour controls: benign `NOTEPAD.EXE` with `Hidden.kdbx` (86.8%
  MALICIOUS), Chrome GPU process (97.0% MALICIOUS), DumpIt (67.4% SUSPICIOUS),
  `wmpnetwk.exe` (77.5% SUSPICIOUS) and `taskhost.exe` (96.2% MALICIOUS).
  Memory control cases pass. This is an existing regression, not fixed by this
  validation run.
- Unit suites passed during this validation task: root tests 66/66 (including
  IOC CLI tests); engine suite 257 passed, 1 skipped (including IOC layer
  tests). Rust/frontend test tooling was unavailable in the environment and is
  not claimed.
