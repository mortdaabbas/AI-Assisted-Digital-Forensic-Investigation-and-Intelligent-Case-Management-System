---
name: Forensic Triage ML
description: Work on the Event Log, Host and Memory XGBoost triage models in this repo — rebuild datasets, retrain, evaluate on Test1–Test4/TestBenign, run experiments, and avoid the documented validation and provenance traps.
---

# Forensic Triage ML

Reusable playbook for the ML triage engines in this repository. Read this before
changing a dataset, feature contract, model, threshold, or verdict policy. It
records what has already been tried, what is deployed, and which results are
honest estimates versus same-machine artifacts.

Repository root: the directory containing `backend/`, `scripts/`, `data/`,
`tests/`. All commands below run from there.

## When to use this skill

- Retraining or evaluating the Event Log (`eventlog`), Host (`host`), or Memory
  (`memory`) model.
- Adding/removing model features or changing a feature contract.
- Running the five external captures (`Test1`–`Test4`, `TestBenign`).
- Investigating a false positive, a missing detection, or a validation claim.
- Deciding whether a result may be reported as a generalisation estimate.

## Golden rules

1. **Never train on evaluation captures.** `Test1`–`Test4` and `TestBenign` are
   scoring-only. Leave them out of every CSV and every fit.
2. **Never copy or export raw evidence.** Raw memory images, KAPE trees and
   archives are read in place. Exports are inspectable JSON/CSV under 50 MB.
3. **No imputation and no invented metadata.** Missing window/metadata means the
   row is excluded or marked unavailable — never filled with a guess.
4. **Labels are 0/1 only.** Malicious = 1, benign = 0.
5. **The 80/65/55 verdict gate is fixed.** `>=80` MALICIOUS, `>=65` SUSPICIOUS,
   `>=55` BENIGN. Precision comes from the corroboration policy, not from
   moving the gate.
6. **Training and inference must share one feature function.** Import the
   derivation module; never re-implement the arithmetic in a second place.
7. **Grouped, case-aware splits only.** Windows from one host/capture must never
   appear in both train and test (`StratifiedGroupKFold`, leave-one-host-out,
   leave-one-source-out, leave-one-capture-out).
8. **State what a metric is.** `in_sample`, `validated_oof`,
   `holdout_same_machine_suspected`, or `holdout_independent`. Never present one
   as another.
9. **Do not commit generated case output.** Do not add `data/parsed_json/Test*`
   or new `data/results/*_engine_results.json`. Commit code, training CSVs,
   deployed model artifacts + manifests, `test_samples_results.json`, and docs.
10. **Keep `main` pushed.** Commit code + docs + evidence together.

## Repo map

```
backend/app/engines/        eventlog_engine.py, host_engine.py, memory_engine.py, policy.py
backend/app/parsers/        eventlog_parser.py, eventlog_features.py (derived-v2),
                            eventlog_features_v3.py, memory_parser.py
backend/app/models/         training CSVs + deployed *.json + *.manifest.json
scripts/                    build_* / train_* / experiment_* / run_engine_tests.py / verify_exports.py
data/results/               README.md + test_samples_results.json + exports
data/parsed_json/<case>/    derived per-case JSON (not committed for Test*)
tests/                      unittest suite (33 tests as of this writing)
docs/DB_PROVENANCE.md       model/dataset/run provenance + audit invariants
```

## The three engines

| Engine | Input | Model | Features | Validation status |
|---|---|---|---|---|
| Event Log | `EvtxExport/*.evtx` + capture window | `xgboost_eventlog_model.json` | 26, `derived-v2` | `validated_oof` (grouped 5-fold by host only) |
| Host | `KAPE_Out/C` tree | `xgboost_host_model.json` | 15 lifetime aggregate counts | `unvalidated` — and **context-only**, see below |
| Memory | Volatility 3 JSON | `xgboost_memory_full_model.json` (preferred) / `xgboost_memory_model.json` | 49 full / 10 partial | `failed_test` (0/4 malicious captures) |

`backend/app/engines/policy.py` combines engines. Event Log and Memory can
corroborate; Host is aggregate-only and never corroborates.

## Data sources

| Source | Rows (Event Log) | Notes |
|---|---|---|
| Windows-APT 2025 | 488 (340 malicious) | 4 h host windows, MITRE-tagged |
| Atomic Red Team | 8 (6 malicious) | `Part1`–`Part6` + `Benign_1_Busy`/`Benign_2_Clean` |
| AInception SL300 v7 | 1,165 (54 malicious) | winlogbeat `.ecslogs` streamed from ZIP |
| AInception SL300 v10 | 1,161 (57 malicious) | different benign profile + attack day |

Total Event Log training: **2,822 rows** (457 malicious / 2,365 benign).
Host training: **15 rows** (12 malicious / 3 benign). This is tiny; every Host
metric is fragile.

AInception archives live outside the repo:
`E:\AI-dataset\SL300_variant_7.zip` (9.7 GB) and
`E:\AI-dataset\SL300_variant_10.zip` (15.1 GB). Only the winlogbeat members are
read; nothing is extracted. 4-hour windows; baseline = immediately preceding
4-hour window for the same host; host key prefixed `ainception-sl300-v7/...` or
`v10/...` so groups cannot mix.

Detailed paths, counts, and column layouts: `references/data-sources.md`.

## Feature contracts (do not drift)

### Event Log — `derived-v2` (26 features)

`backend/app/parsers/eventlog_features.py::derive_model_features`. Both training
and inference call it. Groups:

- 7 family shares: `auth, process, account, persistence, scripting, lateral,
  antiforensics`
- `log_events_per_minute`
- 7 high-signal shares: `injection, process_access, script_block,
  service_install, task_register, defender, defender_config, wmi, log_clear`
  (the deployed vector uses the signal set in `eventlog_taxonomy.SIGNALS`)
- `log_signal_per_minute`
- baseline block: `baseline_available`, `log_baseline_events_per_minute`,
  `rate_log_ratio`, four `*_delta`, `signal_rate_log_ratio`

Rows are built from the capture window only (an EVTX file contains months of
history). Missing `start_utc`/`end_utc` → exclude unless
`--include-unwindowed-eventlog`. Benign captures without metadata use a 4-hour
pre-window ending at the KAPE acquisition time.

### Host — 15 lifetime config counts

`build_host_features.py::extract_features`:

```
evtx_count, prefetch_count, registry_count, browser_count, ntfs_metadata_count,
total_files, total_size_mb, lolbin_prefetch_count, evtx_total_size_mb,
security_evtx_size_mb, powershell_evtx_size_mb, scheduled_tasks_count,
lnk_jumplist_count, srum_size_mb, amcache_size_mb
```

These are **lifetime configuration counts**, not per-window behaviour. See
"Host failure" below before touching this contract.

### Memory — full/partial

`MemoryParser.MODEL_FULL_FEATURE_NAMES` (49) and `PARTIAL_FEATURE_NAMES` (10).
Never fabricate Volatility-2-only features; they are excluded by design.

## Commands

### Rebuild + train Event Log

```powershell
python scripts\build_ainception_eventlog_data.py `
  --zip "E:\AI-dataset\SL300_variant_7.zip" `
  --zip "E:\AI-dataset\SL300_variant_10.zip"
python scripts\process_eventlog_dataset.py
python scripts\train_eventlog_xgb.py
```

### Train Host / Memory

```powershell
python scripts\rebuild_host_training_data.py      # recompute the 15 features
python scripts\train_host_xgb.py                  # add --smote only for the experiment
python scripts\train_memory_xgb.py
```

### Score the five external captures

```powershell
python scripts\score_test_samples.py --root "E:\test_sampiles"
```

Writes `data/results/test_samples_results.json` (input window, per-engine
probability/verdict, feature vectors, `flag_analysis`, `case_assessment`,
`model_audit` with SHA-256s, `known_limitations`). Expected directory layout per
capture: `test_meta.json`, `EvtxExport/`, `KAPE_Out/C/`, `Memory/`.

### One-command per-engine runner

```powershell
python scripts\run_engine_tests.py -e --case Case01 --evtx-dir path\EvtxExport --meta path\test_meta.json
python scripts\run_engine_tests.py -m --case Case01 --dump path\mem.raw
python scripts\run_engine_tests.py -H --case Case01 --host-dir path\KAPE_Out\C
python scripts\run_engine_tests.py -e -m -H --case Case01 --evtx-dir ... --meta ... --dump ... --host-dir ...
```

`-e` builds windowed Event Log features + report, `-m` runs the 11 Volatility
plugins + process report, `-H` extracts the 15 Host features and scores the Host
engine. `--no-detail` skips reports. Writes
`data/results/<case>_engine_results.json`.

### Tests + export checks

```powershell
python -m unittest discover -s tests -v
python scripts\verify_exports.py
```

`verify_exports.py` is expected to report **26/28** in the current tree: two
pre-existing failures are blank Memory columns and untracked
`*_engine_results.json` files. Do not "fix" those by fabricating data.

## Honest validation protocol

- Event Log: grouped 5-fold CV by host (`StratifiedGroupKFold`), plus
  leave-one-source-out (LOSO). Report benign p95/p99, FPR@80, recall@80.
- Host: leave-one-host-out (LOO). With 15 rows a random hold-out is meaningless.
- Atomic: leave-one-capture-out is the only generalisation number; in-sample
  scores are labelled as such.
- External captures: tag as `holdout_same_machine_suspected`, never
  `holdout_independent`.
- Any resampling (SMOTE) must be applied **inside the training fold only**; a
  held-out row is never synthetic.

## Current results (see `references/results.md` for full tables)

Event Log (2,822 rows): grouped CV ROC AUC 0.9386, PR AUC 0.7897, benign p99
0.8494, FPR@80 1.40%, recall@80 43.3%. LOSO is weak (v10 0.607, v7 0.635,
Windows-APT 0.761) — the model learns source-specific benign behaviour. Treat
AInception as diversity, not proof of transfer.

Five captures (before the Host fix): Test1 99.24, Test2 98.66, Test3 87.51,
Test4 99.00 → MALICIOUS/CRITICAL; TestBenign 92.40 SUSPICIOUS/HIGH (an FP).
Host scored **0.9951 on all five**.

## The TestBenign false positive

Root cause is a **data/coverage problem**, not literal same-window leakage:
there is no benign MOMO reference in training. TestBenign has high aggregate
shape but `flag_analysis` finds no strong artefact (one routine service
install). A 1%-FPR threshold sits at 84.94 and would sacrifice recall, so the
gate is unchanged and the policy downgrades uncorroborated scores.

**Important discovered fact:** the Atomic training captures (`Part1`–`Part6`,
`Benign_1_Busy`, `Benign_2_Clean`) and all five evaluation captures are from the
**same physical MOMO machine** (`Users\momo1`, identical
`prefs.js` mtime 2026-11-20 20:31). So the external captures are *not*
independent of training. Record them as same-machine.

What would actually fix the Event Log FP: 10–20 diverse, clean, busy-and-quiet
MOMO Event Log windows across ≥3 distinct days, built with the same
window+baseline pipeline, with TestBenign held out and a leave-one-day-out
estimate. Do not train on TestBenign itself.

## Host failure and the correct fix

Why the Host model cannot separate the captures:

1. Its 15 features are lifetime configuration counts. Every MOMO snapshot has
   nearly the same vector, so all five score 0.9951 regardless of label.
2. The label/feature target mismatches. Training labels are *campaign* labels
   (was an attack run on this machine?), but the features describe machine
   *configuration*. Atomic malicious parts are ordinary Win10 VMs; their
   "malicious" label comes from the tests run, not the config.
3. Same-machine snapshots: benign MOMO rows (`Benign_1_Busy` 477 prefetch,
   `Benign_2_Clean` 84) do not bracket the later benign snapshot (328
   prefetch), which sits next to the malicious Parts (~296).
4. Windowed/differential features (prefetch recent/baseline counts, tool hits,
   burstiness, recent task/LNK mtimes) were prototyped on the same hosts and
   **do not separate**: TestBenign's "busy base" profile looks like malicious
   Parts, while Test1–Test4 were captured after a dormant gap (base prefetch 0).
   It is a collection-artifact, not attack behaviour.
5. SMOTE was tried and made LOO worse (0.9167 → 0.8333); 3 benign hosts is below
   SMOTE's useful range. Not deployed.

Therefore the deployed Host engine is **context-only**:

- It reports a configuration risk score and `flag_analysis`, but its verdict is
  capped at `SUSPICIOUS` and it never sets `corroborated`.
- `policy.assess_case` treats `host` as a context engine: its verdict does not
  count toward the "two suspicious engines" lift. A configuration-only match
  can never make a case MALICIOUS or by itself SUSPICIOUS.
- A genuine Host detector needs a new dataset: multiple distinct benign and
  malicious machines (or per-window host snapshots), with behavioural host
  features. Do not fake this by relabelling config counts.

## SMOTE

`scripts/smote_utils.py` is a dependency-free SMOTE (standardise minority,
k-nearest-neighbour interpolation). It is opt-in:

- `train_host_xgb.py --smote` (not deployed; LOO worsens)
- `scripts/experiment_host_smote.py`
- `scripts/experiment_eventlog_smote.py` (Event Log minority is malicious:
  recall@80 43.3% → 46.6%, FPR@80 1.40% → 1.56%, APT LOSO 0.761 → 0.695;
  TestBenign 0.9240 → 0.9203; not deployed)

Never report synthetic-row gains as new evidence.

## Exports + provenance

- Every trainer writes a `*.manifest.json` beside the model: dataset SHA-256,
  row/label counts, feature schema, split, params, code commit, metrics.
- `data/results/README.md` documents datasets, experiments, caveats.
- `docs/DB_PROVENANCE.md` documents DB columns, validation statuses and audit
  invariants (`db_backfill.py --audit`).
- Regenerate: `db_init.py`, train scripts, `db_backfill.py`, then
  `db_sync.py --once`.

## Commit conventions

- Commit code + training CSV + model + manifest + results JSON + docs together.
- Use a descriptive subject and a body that states the measured effect and
  whether the change is deployed.
- Do not commit generated `data/parsed_json/Test*` or new `*_engine_results.json`.
- Verify `git status -sb` shows `main...origin/main` clean after pushing.

## Reference files

- `references/results.md` — full metric tables and experiment history.
- `references/data-sources.md` — dataset paths, row counts, column layouts,
  capture windows.
- `references/troubleshooting.md` — known failures (missing kernel layer,
  truncated KAPE copy, bidi paths, verify_exports, Memory 0/4).
