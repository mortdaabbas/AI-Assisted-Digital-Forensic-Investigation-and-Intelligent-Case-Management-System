---
name: Forensic Triage ML
description: Work on the Event Log, Command Line, and Memory XGBoost triage models in this repo — rebuild datasets, retrain, evaluate on Test1–Test4/TestBenign, run experiments, and avoid the documented validation and provenance traps.
---

# Forensic Triage ML

Reusable playbook for the ML triage engines in this repository. Read this before
changing a dataset, feature contract, model, threshold, or verdict policy. It
records what has already been tried, what is deployed, and which results are
honest estimates versus same-machine artifacts.

Repository root: the directory containing `backend/`, `scripts/`, `data/`,
`tests/`. All commands below run from there.

## When to use this skill

- Retraining or evaluating the Event Log (`eventlog`), Command Line
  (`cmdline`), or Memory (`memory`) model.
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
backend/app/engines/        eventlog_engine.py, cmdline_engine.py, memory_engine.py, policy.py
backend/app/parsers/        eventlog_parser.py, eventlog_features.py (derived-v2),
                            eventlog_features_v3.py, memory_parser.py
backend/app/models/         training CSVs + deployed *.json + *.manifest.json
scripts/                    build_* / train_* / experiment_* / run_engine_tests.py / verify_exports.py
                            (real builders: build_malmem_dataset.py, build_cerberus_cmdline_dataset.py)
data/results/               README.md + test_samples_results.json + exports
data/parsed_json/<case>/    derived per-case JSON (not committed for Test*)
tests/                      unittest suite (see `python -m unittest discover -s tests`)
docs/DB_PROVENANCE.md       model/dataset/run provenance + audit invariants
```

## The engines

| Engine | Input | Model | Features | Validation status |
|---|---|---|---|---|
| Event Log | `EvtxExport/*.evtx` + capture window | `xgboost_eventlog_model.json` | 26, `derived-v2` | `validated_oof` (grouped 5-fold by host only) |
| Command Line | command string | `xgboost_cmdline_model.json` | 10, `cmdline-nlme-v1` | `validated_oof` (grouped by host/case_id + held-out host WKSTN-5) |
| Memory | Volatility 3 JSON | `xgboost_memory_full_model.json` (preferred) / `xgboost_memory_model.json` | 49 full / 10 partial | `failed_test` (grouped OOF ~1.0, but 0/3 parseable external malicious captures; 33/49 features clamped) |

`backend/app/engines/policy.py` combines engines. Event Log and Memory can
corroborate; an aggregate-only high score is capped at `SUSPICIOUS`.

## Data sources

| Source | Rows (Event Log) | Notes |
|---|---|---|
| Windows-APT 2025 | 488 (340 malicious) | 4 h host windows, MITRE-tagged |
| Atomic Red Team | 8 (6 malicious) | `Part1`–`Part6` + `Benign_1_Busy`/`Benign_2_Clean` |
| Atomic-EVTX main | 1,128 (1,064 malicious) | `ttp_evtx` test snapshots + 64 benign 4 h windows; EVTX streamed from ZIP |
| AInception SL300 v7 | 1,165 (54 malicious) | winlogbeat `.ecslogs` streamed from ZIP |
| AInception SL300 v10 | 1,161 (57 malicious) | different benign profile + attack day |
| Splunk `attack_data` | 1,789 (1,789 malicious) | attack-only telemetry from `attack_data-master.zip`, read in place; XML/kv/JSONL Windows logs per `(capture folder, host)`; negative controls and non-Windows channels excluded; baseline unavailable |
| OTRF Security-Datasets | 310 (310 malicious) | attack-only Windows host captures from `Security-Datasets-master.zip`, read in place; nested ZIP/tar.gz streamed; 134 captures per `(capture archive, host)`; AWS/Linux/PCAP/Zeek/memory/cloud/macOS members and one duplicate inner log excluded; baseline unavailable |
| neweventdataset (5 archives, read in place) | 7,497 | `build_neweventdataset_sources.py`; AAU MalData 4,974 rows (Contagious 2,490 malicious / Pure 2,483 benign / Synthetic benign session 1; capture-level weak labels), SysRunLab 563 quality-pass reduced runs (448 ransomware / 115 benign; run-level weak labels, grouped by `group_id`), EchoLake ART 1,653 attack captures, EVTX-to-MITRE 293 attack captures, Zenodo 24h AD baseline 14 benign 4-hour windows |

Total Event Log training: **13,546 rows** (8,504 malicious / 5,042 benign).
New neweventdataset host keys: `aau-maldata/<sample_key>`, `sysrunlab/<group_id>`,
`echolake-art/<dataset>`, `evtx-to-mitre/<folder>/<stem>`,
`zenodo-ad-2026/<host>`. AAU and SysRunLab labels are weak capture/run-level
labels; EchoLake and EVTX-to-MITRE are attack-only captures. Excluded from
`neweventdataset` Event Log build: `edr` (synthetic generator), `Spark`
(application logs), `Windows.tar.gz` (generic single log),
`Thunderbird`/`OpenStack`/`SSH` (non-Windows) were excluded and the local
`Spark`/`Thunderbird`/`Windows` trees were deleted on request. `data_cmd` full
PowerShell scripts have no event IDs/channels/timestamps and are not Event Log
rows; they are used only for the Command Line model as derived 10-feature rows
(`cmdline_data_cmd_features.csv.gz`, 30,715 rows: 21,748 label 0 / 8,967 label
1, grouped by `content_sha256`; raw script bodies are not stored). Three
expected parquet shards are absent in the source directory and are not
fabricated: `train-00000`, `train-00001`, `test-00001`.
`WinMET_volume_*.7z` (password `infected`, malware-only CAPE API traces) has no
Windows Event Log fields and no benign traces; Event Log use is ruled out.

Atomic-EVTX comes from `E:\AI-dataset\atomic-evtx-main.zip`; all its rows use
the single host group `atomic-evtx-main/Server002` so grouped CV keeps the whole
VM together. Malicious capture windows are the parsed EVTX timestamp range and
have no pre-window baseline (the test logs start at the attack). Splunk
`attack_data` host keys are `splunk-attack-data/<capture-folder>/<host>` so a
capture cannot leak across folds; its 1,789 rows are label=1 only and supply no
benign examples. Security-Datasets host keys are
`security-datasets/<capture-path>/<host>`; its 310 rows are label=1 only and
supply no benign examples (the duplicate
`atomic/windows/lateral_movement/host/empire_wmic_add_user_backdoor.zip` is
skipped by inner SHA-256).

AInception archives live outside the repo:
`E:\AI-dataset\SL300_variant_7.zip` (9.7 GB) and
`E:\AI-dataset\SL300_variant_10.zip` (15.1 GB). Only the winlogbeat members are
read; nothing is extracted. 4-hour windows; baseline = immediately preceding
4-hour window for the same host; host key prefixed `ainception-sl300-v7/...` or
`v10/...` so groups cannot mix.

Non-Event-Log real datasets (built by `scripts/export_training_datasets.py`):

| Source | Rows | Notes |
|---|---|---|
| MalMem2022.csv (CIC-MalMem-2022) | 58,596 (29,298 / 29,298) | 55 features + 8 identifiers; grouped by `case_id` (malware chunks stripped to dump; benign rows use deterministic `benign-<sha1>` groups) |
| Cerberus Trace NLME (`NLME EVTX.zip` + `NLME.csv`) | 20,956 (4,780 malicious / 16,176 benign) | Sysmon EventID 1 command lines joined 1:1 by `(Computer, ProcessGuid)`; 5 hosts, 5,174 unique commands; 8 conflicting-label commands kept as-is |
| neweventdataset cmdline (`cmdline_neweventdataset_sources.csv.gz`) | 195,837 (105,050 labelled 1 / 90,787 labelled 0) | AAU MalData 183,738 Sysmon EID 1 commands (capture-level weak labels), EchoLake ART 11,251 Security 4688/Sysmon EID 1 commands, EVTX-to-MITRE 848; no empty commands; labels are capture-level, not event-confirmed across sources |
| `data_cmd` derived features (`cmdline_data_cmd_features.csv.gz`) | 30,715 (8,967 malicious / 21,748 benign) | 14 parquet shards of full `.ps1` scripts read in place; only derived 10-feature rows stored (no script bodies); grouped by `content_sha256` (`data_cmd/<hash>`) because filenames collide; missing shards `train-00000`, `train-00001`, `test-00001` not fabricated. Combined Command Line model table: 247,508 rows (118,797 malicious / 128,711 benign) |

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

### Memory — full/partial

`MemoryParser.MODEL_FULL_FEATURE_NAMES` (49) and `PARTIAL_FEATURE_NAMES` (10).
Never fabricate Volatility-2-only features; they are excluded by design.

## Commands

### Rebuild + train Event Log

```powershell
python scripts\build_atomic_evtx_main_dataset.py `
  --zip "E:\AI-dataset\atomic-evtx-main.zip"
python scripts\build_ainception_eventlog_data.py `
  --zip "E:\AI-dataset\SL300_variant_7.zip" `
  --zip "E:\AI-dataset\SL300_variant_10.zip"
python scripts\build_splunk_attack_data_eventlog.py
python scripts\build_security_datasets_eventlog.py
python scripts\process_eventlog_dataset.py
python scripts\train_eventlog_xgb.py
```

### Rebuild + train Memory and Command Line (real sources)

```powershell
python scripts\export_training_datasets.py
python scripts\train_memory_xgb.py
python scripts\train_cmdline_xgb.py
```

`export_training_datasets.py` reads `E:\AI-dataset\MalMem2022.csv` and
`E:\AI-dataset\cerberus-trace-main.zip` in place and updates the memory/cmdline
entries in `data/results/manifest.json` (the Event Log entry is preserved).
`train_memory_xgb.py` retrains both full (49) and partial (10) contracts;
`train_cmdline_xgb.py` extracts the 10 features through
`CommandLineEngine.extract_features`.

### Score the five external captures

```powershell
python scripts\score_test_samples.py --root "E:\test_sampiles"
```

Writes `data/results/test_samples_results.json` (input window, per-engine
probability/verdict, feature vectors, `flag_analysis`, `case_assessment`,
`model_audit` with SHA-256s, `known_limitations`). Expected directory layout per
capture: `test_meta.json`, `EvtxExport/`, `KAPE_Out/C/` (benign Event Log
fallback), `Memory/`.

### One-command per-engine runner

```powershell
python scripts\run_engine_tests.py -e --case Case01 --evtx-dir path\EvtxExport --meta path\test_meta.json
python scripts\run_engine_tests.py -m --case Case01 --dump path\mem.raw
python scripts\run_engine_tests.py -e -m --case Case01 --evtx-dir ... --meta ... --dump ...
```

`-e` builds windowed Event Log features + report, and `-m` runs the 11
Volatility plugins + process report. `--no-detail` skips reports. Writes
`data/results/<case>_engine_results.json`.

### Tests + export checks

```powershell
python -m unittest discover -s tests -v
python scripts\verify_exports.py
```

`verify_exports.py` passes all dataset checks (memory 63 columns, cmdline 10
columns, eventlog 40 columns) on a clean export directory. The only expected
local failure is untracked `data/results/*_engine_results.json` scratch files;
do not delete them or fabricate data to hide it.

## Honest validation protocol

- Event Log: grouped 5-fold CV by host (`StratifiedGroupKFold`), plus
  leave-one-source-out (LOSO). Report benign p95/p99, FPR@80, recall@80.
- Command Line: grouped 5-fold CV by host/case_id, plus an explicit held-out
  host (currently `WKSTN-5.COFFEE.LOCAL`), then refit on all hosts.
- Memory: grouped 5-fold CV by `case_id` (`StratifiedGroupKFold`), fold 1 also
  reported as held-out groups, then refit on all rows. Grouped OOF is
  near-perfect on the real MalMem2022 release, so external Test1–Test4 remains
  the deciding check and currently fails (0/3 parseable malicious captures).
- Atomic: leave-one-capture-out is the only generalisation number; in-sample
  scores are labelled as such.
- External captures: tag as `holdout_same_machine_suspected`, never
  `holdout_independent`.
- Any resampling (SMOTE) must be applied **inside the training fold only**; a
  held-out row is never synthetic.

## Current results (see `references/results.md` for full tables)

Event Log (13,546 rows after the neweventdataset additions): grouped CV ROC
AUC 0.9951, PR AUC 0.9970, benign p95 0.4825, benign p99 0.8369, FPR@80 1.27%,
recall@80 92.25% (the Atomic-EVTX rows are one held-out host group; see
references/results.md). LOSO was last run before the Splunk,
Security-Datasets and neweventdataset additions and remains weak there (v10
0.620, v7 0.591, Windows-APT 0.743, Atomic-EVTX 0.649, Atomic Red Team 0.333 on
8 rows) — the model learns source-specific benign behaviour. Treat
Atomic-EVTX, AInception, Splunk, Security-Datasets and neweventdataset as
diversity, not proof of transfer; AAU/SysRunLab labels are weak and EchoLake /
EVTX-to-MITRE rows are attack-only.

Five captures (last scored after the Security-Datasets retrain; the external
capture folder is not present on this machine, so the new model was not
re-scored): Test1 93.17, Test2 92.75, Test3 87.06 and Test4 97.12 →
MALICIOUS/CRITICAL; TestBenign 88.28 SUSPICIOUS/HIGH (case BENIGN under
corroboration). No threshold, hyperparameter or policy was tuned against the
external captures.

Command Line (Cerberus Trace NLME + neweventdataset + `data_cmd` derived
features, 247,508 rows): grouped 5-fold OOF ROC AUC 0.9726, PR AUC 0.9654,
accuracy 0.9292 (malicious recall 0.9660, benign recall 0.8952); explicit
held-out command-line host `WKSTN-5.COFFEE.LOCAL` (4,482 rows) ROC AUC 0.9885,
PR AUC 0.9720, accuracy 0.9168 (malicious recall 0.9900, benign recall 0.8837).
Per-source OOF ROC AUC: AAU MalData 0.9646, Cerberus Trace 0.9885, `data_cmd`
0.9857; EchoLake ART (11,251) and EVTX-to-MITRE (848) are attack-only so ROC
AUC is undefined (PR AUC 1.0000). `data_cmd` contributes 30,715 derived
ten-feature rows grouped by `content_sha256` (raw scripts not stored; 14 of 17
expected shards present). Saved model is refit on all rows.

Memory (real MalMem2022, 58,596 rows / 32,137 case groups): full 49-feature
grouped OOF ROC AUC 1.0000, accuracy 0.9997; held-out fold 1 ROC AUC 1.0000.
Partial 10-feature grouped OOF ROC AUC 1.0000, accuracy 0.9985; held-out fold 1
ROC AUC 1.0000. External Test1/Test2/Test4 memory probabilities are 0.0351,
0.0542, 0.0307 (all BENIGN), TestBenign 0.1722 (BENIGN), Test3 unparseable; all
four parseable captures had 33 of 49 features clamped. Status stays
`failed_test`.

## The TestBenign false positive

Root cause is a **data/coverage problem**, not literal same-window leakage:
there is no benign MOMO reference in training. TestBenign still has high
aggregate shape but `flag_analysis` finds no strong artefact (one routine
service install). The Atomic-EVTX benign windows reduced its score, but the
Splunk `attack_data` and Security-Datasets additions (attack-only rows) pushed
it to 88.28 SUSPICIOUS/HIGH; Test3 recovered to 87.06 MALICIOUS/CRITICAL. The
gate stays 80/65/55 and the policy downgrades uncorroborated scores; do not fix
this by tuning against TestBenign.

**Important discovered fact:** the Atomic training captures (`Part1`–`Part6`,
`Benign_1_Busy`, `Benign_2_Clean`) and all five evaluation captures are from the
**same physical MOMO machine** (`Users\momo1`, identical
`prefs.js` mtime 2026-11-20 20:31). So the external captures are *not*
independent of training. Record them as same-machine.

What would actually fix the Event Log FP: 10–20 diverse, clean, busy-and-quiet
MOMO Event Log windows across ≥3 distinct days, built with the same
window+baseline pipeline, with TestBenign held out and a leave-one-day-out
estimate. Do not train on TestBenign itself.

## SMOTE

`scripts/smote_utils.py` is a dependency-free SMOTE (standardise minority,
k-nearest-neighbour interpolation). It is opt-in:

- `scripts/experiment_eventlog_smote.py` (historical run on the 2,822-row table
  before Atomic-EVTX: recall@80 43.3% → 46.6%, FPR@80 1.40% → 1.56%, APT LOSO
  0.761 → 0.695; TestBenign 0.9240 → 0.9203; not deployed and not re-run on
  the 13,546-row table)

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
  truncated KAPE copy, bidi paths, verify_exports, Memory external 0/3).
