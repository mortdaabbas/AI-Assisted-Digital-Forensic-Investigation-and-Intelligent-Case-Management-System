# Results and experiment history

Metrics are from the current datasets in `backend/app/models/`. Re-run the
scripts to reproduce; do not copy numbers into a new claim without re-running.

## Event Log

Dataset: 13,546 rows, 8,504 malicious / 5,042 benign (6,049 previous rows plus
7,497 neweventdataset rows: AAU MalData 4,974, SysRunLab 563, EchoLake ART
1,653, EVTX-to-MITRE 293, Zenodo baseline 14).
Model: `xgboost_eventlog_model.json`, `derived-v2`, 26 features.

| Estimate | ROC AUC | PR AUC | Benign p95 | Benign p99 | FPR@80 | Recall@80 |
|---|---|---|---|---|---|---|
| Grouped 5-fold CV by host | 0.9951 | 0.9970 | 0.4825 | 0.8369 | 1.27% | 92.25% |

Leave-one-source-out (LOSO), **historical run before the Splunk,
Security-Datasets and neweventdataset additions** (not re-run on the 13,546-row
table; attack-only additions would need their own LOSO checks):

| Held-out source | ROC AUC | Benign p95 | Malicious median | FPR@80 |
|---|---|---|---|---|
| ainception-sl300-v10 | 0.6196 | 0.7939 | 0.1086 | 5.0% |
| ainception-sl300-v7 | 0.5905 | 0.1439 | 0.0283 | 0.3% |
| atomic-evtx-main | 0.6489 | 0.9555 | 0.9109 | 59.4% |
| atomic-red-team | 0.3333 | 0.9755 | 0.9560 | 100.0% |
| windows-apt-2025 | 0.7426 | 0.0015 | 0.0020 | 0.0% |

Interpretation: grouped CV is not a cross-dataset estimate. The model learns
source-specific benign behaviour. Atomic-EVTX, AInception, Splunk,
Security-Datasets and neweventdataset add diversity, not proof of transfer.
Atomic-EVTX is one host group, so its OOF fold is also a held-out-machine
check; the historical LOSO on that source is weak. The neweventdataset rows
include 3,666 attack-only captures (EchoLake ART, EVTX-to-MITRE), weak
capture/run labels (AAU MalData, SysRunLab) and many unique host groups; the
higher OOF must not be read as better generalisation. The previous 6,049-row
table gave grouped OOF ROC AUC 0.9891, PR AUC 0.9930, benign p95 0.5826, p99
0.9670, FPR@80 1.81%, recall@80 84.53%.

Historical metrics before adding Atomic-EVTX (2,822 rows): grouped CV ROC 0.9386,
PR 0.7897, benign p95 0.4410, p99 0.8494, FPR@80 1.40%, recall@80 43.3%; LOSO
v10 0.607, v7 0.635, Atomic Red 0.500, Windows-APT 0.761.

### Five external captures (Event Log)

The external capture folder (`E:\test_sampiles`) is not present on this machine,
so the 13,546-row model was not re-scored. The table below is the previous
scoring after the OTRF Security-Datasets retrain (6,049-row model):

| Capture | Label | Probability | Risk | Verdict | Strong artefact |
|---|---|---|---|---|---|
| Test1 | malicious | 0.9317 | 93.17 | MALICIOUS | Sysmon injection, dense script blocks |
| Test2 | malicious | 0.9275 | 92.75 | MALICIOUS | dense script blocks |
| Test3 | malicious | 0.8706 | 87.06 | MALICIOUS | dense script blocks |
| Test4 | malicious | 0.9712 | 97.12 | MALICIOUS | dense script blocks |
| TestBenign | benign | 0.8828 | 88.28 | SUSPICIOUS | none — one routine service install |

All four malicious captures are MALICIOUS/CRITICAL with case verdict
MALICIOUS; Test3 recovered from 0.7689 SUSPICIOUS/BENIGN. TestBenign rose from
0.8538 to 0.8828 SUSPICIOUS/HIGH (case stays BENIGN under corroboration because
it has no concrete artefact). No threshold, hyperparameter or policy was tuned
against the external captures; the tradeoff is recorded as measured.

Previous five-capture runs: after Splunk `attack_data` (5,739-row model)
Test1 0.9026, Test2 0.8917, Test3 0.7689 SUSPICIOUS (case BENIGN), Test4
0.9521, TestBenign 0.8538 SUSPICIOUS (case BENIGN); before Splunk (3,950-row
model) Test1 0.9866, Test2 0.9855, Test3 0.8655, Test4 0.9920 all MALICIOUS,
TestBenign 0.7087 SUSPICIOUS (case BENIGN).

## Event Log feature-set experiment (`v3`)

`experiment_eventlog_v3.py`, historical run on the 2,822-row table before
Atomic-EVTX (not re-run after the retrain):

| Feature set | Grouped CV ROC | Benign p99 | FPR@80 | TestBenign | v10 LOSO | v7 LOSO | APT LOSO |
|---|---|---|---|---|---|---|---|
| derived-v2 (deployed) | 0.9386 | 0.8494 | 1.40% | 0.9240 | 0.607 | 0.635 | 0.761 |
| v2 without absolute rates | 0.9195 | 0.6359 | 0.47% | 0.9818 | 0.608 | 0.600 | 0.584 |
| derived-v3 | 0.9372 | 0.6504 | 0.34% | 0.9922 | 0.674 | 0.697 | 0.443 |

v3 improves the benign tail but worsens TestBenign and collapses Windows-APT
transfer. Not deployed.

### Same-machine finding

The Atomic training trees and all five external captures contain
`Users\momo1\...\prefs.js` with the same mtime (2026-11-20 20:31). The external
captures therefore come from the same physical machine as Atomic training rows.
This is why same-machine claims must be tagged `holdout_same_machine_suspected`.

## Command Line

Dataset: 247,508 rows (118,797 malicious / 128,711 benign) across 3,938
command-line host/case groups plus 27,236 `data_cmd` content-hash groups.
Sources: 20,956 Cerberus Trace NLME Sysmon EventID 1 event-level labels (5
hosts), 195,837 neweventdataset commands (AAU MalData 183,738 capture-level
weak labels, EchoLake ART 11,251, EVTX-to-MITRE 848; capture-level attack
labels), and 30,715 derived ten-feature rows from `data_cmd` PowerShell scripts
(8,967 malicious / 21,748 benign; 14 of 17 expected parquet shards; raw script
bodies not stored; grouped by `content_sha256`).
Model: `xgboost_cmdline_model.json`, `cmdline-nlme-v1`, 10 features.

| Estimate | Rows | ROC AUC | PR AUC | Accuracy | Malicious recall | Benign recall |
|---|---|---|---|---|---|---|
| Grouped 5-fold OOF by host/case_id + data_cmd content_sha256 | 247,508 | 0.9726 | 0.9654 | 0.9292 | 0.9660 | 0.8952 |
| Held-out host WKSTN-5.COFFEE.LOCAL (trained with data_cmd included) | 4,482 | 0.9885 | 0.9720 | 0.9168 | 0.9900 | 0.8837 |

Per-source OOF: AAU MalData 183,738 rows ROC AUC 0.9646 / PR AUC 0.9564 /
accuracy 0.9268; Cerberus Trace 20,956 rows ROC AUC 0.9885 / PR AUC 0.9549 /
accuracy 0.9188; `data_cmd` 30,715 rows ROC AUC 0.9857 / PR AUC 0.9762 /
accuracy 0.9605; EchoLake ART 11,251 attack-only rows ROC AUC n/a / PR AUC
1.0000 / accuracy 0.9059; EVTX-to-MITRE 848 attack-only rows ROC AUC n/a / PR
AUC 1.0000 / accuracy 0.8667. Grouped OOF operating points: @0.80 recall
0.8474 / benign FPR 0.0618; @0.55 recall 0.9641 / FPR 0.1038. Held-out host
@0.80 recall 0.9627 / FPR 0.0687; @0.55 recall 0.9878 / FPR 0.1144.

Saved model is refit on all rows after validation. Held-out host selection
picks the largest command-line host that carries both labels (Cerberus WKSTN-5);
`data_cmd` groups are excluded from holdout selection and neweventdataset hosts
each carry a single capture-level label. The previous 216,793-row model scored
grouped OOF ROC AUC 0.9695 / PR AUC 0.9644 / accuracy 0.9258 and held-out host
ROC AUC 0.9904 / PR AUC 0.9608 / accuracy 0.9183; the previous Cerberus-only
20,956-row model scored grouped OOF ROC AUC 0.9960 / PR AUC 0.9887 / accuracy
0.9766 and held-out host ROC AUC 0.9959 / PR AUC 0.9907 / accuracy 0.9596.
Treat the combined metric as same-dataset cross-source evidence, not an
external test.

## Memory

Dataset: 58,611 real rows — 58,596 MalMem2022 rows plus 15 real Volatility 3
feature rows extracted from Vedaang (4 benign / 7 ransomware) and Zenodo (4
attack-only) raw dumps — 29,309 malicious / 29,302 benign, 55 source features,
32,152 `case_id` groups. Models: full 49 features (preferred,
`xgboost_memory_full_model.json`), partial 10 features
(`xgboost_memory_model.json`), plus `memory_feature_stats*.json`.

| Schema | Grouped OOF ROC AUC | OOF accuracy | Held-out fold-1 groups | Fold-1 ROC AUC |
|---|---|---|---|---|
| Full 49 | 1.0000 | 0.9996 | 6,429 (11,722 rows) | 1.0000 |
| Partial 10 | 1.0000 | 0.9983 | 6,429 (11,722 rows) | 1.0000 |

Both saved models are refit on all rows after validation. The near-perfect
in-dataset scores reflect the real MalMem2022 release (features strongly
separate the curated classes); adding 15 real raw-dump rows barely changes
the grouped OOF and does not prove cross-dataset transfer.

External captures were **not re-scored** after this retrain (the external
capture folder is not present on this machine); the table below is the previous
scoring and is kept only as historical evidence. Validation status therefore
stays `failed_test`.

External captures before this retrain (historical, not re-scored):

| Capture | Label | Memory probability | Verdict |
|---|---|---|---|
| Test1 | malicious | 0.0351 | BENIGN |
| Test2 | malicious | 0.0542 | BENIGN |
| Test3 | malicious | unavailable | 0/11 Volatility plugins (no kernel layer) |
| Test4 | malicious | 0.0307 | BENIGN |
| TestBenign | benign | 0.1722 | BENIGN |

Validation status stays `failed_test`: 0 of 3 parseable malicious captures
were detected in the last external run, and 33 of 49 model features were clamped
on each parseable capture (6 Volatility-2-only columns missing). Test3's dump
needs re-acquisition. The 15 new Vedaang/Zenodo raw-dump rows are training data
only, not an independent external test, and do not clear `failed_test`.
`CobaltStrike_Injection_2.mem.gz` remains incomplete (1/9 plugins) and is
excluded from this training table rather than imputed; `Win10_Unknown.mem.gz`
is truncated and excluded.

## Engine flags

`eventlog_engine.py` and `memory_engine.py` produce inspectable
`flag_analysis` / evidence blocks:

- Event Log: strong flags (Sysmon injection, log clear, Defender detection,
  dense script blocks, event-rate spike), weak flags (service install, task
  registration, WMI, Defender config), per-indicator counts/rates, baseline
  comparison, family shifts.
- Memory: `evidence_contributions` per process/feature.

## Commit history (this line of work)

- `3facaf5` Train Event Log model on AInception SL300 variants 7 and 10
- `1b3673e` Expose why the Event Log engine flags a capture
- `89440fe` Evaluate host-relative Event Log features without deploying them
- `dc07362` Add Event Log SMOTE experiment and record its result
