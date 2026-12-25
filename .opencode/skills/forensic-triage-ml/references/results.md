# Results and experiment history

Metrics are from the current datasets in `backend/app/models/`. Re-run the
scripts to reproduce; do not copy numbers into a new claim without re-running.

## Event Log

Dataset: 6,049 rows, 3,620 malicious / 2,429 benign (after adding 310
OTRF Security-Datasets attack rows to the 5,739-row table).
Model: `xgboost_eventlog_model.json`, `derived-v2`, 26 features.

| Estimate | ROC AUC | PR AUC | Benign p95 | Benign p99 | FPR@80 | Recall@80 |
|---|---|---|---|---|---|---|
| Grouped 5-fold CV by host | 0.9891 | 0.9930 | 0.5826 | 0.9670 | 1.81% | 84.53% |

Leave-one-source-out (LOSO), **historical run before the Splunk and
Security-Datasets additions** (not re-run on the 6,049-row table; Splunk and
Security-Datasets are attack-only and would need their own LOSO checks):

| Held-out source | ROC AUC | Benign p95 | Malicious median | FPR@80 |
|---|---|---|---|---|
| ainception-sl300-v10 | 0.6196 | 0.7939 | 0.1086 | 5.0% |
| ainception-sl300-v7 | 0.5905 | 0.1439 | 0.0283 | 0.3% |
| atomic-evtx-main | 0.6489 | 0.9555 | 0.9109 | 59.4% |
| atomic-red-team | 0.3333 | 0.9755 | 0.9560 | 100.0% |
| windows-apt-2025 | 0.7426 | 0.0015 | 0.0020 | 0.0% |

Interpretation: grouped CV is not a cross-dataset estimate. The model learns
source-specific benign behaviour. Atomic-EVTX, AInception, Splunk and
Security-Datasets add diversity, not proof of transfer. Atomic-EVTX is one host
group, so its OOF fold is also a held-out-machine check; the historical LOSO on
that source is weak. Adding attack-only Splunk/Security-Datasets rows raised
grouped OOF slightly, so the higher OOF must not be read as better
generalisation; the Security-Datasets rows add no benign examples.

Historical metrics before adding Atomic-EVTX (2,822 rows): grouped CV ROC 0.9386,
PR 0.7897, benign p95 0.4410, p99 0.8494, FPR@80 1.40%, recall@80 43.3%; LOSO
v10 0.607, v7 0.635, Atomic Red 0.500, Windows-APT 0.761.

### Five external captures (Event Log)

After the OTRF Security-Datasets retrain:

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

Dataset: 153,637 real command lines: 20,956 from Cerberus Trace NLME (4,780
malicious / 16,176 benign across 5 hosts) plus 132,681 attack-only `label=1`
rows from Security-Datasets (7,422) and Splunk attack_data (125,259); 411 hosts,
1,115 capture/host groups, 21,988 distinct commands. Model:
`xgboost_cmdline_model.json`, `cmdline-nlme-v1`, 10 features.

| Estimate | Rows | ROC AUC | PR AUC | Accuracy | Malicious recall | Benign recall |
|---|---|---|---|---|---|---|
| Grouped 5-fold OOF by case_id (all rows) | 153,637 | 0.9936 | 0.9991 | 0.9833 | 0.9897 | 0.9293 |
| Cerberus-only subset of that OOF | 20,956 | 0.9899 | 0.9391 | 0.9434 | 0.9908 | 0.9293 |
| Held-out host WKSTN-5.COFFEE.LOCAL | 4,482 | 0.9944 | 0.9858 | 0.9545 | 0.9993 | 0.9342 |

Before the attack-only additions the Cerberus-only OOF was ROC AUC 0.9960 /
PR AUC 0.9887 / accuracy 0.9766 and the held-out host was 0.9959 / 0.9907 /
0.9596; adding 132,681 attack-only rows slightly lowered Cerberus-only ranking
and raised benign false positives (held-out benign recall 0.9835 -> 0.9342).
Saved model is refit on all rows after validation. This is a same-dataset
cross-host estimate; no external command-line capture has been scored.

## Memory

Dataset: 58,596 real MalMem2022 rows (29,298 malicious / 29,298 benign), 55
source features, 32,137 `case_id` groups. Models: full 49 features (preferred,
`xgboost_memory_full_model.json`), partial 10 features
(`xgboost_memory_model.json`), plus `memory_feature_stats*.json`.

| Schema | Grouped OOF ROC AUC | OOF accuracy | Held-out fold-1 groups | Fold-1 ROC AUC |
|---|---|---|---|---|
| Full 49 | 1.0000 | 0.9997 | 6,426 (11,719 rows) | 1.0000 |
| Partial 10 | 1.0000 | 0.9985 | 6,426 (11,719 rows) | 1.0000 |

Both saved models are refit on all rows after validation. The near-perfect
in-dataset scores reflect the real MalMem2022 release (features strongly
separate the curated classes); they do not transfer automatically to external
dumps.

External captures after the retrain:

| Capture | Label | Memory probability | Verdict |
|---|---|---|---|
| Test1 | malicious | 0.0351 | BENIGN |
| Test2 | malicious | 0.0542 | BENIGN |
| Test3 | malicious | unavailable | 0/11 Volatility plugins (no kernel layer) |
| Test4 | malicious | 0.0307 | BENIGN |
| TestBenign | benign | 0.1722 | BENIGN |

Validation status stays `failed_test`: 0 of 3 parseable malicious captures
detected, and 33 of 49 model features were clamped on each parseable capture
(6 Volatility-2-only columns missing). Test3's dump needs re-acquisition. Do not
clear `failed_test` without new external results.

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
