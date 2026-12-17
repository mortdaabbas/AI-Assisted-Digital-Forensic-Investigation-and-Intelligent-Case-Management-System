# Results and experiment history

Metrics are from the current datasets in `backend/app/models/`. Re-run the
scripts to reproduce; do not copy numbers into a new claim without re-running.

## Event Log

Dataset: 2,822 rows, 457 malicious / 2,365 benign.
Model: `xgboost_eventlog_model.json`, `derived-v2`, 26 features.

| Estimate | ROC AUC | PR AUC | Benign p95 | Benign p99 | FPR@80 | Recall@80 |
|---|---|---|---|---|---|---|
| Grouped 5-fold CV by host | 0.9386 | 0.7897 | 0.4410 | 0.8494 | 1.40% | 43.3% |

Leave-one-source-out (LOSO):

| Held-out source | ROC AUC | Benign p95 | Malicious median | FPR@80 |
|---|---|---|---|---|
| ainception-sl300-v10 | 0.6072 | 0.8280 | 0.1159 | 6.3% |
| ainception-sl300-v7 | 0.6347 | 0.1405 | 0.0313 | 0.4% |
| atomic-red-team | 0.5000 | 0.8969 | 0.8760 | 50.0% |
| windows-apt-2025 | 0.7611 | 0.0004 | 0.0008 | 0.0% |

Interpretation: grouped CV is not a cross-dataset estimate. The model learns
source-specific benign behaviour. AInception adds diversity, not proof of
transfer.

### Five external captures (Event Log)

| Capture | Label | Probability | Risk | Verdict | Strong artefact |
|---|---|---|---|---|---|
| Test1 | malicious | 0.9924 | 99.24 | MALICIOUS | Sysmon injection, dense script blocks |
| Test2 | malicious | 0.9866 | 98.66 | MALICIOUS | Sysmon injection, dense script blocks |
| Test3 | malicious | 0.8751 | 87.51 | MALICIOUS | (corroborated) |
| Test4 | malicious | 0.9900 | 99.00 | MALICIOUS | Sysmon injection, dense script blocks |
| TestBenign | benign | 0.9240 | 92.40 | SUSPICIOUS | none — one routine service install |

TestBenign is a false positive at the engine level. The case verdict is BENIGN
under the corroboration policy because no concrete artefact was found, not
because the Event Log model was changed.

## Event Log feature-set experiment (`v3`)

`experiment_eventlog_v3.py`, same protocol:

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

## Memory

Model: full 49 features (preferred), partial 10 features. Validation is
`failed_test`: 0 of 4 malicious captures detected. Test3's dump has no kernel
layer with Volatility 3.2.28, so the image needs re-acquisition. `verify_exports`
reports two pre-existing failures related to blank Memory columns.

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
