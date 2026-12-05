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

TestBenign is a false positive at the engine level. The case verdict is fixed by
the Host context-only change (see `SKILL.md`), not by the Event Log model.

## Event Log feature-set experiment (`v3`)

`experiment_eventlog_v3.py`, same protocol:

| Feature set | Grouped CV ROC | Benign p99 | FPR@80 | TestBenign | v10 LOSO | v7 LOSO | APT LOSO |
|---|---|---|---|---|---|---|---|
| derived-v2 (deployed) | 0.9386 | 0.8494 | 1.40% | 0.9240 | 0.607 | 0.635 | 0.761 |
| v2 without absolute rates | 0.9195 | 0.6359 | 0.47% | 0.9818 | 0.608 | 0.600 | 0.584 |
| derived-v3 | 0.9372 | 0.6504 | 0.34% | 0.9922 | 0.674 | 0.697 | 0.443 |

v3 improves the benign tail but worsens TestBenign and collapses Windows-APT
transfer. Not deployed.

## Host

Dataset: 15 rows, 12 malicious / 3 benign. Model: `xgboost_host_model.json`.

Leave-one-host-out (baseline):

| Metric | Value |
|---|---|
| ROC AUC | 0.9167 |
| PR AUC | 0.9812 |

Per-host LOO probability:

| Host | Label | p |
|---|---|---|---|
| F | 1 | 0.8744 |
| I | 1 | 0.3800 |
| C | 0 | 0.7856 |
| Magnet_CTF_2019_Windows_Desktop | 1 | 0.8034 |
| Magnet_CTF_2020_Windows_Desktop | 1 | 0.9914 |
| Magnet_CTF_2022_Windows_Laptop | 1 | 0.6949 |
| Stolen_Szechuan_Sauce_DC | 1 | 0.9853 |
| NIST_Data_Leakage_Case | 1 | 0.9860 |
| Part1 | 1 | 0.8617 |
| Part2 | 1 | 0.8617 |
| Part3 | 1 | 0.9188 |
| Part4 | 1 | 0.9222 |
| Part6 | 1 | 0.9005 |
| Benign_1_Busy | 0 | 0.3787 |
| Benign_2_Clean | 0 | 0.4463 |

Five external captures (before the context-only fix): all 0.9951
MALICIOUS/CRITICAL. Same configuration fingerprint: LOLBin prefetch = 9,
PowerShell log above training p99.

### Host SMOTE experiment

SMOTE applied only inside each LOO training fold:

| | LOO ROC AUC | LOO PR AUC | Benign_1 / Benign_2 | TestBenign |
|---|---|---|---|---|
| baseline | 0.9167 | 0.9812 | 0.3787 / 0.4463 | 0.9951 |
| SMOTE | 0.8333 | 0.9655 | 0.5619 / 0.4963 | 0.9965 |

Not deployed.

### Host windowed-feature prototype (not deployed)

Prototype features anchored to the newest prefetch mtime: recent-4h and
prior-20h prefetch counts, log rate ratio, tool hits, LOLBin hits, recent
svchost variants, 10-minute burst, recent task/LNK mtimes.

Observations:

- Malicious Atomic Parts: recent 90–158, base 56–130.
- Benign training: recent 84–208, base 0.
- Test1–Test4: recent 57–65, base 0 (dormant gap before attack).
- TestBenign: recent 132, base 127.

TestBenign looks like the malicious Parts on "busy base", while Test1–Test4
look benign on "base 0". The split is a collection artifact (machine resumed
then attacked), not attack behaviour. No honest model was fitted or deployed.

### Host same-machine finding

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

`eventlog_engine.py`, `host_engine.py`, `memory_engine.py` produce
inspectable `flag_analysis` / evidence blocks:

- Event Log: strong flags (Sysmon injection, log clear, Defender detection,
  dense script blocks, event-rate spike), weak flags (service install, task
  registration, WMI, Defender config), per-indicator counts/rates, baseline
  comparison, family shifts.
- Host: weak configuration flags (only out-of-training-range values + LOLBin
  prefetch presence), out-of-distribution features, top gain drivers. Always
  `strong_flags=[]`, `corroborated=false`.
- Memory: `evidence_contributions` per process/feature.

## Commit history (this line of work)

- `3facaf5` Train Event Log model on AInception SL300 variants 7 and 10
- `1b3673e` Expose why the Event Log engine flags a capture
- `89440fe` Evaluate host-relative Event Log features without deploying them
- `ba48c8a` Add Host flag analysis and an opt-in SMOTE path
- `dc07362` Add Event Log SMOTE experiment and record its result
