# data/results — results inbox

Drop exported training/results files here. `scripts/db_sync.py` classifies each
file and records it in the case database (metadata only; contents are never
stored except small JSON documents).

## Expected exports

| File | Dataset | Columns |
|------|---------|---------|
| `memory_training_data.csv.gz` | `memory_training_data` | 57 model features + `label` |
| `cmdline_training_data.csv.gz` | `cmdline_training_data` | `command`/10 features + `label` |
| `host_web_training_data.csv.gz` | `host_web_training_data` | 59 features + `case_id` + `label` |
| `eventlog_training_data.csv.gz` | `eventlog_training_data` | 7 family counts + 9 signal counts + baseline counts + `window_minutes` + `label` |
| `host_training_data.csv.gz` | `host_training_data` | 15 host features + `label` |
| `manifest.json` | — | row/label counts, columns, SHA-256 |
| `atomic_red_audit.json` | — | MITRE reference check per Atomic Red capture |
| `atomic_red_scoring.json` | — | deployed model scores for the Atomic Red captures (in-sample) plus the Event Log leave-one-capture-out estimate |
| `test_samples_results.json` | — | Event Log / Host / Memory scores for an external capture folder |

The Event Log table stores raw family counts, high-signal event counts and an
equal-length pre-window baseline. It is built from three sources:

- Windows-APT 2025 (4-hour host windows, MITRE-tagged labels);
- the 8 Atomic Red Team captures;
- **AInception SL300 variants 7 and 10** (2,326 additional 4-hour windows from
  27 Windows hosts each, 5 benign days plus 1 attack day per variant). The
  SL300 archives ship winlogbeat ECS JSON (`.ecslogs`), not raw `.evtx`, so
  `scripts/build_ainception_eventlog_data.py` streams the labelled members and
  counts the same families/signals through `eventlog_parser`; nothing is
  extracted to disk. Records are keyed by the archive host file, and damaged
  records are resynchronised rather than silently dropped.

`train_eventlog_xgb.py` derives the 26 model
features (`feature_mode: "derived-v2"`) through
`backend/app/parsers/eventlog_features.py`, which inference also uses, so
training and scoring cannot drift. The features are the 7 family shares, log
activity rate, 9 high-signal shares (Sysmon injection, process access,
PowerShell script blocks, service install, task registration, Defender
detection, Defender configuration, WMI, log clear), a signal rate, baseline
availability, baseline rate/ratio and four family-share deltas. Event Log rows
are built from the capture window only: the exported EVTX files contain months
of channel history, so counting every record would measure log age rather than
the activity under investigation. Captures without a complete `start_utc`/`end_utc`
pair are excluded unless `--include-unwindowed-eventlog` is passed. Benign
captures without metadata use a 4-hour pre-acquisition window ending at the KAPE
acquisition timestamp (`--benign-window-hours`).

Validation is grouped by host (`StratifiedGroupKFold`), so windows from one
machine never appear in both train and test. The trainer records the benign
out-of-fold distribution and a 1%-FPR calibration threshold, but the deployed
verdict gate remains 80/65/55. On this dataset the 1%-FPR threshold sits above
almost all malicious scores, so it is diagnostic only; case precision comes from
the corroboration policy in `backend/app/engines/policy.py`, which downgrades an
uncorroborated aggregate score from MALICIOUS/CRITICAL to SUSPICIOUS/HIGH.

Grouped CV mixes sources across folds, so it is not a cross-dataset estimate.
A leave-one-source-out check is much weaker (ROC AUC about 0.61 for SL300 v10,
0.63 for v7 and 0.76 for Windows-APT 2025): the model still learns
source-specific benign behaviour. Treat the AInception rows as additional
benign/malicious diversity, not as proof that the model transfers to a new
environment.

The Host table uses the original 7 features plus the 8 extras from
`mitre_att_ck_host_event_log_reference.txt` Section 3 Part B. Part 5 is absent
from the host row set because its KAPE copy stopped early (315 MB, `SRUDB.dat`
missing); its event log row is still valid and its end time comes from the KAPE
`CopyLog.csv` because `part_meta.json` has no `end_utc`.

`atomic_red_audit.json` records, per capture, the planned technique/tactic set,
whether each technique exists in the reference, techniques present in the
reference batch but not captured (and vice versa), `test_number_mismatches`
between the plan and the reference `Invoke-AtomicTest` lines, observed artifact
counts, the capture window and its source, and a top-level `coverage` block
(56 of 111 reference techniques exercised, with the not-exercised list).

`test_samples_results.json` scores an external triage folder with all three
engines. It records the capture window, per-engine probabilities/verdicts,
Event Log family and signal counts, Host features, the top memory process
anomalies, a `case_assessment` from the corroboration policy, `known_limitations`
and a `model_audit` block with the SHA-256 of every deployed artifact, including
both Memory model pairs. Each Event Log result also carries a `flag_analysis`
block — the event-log counterpart of the memory engine's
`evidence_contributions` — that names the indicators behind the score:

- `strong_flags`: concrete artefacts (Sysmon injection, audit-log clear,
  Defender detection, dense PowerShell script blocks, an event-rate spike),
- `weak_flags`: routine indicators that add context but cannot corroborate on
  their own (service install, task registration, WMI, Defender configuration),
- per-indicator counts/rates and the host's preceding-window values,
- `family_shifts`: family-composition changes against the host's own baseline.

This is why TestBenign reads SUSPICIOUS/HIGH but is still an FP: its
`flag_analysis` contains only one routine service install and no strong flag, so
an analyst can see the model was fooled by aggregate shape rather than evidence.
The DB importer tags these captures as
`holdout_same_machine_suspected`: they are external to the repository, but they
are not an independent benchmark.

## AInception ingestion

The two SL300 archives are large (9.7 GB and 15.1 GB), but most of that is
Suricata NetFlow. Only the winlogbeat `.ecslogs` members are read, and they are
streamed from the ZIP, so no raw dataset copy enters the repo:

```
python scripts\build_ainception_eventlog_data.py ^
  --zip "E:\AI-dataset\SL300_variant_7.zip" ^
  --zip "E:\AI-dataset\SL300_variant_10.zip"

python scripts\process_eventlog_dataset.py
python scripts\train_eventlog_xgb.py
```

Variant 7 and 10 use different benign profiles (C and D) and different attack
days; hosts are prefixed with `ainception-sl300-v7/` or `v10/` so the grouped
split cannot mix them. Windows are 4 hours, matching the existing contract. A
window is labelled malicious only if at least one event inside it carries the
dataset's `malicious = 1` tag.

## Evaluation labels

`atomic_red_scoring.json` scores are **in-sample**: the same captures were used
to train the deployed Event Log and Host models. The `leave_one_capture_out_*`
fields are the separate generalisation estimate and are what the reader shows
as the holdout number. Neither number is a substitute for a different-machine
test.

`test_samples_results.json` covers five windows from one host environment. The
Windows-APT 2025 rows come from that same environment, so the report still
cannot support a fully independent-holdout claim even though the AInception rows
add a second, unrelated source. A future independent set must come from a
different machine or campaign and be recorded with
`split_role='holdout_independent'`.

Model validation status is also explicit: Event Log is `validated_oof` only,
Host is `unvalidated` (and deployed as context-only, see below), Memory is
`failed_test`, and Cmdline/Host-Web are `unvalidated`. See `docs/DB_PROVENANCE.md` for the audit rules and the
`db_backfill.py --audit` command.

## Host-relative feature experiment

`backend/app/parsers/eventlog_features_v3.py` and
`scripts/experiment_eventlog_v3.py` test whether expressing a window relative to
the host's own preceding window removes the volume shortcut in derived-v2. The
v3 vector drops absolute rates and adds per-family/per-signal share deltas,
baseline log-ratios, "new signal" flags, entropy and L1 composition distance.

Result (2,822 rows, same protocol):

| Feature set | Grouped CV ROC | Benign p99 | FPR@80 | TestBenign | v10 LOSO | v7 LOSO | APT LOSO |
|---|---|---|---|---|---|---|---|
| derived-v2 (deployed) | 0.9386 | 0.8494 | 1.40% | 0.9240 | 0.607 | 0.635 | 0.761 |
| v2 without absolute rates | 0.9195 | 0.6359 | 0.47% | 0.9818 | 0.608 | 0.600 | 0.584 |
| derived-v3 | 0.9372 | 0.6504 | 0.34% | 0.9922 | 0.674 | 0.697 | 0.443 |

The benign tail improves, but TestBenign gets **worse** and Windows-APT transfer
collapses, so v3 is **not deployed**. This confirms the earlier caveat: the
remaining TestBenign false positive is a data problem, not only a feature
problem. The deployed v2 model is kept, and the new `flag_analysis` block makes
the false positive inspectable (routine service install, no strong artefact).

Gzip is optional: `.json`, `.jsonl`, `.jsonl.gz`, `.csv`, `.csv.gz` are all
supported. Raw images and archives are not imported.

## Host flags and SMOTE

`backend/app/engines/host_engine.py` gives the Host result the same
`flag_analysis` block as Event Log and Memory:

- `weak_flags`: only values outside the training range plus LOLBin prefetch
  presence (host features are machine configuration, so they are context, never
  corroboration),
- `out_of_distribution`: values above training p99 / below p01,
- `top_drivers`: the model's top gain features with the observed value and its
  position relative to the training median,
- `strong_flags` is always empty and `corroborated` is always false: the Host
  model cannot lift a case to CRITICAL on its own.

On the evaluation captures this immediately explains why Host cannot separate
TestBenign: TestBenign and the malicious captures share the same configuration
fingerprint (LOLBin prefetch = 9 and PowerShell log size above the training p99),
so the model scores all five at 0.9951.

`scripts/smote_utils.py` provides a dependency-free SMOTE, `train_host_xgb.py
--smote` enables it as an opt-in, and `scripts/experiment_host_smote.py` measures
it with SMOTE applied only inside each leave-one-host-out training fold:

| | LOO ROC AUC | LOO PR AUC | Benign_1/2 | TestBenign |
|---|---|---|---|---|
| baseline | 0.9167 | 0.9812 | 0.3787 / 0.4463 | 0.9951 |
| SMOTE | 0.8333 | 0.9655 | 0.5619 / 0.4963 | 0.9965 |

SMOTE makes the LOO estimate worse and does not lower TestBenign, because 3
benign hosts are below its useful range and synthetic rows only interpolate
existing machines. It is therefore **not deployed** (the default training path
is unchanged); the flag records `SMOTE was not used` in the manifest.

### Event Log SMOTE experiment

`scripts/experiment_eventlog_smote.py` applies the same helper to the Event Log
table, where the minority is **malicious** (457 of 2,822), with SMOTE confined
to the training side of each grouped-CV / leave-one-source-out split:

| | Grouped CV ROC | PR AUC | Recall@80 | FPR@80 | TestBenign | v10 LOSO | APT LOSO |
|---|---|---|---|---|---|---|---|
| baseline | 0.9386 | 0.7897 | 43.3% | 1.40% | 0.9240 | 0.607 | 0.761 |
| SMOTE | 0.9342 | 0.7939 | 46.6% | 1.56% | 0.9203 | 0.600 | 0.695 |

SMOTE buys a little recall (43.3% -> 46.6%) at a slightly worse false-positive
rate and weaker Windows-APT transfer (0.761 -> 0.695). TestBenign moves only
0.9240 -> 0.9203 and stays SUSPICIOUS/HIGH. It is not deployed; the deployed
Event Log model and the 80/65/55 gate are unchanged.

## Host is context-only (false-positive fix)

The Host classifier is trained on 15 **lifetime configuration counts**, not
per-window behaviour. The Atomic training captures and all five evaluation
captures are snapshots of the same MOMO machine (`Users\momo1`, identical
`prefs.js` mtime), and the configuration barely changes between them. The label
is also a campaign label ("was an attack run here?"), while the features describe
machine configuration, so a high Host score means "this looks like the malicious
training machines", not "an attack happened".

The engine therefore now works as context, not a detector:

- `HostAnomalyEngine.score` caps the verdict at `SUSPICIOUS` (records
  `raw_verdict`, `verdict_cap` and `configuration_risk_score`), and still never
  corroborates (`strong_flags=[]`, `corroborated=false`).
- `policy.assess_case` treats `host` as a **context-only** engine
  (`CONTEXT_ONLY_ENGINES`): its verdict is reported but does not count toward the
  "two suspicious engines" lift. A configuration-only match can no longer make a
  case MALICIOUS or, by itself, SUSPICIOUS. The 80/65/55 gate and the
  corroboration rules for Event Log/Memory are unchanged.

Effect on the five captures (Host probability is still 0.9951, because it cannot
tell them apart; only the decision changes):

| Capture | Host raw | Host reported | Event Log | Case |
|---|---|---|---|---|
| Test1 | MALICIOUS | SUSPICIOUS (context) | MALICIOUS + corroborated | MALICIOUS/CRITICAL |
| Test2 | MALICIOUS | SUSPICIOUS (context) | MALICIOUS + corroborated | MALICIOUS/CRITICAL |
| Test3 | MALICIOUS | SUSPICIOUS (context) | MALICIOUS + corroborated | MALICIOUS/CRITICAL |
| Test4 | MALICIOUS | SUSPICIOUS (context) | MALICIOUS + corroborated | MALICIOUS/CRITICAL |
| TestBenign | MALICIOUS | SUSPICIOUS (context) | SUSPICIOUS, no artefact | **BENIGN** |

Case-level false positives and misses are both empty. The Event Log engine still
reads TestBenign as SUSPICIOUS/HIGH, so this fixes the Host contribution to the
false positive, not the Event Log data-coverage limitation. A real Host detector
requires distinct benign/malicious machines or per-window host snapshots plus
behavioural features; the windowed prototype and SMOTE both failed to separate
the same-machine captures (see `SKILL.md` and `references/results.md` in the
`forensic-triage-ml` skill).

## One-command engine testing

`scripts\run_engine_tests.py` runs the preparation scripts each engine needs,
scores one capture and writes `data/results/<case>_engine_results.json`:

```
python scripts\run_engine_tests.py -e --case Case01 --evtx-dir path\EvtxExport --meta path\test_meta.json
python scripts\run_engine_tests.py -m --case Case01 --dump path\mem.raw
python scripts\run_engine_tests.py -H --case Case01 --host-dir path\KAPE_Out\C
python scripts\run_engine_tests.py -e -m -H --case Case01 --evtx-dir ... --meta ... --dump ... --host-dir ...
```

`-e` builds windowed Event Log features (and the readable report), `-m` runs the
11 Volatility plugins (and the process-level report), and `-H` extracts the 15
host features and scores the Host model. Add `--no-detail` to skip the readable
reports. Raw images and host trees are read in place.

## Import

```
python scripts\db_sync.py --once
```

Watch mode:

```
python scripts\db_sync.py --watch
```

One-off file:

```
python scripts\db_sync.py --import data\results\memory_training_data.csv.gz --engine memory
```

Unchanged files are skipped using `sync_state`; use `--force` to re-import.

## Registry-first Host experiment (not deployed)

`scripts\experiment_host_registry.py` builds a separate 18-feature registry
contract from `SOFTWARE` + `SYSTEM` (Run/RunOnce, services, IFEO, uninstall,
USBSTOR, Defender exclusions, AppInit, Winlogon, UAC, Svchost groups, BHO). It
is not the deployed 15-feature Host model and does not modify it.

Real, checksum-verified benign sources were added:

- **LoneWolf** (`E:\AI-dataset\host and network\LoneWolf.e0*`, KAPE triage at
  `E:\AI-dataset\malicious\I`): a second, distinct malicious machine, label 1
  declared by the dataset designation (`label_source=user_declared_malicious`).
  The same image is already row `I` in the deployed 15-feature Host CSV.
- Mendeley `ghkms3cgbg` `registry1-3.reg` (three different PCs, UTF-16 exports).
  The dataset gives **no benign/malicious labels**; rows are `label=0` by
  assumption (`label_source=assumed_normal_unlabelled`). `registry4.reg` is a
  transformed duplicate and is not a separate host.
- `VanillaWindowsRegistryHives` (clean Windows installs). The latest snapshot
  per OS version is used: win10 2004/20H2/21H1/21H2/22H2 and win11
  21H2/22H2, all `label_source=vanilla_clean_install`. Win11 archives are
  sequential snapshots of one or two VMs, so all seven share one
  `machine_group=reghive_vanilla` and are not treated as independent machines.
  These zips use Deflate64; install `zipfile-deflate64` to read them.

Result on 18 rows (6 malicious, 12 benign):

- LOO ROC AUC 0.8333 / PR AUC 0.8889 / accuracy 0.889 (one malicious
  miss, one benign false positive). Adding a second malicious machine breaks
  the earlier perfect but fake 1.0.
- Leave-one-machine-out, the honest test: holding out `LoneWolf` scores 0.0
  (missed), holding out `MOMO` scores all 7 MOMO rows 0.0 (all missed), and
  holding out `Mendeley_PC3` gives 1.0 (false positive). Held-out benign
  reghive rows are correctly low (0.03-0.08).
- Evaluation captures (never trained on): Test1-Test4 and TestBenign all score
  0.9412, i.e. TestBenign is still a false positive. The registry state of the
  five captures is nearly identical, so the model cannot separate them.

Conclusion: adding the verified benign corpora and the LoneWolf malicious
machine fixes the benign shortage inside the training table, but does **not**
produce a deployable Host detector. Two malicious machines are not enough to
learn a cross-machine registry signature, the honest leave-one-machine-out folds
miss, and TestBenign still scores malicious. The deployed Host model stays
unchanged and context-only. LoneWolf was already present in the deployed
15-feature Host CSV as row `I`; this experiment only adds its registry block.

Artifacts: `backend\app\models\host_registry_training_data.csv`,
`data\results\host_registry_experiment.json`. Evaluation hives are read in place
and are never added to the CSV.

## Benign laptop EVTX test (`data\evtx_laptop`)

`data\evtx_laptop` contains 8 EVTX files (Application, Security, System,
PowerShell-Operational, Defender-Operational, Bits-Client, WinRM, WMI-Activity),
43.5 MB, and **no registry hives**. It is therefore a valid Event Log benign
test but cannot test the Host/registry contract.

Run with the current eventlog model (2026-12-05 artifact, trained on 2,822 rows
including the AInception benign data):

```
python scripts\run_engine_tests.py -e --case LaptopTest ^
  --evtx-dir data\evtx_laptop --meta data\test_meta.json --label benign
```

Result: 41,645 events scanned, 17,276 in the 7-day window, 7/7 coverage,
malicious probability 0.0816, verdict **BENIGN/LOW**, case **BENIGN**. The older
`LaptopTest_engine_results.json` (2026-12-03) recorded 0.9928/SUSPICIOUS under a
pre-retrain model; the current artifact no longer false-positives on this laptop.
The label is user-declared benign and is metadata only; no accuracy is computed.
