# data/results — results inbox

Drop exported training/results files here. `scripts/db_sync.py` classifies each
file and records it in the case database (metadata only; contents are never
stored except small JSON documents).

## Expected exports

| File | Dataset | Columns |
|------|---------|---------|
| `memory_training_data.csv.gz` | `memory_training_data` | 8 identifiers + 55 VolMemLyzer features |
| `cmdline_training_data.csv.gz` | `cmdline_training_data` | 10 columns: real command line + label + host/case/source metadata |
| `cmdline_data_cmd_features.csv.gz` | `cmdline_data_cmd_features` | 18 columns: 10 derived `CommandLineEngine` features + label/group/source metadata + `content_sha256`/`content_chars`; no raw script text |
| `eventlog_training_data.csv.gz` | `eventlog_training_data` | 7 family counts + 9 signal counts + baseline counts + `window_minutes` + `label` |
| `manifest.json` | — | row/label counts, columns, SHA-256 |
| `atomic_red_audit.json` | — | MITRE reference check per Atomic Red capture |
| `atomic_red_scoring.json` | — | deployed model scores for the Atomic Red captures (in-sample) plus the Event Log leave-one-capture-out estimate |
| `test_samples_results.json` | — | Event Log / Memory scores for an external capture folder |
| `all_engine_validation.json` | — | All-engine validation report produced by `scripts/validate_all_engines.py`: artifact integrity, recomputed OOF/holdout metrics and limitations |

The Event Log table stores raw family counts, high-signal event counts and an
equal-length pre-window baseline. It is built from five sources:

- Windows-APT 2025 (4-hour host windows, MITRE-tagged labels);
- the 8 Atomic Red Team captures;
- **Atomic-EVTX archive** (`atomic-evtx-main.zip`): 1,064 attack test captures
  under `ttp_evtx` (one row per capture, window from the parsed EVTX timestamps;
  the capture logs are pre-test snapshots, so baseline is unavailable) and 64
  benign 4-hour windows from the five `benign_activity_logs` EVTX files;
  members are streamed from the ZIP in place by
  `scripts/build_atomic_evtx_main_dataset.py` and counted with the same
  family/signal mapping as inference. Host key is `atomic-evtx-main/Server002`
  for the whole archive so grouped splits never mix this VM with train/test;
- **AInception SL300 variants 7 and 10** (2,326 additional 4-hour windows from
  27 Windows hosts each, 5 benign days plus 1 attack day per variant). The
  SL300 archives ship winlogbeat ECS JSON (`.ecslogs`), not raw `.evtx`, so
  `scripts/build_ainception_eventlog_data.py` streams the labelled members and
  counts the same families/signals through `eventlog_parser`; nothing is
  extracted to disk. Records are keyed by the archive host file, and damaged
  records are resynchronised rather than silently dropped;
- **Splunk `attack_data`** (`attack_data-master.zip`): 1,789 attack rows
  (label=1) across 1,420 Windows capture folders in `attack_techniques`,
  `apt_simulations` and `malware`. `scripts/build_splunk_attack_data_eventlog.py`
  streams XML, legacy key=value and JSONL members in place, keeps only Windows
  channels (non-Windows/Linux/cloud/EDR records are ignored), excludes explicit
  negative-control datasets/files via YAML names and filename markers (one file:
  `T1134.004/atomic_test_harnesses_spoolsv/windows-sysmon_spoolsv_negative.log`),
  and aggregates per `(capture folder, host)`. Host keys are
  `splunk-attack-data/<capture-folder>/<host>` so grouped splits cannot leak a
  capture. These captures have no pre-window baseline and `window_minutes` is
  the observed first-to-last event span per host;
- **OTRF Security-Datasets** (`Security-Datasets-master.zip`): 310 attack rows
  (label=1) across 310 host keys from 134 Windows host captures (121 Atomic
  Windows host archives, APT29 day1/day2, APT3 Caldera/Empire, 7 LSASS host
  logs, 2 Log4Shell Windows logs and GoldenSAML `WindowsEvents.Zip`).
  `scripts/build_security_datasets_eventlog.py` streams the outer ZIP, nested
  host ZIPs and nested `tar.gz` members in place, keeps only Windows channels,
  excludes AWS/Linux/PCAP/Zeek/memory/cloud/macOS members, skips duplicate inner
  log content by SHA-256 (one duplicate:
  `atomic/windows/lateral_movement/host/empire_wmic_add_user_backdoor.zip`) and
  aggregates per `(capture archive, host)`. Host keys are
  `security-datasets/<capture-path>/<host>` so grouped splits cannot leak a
  capture. These captures have no pre-window baseline and `window_minutes` is
  the observed first-to-last event span per host.

neweventdataset rows are built read-in-place from
`E:\AI-dataset\neweventdataset\` by `scripts/build_neweventdataset_sources.py`
and merged by `process_eventlog_dataset.py`: AAU MalData 4,974 (Contagious
2,490 malicious / Pure 2,483 benign + 1 Synthetic benign session; capture-level
weak labels), SysRunLab 563 quality-pass reduced runs (448 ransomware / 115
benign; run-level weak labels, grouped by `group_id`), EchoLake ART 1,653
attack captures (native Windows Event XML), EVTX-to-MITRE 293 attack captures
(raw EVTX), Zenodo 24h AD baseline 14 benign 4-hour windows. Host keys:
`aau-maldata/<sample_key>`, `sysrunlab/<group_id>`, `echolake-art/<dataset>`,
`evtx-to-mitre/<folder>/<stem>`, `zenodo-ad-2026/<host>`. Excluded from Event
Log: `edr` (synthetic generator), `data_cmd` (full PowerShell scripts have no
event IDs, channels or timestamps; used only for Command Line derived
features), `Spark`, `Windows.tar.gz`, `Thunderbird`, `OpenStack`, `SSH`.
The local `Spark`, `Thunderbird` and `Windows` trees were deleted on request;
`WinMET_volume_*.7z` (password `infected`, malware-only CAPE API traces) has no
Windows Event Log fields and no benign traces, so Event Log use is ruled out
and Command Line extraction is deferred.

Total training table: **13,546 rows** (8,504 malicious / 5,042 benign). Source
rows: Windows-APT 488, Atomic Red Team 8, Atomic-EVTX 1,128, AInception 2,326,
Splunk `attack_data` 1,789, OTRF Security-Datasets 310, AAU MalData 4,974,
SysRunLab 563, EchoLake ART 1,653, EVTX-to-MITRE 293, Zenodo baseline 14.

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
The current 13,546-row model reaches grouped OOF ROC AUC 0.9951, PR AUC 0.9970,
benign p95 0.4825, benign p99 0.8369, FPR@80 1.27% and recall@80 92.25%.
A leave-one-source-out check run before the Splunk, Security-Datasets and
neweventdataset additions was much weaker (ROC AUC about 0.62 for SL300 v10,
0.59 for v7, 0.74 for Windows-APT 2025, 0.65 for Atomic-EVTX and 0.33 for the
8-row Atomic Red Team set) and has not been re-run on the 13,546-row table: the
model still learns source-specific benign behaviour. Treat the Atomic-EVTX,
AInception, Splunk, Security-Datasets and neweventdataset rows as additional
benign/malicious diversity, not as proof that the model transfers to a new
environment. EchoLake ART and EVTX-to-MITRE are attack-only; AAU and SysRunLab
labels are capture/run-level weak labels. The previous 6,049-row table gave
grouped OOF ROC AUC 0.9891, PR AUC 0.9930, benign p95 0.5826, p99 0.9670,
FPR@80 1.81%, recall@80 84.53%. The 1,128 Atomic-EVTX rows form one host group,
so the grouped CV fold for that VM is a held-out-machine estimate as well.

`atomic_red_audit.json` records, per capture, the planned technique/tactic set,
whether each technique exists in the reference, techniques present in the
reference batch but not captured (and vice versa), `test_number_mismatches`
between the plan and the reference `Invoke-AtomicTest` lines, observed artifact
counts, the capture window and its source, and a top-level `coverage` block
(56 of 111 reference techniques exercised, with the not-exercised list).

`test_samples_results.json` scores an external triage folder with all three
engines. It records the capture window, per-engine probabilities/verdicts,
Event Log family and signal counts, the top memory process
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

The external capture folder (`E:\test_sampiles`) is not present on this machine,
so the 13,546-row model was not re-scored; the following is the previous
scoring after the OTRF Security-Datasets retrain. After adding the OTRF
Security-Datasets attack-only rows, grouped OOF improved slightly and the
external captures moved to Test1 93.17, Test2 92.75, Test3
87.06 (recovered from 76.89 SUSPICIOUS/BENIGN to MALICIOUS/CRITICAL) and Test4
97.12, all MALICIOUS/CRITICAL with case verdict MALICIOUS. TestBenign rose from
85.38 to 88.28 SUSPICIOUS/HIGH (case BENIGN under corroboration, up from 70.87
after Atomic-EVTX). TestBenign remains an engine-level FP: its `flag_analysis`
contains only one routine service install and no strong flag, so an analyst can
see the model was fooled by aggregate shape rather than evidence. This tradeoff
is reported as-is; no threshold, hyperparameter or policy was tuned against the
external captures. The DB importer tags these captures as
`holdout_same_machine_suspected`: they are external to the repository, but they
are not an independent benchmark.

## Memory (MalMem2022)

`scripts/build_malmem_dataset.py` reads `E:\AI-dataset\MalMem2022.csv` in place
(58,596 rows, 55 VolMemLyzer features, labels `Benign` 29,298 / `Malware`
29,298) and writes `memory_training_data.csv.gz`:

- identifier columns first: `Class, Category, case_id, capture_id, file,
  filename, source_file, label`, then all 55 source features. No value is
  imputed or dropped.
- malware rows keep the original raw filename in `file`/`filename`; `case_id`
  and `capture_id` strip the trailing `-<chunk>.raw` suffix so chunks from the
  same dump stay in one split group (2,906 malware cases).
- benign source rows only say `Benign` in `Filename`. They receive deterministic
  grouping IDs `benign-<sha1(feature values)[:12]>` for `case_id`/`capture_id`/
  `file` (exact duplicate-feature rows share a group), while `filename` keeps
  the literal `Benign`. This is documented derived grouping metadata, not a
  claimed raw filename. Total groups: 32,137.

`scripts/train_memory_xgb.py` trains the deployed 49-feature full contract and
10-feature partial contract with `StratifiedGroupKFold` grouped by `case_id`,
reports fold 1 as an explicit held-out-group test, then refits the saved model
on all rows. Six Volatility-2-only `psxview.*` columns remain in the exported
table for provenance and are excluded from the Volatility 3 full model.
Grouped OOF is ROC AUC 1.0000 for both schemas, but the external captures still
score BENIGN on Test1/Test2/Test4 (0/3 parseable malicious captures, 33 of 49
features clamped) and Test3 cannot be parsed; the model stays `failed_test`.
The CSV doubles as the real MalMem2022 release, which explains the near-perfect
in-dataset scores and why external validation still matters.

`VolMemLyzer-main.zip` is only the VolMemLyzer feature-extraction toolkit
(Python source, docs and examples; no labelled rows). It cannot supply a
labelled memory training table, so it adds 0 memory training rows and the model
stays trained on MalMem2022. The two local raw lab dumps have no labels and are
not used for supervised training.

## Command line (Cerberus Trace NLME + neweventdataset)

`scripts/build_cerberus_cmdline_dataset.py` reads
`E:\AI-dataset\cerberus-trace-main.zip` in place: it joins the raw Sysmon Event
ID 1 (`Process Create`) records from `NLME EVTX.zip` 1:1 to `NLME.csv` labels by
`(Computer, ProcessGuid)`. All 20,956 EventID 1 rows matched, with no unmatched
or empty-command rows: 16,176 benign / 4,780 malicious across 5 hosts
(`WKSTN-1..5.COFFEE.LOCAL`) and 5,174 distinct command strings. Eight command
strings (3,148 rows) keep conflicting labels because they occur under both
labels in the original source; they are recorded in the manifest, not
relabelled.

It merges `data/results/cmdline_neweventdataset_sources.csv.gz` (built by
`scripts/build_neweventdataset_sources.py` from neweventdataset archives read in
place): 195,837 real CommandLine rows — AAU MalData 183,738 Sysmon EID 1,
EchoLake ART 11,251 Security 4688 / Sysmon EID 1, EVTX-to-MITRE 848 Sysmon EID 1
/ Security 4688. Combined table: 216,793 rows (109,830 labelled 1 / 106,963
labelled 0), 3,938 host/case groups, 26,940 distinct commands. AAU, EchoLake
and EVTX-to-MITRE labels are capture-level weak labels, not event-confirmed
malicious commands. No empty commands, no synthetic or rendered scripts.

Columns: `command, label, host, case_id, capture_id, source, source_file, image,
process_guid, event_time_utc`.

`data_cmd` contributes a separate derived table,
`data/results/cmdline_data_cmd_features.csv.gz` (30,715 rows: 8,967 malicious /
21,748 benign, 14 of 17 expected parquet shards present), built by
`scripts/build_neweventdataset_sources.py` from the full PowerShell scripts read
in place. Only the exact ten `CommandLineEngine` features plus `label, host,
case_id, capture_id, source, source_file, content_sha256, content_chars` are
stored; raw script bodies are never written. Rows are grouped by
`data_cmd/<content_sha256>` because filenames collide heavily across labels;
three expected shards (`train-00000`, `train-00001`, `test-00001`) are absent
and are not fabricated.

`scripts/train_cmdline_xgb.py` extracts the 10 features through
`CommandLineEngine.extract_features` for the 216,793 command lines, combines
them with the 30,715 derived `data_cmd` feature rows (247,508 rows total:
118,797 malicious / 128,711 benign), validates with grouped 5-fold CV by
host/case_id for command lines and `data_cmd/<content_sha256>` for scripts,
reports an explicit held-out mixed-label command-line host
`WKSTN-5.COFFEE.LOCAL` (data_cmd groups excluded from holdout selection), then
refits on all rows. Grouped OOF (247,508 rows): ROC AUC 0.9726, PR AUC 0.9654,
accuracy 0.9292, malicious recall 0.9660, benign recall 0.8952. Held-out host
`WKSTN-5.COFFEE.LOCAL` (4,482 rows): ROC AUC 0.9885, PR AUC 0.9720, accuracy
0.9168, malicious recall 0.9900, benign recall 0.8837. Per-source OOF ROC AUC:
AAU MalData 0.9646, Cerberus Trace 0.9885, `data_cmd` 0.9857; EchoLake ART
(11,251) and EVTX-to-MITRE (848) are attack-only, so ROC AUC is undefined
(PR AUC 1.0000, accuracy 0.9059 / 0.8667). Per-source OOF metrics are recorded
in the model manifest (`extra.oof_by_source`). This is a same-dataset
cross-source/cross-host estimate, not an external test.

## Atomic-EVTX ingestion

`scripts/build_atomic_evtx_main_dataset.py` reads
`E:\AI-dataset\atomic-evtx-main.zip` directly (nothing is extracted) and writes
`backend/app/models/eventlog_atomic_evtx_main_data.csv`: 1,064 malicious attack
captures and 64 benign 4-hour windows (1,128 rows). Suspect/corrupt chunks in
the long benign EVTX logs are skipped by `PyEvtxParser(skip_errors=True)` rather
than dropping the whole file. Run it before `process_eventlog_dataset.py`.

## Splunk attack_data ingestion

`scripts/build_splunk_attack_data_eventlog.py` reads
`E:\AI-dataset\attack_data-master.zip` in place and writes
`backend/app/models/eventlog_splunk_attack_data.csv`: 1,789 attack rows from
7,780,909 Windows events across 1,420 capture folders. Candidate files were
`xml=1202`, `jsonl=813`, `kv=365`, `other=299`; 85,793 events had unparsed
timestamps and 6,167 JSON records failed to parse (counted, not imputed).
Non-Windows channels (1,148,260 events) and the explicit negative-control file
are skipped. Splunk `attack_data` contains attack-only telemetry, so it adds
label=1 rows only; benign labels still come from the existing sources.

## OTRF Security-Datasets ingestion

`scripts/build_security_datasets_eventlog.py` reads
`E:\AI-dataset\Security-Datasets-master.zip` in place and writes
`backend/app/models/eventlog_security_datasets_data.csv`: 310 attack rows
across 310 host keys from 134 Windows host captures (135 candidate archives,
1 duplicate skipped). It scanned 2,178,747 records: 2,178,744 Windows events
before dedup, 3 non-Windows events ignored, 0 unparsed timestamps/records and 0
failed members; 12,278 duplicate-capture events were skipped, leaving 2,166,466
emitted events. Emitted families: auth 4,570, process 882,802, account 16,
persistence 625,522, scripting 137,838, lateral 48,322, antiforensics 31,491;
signals: injection 643, process_access 652,552, script_block 137,173,
service_install 186, task_register 183, defender 0, defender_config 0, wmi 680,
log_clear 76. Security-Datasets contains attack-only Windows telemetry, so it
adds label=1 rows only; benign labels still come from the existing sources.
Run it before `process_eventlog_dataset.py`:

```
python scripts\build_security_datasets_eventlog.py
python scripts\process_eventlog_dataset.py
python scripts\train_eventlog_xgb.py
```

## AInception ingestion

The two SL300 archives are large (9.7 GB and 15.1 GB), but most of that is
Suricata NetFlow. Only the winlogbeat `.ecslogs` members are read, and they are
streamed from the ZIP, so no raw dataset copy enters the repo:

```
python scripts\build_atomic_evtx_main_dataset.py
python scripts\build_ainception_eventlog_data.py ^
  --zip "E:\AI-dataset\SL300_variant_7.zip" ^
  --zip "E:\AI-dataset\SL300_variant_10.zip"
python scripts\build_splunk_attack_data_eventlog.py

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
to train the deployed Event Log model. The `leave_one_capture_out_*`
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
Memory is `failed_test` (grouped OOF is near-perfect but external Test1–Test4
still fail), and Cmdline is `validated_oof` with a same-dataset held-out host
(no external command-line test capture exists yet). See
`docs/DB_PROVENANCE.md` for the audit rules and the `db_backfill.py --audit`
command.

## Event Log host-relative feature experiment

`backend/app/parsers/eventlog_features_v3.py` and
`scripts/experiment_eventlog_v3.py` test whether expressing a window relative to
the host's own preceding window removes the volume shortcut in derived-v2. The
v3 vector drops absolute rates and adds per-family/per-signal share deltas,
baseline log-ratios, "new signal" flags, entropy and L1 composition distance.

Result before the Atomic-EVTX addition (2,822 rows, same protocol; historical
comparison, not the current deployed model):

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

## Event Log SMOTE experiment

`scripts/experiment_eventlog_smote.py` applies the same helper to the Event Log
table. Result before the Atomic-EVTX addition (the minority was **malicious**:
457 of 2,822), with SMOTE confined to the training side of each
grouped-CV / leave-one-source-out split; these numbers are historical and were
not re-run on the 13,546-row table:

| | Grouped CV ROC | PR AUC | Recall@80 | FPR@80 | TestBenign | v10 LOSO | APT LOSO |
|---|---|---|---|---|---|---|---|
| baseline | 0.9386 | 0.7897 | 43.3% | 1.40% | 0.9240 | 0.607 | 0.761 |
| SMOTE | 0.9342 | 0.7939 | 46.6% | 1.56% | 0.9203 | 0.600 | 0.695 |

SMOTE buys a little recall (43.3% -> 46.6%) at a slightly worse false-positive
rate and weaker Windows-APT transfer (0.761 -> 0.695). TestBenign moves only
0.9240 -> 0.9203 and stays SUSPICIOUS/HIGH. It is not deployed; the deployed
Event Log model and the 80/65/55 gate are unchanged.

## One-command engine testing

`scripts\run_engine_tests.py` runs the preparation scripts each engine needs,
scores one capture and writes `data/results/<case>_engine_results.json`:

```
python scripts\run_engine_tests.py -e --case Case01 --evtx-dir path\EvtxExport --meta path\test_meta.json
python scripts\run_engine_tests.py -m --case Case01 --dump path\mem.raw
python scripts\run_engine_tests.py -e -m --case Case01 --evtx-dir ... --meta ... --dump ...
```

`-e` builds windowed Event Log features (and the readable report) and `-m` runs
the 11 Volatility plugins (and the process-level report). Add `--no-detail` to
skip the readable reports. Raw images are read in place.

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

## Benign laptop EVTX test (`data\evtx_laptop`)

`data\evtx_laptop` contains 8 EVTX files (Application, Security, System,
PowerShell-Operational, Defender-Operational, Bits-Client, WinRM, WMI-Activity),
43.5 MB. It is a valid Event Log benign test.

Run with the eventlog model artifact (the original 2026-12-05 measurement used
2,822 rows including AInception benign data; later retrains added Atomic-EVTX,
1,789 Splunk `attack_data` attack rows and 310 OTRF Security-Datasets attack
rows; the reported result below was measured before those additions):

```
python scripts\run_engine_tests.py -e --case LaptopTest ^
  --evtx-dir data\evtx_laptop --meta data\test_meta.json --label benign
```

Result: 41,645 events scanned, 17,276 in the 7-day window, 7/7 coverage,
malicious probability 0.0816, verdict **BENIGN/LOW**, case **BENIGN**. The older
`LaptopTest_engine_results.json` (2026-12-03) recorded 0.9928/SUSPICIOUS under a
pre-retrain model; the current artifact no longer false-positives on this laptop.
The label is user-declared benign and is metadata only; no accuracy is computed.
