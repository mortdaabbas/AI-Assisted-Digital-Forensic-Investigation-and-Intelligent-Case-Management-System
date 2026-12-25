# Data sources, paths and column layouts

## External datasets (not in the repo)

| Dataset | Path | Size / rows | Use |
|---|---|---|---|
| AInception SL300 variant 7 | `E:\AI-dataset\SL300_variant_7.zip` | 9,735,245,693 B | Event Log only |
| AInception SL300 variant 10 | `E:\AI-dataset\SL300_variant_10.zip` | 15,149,275,063 B | Event Log only |
| Windows-APT 2025 zip | `E:\AI-dataset\Windows-APT 2025 A Dataset for APT-Inspired Attack.zip` | — | Event Log |
| Atomic Red Team captures | `E:\AI-dataset\atomin red\Part1..Part6`, `Benign_1_Busy`, `Benign_2_Clean` | — | Event Log |
| Atomic-EVTX main | `E:\AI-dataset\atomic-evtx-main.zip` | 258,658,351 B; 1,064 attack captures + 5 benign EVTX | Event Log |
| Splunk `attack_data` | `E:\AI-dataset\attack_data-master.zip` | 1,420 Windows capture folders; 1,789 attack host rows from 7,780,909 Windows events | Event Log + Command Line (attack-only) |
| OTRF Security-Datasets | `E:\AI-dataset\Security-Datasets-master.zip` | 134 Windows host captures; 310 Event Log attack host rows; 7,422 Command Line rows | Event Log + Command Line (attack-only) |
| MalMem2022.csv (CIC-MalMem-2022) | `E:\AI-dataset\MalMem2022.csv` | 58,596 rows x 58 cols (55 features + Class/Category/Filename) | Memory |
| Cerberus Trace NLME | `E:\AI-dataset\cerberus-trace-main.zip` | 20,956 Sysmon EventID 1 rows in `NLME.csv` + `NLME EVTX.zip` (+ 132,681 attack-only extra Command Line rows from Security-Datasets/attack_data = 153,637 total) | Command Line |
| Memory dumps | `E:\AI-dataset\MemoryDump_Lab2.raw`, `MemoryDump_Lab3.raw` | — | Memory eval |

AInception archives ship OpenSearch/winlogbeat `.ecslogs` (JSON lines), not raw
`.evtx`. `build_ainception_eventlog_data.py` streams only winlogbeat members
from the ZIP and counts the same families/signals as the `.evtx` parser. Nothing
is extracted to disk. Damaged records are resynchronised, not silently dropped.

## Evaluation captures

Root: `E:\test_sampiles\<capture>\` with:
`test_meta.json`, `EvtxExport/`, `KAPE_Out/C/`, `Memory/`.

| Capture | Label | Host | Window (UTC) |
|---|---|---|---|
| Test1 | malicious | MOMO | 2026-11-23T19:05:06 – 19:15:36 |
| Test2 | malicious | MOMO | 2026-11-23T19:26:39 – 19:40:29 |
| Test3 | malicious | MOMO | 2026-11-23T20:13:32 – 20:28:24 |
| Test4 | malicious | MOMO | 2026-11-23T19:50:34 – 20:12:09 |
| TestBenign | benign | MOMO | 2026-11-21T10:13:24 – 10:47:08 |

All five are one machine. The Atomic training trees are the same machine
(`Users\momo1`, `prefs.js` mtime 2026-11-20 20:31), so these are
`holdout_same_machine_suspected`, not independent.

## Event Log training CSV

`backend/app/models/eventlog_training_data.csv` — 6,049 rows, 40 columns.

Key columns:

```
host, window_start, window_minutes,
auth, process, account, persistence, scripting, lateral, antiforensics,
label, total_events,
injection, process_access, script_block, service_install, task_register,
defender, defender_config, wmi, log_clear,
baseline_total_events, baseline_minutes,
baseline_<family> x7, baseline_<signal> x9,
source
```

Row counts by source: AInception v10 1,161 (57 malicious), v7 1,165 (54),
Windows-APT 488 (340), Atomic-EVTX main 1,128 (1,064), Atomic 8 (6), Splunk
`attack_data` 1,789 (all malicious), OTRF Security-Datasets 310 (all
malicious). Total: 3,620 malicious / 2,429 benign.

OTRF Security-Datasets is streamed in place from
`E:\AI-dataset\Security-Datasets-master.zip` by
`scripts/build_security_datasets_eventlog.py`, which writes
`backend/app/models/eventlog_security_datasets_data.csv` (310 rows, one per
capture host). Scope is 121 Atomic Windows host archives plus 14 compound
Windows archives (APT29 day1/day2, APT3 Caldera/Empire, 7 LSASS host logs, 2
Log4Shell Windows logs, GoldenSAML `WindowsEvents.Zip`). AWS/Linux/PCAP/Zeek/
memory/cloud/macOS members are excluded; inner logs with identical SHA-256
content are counted once (one duplicate: `empire_wmic_add_user_backdoor.zip`).
Each row is label=1, `baseline_total_events=0`, `window_minutes` is the observed
first-to-last span, and the host key
`security-datasets/<capture-path>/<host>` keeps captures grouped. Emitted
families: auth 4,570, process 882,802, account 16, persistence 625,522,
scripting 137,838, lateral 48,322, antiforensics 31,491; signals: injection
643, process_access 652,552, script_block 137,173, service_install 186,
task_register 183, defender 0, defender_config 0, wmi 680, log_clear 76.

Splunk `attack_data` is streamed in place from
`E:\AI-dataset\attack_data-master.zip` by
`scripts/build_splunk_attack_data_eventlog.py`, which writes
`backend/app/models/eventlog_splunk_attack_data.csv` (1,789 rows, one per
Windows capture/host). Only `attack_techniques`, `apt_simulations` and
`malware` are in scope; XML `<Event>` logs (1,202 files), legacy key=value
blocks (365) and Windows JSONL (813) are parsed; 299 other/Linux/cloud files
are skipped, 1,148,260 non-Windows events are ignored, and explicit
negative-control captures are excluded (`T1134.004/.../windows-sysmon_spoolsv_negative.log`).
Each row is label=1, `baseline_total_events=0`, and `window_minutes` is the
observed first-to-last event span per host. Host key
`splunk-attack-data/<capture-folder>/<host>` keeps captures grouped.

Atomic-EVTX is streamed in place from
`E:\AI-dataset\atomic-evtx-main.zip` by
`scripts/build_atomic_evtx_main_dataset.py`; nothing is extracted. The 1,064
malicious rows under `ttp_evtx/` use the parsed EVTX timestamp range as the
window (pre-test snapshots, baseline unavailable). The 5 benign EVTX files are
aggregated into 64 four-hour windows with a preceding-window baseline. All rows
use host key `atomic-evtx-main/Server002` so grouped splits keep the whole VM
in one fold.

Training hosts:

- Windows-APT: `DESKTOP-*`, `Maryam`, `agent1`, `wazuh-agent`
- AInception: `ainception-sl300-v7/` and `v10/` + `hq01..hq20`, `dc`, `ca`,
  `mail`, `apps`
- Atomic: `Part1..Part6`, `Benign_1_Busy`, `Benign_2_Clean`
- Atomic-EVTX: `atomic-evtx-main/Server002` (one machine group for all 1,128 rows)
- Splunk `attack_data`: `splunk-attack-data/<capture-folder>/<host>` (one group per capture/host; capture path prevents leakage)
- OTRF Security-Datasets: `security-datasets/<capture-path>/<host>` (one group per capture/host; capture path prevents leakage)

MOMO is **not** an Event Log training host label, but the Atomic captures are
physically MOMO (see the same-machine note).

## Memory

Export: `data/results/memory_training_data.csv.gz` built by
`scripts/build_malmem_dataset.py` from `E:\AI-dataset\MalMem2022.csv`.

- 58,596 rows: `Benign` 29,298 -> label 0, `Malware` 29,298 -> label 1.
- 63 columns: `Class, Category, case_id, capture_id, file, filename,
  source_file, label` + all 55 source features. No empty cells.
- Malware `case_id`/`capture_id` strip trailing `-<chunk>.raw` from `Filename`
  (2,906 cases, 28,345 files; most cases have 10 chunks).
- Benign rows have literal `Filename='Benign'`; `case_id`/`capture_id`/`file`
  use deterministic `benign-<sha1(feature values)[:12]>` grouping IDs (exact
  duplicate-feature rows share a group), while `filename` keeps `Benign`.
  Total groups: 32,137.
- Full deployed contract: `MemoryParser.MODEL_FULL_FEATURE_NAMES` (49 of 55;
  six Volatility-2-only `psxview.not_in_pspcid_list/session/deskthrd[_false_avg]`
  columns stay in the CSV for provenance but are not model inputs).
- Partial deployed contract: 10 features from `pslist` + `malfind`.
- 11 plugins: pslist, dlllist, handles, ldrmodules, malfind, psxview, modules,
  svcscan, callbacks, cmdline, netscan (JSON in `data/parsed_json/<case>/`).

## Command line

Export: `data/results/cmdline_training_data.csv.gz` built by
`scripts/build_cerberus_cmdline_dataset.py` by reading
`E:\AI-dataset\cerberus-trace-main.zip`,
`E:\AI-dataset\Security-Datasets-master.zip` and
`E:\AI-dataset\attack_data-master.zip` in place. Cerberus Sysmon Event ID 1
records in `NLME EVTX.zip` are matched 1:1 to `NLME.csv` by
`(Computer, ProcessGuid)`; all 20,956 labels matched with no unmatched or
empty-command rows. `scripts/build_cmdline_extra_dataset.py` extracts 132,681
additional non-empty `CommandLine` values from Sysmon EID 1 / Security EID 4688
records: 7,422 from 134 Security-Datasets Windows captures (one duplicate inner
archive skipped by SHA-256) and 125,259 from 1,420 Splunk attack_data capture
folders (XML, legacy `key=value` and JSONL; one explicit negative-control file
and non-Windows channels excluded; 111 exact duplicate events skipped).

- Combined rows: 153,637 (137,461 malicious / 16,176 benign), 411 hosts,
  1,115 capture/host `case_id` groups, 21,988 distinct commands.
- Cerberus rows: 16,176 benign / 4,780 malicious (original NLME event labels),
  5 hosts `WKSTN-1..5.COFFEE.LOCAL` (each has both labels), 5,174 commands.
- Extra 132,681 rows are attack-only telemetry, all `label=1`; they add no
  benign examples and their capture groups are attack-only.
- Columns: `command, label, host, case_id, capture_id, source, source_file,
  image, process_guid, event_time_utc`; Cerberus `case_id`/`capture_id` =
  `NLME/<host>`, Security-Datasets `security-datasets/<capture>/<host>`,
  attack_data `splunk-attack-data/<folder>/<host>`.
- Commands that occur under both labels in the combined table keep original
  event labels as-is; recorded in the manifest, never relabelled.
- Features are computed by `CommandLineEngine.extract_features` (10 numeric
  features); no feature columns are stored in the CSV.

## Directory layout the scripts expect

```
<capture>/
  test_meta.json          # label, hostname, plan, optional start_utc/end_utc
  EvtxExport/*.evtx       # -e
  KAPE_Out/C/             # benign Event Log fallback
  Memory/mem.raw          # -m (Volatility JSON must already exist)
```

## Feature/source invariants

- Event Log rows come from the capture window only.
- Event Log baseline = immediately preceding equal-length window per host.
- AInception host keys are prefixed by variant so grouped splits cannot mix.
