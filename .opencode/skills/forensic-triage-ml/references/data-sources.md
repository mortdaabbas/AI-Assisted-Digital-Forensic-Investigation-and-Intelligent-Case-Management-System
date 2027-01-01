# Data sources, paths and column layouts

## External datasets (not in the repo)

| Dataset | Path | Size / rows | Use |
|---|---|---|---|
| AInception SL300 variant 7 | `E:\AI-dataset\SL300_variant_7.zip` | 9,735,245,693 B | Event Log only |
| AInception SL300 variant 10 | `E:\AI-dataset\SL300_variant_10.zip` | 15,149,275,063 B | Event Log only |
| Windows-APT 2025 zip | `E:\AI-dataset\Windows-APT 2025 A Dataset for APT-Inspired Attack.zip` | — | Event Log |
| Atomic Red Team captures | `E:\AI-dataset\atomin red\Part1..Part6`, `Benign_1_Busy`, `Benign_2_Clean` | — | Event Log |
| Atomic-EVTX main | `E:\AI-dataset\atomic-evtx-main.zip` | 258,658,351 B; 1,064 attack captures + 5 benign EVTX | Event Log |
| Splunk `attack_data` | `E:\AI-dataset\attack_data-master.zip` | 1,420 Windows capture folders; 1,789 attack host rows from 7,780,909 Windows events | Event Log (attack-only) |
| OTRF Security-Datasets | `E:\AI-dataset\Security-Datasets-master.zip` | 134 Windows host captures; 310 attack host rows from 2,178,744 Windows events (12,278 duplicate events skipped) | Event Log (attack-only) |
| MalMem2022.csv (CIC-MalMem-2022) | `E:\AI-dataset\MalMem2022.csv` | 58,596 rows x 58 cols (55 features + Class/Category/Filename) | Memory |
| VolMemLyzer toolkit | `E:\AI-dataset\VolMemLyzer-main.zip` | 24 members (Python source/docs/examples), 0 labelled data rows | Not a training source; feature extractor only |
| Cerberus Trace NLME | `E:\AI-dataset\cerberus-trace-main.zip` | 20,956 Sysmon EventID 1 rows in `NLME.csv` + `NLME EVTX.zip` | Command Line |
| neweventdataset | `E:\AI-dataset\neweventdataset\` | AAU MalData 4,974 Event Log rows / 183,738 commands; SysRunLab 563 runs; EchoLake ART 1,653 captures / 11,251 commands; EVTX-to-MITRE 293 captures / 848 commands; Zenodo baseline 14 windows | Event Log + Command Line |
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

`backend/app/models/eventlog_training_data.csv` — 13,546 rows, 40 columns.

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
malicious), AAU MalData 4,974 (2,490 malicious / 2,484 benign; capture-level
weak labels, includes 1 Synthetic benign session), SysRunLab 563 (448
ransomware / 115 benign; quality-pass reduced runs, run-level weak labels,
grouped by `group_id`), EchoLake ART 1,653 (all malicious), EVTX-to-MITRE 293
(all malicious), Zenodo 24h AD baseline 14 (all benign). Total: 8,504 malicious
/ 5,042 benign.

`build_neweventdataset_sources.py` reads `E:\AI-dataset\neweventdataset\`
archives in place (nothing extracted) and writes five per-source CSVs under
`backend/app/models/` (`eventlog_aau_maldata.csv`, `eventlog_sysrunlab_data.csv`,
`eventlog_echolake_art_data.csv`, `eventlog_evtx_to_mitre_data.csv`,
`eventlog_zenodo_data.csv`), merged by `process_eventlog_dataset.py`. EchoLake
ART parses native Windows Event XML (`.xml.gz`); EVTX-to-MITRE parses raw EVTX
via `PyEvtxParser`; AAU MalData streams ELK/Sysmon JSON via `ijson`; Zenodo
parses Wazuh JSON-lines 24h baseline into 4-hour windows with preceding-window
baseline. AAU keys are disjoint between Contagious and Pure; duplicate trojan
keys (8) are skipped once. Nine AAU samples without usable timestamps are
skipped. Excluded archives: `edr` (synthetic generator), `data_cmd`
(PowerShell scripts, domain mismatch, some shards AV-blocked), `Spark`,
`Windows.tar.gz`, `Thunderbird`, `OpenStack`, `SSH`, and password-protected
`WinMET_volume_*.7z`.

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
`scripts/build_malmem_dataset.py` from `E:\AI-dataset\MalMem2022.csv` plus
`data/new_memory_dump_features.csv` (15 real Volatility 3 feature rows built by
`scripts/build_new_memory_dump_features.py` from plugin JSON extracted from
raw dumps in `E:\AI-dataset\newmemorydataset`; raw dumps are read in place and
never copied/committed).

- 58,611 rows: label 0 = 29,302 (29,298 MalMem2022 + 4 Vedaang benign dumps),
  label 1 = 29,309 (29,298 MalMem2022 + 7 Vedaang ransomware dumps + 4 Zenodo
  attack-only dumps: AsyncRAT, attack2_process_Injection,
  ColbaltStrike_memdump, MasonRATmemdump).
- 63 columns: `Class, Category, case_id, capture_id, file, filename,
  source_file, label` + all 55 source features. The six Volatility-2-only
  psxview columns are empty for the 15 new Volatility 3 rows (not imputed) and
  are excluded from the 49-feature model contract.
- Malware MalMem2022 `case_id`/`capture_id` strip trailing `-<chunk>.raw` from
  `Filename` (2,906 cases, 28,345 files; most cases have 10 chunks). Each new
  raw dump is its own group `newmem_<dump stem>` with the original filename in
  `file`/`filename` and `newmemorydataset/<dump>` in `source_file`.
- MalMem2022 benign rows have literal `Filename='Benign'`;
  `case_id`/`capture_id`/`file` use deterministic
  `benign-<sha1(feature values)[:12]>` grouping IDs (exact duplicate-feature
  rows share a group), while `filename` keeps `Benign`. Total groups: 32,152
  (29,235 benign groups, 2,917 malware groups).
- New raw-dump sources: 11 Vedaang dumps (`10/4/5/base.raw` benign;
  `blue_howl/cerber/GandCrab/Jigsaw1/Jigsaw2/ViraLock/WannaCry2.raw`
  ransomware; labels from the source folder) and 4 usable Zenodo
  `10.5281/zenodo.23575239` attack dumps (all label=1).
- Excluded honestly, not imputed: `Win10_Unknown.mem.gz` is locally truncated
  (gzip EOF after 24,117,248 decompressed bytes);
  `CobaltStrike_Injection_2.mem.gz` has only `windows.pslist` complete (1/9
  plugins; the 6.7 GB decompressed gzip image takes ~64 min per plugin), so
  it has no full feature row yet; `Benign-Memory-CSVs.zip` (135 benign rows)
  lacks handles/psxview; the Zenodo `*_features.csv` tables use
  CAPE/static/dynamic schemas; `RATLab-W11_*` is synthetic and excluded.
- Full deployed contract: `MemoryParser.MODEL_FULL_FEATURE_NAMES` (49 of 55;
  six Volatility-2-only `psxview.not_in_pspcid_list/session/deskthrd[_false_avg]`
  columns stay in the CSV for provenance but are not model inputs).
- Partial deployed contract: 10 features from `pslist` + `malfind`.
- 11 plugins: pslist, dlllist, handles, ldrmodules, malfind, psxview, modules,
  svcscan, callbacks, cmdline, netscan (JSON in `data/parsed_json/<case>/`).

## Command line

Export: `data/results/cmdline_training_data.csv.gz` built by
`scripts/build_cerberus_cmdline_dataset.py` from
`E:\AI-dataset\cerberus-trace-main.zip` plus the pre-built
`data/results/cmdline_neweventdataset_sources.csv.gz` (195,837 rows from
`build_neweventdataset_sources.py`: AAU MalData 183,738 Sysmon EID 1 commands,
EchoLake ART 11,251 Security 4688/Sysmon EID 1 commands, EVTX-to-MITRE 848
Sysmon EID 1 / Security 4688 commands). Every Cerberus Sysmon Event ID 1 record
in `NLME EVTX.zip` is matched 1:1 to `NLME.csv` by `(Computer, ProcessGuid)`;
all 20,956 labels matched with no unmatched or empty-command rows.

- Total: 216,793 rows, 109,830 labelled 1 / 106,963 labelled 0.
- Cerberus labels are event-level (16,176 benign / 4,780 malicious); AAU,
  EchoLake and EVTX-to-MITRE labels are capture-level weak labels, not
  event-confirmed malicious commands. No empty commands, no synthetic rows.
- Hosts: `WKSTN-1..5.COFFEE.LOCAL` (mixed labels) plus `aau-maldata/<key>`,
  `echolake-art/<dataset>`, `evtx-to-mitre/<folder>/<stem>` (3,938 capture
  groups total).
- Columns: `command, label, host, case_id, capture_id, source, source_file,
  image, process_guid, event_time_utc`; Cerberus `case_id`/`capture_id` =
  `NLME/<host>`. 26,940 distinct commands; strings occurring under both labels
  across sources are kept as-is and counted in the manifest.
- Features are computed by `CommandLineEngine.extract_features` (10 numeric
  features); no feature columns are stored in the CSV.

### `data_cmd` derived feature table

- Source: `E:\AI-dataset\neweventdataset\data_cmd\*.parquet` (14 of 17 expected
  shards present; `train-00000`, `train-00001`, `test-00001` are absent in the
  source directory and are not fabricated).
- Written by `build_neweventdataset_sources.py` to
  `data/results/cmdline_data_cmd_features.csv.gz`: 30,715 rows (8,967 malicious
  / 21,748 benign), 18 columns. Only the 10 `CommandLineEngine` features,
  label, grouping, `source_file`, `content_sha256`, and `content_chars` are
  stored; raw script bodies are never written or committed.
- Grouping: `host`/`case_id`/`capture_id` = `data_cmd/<content_sha256>`
  (filenames collide heavily across labels in the source).
- `train_cmdline_xgb.py` combines these feature rows with the 216,793 command
  lines (247,508 rows total) and excludes `data_cmd` groups from held-out host
  selection; per-source OOF metrics are recorded in the model manifest.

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
