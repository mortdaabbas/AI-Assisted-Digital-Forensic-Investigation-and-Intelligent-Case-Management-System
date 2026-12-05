# Data sources, paths and column layouts

## External datasets (not in the repo)

| Dataset | Path | Size / rows | Use |
|---|---|---|---|
| AInception SL300 variant 7 | `E:\AI-dataset\SL300_variant_7.zip` | 9,735,245,693 B | Event Log only |
| AInception SL300 variant 10 | `E:\AI-dataset\SL300_variant_10.zip` | 15,149,275,063 B | Event Log only |
| Windows-APT 2025 zip | `E:\AI-dataset\Windows-APT 2025 A Dataset for APT-Inspired Attack.zip` | — | Event Log + Host |
| Atomic Red Team captures | `E:\AI-dataset\atomin red\Part1..Part6`, `Benign_1_Busy`, `Benign_2_Clean` | — | Event Log + Host |
| Raw host images | `E:\AI-dataset\malicious\I`, `E:\AI-dataset\host_artifacts\iamges\...` | — | Host (C/F may be absent in a fresh clone) |
| Forensic inventory ZIP | `E:\AI-dataset\host_artifacts\Dataset of Windows operating system forensics artefacts.zip` | — | Host (Magnet/NIST/Stolen) |
| Obfuscated-MalMem2022 | `archive/Obfuscated-MalMem2022.parquet` | — | Memory |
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

`backend/app/models/eventlog_training_data.csv` — 2,822 rows, 40 columns.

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
Windows-APT 488 (340), Atomic 8 (6).

Training hosts:

- Windows-APT: `DESKTOP-*`, `Maryam`, `agent1`, `wazuh-agent`
- AInception: `ainception-sl300-v7/` and `v10/` + `hq01..hq20`, `dc`, `ca`,
  `mail`, `apps`
- Atomic: `Part1..Part6`, `Benign_1_Busy`, `Benign_2_Clean`

MOMO is **not** an Event Log training host label, but the Atomic captures are
physically MOMO (see the same-machine note).

## Host training CSV

`backend/app/models/host_training_data.csv` — 15 rows, 17 columns:
`host, label` + 15 features. Sources: raw images (F, I, C), five inventory CSVs
(Magnet 2019/2020/2022, Stolen Szechuan Sauce DC, NIST Data Leakage), Atomic
host rows.

Part5 is absent: its KAPE copy stopped early (315 MB, `SRUDB.dat` missing). Its
event log row is still valid; the host row is excluded. Part5 end time comes
from `KAPE_Out/CopyLog.csv`.

## Host CSV feature extraction

`build_host_csv_features.py` derives the same 15 features from inventory CSVs:
`file_path`, `name`, `extra` (contains `file_size: N;`). It streams the case
directly from the ZIP.

## Memory

- Full: 49 of the 55 VolMemLyzer features actually producible by the 9
  Volatility 3 plugins run. Three psxview families only available in
  Volatility 2 are excluded, never fabricated.
- Partial: 10 features from `pslist` + `malfind`.
- 11 plugins: pslist, dlllist, handles, ldrmodules, malfind, psxview, modules,
  svcscan, callbacks, cmdline, netscan (JSON in `data/parsed_json/<case>/`).

## Directory layout the scripts expect

```
<capture>/
  test_meta.json          # label, hostname, plan, optional start_utc/end_utc
  EvtxExport/*.evtx       # -e
  KAPE_Out/C/             # -H and benign Event Log fallback
  Memory/mem.raw          # -m (Volatility JSON must already exist)
```

## Feature/source invariants

- Event Log rows come from the capture window only.
- Host rows are one vector per machine snapshot; they are not windowed.
- Event Log baseline = immediately preceding equal-length window per host.
- AInception host keys are prefixed by variant so grouped splits cannot mix.
