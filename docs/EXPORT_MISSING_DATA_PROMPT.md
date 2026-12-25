# Training data export (real sources)

The exports are regenerated from raw files that stay outside the repository
(`E:/AI-dataset` by default, override with `AI_DATASET_ROOT`). Nothing is
copied, extracted or imputed; only small deterministic `.csv.gz` tables and
`data/results/manifest.json` are written.

```
python scripts\export_training_datasets.py
python scripts\verify_exports.py
```

| Output | Builder | Real source | Rows / columns |
|---|---|---|---|
| `data/results/memory_training_data.csv.gz` | `scripts/build_malmem_dataset.py` | `E:/AI-dataset/MalMem2022.csv` | 58,596 rows; 8 identifiers + 55 features |
| `data/results/cmdline_training_data.csv.gz` | `scripts/build_cerberus_cmdline_dataset.py` + `scripts/build_cmdline_extra_dataset.py` | `E:/AI-dataset/cerberus-trace-main.zip` (`NLME.csv` + `NLME EVTX.zip`), `E:/AI-dataset/Security-Datasets-master.zip`, `E:/AI-dataset/attack_data-master.zip` | 153,637 rows; 10 columns |
| `data/results/eventlog_training_data.csv.gz` | `scripts/export_atomic_red_results.py` | Event Log pipelines (`scripts/build_*`, `scripts/process_eventlog_dataset.py`), including `E:/AI-dataset/attack_data-master.zip` and `E:/AI-dataset/Security-Datasets-master.zip` read in place | 6,049 rows; 40 columns |

## Memory

`MalMem2022.csv` ships 55 VolMemLyzer features plus `Class`, `Category` and
`Filename`. Labels map strictly from `Class` (`Benign` -> 0, `Malware` -> 1).
Malware `case_id`/`capture_id` strip the trailing `-<chunk>.raw` suffix so
chunks of one dump share a split group. Benign rows only carry the literal
`Filename` value `Benign`, so they receive deterministic grouping IDs
`benign-<sha1(feature values)[:12]>`; `filename` still contains `Benign`.
That derivation is documented in the manifest as grouping metadata, not as a
raw dump filename. All 55 source features are exported unchanged.

## Command line

All three archives are read in place. From the Cerberus Trace ZIP, every Sysmon
Event ID 1 record in `NLME EVTX.zip` is matched 1:1 to `NLME.csv` by
`(Computer, ProcessGuid)` and keeps the original `label` (0/1): 16,176 benign /
4,780 malicious across 5 hosts. `scripts/build_cmdline_extra_dataset.py`
streams the Security-Datasets and Splunk attack_data Windows logs and extracts
non-empty Sysmon EID 1 / Security EID 4688 `CommandLine` values: 7,422 rows
from 134 Security-Datasets captures and 125,259 rows from 1,420 attack_data
capture folders. Those 132,681 extra rows are attack-only `label=1` and add no
benign examples; explicit negative controls and non-Windows channels are
excluded. Combined: 153,637 rows (137,461 malicious / 16,176 benign), 411 hosts,
1,115 capture/host `case_id` groups. Columns are `command, label, host, case_id,
capture_id, source, source_file, image, process_guid, event_time_utc`.
No synthetic command lines or rendered scripts are generated. Commands that
appear under both labels in the combined table keep their original event labels;
the manifest records how many there are.

## Event Log

`scripts/process_eventlog_dataset.py` combines Windows-APT 2025 (488 rows),
Atomic Red Team (8), Atomic-EVTX (1,128), AInception SL300 v7/v10 (2,326),
Splunk `attack_data` (1,789 attack rows) and OTRF Security-Datasets (310 attack
rows), for 6,049 rows (3,620 malicious / 2,429 benign). Splunk
`attack_data-master.zip` is read in place by
`scripts/build_splunk_attack_data_eventlog.py`: XML, legacy key=value and JSONL
Windows logs are counted per `(capture folder, host)`; non-Windows channels and
explicit negative-control captures are excluded; baseline is unavailable (zero)
and `window_minutes` is the observed event span. OTRF
`Security-Datasets-master.zip` is read in place by
`scripts/build_security_datasets_eventlog.py`: 134 Windows host captures across
121 Atomic Windows host archives, APT29 day1/day2, APT3 Caldera/Empire, 7 LSASS
host logs, 2 Log4Shell Windows logs and GoldenSAML `WindowsEvents.Zip` are
counted per `(capture archive, host)`; AWS/Linux/PCAP/Zeek/memory/cloud/macOS
members and one duplicate inner log are skipped; baseline is unavailable (zero)
and `window_minutes` is the observed event span. No raw evidence is extracted
or copies of archive members are written.

## Manifest and checks

`manifest.json` stores, per dataset: source path, file name and size, export
timestamp, row count, label counts, full column list, empty-cell counts,
SHA-256, label normalization rule and provenance notes. The Event Log entry is
preserved when the memory/cmdline builders update the manifest.

`scripts/verify_exports.py` reopens each gzip with pandas and checks column
counts/order, binary labels, non-blank required columns, row counts, SHA-256s
and directory hygiene. The only expected local failure is untracked
`data/results/*_engine_results.json` scratch files created by
`run_engine_tests.py`; they are not part of the export set.
