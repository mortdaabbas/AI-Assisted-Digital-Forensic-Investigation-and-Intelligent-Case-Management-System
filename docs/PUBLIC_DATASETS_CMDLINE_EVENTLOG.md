# Public datasets for Command Line and Event Log triage

Research date: 2026-12-31. This is a source survey, not a training result. Counts, schemas, and licences below come from the linked repository cards, Zenodo metadata, archive listings, or direct inspection of downloaded samples. Download totals can change.

## Scope and decision rules

- Real data only. No fabricated rows, labels, metadata, silent imputation, or synthetic evidence.
- Never train on `Test1`-`Test4` or `TestBenign`.
- Read raw evidence in place; do not copy, extract, or commit raw evidence.
- Splits must be grouped by capture, host, run, or case. Attack-only additions must not be presented as proof of benign generalization.
- The deployed Event Log model consumes a 26-feature host/window contract derived from EVTX/ECS telemetry plus a preceding baseline window (`backend/app/parsers/eventlog_features.py`).
- The deployed Command Line model consumes raw command strings through 10 features (`backend/app/engines/cmdline_engine.py`).
- A table of pre-encoded numeric features, raw PowerShell scripts, or API-call traces is **not** directly compatible with either deployed contract. PowerShell scripts can contribute only derived rows that exactly match the deployed 10-feature `CommandLineEngine` contract; `data_cmd` now does this and raw script bodies are never stored.

## Current baselines (already used)

### Event Log

Current table: **6,049 rows**, **3,620 malicious / 2,429 benign**, 40 columns, grouped 5-fold OOF ROC AUC **0.9891**. This is an in-dataset grouped estimate, not a cross-dataset result.

| Source | Rows | Role | Licence | Link |
|---|---:|---|---|---|
| Windows-APT 2025 | 488 | Main benign + malicious source; 4-hour host windows, MITRE-tagged | CC BY 4.0 | [DOI 10.17632/b8fmtzvpy8.3](https://doi.org/10.17632/b8fmtzvpy8.3) |
| Atomic Red Team captures | 8 | Small attack + benign capture set | MIT (Atomic Red Team) | [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) |
| AInception SL300 v7 / v10 | 2,326 | Mixed benign + malicious ECS/winlogbeat logs | CC BY 4.0 | [Zenodo 17659656](https://doi.org/10.5281/zenodo.17659656) |
| Atomic-EVTX | 1,128 | Attack-heavy EVTX; 1,064 attack captures + 5 benign EVTX | No GitHub licence metadata; no licence file verified | [arniki/atomic-evtx](https://github.com/arniki/atomic-evtx) |
| Splunk `attack_data` | 1,789 | Attack-only Windows host captures | Apache-2.0 | [splunk/attack_data](https://github.com/splunk/attack_data) |
| OTRF Security-Datasets | 310 | Attack-only Windows host captures | MIT | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) |

## Command Line

Current training table: **247,508 rows** (**118,797 malicious / 128,711 benign**): 216,793 real command lines plus 30,715 derived ten-feature rows from `data_cmd` PowerShell scripts. `data_cmd` is grouped by `content_sha256`; command lines are grouped by host/case. Grouped 5-fold OOF: ROC AUC **0.9726**, PR AUC **0.9654**, accuracy 0.9292; held-out host `WKSTN-5.COFFEE.LOCAL` (4,482 rows): ROC AUC **0.9885**, PR AUC 0.9720. Per-source OOF ROC AUC: AAU MalData 0.9646, Cerberus Trace 0.9885, `data_cmd` 0.9857; attack-only EchoLake ART (11,251) and EVTX-to-MITRE (848) have undefined ROC AUC (PR AUC 1.0000). This is a same-dataset cross-source/cross-host estimate; no external command-line capture has been scored. `data_cmd` labels are capture-level weak labels and its scripts are not command-line arguments.

| Source | Rows / shape | Role | Licence | Link |
|---|---:|---|---|---|
| Cerberus Trace NLME | 20,956 Sysmon Event ID 1 rows from `NLME.csv` + `NLME EVTX.zip` | Real command lines, event-level labels, 5 hosts | Apache-2.0 | [bazz-066/cerberus-trace](https://github.com/bazz-066/cerberus-trace) |
| neweventdataset commands | 195,837 Sysmon EID 1 / Security 4688 CommandLine rows | AAU MalData 183,738, EchoLake ART 11,251, EVTX-to-MITRE 848; capture-level weak labels | see individual sources | see links below |
| `data_cmd` (derived) | 30,715 rows (8,967 malicious / 21,748 benign) from 14 parquet shards | Full `.ps1` scripts reduced to the 10 `CommandLineEngine` features; grouped by `content_sha256`; raw scripts not stored; 3 expected shards absent | see individual source card | `E:\AI-dataset\neweventdataset\data_cmd` |

## Executive ranking

| Rank | Dataset | Fits | Why it ranks here | Main blocker |
|---:|---|---|---|---|
| 1 | [SILRAD](#silrad) | Sysmon-derived numeric model | Large labelled benign/ransomware table, clean licence, direct tabular training possible | Pre-encoded fastText features; not raw Sysmon/command lines; no family/run column in CSV |
| 2 | [rasmim/malwareDatasets](#rasmim) | Event Log + Command Line extraction | Real ECS JSON with Sysmon/Security/PowerShell events and command-line fields; 12 attack + 12 pre-activation normal runs | ~2.47 GB; 10k-event export caps require checking; `Pure` runs are pre-malware baselines and are paired with malware runs |
| 3 | [EchoLake ART](#echolake-art) | Event Log attack coverage + command-line extraction | Large native EVTX/XML corpus, CC0, many techniques; Security 4688 has full command lines | Attack-only; Sysmon EID 1 filtered out; need window/baseline adaptation |
| 4 | [hemmati merged Sysmon table](#hemmati) | Event Log + Command Line | 90,108 labelled Sysmon rows; 12,714 benign; 5,596 rows with `CommandLine` | No declared licence; derived from already-used Splunk/OTRF plus normal Sysmon; leakage/de-duplication required |
| 5 | [Cerberus Trace NLME](#cerberus) | Command Line | Best existing command-line source by far | Already used; no independent external command-line corpus found |
| 6 | [EVTX-ATTACK-SAMPLES](#evtx-attack-samples) | Event Log attack/parser coverage | 278 real attack EVTX files across MITRE tactics; easy to stream in place | Attack-only; GPL-3.0; no benign baseline |
| 7 | [EVTX-to-MITRE-Attack](#evtx-to-mitre) | Event Log attack/parser coverage | 293 real attack EVTX files, CC0 | Attack-only; no benign baseline |
| 8 | [PowerShell script corpora](#powershell-corpora) | Separate script-content model | Large benign/malicious raw script sets | Not command-line event schema; licences not declared; would need a new model |
| 9 | [SysRunLab](#sysrunlab) | Research reference only | Strong collection methodology and 563 runs | Raw Sysmon fields, paths, and command lines are withheld in public package |
| 10 | [WinMET](#winmet) | Research reference only | Large real malware execution traces | Malware-only, CAPE API traces, ~750 GB expanded, not EVTX/command-line schema |
| - | [AD credential-access dataset](#ad-credential-access) | Niche validation/parser tests | Real EVTX + 24h baseline for AD attacks | Only 3 attack EVTX samples; not general benign/malicious |
| - | [Loghub Windows](#loghub-windows) | Operational log research | Huge real Windows CBS corpus | Benign operational logs only; no security labels |
| - | [Logtriage samples](#logtriage-samples) | Parser fixtures | Small CC-BY paired sample corpus | Only a handful of Windows/Sysmon files; not training-scale |

## Event Log candidates

### High priority

#### SILRAD — Sysmon Dataset for Ransomware Analysis

- Links: [Zenodo record](https://zenodo.org/records/17104902), [DOI](https://doi.org/10.5281/zenodo.17104902), [code/dataset repository](https://github.com/JamilIsp/SILRAD-dataset), [paper arXiv:2501.13217](https://arxiv.org/abs/2501.13217).
- Licence: **CC BY 4.0**.
- Size: **196,840 rows**, 37 columns, archive ~3.6 MB.
- Labels: `class` = 0 for **176,130 benign** and 1 for **20,710 ransomware** events. README describes 50 ransomware samples across six families.
- Contents: `fasttext-all-nofamily.csv`, `fasttext-trainmodel.csv`, `fasttext-testmodel.csv`. Columns are Sysmon semantic names such as `event.code`, `CommandLine`, `Image`, `ParentImage`, `TargetImage`, `TargetObject`, `CallTrace`, `Details`, `User`, `task`, and `class`, but the values are **numeric fastText encodings**, not raw Sysmon text/XML.
- Fit: Good candidate for a **separate numeric Sysmon-derived classifier** or an additional aggregate model. Not directly usable by `CommandLineEngine` or the current Event Log parser because raw strings/events are already encoded.
- Risks and required work:
  - Do not describe it as raw Sysmon logs or raw command lines.
  - No family/sample column in the distributed CSV. Group by a defensible run identifier (for example process GUID where usable) or use the released train/test split; do not randomly split near-duplicate events from the same sample.
  - New feature contract and licence attribution are required.
- Verdict: **Highest-value new labelled Sysmon table, but only for a new encoded-feature contract.**

#### rasmim/malwareDatasets

- Link: [rasmim/malwareDatasets](https://github.com/rasmim/malwareDatasets).
- Licence: **MIT**.
- Size: 25 Git-LFS JSON files, approximately **2.47 GB** total. Actual JSON must be fetched through `media.githubusercontent.com`; the GitHub blobs are LFS pointers.
- Labels/composition:
  - **12 malicious** files under `AAU_MalData_Contagious` (4 backdoors + 8 trojans).
  - **12 normal-baseline** files under `AAU_MalData_Pure` (normal Windows activity before malware activation).
  - **1 synthetic benign** file under `AAU_MalData_Synthetic` (user office/browsing/file activity). **Exclude this synthetic file under the real-data-only rule**, or keep it explicitly separated as excluded evidence.
- Schema: Elasticsearch JSON with ECS fields, `event.code`, `event.provider`, `event.module`, `winlog.event_data`, process fields, and command-line fields. Direct inspection of the synthetic sample showed Sysmon, Security, PowerShell and other providers; 10,000 events were present and `hits.total` was 10,000. Real files range from about 14 MB to 335 MB and need streaming event counts/totals checks.
- Fit: Best new **raw benign + malicious** source found for both Event Log and command-line extraction. The malicious runs provide real attack telemetry; `Pure` provides real baseline activity from the same environment.
- Risks and required work:
  - `Pure` files are pre-activation baselines, not benign activity from independent machines. Keep the paired malicious/normal run in the same grouped fold to avoid leakage.
  - The `Synthetic` file is excluded; do not let its benign label inflate benign counts.
  - Windows ECS JSON must be adapted to the event-family/signal window parser or used as a separate ECS-native model.
  - Check whether exports are capped at 10k events per file before claiming complete run coverage.
- Verdict: **Best new raw ECS candidate; medium effort, high diagnostic value, modest corpus size.**

### Attack-only coverage and parser expansion

#### EchoLake ART

- Links: [daveherrald/echolake-datasets](https://github.com/daveherrald/echolake-datasets), [ART directory](https://github.com/daveherrald/echolake-datasets/tree/main/datasets/art), [Hugging Face dataset](https://huggingface.co/datasets/daveherrald/echolake-art).
- Licence: **CC0-1.0**.
- Size: **1,654 Atomic Red Team captures**, **3,983,202 packaged events**, **6,953 native compressed XML files**, approximately **329 MB compressed**.
- Schema: Windows Sysmon, Security, and PowerShell telemetry. README notes Security Event ID 4688 captures full command lines; Sysmon Event ID 1 is filtered.
- Fit: Strong new **attack-only** Event Log source with broader technique coverage than the current tables. Security 4688 can also supply attack-side command lines for parser validation or a separate attack-only command-line test set.
- Risks: No benign rows. Do not add it to training without keeping it labelled attack-only and evaluating grouped host/capture splits. The parent EchoLake catalog also contains other captures and synthetic `kelsonite`; do not ingest sibling datasets blindly. `paws-operation-yarn-ball` is a single AD lab capture with background activity plus an intrusion prelude, but has no clean per-event benign/malicious label and should be treated as a single grouped case, not a general training set.
- Verdict: **Best new attack-only Event Log expansion; do not present improved OOF as benign-generalisation evidence.**

#### EVTX-ATTACK-SAMPLES (sbousseaden)

- Link: [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
- Licence: **GPL-3.0** (review distribution implications before bundling derived data).
- Size: **278 EVTX files**, about **62.8 MB** in the repository tree; README describes 200 mapped examples.
- Labels: Attack-only samples mapped to MITRE ATT&CK tactics/techniques across privilege escalation, lateral movement, credential access, defense evasion, execution, persistence, and discovery.
- Fit: Good for attack/parser coverage and external attack-only checks. Small enough to stream in place.
- Risks: No benign rows; GPL-3.0; many files are older Windows/Sysmon examples. Adding them mainly improves attack recall, not benign false-positive control.
- Verdict: **Useful attack-only supplement, lower priority than EchoLake ART.**

#### EVTX-to-MITRE-Attack (mdecrevoisier)

- Link: [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack).
- Licence: **CC0-1.0**.
- Size: **293 EVTX files**, about **78.2 MB**; more than 270 MITRE-mapped IOC/attack samples.
- Fit: Similar to EVTX-ATTACK-SAMPLES but with a permissive licence and slightly more files. Good for parser coverage and attack-only evaluation.
- Risks: Attack-only, no benign baseline, overlapping technique coverage with existing Atomic/Splunk/OTRF rows. De-duplicate by file/hash and group by capture.
- Verdict: **Permissive attack-only supplement; medium priority.**

### Conditional / large but awkward

#### hemmati-be/threat-classification-datasets

- Link: [hemmati-be/threat-classification-datasets](https://github.com/hemmati-be/threat-classification-datasets).
- Licence: **None declared** in the repository; no licence file verified.
- Size: **90,108 rows x 13 columns**, final merged CSV ~15.5 MB uncompressed (`final-dataset-after-merging-these-three-datasets.rar` is ~638 KiB).
- Columns: `Technique`, `Event`, `SourceImage`, `TargetImage`, `Image`, `TargetFilename`, `TargetObject`, `OriginalFileName`, `ImageLoaded`, `CommandLine`, `GrantedAccess`, `ParentImage`, `ParentCommandLine`.
- Labels: `Technique='No'` for **12,714 benign** rows; about **77,394 attack** rows across 32 techniques plus `No`.
- Event mix: `Process Created` 4,611; `CommandLine` populated in 5,596 rows (3,419 unique); `ParentCommandLine` in 5,045 rows (715 unique). Many rows are registry, image-load, file, process-access, DNS, and network events without command lines.
- Provenance: README names three component archives: Splunk `attack-data`, OTRF, and normal system activities. Splunk and OTRF attack sources are already used by this project, so direct addition risks duplicating rows/techniques.
- Fit: Potentially high-value if licence is clarified and overlap is removed: it is one of the few large tables combining benign and attack Sysmon events with a command-line field.
- Risks: No licence; derived from already-used attack sources; cannot add without hashing/de-duplicating against existing Splunk/OTRF rows and checking capture/run leakage. Many benign rows lack command lines; event-type field is not directly the current 26-feature window schema.
- Verdict: **Do not ingest until licence and de-duplication are resolved. Treat as conditional research candidate.**

#### SysRunLab

- Links: [kun-n66/SysRunLab](https://github.com/kun-n66/SysRunLab), [v1.0.0 release](https://github.com/kun-n66/SysRunLab/releases/tag/v1.0.0), [public dataset README](https://github.com/kun-n66/SysRunLab/tree/main/datasets/all-families-benign-seq32-20261028-094152-public).
- Licence: **CC BY 4.0** for the public dataset.
- Size: **563 training candidates** from 658 collected runs: **448 ransomware / 115 benign**, five ransomware families (AvosLocker, BlackBasta, Conti, Hive, Lockbit), **1,138,887 model events**; release archive ~223 MB.
- Schema: Public package exposes de-identified/encoded sequence data (28 semantic fields and 148 encoded columns described in the project documentation). README states raw Sysmon XML, raw event fields, command lines, and paths are withheld.
- Labels: Run-level weak labels (whether ransomware was launched during the run), not per-event malicious labels.
- Fit: Excellent methodology reference, but **not usable** for the current raw-command-line or raw-EVTX parsers.
- Verdict: **Reference only; no ingestion.**

#### WinMET

- Link: [Zenodo 16414116](https://zenodo.org/records/16414116), [DOI](https://doi.org/10.5281/zenodo.16414116).
- Licence: **GPL-3.0-or-later**.
- Size: **31,844 CAPE execution-trace JSON files** across five 7z volumes, ~13 GB compressed, ~750 GB uncompressed; archives are password-protected with password `infected`.
- Contents: Malware-only CAPE sandbox traces with spawned processes, WinAPI/system calls, parameters, return values, and accessed OS resources.
- Fit: Malware-only CAPE API traces with no Windows Event Log fields and no benign traces, so Event Log ingestion is ruled out. Command lines appear inside CAPE arguments but the corpus is attack-only and huge; deferred. Treated as malware-only weak-labelled if ever used for a separate Command Line extraction, never as Event Log or benign evidence.
- Verdict: **Not used; Event Log ruled out, Command Line deferred.**

### Small / niche / low-suitability

#### AD credential-access dataset

- Link: [Zenodo 22721040](https://zenodo.org/records/22721040), [DOI](https://doi.org/10.5281/zenodo.22721040).
- Licence: **CC BY 4.0**.
- Size: About **10.4 MB**.
- Contents: Three raw EVTX attack samples (AS-REP roasting and Kerberoasting samples), Wazuh/raw CSV/JSON logs, a 24-hour baseline, and exports from related experiments.
- Fit: Useful for parser tests and AD-credential-access scenario checks, not general Event Log training.
- Risks: Tiny attack sample count; niche event IDs; baseline is not a matched benign host corpus.
- Verdict: **Validation/parser fixture only.**

#### Loghub Windows

- Links: [logpai/loghub](https://github.com/logpai/loghub), [Zenodo 8196385](https://zenodo.org/records/8196385), `Windows.tar.gz`.
- Licence: **CC BY 4.0**.
- Size: **114,608,388 events**, 26.09 GiB, 226.7 days, collected from Windows CBS component-servicing logs.
- Labels: None in the security sense; these are operational servicing logs, not labelled benign/malicious host telemetry.
- Fit: Low for triage. Could support log-parsing/anomaly research only.
- Verdict: **Not suitable for Event Log triage training.**

#### Logtriage security-log-samples

- Link: [logtriage/security-log-samples](https://huggingface.co/datasets/logtriage/security-log-samples).
- Licence: **CC BY 4.0**.
- Size: **114 files** total across many log formats; only a handful are Windows EVTX/Sysmon samples.
- Fit: Parser smoke tests and format coverage.
- Verdict: **Not training-scale.**

## Command Line candidates

### Existing source

#### Cerberus Trace NLME

- Link: [bazz-066/cerberus-trace](https://github.com/bazz-066/cerberus-trace).
- Licence: **Apache-2.0**.
- Size: `NLME.csv` ~25 MB plus `NLME EVTX.zip` ~11.7 MB; **20,956 Sysmon Event ID 1 rows**, 16,176 benign / 4,780 malicious, 5,174 distinct commands, 5 hosts (`WKSTN-1..5.COFFEE.LOCAL`), 8 ambiguous command strings retained with original labels.
- Fit: Current and still the strongest direct source for the 10-feature command-line engine.
- Verdict: **Already used; baseline for any new command-line work.**

### Command-line-capable candidates discussed above

- **rasmim/malwareDatasets**: Real ECS JSON with command-line fields; 24 real runs (12 malicious, 12 pre-activation normal) after excluding the synthetic file. Best new raw source for extracting benign and malicious commands, but commands are embedded in full ECS events, not a standalone `command,label` CSV. Group by run pair.
- **EchoLake ART**: Security 4688 logs provide full command lines for attack-only Atomic tests; Sysmon EID 1 is filtered. Useful for attack-side parser tests and an attack-only external check, not benign training.
- **hemmati merged table**: 5,596 populated `CommandLine` rows (3,419 unique), but most of the table is not process creation and the attack rows overlap existing Splunk/OTRF sources; no licence. Conditional only.
- **SILRAD**: Has a `CommandLine` column name, but values are numeric fastText encodings. Not raw command lines.
- **SysRunLab**: Command lines withheld. Not usable.
- **WinMET**: CAPE API traces, not Windows command-line event schema. Not usable without a separate feature/model design.

### Adjacent script corpora (not Command Line event schema)

#### PowerShell script corpora

- **rr4433/Powershell_Malware_Detection_Dataset**: [Hugging Face](https://huggingface.co/datasets/rr4433/Powershell_Malware_Detection_Dataset). Columns `filename`, `content`, `label`; **25,832 train + 11,727 test** examples; about **8.0 GB**; licence not declared in the dataset card/API metadata.
- **wwe123/Benign_and_malicious_PowerShell_scripts**: [Hugging Face](https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts). **30,595 scripts** (15,173 benign / 15,422 malicious), archive ~5.21 GB, one script per file with source split/shard identifiers in filenames; licence not declared in the dataset card/API metadata.

Fit: Both are raw `.ps1` scripts, not command-line arguments, and are not drop-in replacements for Cerberus NLME. `data_cmd` (the local 14-shard PowerShell parquet set, 30,715 rows) is now ingested only as derived rows matching the exact 10-feature `CommandLineEngine` contract, grouped by `content_sha256`, with raw scripts never stored. Its labels are capture-level weak labels; known missing shards are not fabricated. Licence clarification is still required before any raw redistribution.

## Excluded or misleading sources

- **AAU_MalData_Synthetic** (`rasmim/malwareDatasets`): Synthetic benign activity. Exclude under real-data-only; do not count it as benign real evidence.
- **EchoLake `kelsonite`**: Explicitly synthetic; exclude.
- **DoryNo/edr-ai-dataset** ([Hugging Face](https://huggingface.co/datasets/doryno/edr-ai-dataset)): Mixed/primarily deterministic synthetic generator records; exclude unless a real subset can be isolated and audited. Licence not declared.
- **Mendeley/Zenodo duplicates and older OTRF/Mordor splits**: Treat as overlapping sources of already-used Splunk/OTRF/Atomic captures; do not add without hash/capture de-duplication.
- **Pre-encoded SILRAD / SysRunLab tables**: Not raw logs; do not present them as evidence that the current raw EVTX/command-line parsers were trained on them.

## Recommended next steps

1. **If the goal is more labelled benign/malicious Event Log data:** build an in-place importer for `rasmim` real runs first, excluding the synthetic file and keeping each malicious/normal baseline pair in one grouped fold. Then decide whether the 26-feature window contract or a separate ECS event model fits better.
2. **If the goal is a larger Sysmon model with a clean licence:** prototype SILRAD as a separate numeric tabular benchmark, not as a replacement for the Event Log parser. Use a grouped split and record that features are pre-encoded.
3. **If the goal is attack coverage and false-positive stress testing:** stream EchoLake ART, EVTX-ATTACK-SAMPLES, and EVTX-to-MITRE-Attack as attack-only evaluation sets. Keep them out of benign claims; report grouped attack-only transfer and parser coverage separately.
4. **For Command Line:** command-line rows from rasmim real runs and EchoLake 4688 are now in the training table (capture-level weak labels), alongside `data_cmd` derived script features. Future work should evaluate on truly external command-line captures, or add WinMET CAPE-derived command lines as an explicitly attack-only weak-labelled source. Do not retrain Event Log on pre-encoded tables or pilot SILRAD/SysRunLab numeric tables as raw logs.
5. **Do not ingest hemmati** until licence terms are clarified and rows overlapping existing Splunk/OTRF captures are identified and removed or isolated.

## Link index

Existing:

- [Windows-APT 2025 DOI](https://doi.org/10.17632/b8fmtzvpy8.3)
- [AInception SL300 Zenodo](https://doi.org/10.5281/zenodo.17659656)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Atomic-EVTX](https://github.com/arniki/atomic-evtx)
- [Splunk attack_data](https://github.com/splunk/attack_data)
- [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
- [Cerberus Trace NLME](https://github.com/bazz-066/cerberus-trace)

New / surveyed:

- [SILRAD Zenodo](https://zenodo.org/records/17104902); [SILRAD repository](https://github.com/JamilIsp/SILRAD-dataset)
- [rasmim/malwareDatasets](https://github.com/rasmim/malwareDatasets)
- [EchoLake datasets](https://github.com/daveherrald/echolake-datasets); [EchoLake ART on Hugging Face](https://huggingface.co/datasets/daveherrald/echolake-art)
- [hemmati-be/threat-classification-datasets](https://github.com/hemmati-be/threat-classification-datasets)
- [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
- [SysRunLab](https://github.com/kun-n66/SysRunLab)
- [WinMET Zenodo](https://zenodo.org/records/16414116)
- [AD credential-access dataset Zenodo](https://zenodo.org/records/22721040)
- [Loghub](https://github.com/logpai/loghub); [Loghub Zenodo](https://zenodo.org/records/8196385)
- [Logtriage security-log-samples](https://huggingface.co/datasets/logtriage/security-log-samples)
- [PowerShell malware detection dataset](https://huggingface.co/datasets/rr4433/Powershell_Malware_Detection_Dataset)
- [Benign and malicious PowerShell scripts](https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts)
- [DoryNo/edr-ai-dataset](https://huggingface.co/datasets/doryno/edr-ai-dataset)
