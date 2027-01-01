---
name: AI Forensic Workstation
description: Complete project playbook for this repository — architecture, data pipelines, Volatility 3 raw memory extraction, ML training and validation, DB/seed sync, GUIWorkStation/frontend/Rust sidecar, tests, releases, and git workflow.
---

# AI Forensic Workstation — Everything Playbook

Use this skill for any work in this repository: Python backend/ML, data builds,
Volatility 3 memory extraction, SQLite case DB/seed sync, the Tauri/React
GUIWorkStation, tests, CI, releases, and documentation.

For deep ML history, experiment results, and validation traps also load the
repository skill `forensic-triage-ml` (`.opencode/skills/forensic-triage-ml/`).
This skill is the project-wide map and end-to-end command reference.

All commands run from the repository root unless stated otherwise.

## Golden rules

1. **Real data only.** Never fabricate rows, labels, metadata, or synthetic
   evidence. Never impute missing feature values silently. Synthetic sources
   such as `RATLab-W11_*` are excluded.
2. **Never train on evaluation captures.** `Test1`–`Test4` and `TestBenign` are
   scoring-only.
3. **Read raw evidence in place.** Raw memory dumps, ZIP archives, KAPE trees,
   and EVTX captures stay where they are. Do not copy/extract/commit raw
   evidence; only small derived JSON/CSV outputs under the repo belong in git.
4. **Honest provenance.** State metric scope explicitly (`in_sample`,
   `validated_oof`, holdout tags). Keep Memory validation status honest until
   genuinely re-evaluated.
5. **Grouped, case/host/capture-aware splits only.** Never let rows from one
   dump/host/capture appear on both sides of a split.
6. **One feature contract.** Training and inference must use the same parser /
   feature function. Do not re-implement arithmetic in a second place.
7. **Fixed verdict gate:** `>=80` MALICIOUS, `>=65` SUSPICIOUS/HIGH,
   `>=55` SUSPICIOUS/MEDIUM, else BENIGN/LOW.
8. **Preserve unrelated untracked scratch files** (`data/parsed_json/Case*`,
   `data/results/*_engine_results.json`, `data/test_meta.json`,
   `data/evtx_laptop/`, etc.). Never delete or commit them accidentally.
9. **Keep `main` pushed** after completing code/data/model/doc changes.

## Repo map

```text
backend/app/engines/       eventlog_engine.py, cmdline_engine.py,
                           memory_engine.py, policy.py
backend/app/parsers/       eventlog_parser.py, eventlog_features.py,
                           memory_parser.py
backend/app/models/        deployed XGBoost JSON, stats, *.manifest.json
scripts/                   build_*, train_*, score_*, run_volatility.py,
                           db_sync.py, db_backfill.py, verify_exports.py
data/results/              training CSV.GZ, manifest.json, test_samples_results.json
data/parsed_json/<case>/   Volatility JSON + memory_features.json per case
data/new_memory_dump_features.csv
                           derived real raw-dump feature rows for Memory training
GUIWorkStation/            Tauri v2 + React/TypeScript desktop app and frozen
                           Python engine sidecar
  engine/                  sidecar copy of backend code + tests
  scripts/                 build_seed_db.py, build_sidecar.py, release tests
  src-tauri/               Rust backend + resources/{seed.db,models,engine}
  public/dev-data.json     metadata-only preview payload
tests/                     backend Python regression tests
.github/workflows/         CI and signed Windows release workflows
.opencode/skills/          project skills (this file + forensic-triage-ml)
```

## Current model/contract summary

| Engine | Model artifact | Features | Validation status |
|---|---|---|---|
| Event Log | `xgboost_eventlog_model.json` | 26, `derived-v2` | `validated_oof` (host-grouped CV) |
| Command Line | `xgboost_cmdline_model.json` | 10, `cmdline-nlme-v1` | `validated_oof` + held-out host |
| Memory full | `xgboost_memory_full_model.json` | 49 (`MODEL_FULL_FEATURE_NAMES`) | `failed_test` |
| Memory partial | `xgboost_memory_model.json` | 10 (`PARTIAL_FEATURE_NAMES`) | `failed_test` |

Memory full is preferred when its artifact exists; partial is fallback.
`backend/app/engines/policy.py` applies corroboration so aggregate-only high
scores are capped at `SUSPICIOUS`.

## Current dataset summary

| Dataset | Rows | Source / location |
|---|---:|---|
| Event Log training | 13,546 | `data/results/eventlog_training_data.csv.gz`; built from Windows-APT, Atomic, AInception, Atomic-EVTX, Splunk attack_data, OTRF Security-Datasets, neweventdataset (AAU MalData, SysRunLab, EchoLake ART, EVTX-to-MITRE, Zenodo baseline) |
| Command Line training | 247,508 model rows (216,793 exported command lines + 30,715 `data_cmd` derived features) | `data/results/cmdline_training_data.csv.gz`; Cerberus Trace NLME read from `E:\AI-dataset\cerberus-trace-main.zip` + neweventdataset AAU MalData / EchoLake ART / EVTX-to-MITRE (`cmdline_neweventdataset_sources.csv.gz`); `data_cmd` shards read in place -> derived 10-feature rows (`cmdline_data_cmd_features.csv.gz`, grouped by `content_sha256`, raw scripts not stored) |
| Memory training | 58,611 | `data/results/memory_training_data.csv.gz`; 58,596 MalMem2022 + 15 real Volatility 3 rows from `E:\AI-dataset\newmemorydataset` |

Memory label split: 29,302 benign / 29,309 malware; 32,152 `case_id` groups.
Raw memory dumps in `E:\AI-dataset\newmemorydataset`:
- Vedaang: 4 benign (`10.raw`, `4.raw`, `5.raw`, `base.raw`) + 7 ransomware.
- Zenodo: `AsyncRAT_Win10.mem`, `attack2_process_Injection.mem`,
  `ColbaltStrike_memdump.mem`, `MasonRATmemdump.mem` (attack-only, label=1).
- `CobaltStrike_Injection_2.mem.gz`: very slow 6.7 GB decompressed gzip; check
  `volatility3_output/newmem_CobaltStrike_Injection_2/progress` or file count
  before assuming complete. Only include it when all 9 plugins exist.
- Excluded honestly: `Win10_Unknown.mem.gz` (truncated/corrupt),
  `Benign-Memory-CSVs.zip` (missing handles/psxview), Zenodo
  `*_features.csv` (CAPE/static/dynamic schemas), `RATLab-W11_*` (synthetic).

## Memory raw-dump workflow (Volatility 3)

Required plugin JSON set (`MemoryParser.ARTIFACTS` subset):
`pslist.json`, `dlllist.json`, `handles.json`, `ldrmodules.json`,
`malfind.json`, `psxview.json`, `modules.json`, `svcscan.json`,
`callbacks.json`. Optional: `cmdline.json`, `netscan.json`.

Volatility command pattern:
```powershell
vol -f "E:\AI-dataset\newmemorydataset\<dump>" -q -r json windows.pslist
# ... repeat for windows.dlllist, handles, ldrmodules, malfind, psxview,
# modules, svcscan, callbacks
```

Saved outputs for the new dataset live in:
`E:\AI-dataset\newmemorydataset\volatility3_output\newmem_<dump>\*.json`

Resume helper written next to the outputs:
```powershell
python "E:\AI-dataset\newmemorydataset\volatility3_output\resume_vol_all.py"
```
It skips valid non-empty JSON. For the huge gzip dump prefer running its
remaining plugins one at a time (parallel Volatility processes cause symbol-file
`PermissionError` races and disk contention).

After plugins are complete, refresh the derived feature rows and retrain:
```powershell
python scripts\build_new_memory_dump_features.py
python scripts\build_malmem_dataset.py
python scripts\train_memory_xgb.py
```
Rules:
- `build_new_memory_dump_features.py` outputs
  `data/new_memory_dump_features.csv` using the 49-feature contract; rows
  missing modeled features or plugins are skipped, not imputed.
- Raw dumps and plugin JSONs stay outside git; only the small derived CSV is
  committed.
- New rows keep raw dump filenames and case group `newmem_<dump stem>`.

Then update Memory counts/notes if they changed:
- `tests/test_real_dataset_manifests.py`
- `scripts/db_backfill.py` (`MODEL_VALIDATION`, `DATASET_REGISTRY`)
- `.opencode/skills/forensic-triage-ml/references/data-sources.md` and
  `results.md`
- run `python scripts\score_test_samples.py --repair-audit` to refresh the
  model hash block in `data/results/test_samples_results.json` without
  pretending external captures were re-scored.

## ML rebuild / training commands

### Event Log
```powershell
python scripts\build_atomic_evtx_main_dataset.py --zip "E:\AI-dataset\atomic-evtx-main.zip"
python scripts\build_ainception_eventlog_data.py `
  --zip "E:\AI-dataset\SL300_variant_7.zip" `
  --zip "E:\AI-dataset\SL300_variant_10.zip"
python scripts\build_splunk_attack_data_eventlog.py
python scripts\build_security_datasets_eventlog.py
python scripts\process_eventlog_dataset.py
python scripts\train_eventlog_xgb.py
```

### Memory and Command Line
```powershell
python scripts\export_training_datasets.py
python scripts\train_memory_xgb.py
python scripts\train_cmdline_xgb.py
```

### External scoring
```powershell
python scripts\score_test_samples.py --root "E:\test_sampiles"
```
The external capture root may be absent on this machine; if absent, do not
invent results or clear `failed_test`. `--repair-audit` only refreshes artifact
hashes in the existing report.

### Per-case runner
```powershell
python scripts\run_engine_tests.py -e --case Case01 --evtx-dir path\EvtxExport --meta path\test_meta.json
python scripts\run_engine_tests.py -m --case Case01 --dump path\mem.raw
```
Writes `data/results/<case>_engine_results.json` (do not commit generated case
output).

## DB, model registry, seed, and bundled resources

After training/changing manifests or datasets:
```powershell
python scripts\db_sync.py
python GUIWorkStation\scripts\build_seed_db.py
```
- `db_sync.py` runs backfill, refreshes active model registry entries (matching
  on-disk artifact hashes), and imports result files into `data/cases.db`.
- `build_seed_db.py` rebuilds `GUIWorkStation/src-tauri/resources/seed.db` and
  `GUIWorkStation/public/dev-data.json` from `data/cases.db`.
- Bundled GUI model resources under
  `GUIWorkStation/src-tauri/resources/models/` must byte-match
  `backend/app/models/` for active models. Copy changed memory artifacts/stats/
  manifests there (the release-helper test enforces this).

Useful DB scripts: `scripts/db_init.py`, `scripts/db_backfill.py`,
`scripts/db_index_outputs.py`, `scripts/db_search.py`,
`scripts/run_db_ui.py` (query-only local UI at `http://127.0.0.1:8765`).

## Testing and verification

```powershell
python -m unittest discover -s tests -v
python -m unittest discover -s GUIWorkStation\engine\tests -v
python -m unittest discover -s GUIWorkStation\scripts\tests -v
python scripts\verify_exports.py
```

Frontend checks (from `GUIWorkStation/`):
```powershell
npm run typecheck
npm run test
npm run build
```

Rust checks:
```powershell
cargo test --manifest-path GUIWorkStation\src-tauri\Cargo.toml --lib
```

Sidecar freeze/probe:
```powershell
python GUIWorkStation\scripts\build_sidecar.py
```

Known acceptable local quirk: `verify_exports.py` exact-file-set check fails if
untracked `data/results/*_engine_results.json` scratch files exist. Do not
delete the user's scratch files or fabricate data to hide it; all dataset
checks themselves should pass.

## CI / release workflow

- `.github/workflows/ci.yml` runs on every push/PR to `main`: frontend
  typecheck/tests/build, Python engine/release tests, sidecar freeze probe,
  Rust unit tests.
- Signed release workflow triggers on tags `v*`; the tag must match
  `GUIWorkStation/src-tauri/tauri.conf.json` version. It builds the signed
  Windows installer, updater `latest.json`, Sync Data Pack, SBOM, and checksums.
- Test helpers live in `.github/scripts/` and `GUIWorkStation/scripts/`.

## Git / commit workflow

1. Inspect `git status --short`; never add unrelated untracked scratch files.
2. Stage only code, derived data/model artifacts, manifests, DB/seed sync,
   bundled resources, docs, and tests you intentionally changed.
3. Restore accidental tracked cache edits (e.g. modified `__pycache__/*.pyc`).
4. Commit with a descriptive subject and body stating the measured effect and
   whether deployed; push `main`.
5. Confirm `git status -sb` is clean apart from preserved unrelated scratch.

Typical Memory retrain commit touched:
- `data/new_memory_dump_features.csv`
- `data/results/memory_training_data.csv.gz`, `manifest.json`,
  `test_samples_results.json`
- `backend/app/models/xgboost_memory_*`, `memory_feature_stats*`, manifests
- `GUIWorkStation/src-tauri/resources/models/*`, `seed.db`,
  `GUIWorkStation/public/dev-data.json`, `data/cases.db`
- scripts, tests, docs.

## Reference files

- `.opencode/skills/forensic-triage-ml/SKILL.md` — deep ML rules, results,
  validation traps, external capture caveats.
- `.opencode/skills/forensic-triage-ml/references/results.md`
- `.opencode/skills/forensic-triage-ml/references/data-sources.md`
- `.opencode/skills/forensic-triage-ml/references/troubleshooting.md`
- `README.md`, `GUIWorkStation/README.md`, `docs/DB_PROVENANCE.md`
