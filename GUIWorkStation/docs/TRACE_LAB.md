# Behavior Trace and Trace Lab

Behavior Trace is the workstation's fourth engine. It is an offline malware-family
classifier over **extracted WinMET/MALVADA CAPEv2 JSON reports** and a family-only
scoring surface exposed in the new **Trace Lab** page (`/trace-lab`).

> **Scope boundary:** Behavior Trace answers *"which known malware family does this
> behaviour trace most resemble?"* It never produces a benign/malicious verdict,
> threat level or risk score, does not use the `80 / 65 / 55` decision thresholds,
> does not execute samples, and is **not** connected to Machine Test or Test Bench.
> The existing Event Log, Memory and Command Line engines, their active models and
> Machine Test/Test Bench are unchanged.

This build ships an explicitly activated WinMET/MALVADA family classifier as
trace model **#23** (`xgboost_trace_model`, 301 families, 84
`trace-behavior-v1` features), copied from the reviewed candidate at
`candidates/cand-trace-20270101T202317Z-16557f12/`. The model JSON and its
provenance manifest are bundled in `backend/app/models/` and
`GUIWorkStation/src-tauri/resources/models/`, and the model row plus `default`
registry entry are included in `seed.db`. Promotion is never automatic:
Training Studio still writes candidates only and never modifies active models or
the registry. Extraction and the saved analysis library also work without a
model when a workspace has no active trace model; family scoring stays disabled
until one is registered and activated. See
[Real training candidate](#activated-real-model-model-23).

---

## 1. Provenance and licensing caveat

WinMET / MALVADA is a public malware-behaviour dataset of CAPEv2 sandbox reports
published on Zenodo. The reports are the raw input shape Trace Lab understands.

| Aspect | Detail |
| --- | --- |
| Raw input | Extracted CAPEv2 JSON report per sample (`<sha256>.json`-style files, roughly ~24 MB per report) |
| Archives | WinMET volumes are distributed as `.7z` archives protected with the password `infected` (per the Zenodo record) |
| Disk footprint | Roughly ~154 GB per extracted volume (~750 GB for the full extracted set); budget extraction space before starting |
| Consensus labels | Optional `reports_consensus_label.json` keyed by 64-hex sample SHA-256 with `{"avclass": "...", "cape": "..."}` values |
| Target task | Malware **family** classification only; no benign class, no verdict |

**`.7z` archives are never opened by the workstation or its engine.** Extract them
first with your own archive tool (for example 7-Zip, using password `infected`),
then point Trace Lab or Training Studio at the extracted folder. A direct `.7z`
path is rejected with an explanatory error; `.7z` files that merely sit inside an
extracted folder are ignored with a warning.

### License caveat

The dataset's licensing signals conflict:

- The Zenodo record metadata lists **`gpl-3.0-or-later`**.
- The associated MDPI paper states **CC BY-NC 4.0**.

This project does not resolve that discrepancy and makes no claim that either
license permits a particular use. Verify the terms directly with the dataset
record/authors and your institution before downloading, training on, redistributing
or publishing anything derived from WinMET/MALVADA. To keep the shipped product
clean:

- **No raw report, `.7z` archive, consensus label file or derived feature store is
  bundled in the repository, installer, seed database, browser preview, or Sync
  Data Pack.**
- The offline helper `scripts/build_trace_dataset.py` lives in the repository root
  (developer tooling) and is **not** included in the frozen sidecar or installer.
- Raw data and feature stores stay on the analyst's machine outside the repository.

---

## 2. `trace-behavior-v1` feature schema

Pure-standard-library modules `engine/trace_parser.py` and `engine/trace_features.py`
turn one bounded report into the fixed **84-feature** vector
`trace-behavior-v1` (order locked by `TRACE_FEATURE_NAMES`), plus a structured
summary and a pruned analyst view. The parser/feature modules import no
third-party packages and know nothing about models, verdicts or thresholds.

### Leakage exclusions

Label- and verdict-leaking fields are **never** used as features: `avclass_detection`,
`detections`, `signatures`, YARA rule names, VirusTotal results, `clamiv`/detection
strings, `cape_type`, and PE metadata other than boolean/numeric shape signals.
Labels are read only through the label-selection path below.

### Feature groups (84 total)

| Group | Count | Contents |
| --- | --- | --- |
| `proc.*` | 10 | process count, root count, max depth, max children, avg/max calls per process, empty-call share, distinct names, system-path share, user-writable-path share |
| `calls.*` | 10 | total calls, distinct APIs/categories/threads/callers (`log1p`), failed share, repeated share, max API share, top-10 API share, API entropy (normalized) |
| `api_share.<bucket>` | 15 | share of API calls in each of 15 buckets (see below) |
| `summary.*` | 15 | `log1p` of 13 CAPE summary list counts plus `summary.write_delete_share` and `summary.command_share` |
| `path.*` | 5 | `log1p` hits for temp, public, system, user-profile and UNC/URL path indicators |
| `registry.*` | 3 | HKCU share, HKLM share, autorun hits (`log1p`) |
| `cmd.*` | 6 | command count/length (`log1p`), PowerShell share, `cmd` share, encoded-command share, download-command share |
| `behavior.*` | 3 | `log1p` anomaly, enhanced and encrypted-buffer counts |
| `args.*` | 3 | average arguments per call, empty-call share, long-string-call share |
| `pe.*` | 14 | PE present, section count, max/mean section entropy, high-entropy/executable/write+exec section shares, import DLL count, import function count (`log1p`), signer/overlay/dotnet booleans, resource/export counts (`log1p`) |
| **Total** | **84** | |

**15 API buckets:** `filesystem`, `registry`, `process`, `threading`,
`synchronization`, `memory`, `crypto`, `network`, `services`, `windows`, `com`,
`device`, `hooking`, `notification`, `misc`.

`api_bucket_for(api, category)` lowercases the API name, checks ordered
API-name prefix rules (and substring overrides such as `hook`, `process`,
`thread`, `registry`, `socket`, `internet`, `winhttp`, `wininet`, `crypt`, `cert`,
`mutex`, `semaphore`, `heap`, `virtual`, `service`, `driver`, `window`, `dialog`,
`message`, `clipboard`, `file`, `directory`, `volume`, `device`), then falls back
to the CAPE category mapping, then `misc`. This routes native `Nt*`/`Reg*` calls
semantically even when CAPE files them under `system`/`misc`. Module-prefixed
names (for example `kernel32.dll.CreateFileW`) are also matched on the tail.
Results are cached per `(api, category)`.

**13 summary lists (CAPE `behavior.summary`):** `files`, `read_files`,
`write_files`, `delete_files`, `keys`, `read_keys`, `write_keys`, `delete_keys`,
`executed_commands`, `resolved_apis`, `mutexes`, `created_services`,
`started_services`.

---

## 3. Labels and consensus files

Labels are **malware family names only**. `canonical_family` collapses whitespace,
case-folds the family identity, and excludes empty strings plus `(n/a)` / `n/a`
(case-insensitive). The canonical lowercase key is used for grouping/classes; the
original display text is kept for UI display where available. Embedded CAPE
`detections` may be a list of objects (`detections[].family`) or a string such as
`"(n/a)"`; duplicates and excluded values are skipped.

A consensus label file is a JSON object keyed by 64-hex sample SHA-256 with values
containing `avclass` and/or `cape`. Non-hash keys are ignored. It is discovered
automatically as `reports_consensus_label.json` in the input folder (or the file's
parent folder) or one directory above; an explicit path can be supplied instead
(`consensus_labels_path`).

### Label source precedence

`label_source` accepts `auto` (default), `avclass`, `cape` or `embedded`:

| Mode | Order tried |
| --- | --- |
| `auto` | consensus `avclass` → embedded `avclass_detection` → embedded CAPE `detections[].family` (first valid) → consensus `cape` |
| `avclass` | consensus `avclass` → embedded `avclass_detection` |
| `cape` | consensus `cape` → embedded CAPE `detections[].family` |
| `embedded` | embedded `avclass_detection` → embedded CAPE `detections[].family` |

Extraction keeps unlabeled reports (features still usable); training and feature-store
building exclude unlabeled and `(n/a)` rows and report the counts. A report's sample
identity is `target.file.sha256` when it is a valid 64-hex string; otherwise a
canonical-JSON hash of the report is used and a warning is emitted
(`sample_sha_derived: true`). `report_sha256` is always the SHA-256 of the raw report
bytes as read.

---

## 4. Bounded parser and extraction

`engine/trace_parser.py` and `engine/trace_scoring.py` (`trace_extract`) enforce:

- **Size bound:** `MAX_REPORT_BYTES = 64 MiB` (stat + read-time check).
- **Format:** UTF-8 (optional BOM) JSON object containing at least one report marker
  (`target`, `behavior`, `detections`, `avclass_detection`, `CAPE`, `procdump`,
  `signatures`). Invalid JSON, non-objects, over-size files and non-marker objects
  raise `TraceParseError` (wrapped as a `JobError` in jobs).
- **Folder scan:** recursive `.json` files in sorted order, excluding
  `reports_consensus_label.json`; `.7z` files are ignored with a warning.
- **Bounds:** folder `max_files` defaults to **500** and is clamped to **1–5000**;
  files beyond the bound are counted as `omitted`. Unparseable/over-size files are
  skipped (up to 50 error entries are recorded); extraction fails only when zero
  usable reports remain.
- **Pruned view caps:** 40 processes, 10 sample calls per process, 8 top APIs per
  process, 12 entries per summary list, with truncated module paths/names/arguments.
- **Warnings:** no processes, no API calls, no PE metadata, derived sample hash,
  ignored `.7z` archives, omitted files, failed/over-size skips, missing consensus
  file.

### `trace_extract` result

Single report (`mode: "single"`) returns one analysis payload object; folder
(`mode: "folder"`) returns a batch object:

```json
{
  "mode": "folder",
  "kind": "trace_analysis_batch",
  "total_files": 25,
  "selected_files": 25,
  "processed": 24,
  "failed": 1,
  "skipped_oversized": 0,
  "omitted": 0,
  "unlabeled": 0,
  "label_counts": { "emotet": 6 },
  "consensus_labels_used": true,
  "label_source_mode": "auto",
  "analyses": [ { "kind": "trace_analysis", "sample_sha256": "...", "features": { } } ],
  "errors": [ { "file": "bad.json", "error": "..." } ],
  "warnings": [ ]
}
```

Each analysis payload contains: `kind` (`trace_analysis`), `generated_at`,
`sample_sha256`, `sample_sha_derived`, `report_sha256`, `file_name`, `file_size`,
`label`, `label_display`, `label_source`, `labels` (selected/source/candidates),
`feature_schema` (`trace-behavior-v1`), `features` (84 finite numbers), `summary`,
`view`, `warnings`, `family_only: true`, plus `mode`, `input_path` and (in folders)
`relative_path`. Phases: `load` → `parse` → `features` → `complete` for a single
report; `load` → `complete` (with progress events) for a folder. Extraction requires
**no model**.

---

## 5. Trace Lab page (`/trace-lab`)

Reachable from the Engine Room sidebar entry **Trace Lab** (Discord tokens
`trace_lab`, `trace_lab:extract`, `trace_lab:score`, `trace_lab:complete`,
`trace_lab:other`). The page states everywhere that output is family-only.

1. **Trace input** — choose *Single report* or *Extract folder*, pick a CAPE JSON
   file or extracted folder (native picker), optionally choose label source
   (`auto`, `avclass`, `cape`, `embedded`), folder-only `max files` (1–5000), and an
   optional consensus labels JSON path. *Extract features* starts a `trace_extract`
   job; a folder result provides batch navigation and label/unlabeled counts.
2. **Explicit save** — extraction does **not** auto-save. Single results show
   *Save to library*; folder batches show *Save all N* with progress. The analysis id
   is deterministic: `trace-<first 16 hex of sample_sha256>`. Saving calls
   `save_trace_analysis` (upsert; original `created_at` preserved).
3. **Trace library** — lists `ws_trace_analyses` records (file name, family or
   unlabeled, scored/unscored pill, id, mode, saved timestamp). Selecting a saved
   record displays its features/summary/view and saved score. Deletion requires an
   explicit confirm (`delete_trace_analysis`).
4. **Family scoring** — *Score families* / *Rescore families* is enabled only when
   the active analysis is saved **and** an active `trace` model exists. It calls
   `trace_test` with the saved payload and upserts the saved record with the
   returned `score`. Scoring requires the saved analysis to exist first.
5. **Export JSON** — downloads `<analysis_id>.json` containing the payload and any
   current score (works in the desktop app and browser preview).
6. **No active model** — a notice (`trace-no-model-notice`) explains that extraction
   and the saved library stay available and links to Training Studio and Model Vault;
   scoring buttons carry explanatory titles. Retired trace models are mentioned if
   present.

### Browser preview

Preview mode (`npm run dev` without Tauri) shows the static `public/dev-data.json`
snapshot (the active model #23 summary and an empty trace library) and disables
extraction, saving, scoring and deletion; the page states that those actions
run in the desktop app. No persistence is simulated.

### Persistence (`ws_trace_analyses`)

Workstation-owned SQLite table in the integrated database (schema version remains
6; the table/index are additive):

```sql
CREATE TABLE IF NOT EXISTS ws_trace_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_id TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'single',
  file_name TEXT,
  input_path TEXT,
  sample_sha256 TEXT NOT NULL,
  report_sha256 TEXT,
  label TEXT,
  label_source TEXT,
  feature_schema TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  score_json TEXT,
  scored_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ws_trace_analyses_sample
  ON ws_trace_analyses(sample_sha256);
```

- Bootstrap exposes rows ordered `id DESC` under top-level `trace_analyses` with
  parsed `payload`/`score` objects (raw `payload_json`/`score_json` removed) and a
  `trace_analyses` count in stats. The seed/preview ships an empty list together
  with active trace model #23.
- Saved records are **local workstation state**: preserved across local sync and
  pack merges like the other `ws_*` tables, never written into project case data,
  never part of signed Sync Data Pack content, and never imported into training
  automatically.
- The renderer never writes the database directly: Rust commands
  `save_trace_analysis(analysis)` (invoke `{ analysis }`, returns
  `{ analysis_id, updated, created_at, updated_at, has_score, scored_at }`) and
  `delete_trace_analysis(analysisId)` (invoke `{ analysisId }`) enforce elevation,
  the sync write guard and validation in `src-tauri/src/trace.rs`.
- Audit entries: `trace_analysis_saved` and `trace_analysis_deleted`, carrying
  `family_only: true` / local-only note context.

### Host validation (`trace.rs`)

`save_trace_analysis` rejects, before touching SQLite:

- a non-object analysis; missing/blank `analysis_id`, ids over 128 characters, or
  ids outside `[A-Za-z0-9._:-]`;
- a missing/non-object `payload`;
- any non-null `verdict`, `threat_level` or `risk_score` on the payload or on the
  score (Trace Lab never stores a benign/malicious decision);
- payload `feature_schema != "trace-behavior-v1"` or `family_only != true`;
- `sample_sha256` that is not 64 hex characters (stored lowercase); optional
  `report_sha256` must be 64 hex characters if present;
- a `features` object that does not contain **exactly 84** finite numeric values;
- `mode` (wrapper or payload, default `single`) outside `single|folder`;
- a score that is neither an object nor null, is not `family_only: true`, lacks a
  non-empty `predicted_family` or non-empty `probabilities` array, repeats a family
  (case-insensitive), has a probability outside `0..1` / non-finite, or omits the
  predicted family from the probabilities.

A null/absent score is stored as SQL `NULL`. Wrapper `file_name`/`input_path` are
read from the wrapper or payload; `label` is trimmed/lowercased (or null).
`scored_at` comes from wrapper `scored_at`, then score `generated_at`, then the
current UTC time.

---

## 6. Training (`trace_train`)

`engine/trace_train.py` implements candidate-only multiclass XGBoost training.
Training Studio offers **Behavior Trace** as the fourth engine (with a
`family-only` pill), replacing the binary dataset controls with a trace input
panel:

- **Feature store** (`.jsonl`, `.jsonl.gz`, `.csv`, `.csv.gz`) — rows carry
  `sample_sha256`, a family label and the 84 features (nested `features` object in
  JSONL or flat columns in CSV). Feature-store schema validation requires all 84
  feature names, finite values and valid 64-hex sample hashes.
- **Raw reports** — one CAPE JSON report or an extracted folder (sorted recursive
  JSON, `.7z` ignored; optional `max_files` limits files), with `label_source`
  (`auto`/`avclass`/`cape`/`embedded`), optional `consensus_labels_path` (auto-found
  otherwise) and optional `labels_path` (JSON object or JSONL SHA-256 → family map
  overriding consensus/embedded labels; engine payload option, not shown in the
  Training Studio form). A direct `.7z` path is rejected.
- Training Studio's native drag-and-drop infers the mode from the path
  (`\.(jsonl|csv)(\.gz)?$` → feature store, otherwise raw folder); switching to
  Behavior Trace bumps the default `max_depth` from 3 to 5 (and back when leaving).
- `startTraining` posts `trace_train` with `{dataset_path, params}` and, for raw
  inputs only, `label_source`, optional `consensus_labels_path` and optional
  positive-integer `max_files`. `.7z` paths are rejected client-side with the
  extraction hint.

### Label handling, dedupe and split

- Labels are canonicalized (case-folded family key); empty/`(n/a)` rows and
  unlabeled rows are excluded and counted in `skipped`
  (`unlabeled`, `excluded_label`, `failed_parse`, `skipped_oversized` as applicable).
- Rows are grouped/deduplicated by `sample_sha256`. Duplicate rows are dropped and
  reported (`duplicate_rows_dropped`, `split.duplicate_rows_dropped`); the majority
  label wins for a sample, ties are broken by first occurrence, and conflicting
  labels are warned about and counted (`split.conflicting_label_samples`).
- Training requires at least **2 deduplicated labelled samples** and at least **2
  families**; otherwise the job fails with an explicit error.
- Classes are the sorted canonical family keys (`classes`, class index `0..K-1`).
- Out-of-fold validation uses `StratifiedKFold` with
  `n_splits = min(5, min_class_count)` and `shuffle=True` seeded by `seed` (default
  42). If `min_class_count < 2` or folds cannot be built, OOF is skipped with a
  warning and `validation_status` is `unvalidated`; otherwise `validated_oof`.
- Warnings: any family with fewer than 5 deduplicated samples (`RARE_CLASS_THRESHOLD`)
  is flagged as unstable; class imbalance `>= 20:1` (largest vs smallest) is flagged;
  no independent campaign holdout exists — OOF metrics come from the deduplicated
  training dataset only.

### Parameters

Defaults: `n_estimators=300`, `max_depth=5`, `learning_rate=0.05`,
`subsample=0.9`, `colsample_bytree=0.9`, `min_child_weight=1.0`,
`objective="multi:softprob"`, `eval_metric="mlogloss"`, `tree_method="hist"`,
`n_jobs=-1`, plus `random_state=seed`. Caller values for `n_estimators`,
`max_depth` and `learning_rate` (from `payload.params`) are clamped:
`n_estimators` 10–5000, `max_depth` 1–16, `learning_rate` 0.001–0.5. The trainer
**always sets `params["num_class"] = len(classes)`** (XGBoost 3.x does not infer it
automatically for a two-family `multi:softprob` model).

### Out-of-fold metrics

`metrics` contains: `test_rows`, `class_count`, `accuracy`, `macro_f1`,
`weighted_f1`, `top3_accuracy`, `per_family` (`{family: {precision, recall, f1,
support}}` for every class), `confusion_top_offdiag` (up to 25 `{actual, predicted,
count}` entries), `confusion_offdiag_total`, and `roc_auc: null`, `pr_auc: null`
(not defined for family-only multiclass output here). `validation_status` is
`validated_oof` or `unvalidated`.

### Candidate artifacts and result

After validation the final model is refit on **all** deduplicated rows. Booster
attributes stored: `trace_class_names` (JSON list), `trace_feature_schema`
(`trace-behavior-v1`) and `trace_family_only="true"`. A brand-new folder
`<workspace>/candidates/<candidate_id>/` (`cand-trace-<compact_utc>-<8 hex uuid>`)
is written through a staging directory with `xgboost_trace_candidate.json` and
`manifest.json`; the model hash is re-verified after writing and the manifest
records dataset hashes/sizes/counts, features (names, schema, classes,
class_count), split record, params, metrics, warnings, `family_only: true` and a
note that no active model/registry entry was modified.

The job result includes `candidate_id`, `engine: "trace"`, `name`, `model_path`,
`manifest_path`, `manifest`, `metrics`, `warnings`, `dataset_path`,
`dataset_sha256`, `validation_status`, `rows`, `raw_rows`, `label_counts`,
`classes`, `class_count`, `min_class_count`, `skipped`, `duplicate_rows_dropped`,
`created_at`, `params`, `feature_schema`, `split`, `candidate_only: true`,
`family_only: true`. Phases: `validate` → `load` → `validate` → `validate_split`
(when folds exist) → `fit` → `write` → `complete`.

### Training Studio result display

For a trace result Training Studio shows four tiles (Accuracy, Macro F1, Weighted
F1, Top-3 accuracy), family pills (top 8 + overflow), family-only pills, a
per-family precision/recall/F1/support table (F1 colored coral below 0.5, mint at
or above 0.8, amber otherwise), the top-12 off-diagonal confusion list, trace
key/value rows, guardrail bullets (family-only, no verdict/thresholds, candidate
never auto-promoted, OOF only) and threshold copy explaining that `80/65/55` do not
apply. Binary engine UI is unchanged.

Candidate registration remains the existing explicit `save_candidate` path; trace
candidates are **never auto-promoted**. This release ships trace model #23
already explicitly activated in the seed/registry; training runs still only
write candidate folders.

---

## 7. Family scoring (`trace_test`)

`engine/trace_scoring.py` requires an active `trace` registry model (resolved from
`ctx.active_models(conn, "trace")`; if several are active the latest id is used
with a warning). If none is active the job fails with an explicit `JobError`
stating that Trace Lab extraction still works without a model and a trace model
must be registered/activated before family scoring.

Input is either:

- `{ "analysis": <analysis payload from trace_extract>, "top_features": 8 }`
  (`top_features` optional, default 8, clamped 1–20), or
- `{ "path": "<single CAPE .json report>" }` as a fallback that parses one report
  first.

Model contract checks: feature list must exactly match the 84 `trace-behavior-v1`
names; class names come from booster attr `trace_class_names` then manifest
`features.classes` (must be non-empty unique); schema comes from booster attr
`trace_feature_schema`, manifest `features.schema_version`, or the model row's
feature schema and must be `trace-behavior-v1`. The input must supply finite
numeric values for all 84 features; missing/non-finite values fail explicitly.

Flow (`load` → `score` → `explain` → `complete`): predict probabilities, rank
families (`probabilities`: `{rank, family, probability}`), `top_families` (first 3),
`predicted_family`, `top_probability`; compute SHAP-style feature contributions
with `pred_contribs=True, strict_shape=True` (expected shape `(1, K, 84+1)`, bias
last) and report for each top-3 family its `bias` plus the top `top_features`
feature contributions `{feature, value, contribution}` sorted by contribution.

Result fields: `engine: "trace"`, `mode: "trace_test"`, `family_only: true`,
explicit `semantics` text ("Malware-family classification only ... not a
benign/malicious verdict or risk score"), `generated_at`, `sample_sha256`,
`report_sha256`, `file_name`, `file_size`, `feature_schema`, `model` metadata
(id/version/sha256/artifact/class_count/schema), `predicted_family`,
`top_probability`, `top_families`, `probabilities`, `feature_contributions`,
`warnings` (including active-model validation warnings such as `failed_test` or
`unvalidated`). **No verdict, threat level or risk score is emitted**; Rust
persistence rejects such fields if present.

Trace Lab UI presents the top family probabilities, top-3 families, ranked family
list and top feature contributions, always labelled family-only.

---

## 8. Offline dataset builder (`scripts/build_trace_dataset.py`)

Repository-root developer tool (not shipped, not part of the sidecar) that streams
extracted report folders or single CAPE JSON files through `trace_parser` /
`trace_features` and writes feature-store rows that Training Studio can train on
directly.

```powershell
# From the repository root (repeatable: interrupt and re-run to resume)
.venv\Scripts\python.exe scripts\build_trace_dataset.py D:\winmet\extracted\reports `
  -o D:\datasets\trace_feature_store.jsonl

# Multiple folders + consensus labels, compressed CSV output, bounded run
.venv\Scripts\python.exe scripts\build_trace_dataset.py D:\winmet\vol1\reports D:\winmet\vol2\reports `
  --consensus-labels D:\winmet\reports_consensus_label.json `
  --label-source avclass --max-files 5000 `
  -o D:\datasets\trace_feature_store.csv.gz
```

| Option | Behaviour |
| --- | --- |
| `inputs` (one or more `PATH`) | Extracted report folder(s) and/or single CAPE `.json` files |
| `-o/--output` | Output path; suffix selects format: `.jsonl`, `.jsonl.gz`, `.csv`, `.csv.gz` (default `trace_feature_store.jsonl`) |
| `--consensus-labels PATH` | Explicit consensus JSON (otherwise auto-discovered per input folder/parent) |
| `--labels PATH` | Explicit SHA-256 → family map (JSON object or JSONL) overriding consensus/embedded labels |
| `--label-source` | `auto` (default), `avclass`, `cape`, `embedded` |
| `--max-files N` | Process at most N newly parsed report files this run (`0` = no limit); reports a `not_examined` warning/count when files remain. Re-run to resume |
| `--no-resume` | Overwrite an existing output instead of resuming |
| `--progress-every N` | Progress line interval in examined files (default 250; `0` = quiet) |

**Output rows:** JSONL rows are `{sample_sha256, label, label_source,
report_sha256, source, features: {<84 features>}}`; CSV columns are the meta columns
`sample_sha256, label, label_source, report_sha256, source` followed by the 84
feature columns in `TRACE_FEATURE_NAMES` order.

**Resume:** by default the output is appended to. Existing rows are indexed by
`sample_sha256` (the dedupe key); additionally, a file already imported from the
same `source` with the same raw `report_sha256` is skipped without parsing again
(fast path for large resumes). Within a run the first occurrence of a
`sample_sha256` wins; later duplicates are counted and skipped. Interrupting keeps
rows written so far; re-run the same command to continue. Labels excluded as
`(n/a)`/unlabeled are skipped and counted. `.7z` inputs are rejected/ignored with
the extraction hint; no raw data is copied.

---

## 9. Limitations and explicit non-goals

- **Family-only output.** No benign/malicious verdict, threat level, risk score or
  threshold mapping is produced, displayed or stored for Behavior Trace. The host
  rejects those fields in Trace Lab records.
- **Offline analysis only.** Trace Lab is an analysis workspace over report files;
  it is not a sandbox, never runs samples, and has no live ETW/Sysmon capture in
  this release (a potential Phase 2).
- **No Machine Test / Test Bench wiring.** Machine Test, Test Bench, and the
  existing Event Log, Memory and Command Line models are unchanged; Behavior Trace
  is not part of combined verdicts or Scan History.
- **No bundled raw data; active model artifact is bundled.** The installer, seed
  database, preview snapshot and data packs contain no raw WinMET/MALVADA reports,
  `.7z` archives or feature stores. They do contain the explicitly activated trace
  model #23 artifact (XGBoost JSON) and its provenance manifest so family scoring
  works offline. See the license caveat in section 1.
- **No independent holdout.** OOF metrics come from the deduplicated training
  dataset; there is no campaign-level holdout in this design.
- **Fixed feature schema.** Only `trace-behavior-v1` (84 features) is accepted;
  other trace schemas are rejected by training/scoring/host validation.
- **Manual promotion.** Trace training runs produce candidate folders only and
  never modify active models or the registry. Activation is an explicit decision;
  this release ships model #23 activated in the seed, while workspaces without an
  active trace model keep extraction/history usable and scoring disabled. Saved
  Trace Lab analyses are never treated as training labels automatically.
- **Browser preview** is a static snapshot: extraction, saving, deletion and
  scoring are disabled there.

---

## Activated real model (model #23)

A real WinMET/MALVADA candidate was trained locally on all five extracted volumes
using a derived labeled feature-store subset that keeps families with at least 5
samples (24,007 rows, 301 families; 1,126 rows from 716 rare families excluded).
The original candidate-only artifact remains under
`candidates/cand-trace-20270101T202317Z-16557f12/`:

- `xgboost_trace_candidate.json` (90,834,497 bytes, SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`)
- `manifest.json` (model/dataset provenance, 301 classes, per-family metrics, warnings)
- `trace_train_result.json` (full `trace_train` result payload)

Validation is `validated_oof` (5-fold stratified, grouped by `sample_sha256`):
accuracy 0.734994, macro F1 0.560943, weighted F1 0.722855, top-3 accuracy 0.8862.
There is no independent campaign holdout, the class imbalance is 887:1, and rare
families remain weak (31 families have F1 = 0 and 126 are below 0.5). Raw
WinMET/MALVADA reports and feature stores remain outside the repository.

In `1.2.0-beta.2` this candidate was explicitly promoted to active trace model
**#23**:

- Model copies: `backend/app/models/xgboost_trace_model.json` and
  `GUIWorkStation/src-tauri/resources/models/xgboost_trace_model.json` (identical
  bytes, SHA-256 `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`).
- Manifest copies: `xgboost_trace_model.manifest.json` beside each model copy.
- `data/cases.db` and bundled `seed.db` carry a `models` row #23
  (`engine='trace'`, `version='xgboost_trace_model'`,
  `validation_status='validated_oof'`, `feature_schema_version='trace-behavior-v1'`,
  `train_rows=test_rows=24007`, dataset `trace_feature_store_min5.jsonl`) and a
  `model_registry` row `(model_id=23, engine='trace', role='default')`.
- The bundled seed/preview now carry one active trace model (5 active models
  overall: memory full/default, eventlog, cmdline, trace), an empty saved Trace
  Lab library (`trace_analyses = []`), and the active model manifest/metrics.

Activation of any future candidate remains explicit:

1. Extract any future `.7z` volumes (password `infected`) outside the repository.
2. Either point Training Studio -> Behavior Trace (raw folder mode) at the extracted
   folder with consensus labels, or prebuild a feature store with
   `scripts/build_trace_dataset.py` and train from it.
3. Review the candidate's OOF metrics, per-family table, confusions and warnings.
4. Promotion/activation is an explicit analyst/release decision; it is never
   performed automatically by training. The bundled seed activates model #23 only.

---

## Verification status

Verified locally on this change set (Windows, Python 3.15.2 build environment,
xgboost 3.4.1, Node, Rust stable):

- Engine suite: **257 tests OK** (1 skipped), including `test_trace_features.py`
  (9 tests), `test_trace_pipeline.py` (43 tests, including dataset-builder
  tests) and the 29 IOC layer tests.
- Root project tests: **66 tests OK** (including the 2 root IOC CLI tests).
- Release/data-pack helper tests: **21 tests OK** (including the `1.2.0-beta.2`
  changelog and release script expectations and the committed
  `changelog.generated.nsh` sync).
- Rust `cargo test --lib`: **44 passed**, including `trace.rs` save/delete
  validation tests, `sync.rs` preservation/reset tests for `ws_trace_analyses`,
  `bootstrap.rs` trace analyses decoding, `jobs.rs` allow-list/title checks and
  IOC one-shot bridge tests, and `discord.rs` trace route/token tests plus the
  `ioc_lab` token.
- Frontend: `npx tsc --noEmit` clean; Vitest **19 files / 112 tests** passing
  (including `trace-lab.test.tsx`, `training-studio-trace.test.tsx`,
  `model-vault-trace.test.tsx`, `ioc-lab.test.tsx`, and `1.2.0-beta.2`
  changelog/runtime-gate assertions); `npm run build` passes.
- Seed/preview regenerated (`scripts/build_seed_db.py`): `seed.db` and
  `public/dev-data.json` at version `1.2.0-beta.2` / `1.2.0beta.2`, with one
  active trace model (#23 `xgboost_trace_model`, `validated_oof`, manifest hash
  `3bf5370b8818444b5f2335e1a36d097b8ddeead881260c44b3b4e58fd5d958fe`), five
  active models overall and an empty saved library (`trace_analyses: []`).
- End-to-end family scoring through `trace_test` using a seed-database copy, in
  both repo mode and bundled-model-root mode: identical results, `engine:
  "trace"`, `mode: "trace_test"`, `family_only: true`, model #23, 301 ranked
  probabilities summing to 1.0, top-3 families, feature contributions for the
  top-3 families, `warnings: []`, and no verdict/risk/threat/malicious/benign/
  threshold keys. The synthetic verification report
  (`make_report("verify-1", "emotet", ...)`) scored `virut` 0.5094, `berbew`
  0.4200 and `mydoom` 0.0108; this is a plumbing check, not external
  validation.
- Browser preview (Vite dev server over the regenerated `public/dev-data.json`):
  - Welcome shows `v1.2.0beta.2`.
  - `#/trace-lab` shows the active-model badge `#23 · xgboost_trace_model`,
    hash `3bf5370b8818…d5d958fe`, `0 saved` and the preview information banner;
    in preview the single/folder mode buttons, file/consensus pickers,
    extraction, saving, scoring and deletion are disabled.
  - `#/models` shows `4 of 4 engines active`; the Behavior Trace card shows
    `1 active`, `Active: #23 xgboost_trace_model`, `1 on record` and a working
    `Open Trace Lab` link; the model list shows `#23` active, `OOF validated`,
    hash verified, `trace_feature_store_min5.jsonl`, accuracy 73.5% and 301
    families.
  - `#/training` offers Behavior Trace as the fourth engine option.
  - Log Changes shows `1.2.0beta.2` / `2027-01-02` with the eight beta.2 entries
    (including the two IOC entries and `Signed build 1.2.0-beta.2`); no console
    errors were recorded on any checked route.

Not yet verified / not claimed:

- Running the `1.2.0-beta.2` desktop installer or frozen sidecar interactively on
  a clean Windows desktop VM: release artifacts are produced by the
  `v1.2.0-beta.2` GitHub Actions release workflow (see
  [CI_RELEASE.md](CI_RELEASE.md)); installing them on a clean VM remains a
  post-release check.
- Auto-update installation of `1.2.0-beta.2` from `1.2.0-beta.1`: the beta
  channel serves the signed `1.2.0-beta.2` manifest from the rolling `beta`
  release; the beta.1→beta.2 update remains a post-release VM check.
- External validation or an independent campaign holdout for model #23: the OOF
  metrics are sample-grouped cross-validation only, and rare families remain
  weak (31 families have F1 = 0 and 126 are below 0.5).
