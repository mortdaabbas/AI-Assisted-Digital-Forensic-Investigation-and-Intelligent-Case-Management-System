# Python Engine Protocol

The Rust host spawns the Python engine as a one-shot stdio worker **per job**
(and once for a capability probe). One JSON request line goes in on stdin;
JSON event lines come out on stdout; diagnostics go to stderr. Nothing is
written to stdout except protocol lines.

The engine performs ML/parser/acquisition and offline IOC work only. It never
writes to the integrated workstation database; Rust validates the `result`
event, persists job state/results, appends audit entries and re-emits events to
the UI. The IOC layer keeps its own user-local SQLite store
(`<workspace>/data/ioc_store.db` by default), and its read-only `ioc_status` /
`ioc_query` actions are one-shot requests that are neither persisted in
`ws_jobs` nor audited (see [IOC_LAYER.md](IOC_LAYER.md)).

---

## Transport and lifecycle

| Aspect | Behaviour |
| --- | --- |
| Invocation | Frozen one-folder `forensic-engine.exe` (bundled with `_internal/` as a resource) first; otherwise dev Python running `engine/__main__.py` (`-u`). Both variants receive `PYTHONIOENCODING=utf-8`, `PYTHONUTF8=1` and `PYTHONUNBUFFERED=1`. Resolved by `jobs.rs::resolve_engine_runtime`. The host itself requires an elevated Administrator token at startup; privileged commands return `Access Denied` otherwise. |
| Stream encoding | The engine reconfigures stdin/stdout/stderr to UTF-8 at startup and emits ASCII-escaped JSON (`ensure_ascii=true`), so non-ASCII paths, console text and host code pages (for example CP1252) cannot corrupt protocol lines. Rust reads lines lossily rather than aborting a job on a stray non-UTF-8 byte. |
| Hidden window | Windows spawns use `CREATE_NO_WINDOW` (no console flash). Current directory is the workspace project root when it exists. |
| Request | Exactly one JSON object line written to stdin and closed/flushed. |
| Events | One JSON object per stdout line. Every line Rust forwards gets a `job_id` (added if missing). Non-JSON stdout lines become `{"type":"log","level":"warn","message":"[engine] …"}`. |
| Logs | Every stdout line, stderr `[stderr] …` line and a final synthesized `done` event are appended to `<app_data>/logs/jobs/<job_id>.log`. |
| Completion | `done` from the engine is held back; Rust waits for the child to exit and forwards a final `done` itself. |
| Exit codes | `0` success; `1` job error (`JobError` or unhandled exception; an `error` event precedes `done:false`); `2` protocol error (unsupported kind, invalid/empty JSON request). |

### Request object

```json
{
  "job_id": "job-<32 hex>",
  "kind": "train | test_single | test_batch | machine_scan | trace_extract | trace_train | trace_test | ioc_import | ioc_scan",
  "payload": { },
  "workspace": "<workspace project root>",
  "project_root": "<workspace project root>",
  "db_path": "<app_data>/workstation.db",
  "model_roots": ["<installed app resources>/models"],
  "code_commit": "<git sha or null>"
}
```

The host allow-lists `kind` (`jobs.rs::ALLOWED_KINDS`); `payload` must be a
JSON object. The engine also accepts `"action": "capabilities"` or
`kind == "capabilities"` as a probe, and `--capabilities` as a CLI flag.

`model_roots` lists read-only bundled model directories resolved by the host
from the Tauri resource directory (`resources/models`, committed flat JSON
artifacts copied from `backend/app/models/`). `JobContext.resolve_path` and
`memory_stats_path` check the workspace/project roots first and then these
bundled roots, so an installed app running against an empty AppData workspace
still finds the active registry artifacts. When a model row carries a
`sha256`, `JobContext.load_model` verifies the resolved file's SHA-256 before
scoring and fails closed with an explicit integrity error on mismatch.

### Event objects

| `type` | Fields | Meaning |
| --- | --- | --- |
| `phase` | `phase`, `label`, `progress?` (0–1) | Named stage transition (e.g. validate → hash → load → split → train → write). |
| `progress` | `progress` (0–1), `label?` | Incremental progress. |
| `log` | `level` (`info`/`warn`/…), `message` | Streaming log line shown in Job Console. |
| `result` | `data` (object) | Final job result. Persisted by Rust into `ws_jobs.result_json` and emitted. |
| `error` | `message` | Human-readable failure. |
| `done` | `ok` (bool) | Sent once by the engine; Rust validates exit status/result before emitting its own authoritative `done`. |

Events are emitted through the single Tauri event channel `job:event`. UI
state lives in `src/store/jobs.ts` and is rendered by `JobConsole`.

### Failure and cancellation semantics

- Engine crashes without a `done` event → Rust emits an `error` naming the exit
  status plus up to the last 8 stderr lines (≤ 2000 chars) and marks the job
  failed.
- Engine reports `done: ok=true` but exits non-zero, or exits `0`/reports
  success without a `result` event → job is treated as failed with an explicit
  `error` event.
- Analyst cancellation (`cancel_job`): sets the cancel flag, kills the child
  process, persists status `cancelled`, appends a `job_cancelled` audit entry
  and removes the job from the running registry. Cancellation is reported as
  cancelled, never as success.
- `start_job` reserves under `sync_lock` (try-lock): it fails fast if a sync
  is running. Sync refuses to start while any job is registered. App exit
  terminates all running children.

---

## Capability probe

`--capabilities` (or `python -m engine --capabilities` / `engine/__main__.py
--capabilities`) prints a `result` event with the capabilities object and a
`done` event, exit code 0. It performs **no** host changes.

```json
{
  "platform": "Windows 10 (AMD64)",
  "python_version": "3.12.x",
  "backend_available": true,
  "xgboost_available": true,
  "evtx_available": true,
  "volatility_available": false,
  "volatility_version": null,
  "wevtutil_available": true,
  "powershell_available": true,
  "memory_requires_volatility": true,
  "read_only": true,
  "xgboost_version": "…",
  "memory_plugins": {
    "discovered": false,
    "catalog_parsed": false,
    "discovered_count": 0,
    "profiles": {},
    "optional_plugins": [],
    "gated_plugins": [],
    "error": "Volatility 3 (vol) is not installed; existing memory images are reported as an unavailable source."
  },
  "trace": {
    "feature_schema": "trace-behavior-v1",
    "feature_count": 84,
    "family_only": true,
    "extract_requires_model": false,
    "scoring_requires_active_model": true,
    "label_source_modes": ["auto", "avclass", "cape", "embedded"],
    "auto_label_precedence": [
      "consensus_avclass",
      "embedded_avclass",
      "embedded_cape_primary",
      "consensus_cape"
    ]
  },
  "ioc": {
    "store_schema": "ioc-store-v2",
    "query_schema": "ioc-query-v1",
    "local_only": true,
    "network_calls": 0,
    "deterministic": true,
    "trains_models": false,
    "writes_integrated_db": false,
    "indicator_types": ["sha256"],
    "feed_formats": [
      "malwarebazaar_sha256",
      "malwarebazaar_recent",
      "generic_csv",
      "generic_json"
    ],
    "import_filters": [
      "families",
      "tags",
      "file_types",
      "min_confidence",
      "seen_since",
      "seen_until",
      "limit"
    ],
    "scan_filters": [
      "include_patterns",
      "exclude_patterns",
      "scan_content",
      "hash_artifacts",
      "max_files",
      "families",
      "tags",
      "file_types",
      "min_confidence",
      "source_feed"
    ],
    "query_targets": ["indicators", "matches"],
    "read_only_actions": ["ioc_status", "ioc_query"]
  },
  "reasons": [
    "Volatility 3 (vol) is not installed; existing memory images are reported as an unavailable source."
  ],
  "tools": {
    "wevtutil": "C:\\Windows\\System32\\wevtutil.exe",
    "powershell": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "volatility": null,
    "volatility_prefix": []
  }
}
```

- `backend_available` requires importable `xgboost`, `pandas`, `numpy` and
  `scikit-learn`. When frozen (`sys.frozen`), XGBoost is imported in-process;
  otherwise a subprocess import probe records `xgboost_version` and downgrades
  availability honestly on failure.
- `wevtutil`/`powershell` are probed on Windows only.
- Volatility 3 lookup: `FORENSIC_VOLATILITY_BIN` (or `VOLATILITY_BIN`) if it is an
  existing file, otherwise `vol`, `vol.py`, `vol3`, `volatility3` on `PATH`
  and the `Scripts` folder next to the interpreter. Both `.exe` and `.py`
  entrypoints are accepted; a `.py` entrypoint is launched with a real Python
  interpreter (`FORENSIC_VOLATILITY_PYTHON` in packaged builds, otherwise the
  interpreter next to the file, the project `.venv`, or `python`/`python3` on
  `PATH`). The Rust host exports the path selected in the Welcome pre-flight
  gate, Settings, or Machine Test as `FORENSIC_VOLATILITY_BIN` for capability
  probes and machine scans.
- When a Volatility executable is resolved, the probe runs `<tool> --help` and
  requires a `Volatility 3 …` response. Only then is `volatility_available`
  true and `volatility_version` set (for example
  `Volatility 3 Framework 2.28.2`). The same `--help` output is parsed into
  the curated plugin availability contract (`memory_plugins`):
  - `discovered_count` is the number of normalized plugin module paths
    returned by `vol --help`; `discovered`/`catalog_parsed` are true only when
    a non-empty catalog was parsed.
  - `profiles.fast` and `profiles.full` list their required curated plugins
    with `available`/`missing_plugins` and the schema/feature count
    (`memory-partial-v1` / 10, `memory-full-v1` / 49).
  - `optional_plugins` lists the selectable deep-diagnostic allow-list with
    availability; `gated_plugins` lists YARA plugins that are never selected
    automatically (`requires_config: true`, `selectable: false`).
  - `error` explains why the catalog was not parsed (Volatility unavailable,
    probe failed, or `--help` listed no plugins). A tool that cannot start is
    reported as unavailable with the reason.
- The `trace` block is static contract metadata (no extra probing): it reports
  the locked `trace-behavior-v1` schema with 84 features, `family_only: true`,
  that extraction needs no model (`extract_requires_model: false`), that family
  scoring requires an active `trace` model (`scoring_requires_active_model:
  true`), and the supported label-source modes plus `auto` precedence.
- The `ioc` block is also static contract metadata: it reports the
  `ioc-store-v2` store schema and `ioc-query-v1` query schema,
  `local_only: true`, `network_calls: 0`, `deterministic: true`,
  `trains_models: false`, `writes_integrated_db: false`, the supported
  indicator type, feed formats, import and scan filter keys, query targets and
  the read-only one-shot action names. The probe never creates or opens the
  IOC store.
- Every unavailable capability is explained in `reasons`; nothing is reported
  as available unless it actually is.

The Welcome pre-flight gate consumes this probe (together with bootstrap
database health) and blocks entry when required fields are missing or probes
fail; optional tooling such as Volatility 3 is reported honestly without
blocking non-memory workflows. Browser preview does not probe the host.

`scripts/build_sidecar.py` probes its freshly frozen binary the same way and
fails unless `read_only: true` and the curated `memory_plugins` catalog
summary is present. Its printed `memory_plugin_catalog` summary includes the
discovered count and fast/full profile availability/missing plugins.

---

## Job kinds and payloads

### `train` — Training Studio

```json
{
  "engine": "eventlog | memory | cmdline",
  "dataset_path": "<path to CSV (or .csv.gz)>",
  "params": { "n_estimators": 300, "max_depth": 6, "learning_rate": 0.1, "seed": 42 }
}
```

Flow (`engine/train.py`): validate file exists and read CSV → compute dataset
SHA-256/size → load rows → validate schema/labels (honest warnings for unusual
extensions/columns) → group-aware out-of-fold validation (group/entity columns
resolved from candidates such as host/case/scan IDs; falls back with explicit
warnings if no grouping column exists) → train candidate XGBoost model →
write a **brand-new** versioned candidate folder and provenance manifest under
`<workspace>/candidates/<candidate_id>/` → return `candidate_id`, `model_path`,
`manifest_path`, `metrics`, `warnings` (plus split/hash metadata).

- Never overwrites an existing candidate or active model.
- Never promotes itself: the returned candidate is registered in
  `ws_candidates` by Rust (`save_candidate`) only as a candidate.
- Metrics are the out-of-fold classification report recorded in the manifest.

### `test_single` — Test Bench single registered capture

```json
{ "engine": "eventlog | memory | cmdline", "case_id": 42 }
```

Loads the registered case's stored features for that engine from the
query-only view of the database, scores with the active model (or the project
model via the manifest contract), and returns the per-engine result:
`verdict`, `risk_score`, `threat_level`, per-engine probabilities, signals /
flags, evidence payload and `warnings`. Missing case or missing feature
payload returns `verdict: null` with an explicit warning instead of inventing
a score.

### `test_batch` — Test Bench batch

```json
{ "engine": "eventlog | memory | cmdline", "scope": "cases", "case_ids": [1, 2, 3] }
```

or

```json
{ "engine": "eventlog | memory | cmdline", "scope": "dataset", "dataset_path": "<csv>" }
```

Scores each registered case of that engine or each row of the dataset file
and returns the per-item results plus aggregate counts and `warnings`. Rows
that cannot be scored carry explicit warnings and `verdict: null` rather than
a fabricated verdict.

### `machine_scan` — Machine Test (non-modifying live acquisition)

```json
{
  "window_minutes": 10,
  "channels": ["Security", "System", "Application"],
  "scan_cmdline": true,
  "memory_dump_path": "D:\\dumps\\host.raw",
  "volatility_path": "C:\\Tools\\volatility3\\vol.exe",
  "memory_profile": "fast",
  "memory_optional_plugins": ["windows.netscan"],
  "memory_timeout_seconds": 900
}
```

`memory_profile` is `fast` (default) or `full`. `memory_optional_plugins` is
validated against the curated optional allow-list (gated YARA plugins and
unknown names are rejected with an explicit job error);
`memory_timeout_seconds` is clamped to 30–3600 seconds per plugin (the UI
offers 5–30 minutes).

Flow (`engine/machine_scan.py`):

1. Creates a fresh per-scan evidence directory
   `<workspace>/evidence/machine_scans/<scan_id>/` (must not already exist).
2. Event logs: exports each requested channel with `wevtutil` into
   the evidence directory, hashes the exported file, parses/derives features
   and scores the eventlog model.
3. Command lines (optional): non-modifying PowerShell/CIM enumeration (process /
   command line / parent), scored with the cmdline model.
4. Memory (optional): only when a dump path exists **and** Volatility 3 is
   available. The engine probes `vol --help` once for version and plugin
   catalog, then runs only the curated allow-list for the selected profile:
   - **Fast** (`memory-partial-v1`, 10 features): `windows.info` (always-first
     sanity plugin, no features), `windows.pslist`, `windows.malfind`.
   - **Full** (`memory-full-v1`, 49 features): `windows.info` plus all nine
     scoring families (`windows.pslist` 5, `windows.dlllist` 2,
     `windows.handles` 13, `windows.ldrmodules` 6, `windows.malfind` 4,
     `windows.psxview` 8, `windows.modules` 1, `windows.svcscan` 7,
     `windows.callbacks` 3).
   - **Optional deep plugins** (selected separately, not model inputs):
     `windows.psscan`, `windows.pstree`, `windows.cmdline`, `windows.netscan`,
     `windows.netstat`, `windows.privileges`, `windows.modscan`,
     `windows.driverscan`, `windows.mutantscan`, `windows.svclist`,
     `windows.vadinfo`, `windows.filescan`. `windows.netscan` additionally
     produces eight informative network features reported separately and
     explicitly excluded from the 49 model inputs.
   - **Gated plugins**: `windows.yarascan` and `windows.vadyarascan` are shown
     in the catalog but never selected automatically because they require
     analyst-supplied YARA rules.

   Each plugin runs in an isolated Volatility subprocess with stdout/stderr
   redirected to bounded temporary files, an output-size cap, a configurable
   per-plugin timeout, 10-second elapsed heartbeats, and process-tree
   termination on timeout or cap violation. Every successful plugin writes
   `memory_<plugin>.vol.json`; the feature document `memory_features.json`
   records `feature_schema`, `feature_names`, `features`, `plugin_statuses`,
   `coverage` (`plugin_completeness`, `model_feature_completeness`,
   completed/skipped plugin lists) and optional `netscan_features`.
   - If any required profile plugin is missing from the Volatility catalog or
     fails (error, timeout, output cap, empty `windows.info`/`windows.pslist`),
     the memory source is reported as unavailable with the exact plugin name
     and the image is not scored.
   - If an optional plugin is unavailable or fails, the scan continues with an
     explicit warning and incomplete coverage for that optional plugin; the
     required profile's model feature vector is unaffected and missing values
     are never silently zero-filled.
   - The 49-feature model is selected only when its required feature set
     matches exactly (`memory-full-v1`), and the 10-feature partial model only
     for the fast schema; if no active model matches, features are recorded
     with an explicit "not scored" warning. Model validation warnings (for
     example the active memory model's `failed_test` status) are included in
     the memory block's `warnings`.

   No dump or no Volatility downloads/captures memory itself. Registry
   dumping, `dumpfiles`, `hashdumps` and YARA scans without explicit
   rules/inputs are never run.
5. Every artifact written into the scan directory is recorded with its
   SHA-256 and size.

Unavailable sources (`wevtutil` missing, channel access denied, PowerShell
unavailable, dump missing, Volatility missing, etc.) are listed in
`unavailable_sources`, their engine block is marked `available: false`, and
they are never counted as benign evidence. The result includes the scan
summary, per-engine blocks, combined verdict/score, report payload, evidence
directory and artifact list. The scan is stored **unlabelled** (`save_scan`).

Nothing is remediated, deleted, stopped, disabled, quarantined or uploaded by
Machine Test. Optional Microsoft Sysmon installation is outside this engine
protocol: only the Rust `install_sysmon` command can install it, and only after
the analyst accepts the EULA and confirms in the Machine Test UI. The engine
never invokes that command, and a missing Sysmon channel stays in
`unavailable_sources` when Sysmon is declined or absent.

### `trace_extract` — Trace Lab extraction (family-only, no model required)

```json
{
  "path": "D:\\winmet\\extracted\\reports",
  "label_source": "auto",
  "max_files": 500,
  "consensus_labels_path": "D:\\winmet\\reports_consensus_label.json"
}
```

`label_source` is `auto` (default), `avclass`, `cape` or `embedded`.
`consensus_labels_path` is optional; otherwise `reports_consensus_label.json` is
auto-discovered in the folder (or file parent) and its parent directory. For a
folder, `max_files` defaults to 500 and is clamped to 1–5000.

- **Single report** (`path` is a `.json` file): `load` → `parse` → `features` →
  `complete`. Returns one analysis payload object (`mode: "single"`, `kind:
  "trace_analysis"`): `generated_at`, `sample_sha256`, `sample_sha_derived`,
  `report_sha256`, `file_name`, `file_size`, `label`, `label_display`,
  `label_source`, `labels` (selected/source/candidates), `feature_schema:
  "trace-behavior-v1"`, `features` (84 finite numbers), `summary`, `view`,
  `warnings`, `family_only: true`, `input_path`.
- **Folder** (`path` is a directory): recursive sorted `.json` reports excluding
  `reports_consensus_label.json`; `.7z` archives present are ignored with a
  warning. Phases `load` → `complete` with progress events. Returns a batch
  object (`mode: "folder"`, `kind: "trace_analysis_batch"`): `total_files`,
  `selected_files`, `processed`, `failed`, `skipped_oversized`, `omitted`,
  `unlabeled`, `label_counts`, `consensus_labels_used`, `label_source_mode`,
  `analyses` (analysis payloads with `relative_path`), `errors` (up to 50
  entries), `warnings`.
- **Errors:** a direct `.7z` path is rejected with extraction instructions
  (Zenodo password `infected`); non-JSON single files are rejected; folder
  extraction fails only when zero usable reports remain, or when no JSON files
  are found. Invalid/over-size reports (64 MiB cap) are skipped and counted.
- **No verdict:** output is features/labels only; no benign/malicious verdict,
  threat level or risk score exists in this result.

### `trace_train` — Behavior Trace candidate training (candidate-only)

```json
{
  "dataset_path": "D:\\winmet\\extracted\\reports",
  "label_source": "auto",
  "consensus_labels_path": "D:\\winmet\\reports_consensus_label.json",
  "params": { "n_estimators": 300, "max_depth": 5, "learning_rate": 0.05, "seed": 42 }
}
```

`dataset_path` is either a feature-store file (`.jsonl`, `.jsonl.gz`, `.csv`,
`.csv.gz`) or one raw CAPE `.json` report / an extracted folder of reports. Raw
inputs accept `label_source`, optional `consensus_labels_path`, optional
`labels_path` (JSON object or JSONL SHA-256 → family map overriding
consensus/embedded labels) and optional `max_files` (positive integer limit on
folder reports). A direct `.7z` path is rejected; `.7z` files inside a folder
are ignored with a warning.

Flow (`engine/trace_train.py`): `validate` → `load` → `validate` (dedupe by
`sample_sha256` + family checks) → `validate_split` (when folds exist) → `fit`
→ `write` → `complete`.

- Labels are canonical family keys (case-folded); empty/`(n/a)`/unlabeled rows
  are excluded and counted. Requires ≥2 deduplicated labelled samples and ≥2
  families. Duplicates are dropped (majority label, tie → first occurrence,
  conflicts warned).
- OOF: `StratifiedKFold(n_splits=min(5, min_class_count))`; if not possible the
  candidate is `unvalidated` with a warning. Warnings for families with <5
  samples and class imbalance ≥20:1. OOF metrics: `test_rows`, `class_count`,
  `accuracy`, `macro_f1`, `weighted_f1`, `top3_accuracy`, `per_family`,
  `confusion_top_offdiag` (≤25), `confusion_offdiag_total`, `roc_auc: null`,
  `pr_auc: null`.
- Defaults: multiclass XGBoost `multi:softprob` (`n_estimators=300`,
  `max_depth=5`, `learning_rate=0.05`, `subsample=0.9`, `colsample_bytree=0.9`,
  `min_child_weight=1.0`, `eval_metric=mlogloss`, `tree_method=hist`,
  `n_jobs=-1`) with `num_class = len(classes)` set explicitly and `random_state`
  = `seed` (default 42). Caller `n_estimators` (10–5000), `max_depth` (1–16)
  and `learning_rate` (0.001–0.5) are clamped.
- Final model refit on all deduplicated rows; booster attrs `trace_class_names`
  (JSON list), `trace_feature_schema` (`trace-behavior-v1`),
  `trace_family_only="true"`. Writes a brand-new folder
  `<workspace>/candidates/cand-trace-<compact_utc>-<uuid8>/` with
  `xgboost_trace_candidate.json` and `manifest.json` (hash re-verified after
  writing), never modifying active models or the registry.
- Result: `candidate_id`, `engine: "trace"`, `name`, `model_path`,
  `manifest_path`, `manifest`, `metrics`, `warnings`, `dataset_path`,
  `dataset_sha256`, `validation_status` (`validated_oof|unvalidated`), `rows`,
  `raw_rows`, `label_counts`, `classes`, `class_count`, `min_class_count`,
  `skipped`, `duplicate_rows_dropped`, `created_at`, `params`,
  `feature_schema`, `split`, `candidate_only: true`, `family_only: true`.

### `trace_test` — Trace Lab family-only scoring

```json
{
  "analysis": { "sample_sha256": "…", "features": { "proc.count": 0.0 } },
  "top_features": 8
}
```

Or the fallback `{ "path": "<single CAPE .json report>" }`, which parses one
report into features first. `analysis` is the object returned by
`trace_extract` (or a saved analysis payload); `top_features` is optional,
default 8, clamped 1–20.

- **Active model required:** uses `active_models(conn, "trace")`; if none is
  registered the job fails with an explicit error noting that Trace Lab
  extraction still works without a model and a trace model must be registered
  and activated before family scoring. The bundled seed ships trace model #23
  (`xgboost_trace_model`, 301 families) activated, so family scoring is
  available immediately in the supplied workspace. Multiple active trace rows
  produce a warning and the latest id is used.
- **Model contract:** feature list must exactly equal the 84
  `trace-behavior-v1` feature names in order; class names come from booster
  attr `trace_class_names` then manifest `features.classes`; schema must be
  `trace-behavior-v1`; all 84 input features must be present and finite.
- Phases: `load` → `score` → `explain` → `complete`. Probabilities are ranked
  (`probabilities`: `{rank, family, probability}`) with `top_families` (first
  3), `predicted_family`, `top_probability`; feature contributions use
  `pred_contribs=True, strict_shape=True` (shape `(1, K, 85)`) and report per
  top-3 family `{bias, features: [{feature, value, contribution}]}`.
- Result: `engine: "trace"`, `mode: "trace_test"`, `family_only: true`,
  explicit `semantics` text, `generated_at`, `sample_sha256`, `report_sha256`,
  `file_name`, `file_size`, `feature_schema`, `model` metadata (id/version/
  sha256/artifact/class_count/schema), `predicted_family`, `top_probability`,
  `top_families`, `probabilities`, `feature_contributions`, `warnings`
  (including active-model validation warnings).
- **Family-only semantics:** no verdict, threat level or risk score is emitted;
  the `80/65/55` thresholds do not apply; Rust persistence rejects those keys.
  The job is not used by Machine Test or Test Bench.

### `ioc_import` — local IOC feed import (persisted sidecar job)

```json
{
  "source_path": "D:\\feeds\\recent.csv",
  "format": "auto",
  "source": "malwarebazaar",
  "store_path": "<optional override>",
  "filters": {
    "families": ["AgentTesla"],
    "tags": ["exe"],
    "file_types": ["exe"],
    "min_confidence": 70,
    "seen_since": "2027-01-01",
    "seen_until": "2027-01-02",
    "limit": 500
  }
}
```

`path` is accepted as an alias of `source_path`. `format` is `auto` (default)
or `malwarebazaar_sha256`, `malwarebazaar_recent`, `generic_csv`,
`generic_json`. Unknown formats/keys fail closed. Top-level filter keys override
nested `filters`. The default store is `<workspace>/data/ioc_store.db`
(override `IOC_STORE_PATH`, payload `store_path`; relative store/source paths
resolve against workspace/project roots). Import creates/migrates the store to
`ioc-store-v2`.

- **Formats:** `malwarebazaar_sha256` (plain or `.zip` `full_sha256.txt` hash
  list), `malwarebazaar_recent` (`recent.csv`, 14 positional fields),
  `generic_csv` and `generic_json`.
- **Import filters:** `families`, `tags`, `file_types` (any-of lowercased
  lists), `min_confidence` (0–100), `seen_since` / `seen_until` (ISO-8601/date
  normalised to UTC, date-only `seen_until` = end of day, compared against
  `last_seen` else `first_seen`, rows without either filtered when active;
  `seen_since > seen_until` rejected), `limit` (≥ 1). Unknown keys rejected.
  `malwarebazaar_sha256` rows have no enrichment metadata, so only `limit` is
  accepted with an explicit error.
- **Idempotency:** unique by `(source, feed_format, source_sha256,
  filter_sha256)` where `filter_sha256` hashes canonical compact sorted UTF-8
  JSON (`{}` unfiltered). Re-import with the same source/format/filter digest
  returns the existing feed (`already_imported: true`); a different filter set
  creates a new feed row.
- **Result (`ioc-import-v1`):** feed metadata (id, source, format, source path
  and SHA-256/bytes, feed/import timestamps, `filters`, `filter_sha256`),
  counts (`rows_seen`, `rows_added`, `rows_updated`, `rows_skipped`,
  `rows_filtered`), `warnings`, `already_imported`, `store_path`,
  `store_counts`; `local_only: true`, `network_calls: 0`.

### `ioc_scan` — evidence hash extraction and matching (persisted sidecar job)

```json
{
  "path": "D:\\evidence\\folder",
  "case_name": "CASE-001",
  "hash_artifacts": true,
  "scan_content": true,
  "max_files": 20000,
  "include_patterns": ["*.exe", "sub/**/*.bin"],
  "exclude_patterns": ["*.log"],
  "store_path": "<optional override>",
  "filters": {
    "families": ["AgentTesla"],
    "tags": ["exe"],
    "file_types": ["exe"],
    "min_confidence": 60,
    "source_feed": ["malwarebazaar"]
  }
}
```

`path` is a file or folder; `paths` accepts a list. The local store must
already exist. Unknown filter keys fail closed; top-level match filter keys
override nested `filters`.

- **Scan controls:** `hash_artifacts` (default `true`; file SHA-256 up to
  256 MiB), `scan_content` (default `true`; 64-hex SHA-256 extraction up to
  64 MiB in 1 MiB chunks with boundary carry and dedup), `max_files` (≥ 1,
  default 20,000; excess files counted in `files_skipped`),
  `include_patterns`/`exclude_patterns` (case-insensitive globs against
  filename and relative POSIX path; exclude wins; excluded files counted in
  `files_filtered` and never hashed or scanned).
- **Match filters:** `families`, `tags`, `file_types`, `min_confidence`
  (0–100), `source_feed`. Every observed hash is still recorded in
  `ioc_observations`; hashes matching an indicator that fail a filter suppress
  findings and `ioc_matches` rows and count in `filtered_hashes` /
  `filtered_observations`.
- **Result (`ioc-match-v1`):** deterministic JSON report with `store_path`,
  `case_name`, `inputs`, normalised `filters`, `summary` (`files_scanned`,
  `files_hashed`, `files_skipped`, `files_filtered`, `hashes_observed`,
  `matched_hashes`, `matched_observations`, `filtered_hashes`,
  `filtered_observations`, `unmatched_hashes`), sorted `findings` (indicator +
  observations with path, kind, line/offset, context), sorted
  `unmatched_hashes`, bounded `warnings`, `generated_at`, plus
  `report_markdown` rendered by `render_ioc_markdown()`; `local_only: true`,
  `network_calls: 0`. It never changes Machine Test, Test Bench or Trace Lab
  results.

### One-shot read-only IOC actions (not persisted jobs)

`ioc_status` and `ioc_query` are handled by `run_ioc_status` / `run_ioc_query`
in `ioc_layer.py` but are **not** in `jobs.rs::ALLOWED_KINDS`. Rust's
`ioc_store_status` (sends `{}`) and `ioc_query_store` (validates a JSON object
query) run them through the same sidecar stdio transport via
`run_oneshot_engine_request` with a unique `oneshot-<uuid>` id and
`spawn_blocking` + `require_elevated`. Output parsing requires a clean exit, a
`result` event, no `error` event and `done.ok != false`. Neither action writes
`ws_jobs`, `workstation.db` or the IOC store.

- **`ioc_status` (`ioc-status-v1`):** `store_path`, `exists`, `schema_version`,
  `feeds` (with parsed filters/counts/filter digest), `counts` (`indicators`,
  `sha256`, `families`, `observations`, `matches`) and `facets` (`families`,
  `tags`, `file_types`, `source_feeds`). A missing store returns
  `exists: false` with zero/empty values and creates nothing.
- **`ioc_query` (`ioc-query-v1`):** payload `{ "target": "indicators" |
  "matches", "store_path"?, "filters"?, "sort"?, "limit"?, "offset"? }` plus
  top-level filter keys (override nested). `limit` defaults to 100 and is
  clamped to 500; `offset` ≥ 0. Indicator filters: `hash_prefix`, `family`,
  `tag`, `file_type`, `source_feed`, `min_confidence`; indicator sorts: `hash`
  (default), `hash_desc`, `family`, `family_desc`, `file_type`, `file_type_desc`,
  `confidence`, `confidence_desc`, `first_seen`, `first_seen_desc`, `last_seen`,
  `last_seen_desc`, `source_feed`, `source_feed_desc`, `updated_at`,
  `updated_at_desc`. Match filters: `case_name`, `hash_prefix`, `family`,
  `tag`, `file_type`, `min_confidence`, `evidence_kind` (`file_sha256` /
  `content_sha256`), `evidence_path`, `created_from`, `created_to`; match sorts:
  `newest` (default), `oldest`, `hash`, `hash_desc`, `family`, `family_desc`,
  `confidence`, `confidence_desc`, `case_name`, `case_name_desc`. Unknown
  filters/sorts/targets fail closed. A missing store returns an empty page with
  `store_exists: false` without creating a database. Result includes `total`,
  `count`, `limit`, `offset`, `sort`, normalised `filters` and `items`.

---

## Scoring and alert thresholds

The engine mirrors the project's feature/policy formulas. Thresholds are
**fixed and never lowered by the workstation**:

| Minimum combined score | Verdict | Threat level |
| --- | --- | --- |
| ≥ 80 | `MALICIOUS` | `CRITICAL` |
| ≥ 65 | `SUSPICIOUS` | `HIGH` |
| ≥ 55 | `SUSPICIOUS` | `MEDIUM` |
| < 55 | `BENIGN` | `LOW` |

Defined once in `engine/features.py` (`ALERT_THRESHOLDS`, `THRESHOLD_RECORD`,
`verdict_for`). Reports and UI copy display `80 / 65 / 55` consistently.

These thresholds apply only to the Event Log, Memory and Command Line verdict
engines (Machine Test / Test Bench). Behavior Trace (`trace_test`) is
malware-family classification only: it returns ranked family probabilities and
feature contributions, never a verdict/threat level/risk score, and is excluded
from threshold mapping by design. See [TRACE_LAB.md](TRACE_LAB.md).

---

## Human-in-the-loop rules (engine contract)

- The engine never labels scans and never stages datasets. Labels are set
  only by an analyst in Rust (`label_scan`), and staging is done by Rust
  (`staging.rs::stage_labeled_scans`).
- Engine predictions are never used as labels for training. `train` consumes
  only the CSV selected in Training Studio (normally a versioned CSV staged
  from analyst labels).
- Training produces candidates only. Promotion is an explicit analyst action
  and nothing auto-promotes on training completion; the bundled seed ships
  trace model #23 from an explicit promotion decision for `1.2.0-beta.2`.
- Behavior Trace labels come only from the supplied WinMET/MALVADA feature
  store, consensus label file, embedded report metadata or an explicit label
  map; engine predictions are never written back as training labels. Trace
  extraction/analysis results are never auto-saved or auto-imported into
  training: saving to `ws_trace_analyses` is an explicit analyst action, and
  saved analyses remain local history.
- Trace candidates (`trace_train`) are candidate-only and family-only: they
  never modify active models or the registry, contain no benign/malicious
  verdict logic, and family scoring (`trace_test`) only runs against an
  already-active `trace` registry model. Trace Lab output (payloads/scores) is
  family-only; the Rust host rejects `verdict`/`threat_level`/`risk_score` and
  requires `family_only: true` plus `trace-behavior-v1` with 84 finite
  features.

---

## Testing the protocol locally

```powershell
# Capability probe through dev Python
..\.venv\Scripts\python.exe -m engine --capabilities

# Direct request (example: capabilities action)
'{"job_id":"job-demo","action":"capabilities"}' | ..\.venv\Scripts\python.exe GUIWorkStation\engine\__main__.py
```

Full engine unit tests (257 tests):

```powershell
.venv\Scripts\python.exe -m unittest discover -s GUIWorkStation\engine\tests -v
```
