# Python Engine Protocol

The Rust host spawns the Python engine as a one-shot stdio worker **per job**
(and once for a capability probe). One JSON request line goes in on stdin;
JSON event lines come out on stdout; diagnostics go to stderr. Nothing is
written to stdout except protocol lines.

The engine performs ML/parser/acquisition work only. It never writes to the
integrated workstation database; Rust validates the `result` event, persists
job state/results, appends audit entries and re-emits events to the UI.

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
  "kind": "train | test_single | test_batch | machine_scan",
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

---

## Human-in-the-loop rules (engine contract)

- The engine never labels scans and never stages datasets. Labels are set
  only by an analyst in Rust (`label_scan`), and staging is done by Rust
  (`staging.rs::stage_labeled_scans`).
- Engine predictions are never used as labels for training. `train` consumes
  only the CSV selected in Training Studio (normally a versioned CSV staged
  from analyst labels).
- Training produces candidates only. Promotion is an explicit future analyst
  action; nothing auto-promotes on training completion.

---

## Testing the protocol locally

```powershell
# Capability probe through dev Python
..\.venv\Scripts\python.exe -m engine --capabilities

# Direct request (example: capabilities action)
'{"job_id":"job-demo","action":"capabilities"}' | ..\.venv\Scripts\python.exe GUIWorkStation\engine\__main__.py
```

Full engine unit tests (175 tests):

```powershell
.venv\Scripts\python.exe -m unittest discover -s GUIWorkStation\engine\tests -v
```
