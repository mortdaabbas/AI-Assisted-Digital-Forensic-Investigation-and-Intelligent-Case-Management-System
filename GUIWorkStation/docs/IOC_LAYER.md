# IOC Layer

The IOC layer is an offline, deterministic sidecar over a user-local SQLite
store, exposed through the **IOC Lab** page (`/ioc-lab`), two persisted engine
jobs (`ioc_import` and `ioc_scan`), two one-shot read-only engine actions
(`ioc_status` and `ioc_query`) and the root developer CLI
`scripts/ioc_tool.py`. It is not a model, never calls the network, never writes
the integrated workstation database or the workspace `cases.db`, and never
feeds indicator data into model training.

## Boundaries

- **Local-only / no network:** no feed download, API lookup or remote sync
  exists. Capabilities report `local_only: true`, `network_calls: 0`,
  `deterministic: true`, `trains_models: false` and `writes_integrated_db:
  false`.
- **Separate local store:** all IOC state lives in `<workspace>/data/ioc_store.db`
  by default, never in `workstation.db`, `seed.db`, `cases.db` or a Sync Data
  Pack. There is no store-path chooser UI in v1 (the default path is displayed);
  `IOC_STORE_PATH`, CLI `--store`, or engine payload `store_path` can override
  it.
- **No bundled IOC data:** the repository, seed database, installer, Sync Data
  Packs, browser preview (`public/dev-data.json`) and training datasets contain
  no indicator feeds, observations or matches.
- **No effect on other engines:** IOC Lab does not change Machine Test, Test
  Bench or Trace Lab results; it has no verdict, threat level or risk score.
- **v1 store lifecycle:** feeds and observations can be added, but there is no
  feed deletion or store clear action in the UI, jobs or CLI.
- **User-supplied data:** feeds are analyst-supplied files. MalwareBazaar/abuse.ch
  and other feed data remain subject to their own terms; do not redistribute
  them or use them for model training.

## Store schema (`ioc-store-v2`)

Default location: `<workspace>/data/ioc_store.db`. Relative engine
`store_path` values resolve against the workspace. Keep real feeds and stores
outside the repository and never commit them. Imports create the store (WAL
mode, foreign keys on, 30 s busy timeout); scans require an existing store.
Read-only status/query calls never create or modify a missing store.

| Table | Purpose |
| --- | --- |
| `ioc_meta` | Key/value metadata; `schema_version = ioc-store-v2`. |
| `ioc_feeds` | One row per imported feed file and canonical filter set: source, format, path, source SHA-256/bytes, feed timestamp, imported_at, `rows_seen`, `rows_added`, `rows_updated`, `rows_skipped`, `rows_filtered`, `filter_json`, `filter_sha256`, warnings/metadata JSON. |
| `ioc_indicators` | Canonical `sha256` indicator rows (`UNIQUE(indicator_type, value)`) with optional family, file/MIME type, tags, reporter, confidence, reference, source feed and extra JSON. Enrichment updates the existing row. |
| `ioc_observations` | Hash values observed in evidence (`file_sha256` or `content_sha256`) with case, path, artifact, line/byte offset, context and timestamp. |
| `ioc_matches` | Joins an observation to a matched indicator, snapshotting family, file type, tags and confidence at match time. |

`ioc_feeds` has `UNIQUE(source, feed_format, source_sha256, filter_sha256)`.
Seventeen indexes cover indicator family/type/confidence/source/last-seen,
feed source hash, observation value/case/evidence/kind/observed_at and match
indicator/value/family/created_at/confidence.

### Filter digest and idempotency

Normalised import filters are serialised as canonical compact sorted UTF-8 JSON:
`json.dumps(filters, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
default=str)`. Unfiltered imports use `"{}"`. `filter_sha256` is the SHA-256 of
that UTF-8 JSON, stored in `filter_json`/`filter_sha256`. Re-importing the same
source file with the same format and same canonical filter set returns the
existing feed with `already_imported: true`; importing the same file with a
different filter set creates a separate feed row keyed by its filter digest.

### v1 to v2 migration

Opening an existing `ioc-store-v1` store migrates it automatically (and
atomically) before use: `PRAGMA foreign_keys=OFF`, `BEGIN IMMEDIATE`, rebuild
`ioc_feeds` with the v2 columns and unique key, copy rows backfilling
`rows_filtered = 0`, `filter_json = "{}"` and the legacy unfiltered
`filter_sha256`, drop/rename the table, install all indexes, set
`schema_version = ioc-store-v2`, and `COMMIT` (rollback on any error), then
re-enable foreign keys. A store missing core IOC tables fails closed when opened
read-only; it is never silently replaced.

## Import

### Formats

| Format | Input | Notes |
| --- | --- | --- |
| `malwarebazaar_sha256` | Plain `.txt` hash list or `.zip` containing `full_sha256.txt` (or a `.txt`/sha256 member) | Streams 64-hex SHA-256 lines; `#` comment metadata (for example "Last updated") may supply `feed_timestamp`. Supports only the `limit` filter. |
| `malwarebazaar_recent` | `recent.csv` (optionally `.csv.gz`), 14 positional fields with comments/header handling | Optional enrichment columns such as family/signature, file type, tags, confidence, first/last seen, reference. |
| `generic_csv` | `.csv` / `.csv.gz` | Header-driven aliases for SHA-256, family, tags, file type, MIME, confidence, first/last seen and reference. |
| `generic_json` | `.json` / `.json.gz` list or object with rows | Same enrichment fields as generic CSV. |

`format: "auto"` (default) infers from the extension/name: `.zip` with a
SHA-256/text member, `.json`/`.json.gz` to `generic_json`, `.csv`/`.csv.gz`
files named `recent` or whose first data row's second field is a 64-hex hash to
`malwarebazaar_recent` (otherwise `generic_csv`), and `.txt` to
`malwarebazaar_sha256`. Unknown/ambiguous files fail closed with an explicit
error. Default `source` is `malwarebazaar` for MalwareBazaar formats and
`local:<lowercase file stem>` for generic formats; payload `source` / CLI
`--source-name` overrides it. Empty feeds, unreadable/corrupt files and invalid
formats fail closed. Malformed rows are skipped and counted with warnings.

### Import filters

Allowed filter keys are `families`, `tags`, `file_types`, `min_confidence`,
`seen_since`, `seen_until` and `limit`. Unknown keys are rejected.

- `families`, `tags`, `file_types`: any-of string lists, lowercased, trimmed,
  deduplicated and sorted. A comma/semicolon/newline-separated string is also
  accepted; a row matches when its lowercased family is in the set, any of its
  tags intersects the set, or its lowercased file type is in the set.
- `min_confidence`: integer 0–100; rows with missing or lower confidence are
  filtered out.
- `seen_since` / `seen_until`: ISO-8601 or `YYYY-MM-DD[ HH:MM:SS]` timestamps
  normalised to UTC (`YYYY-MM-DDTHH:MM:SS`). A date-only `seen_until` means end
  of day (`23:59:59` UTC). Rows are compared against `last_seen` when present,
  otherwise `first_seen`; rows without either timestamp are filtered out when a
  date filter is active. `seen_since > seen_until` is rejected.
- `limit`: integer ≥ 1 applied after the other filters (and streaming on
  `malwarebazaar_sha256`); extra matching rows count as filtered.

`malwarebazaar_sha256` rows contain no enrichment metadata, so it rejects every
non-`limit` filter with an explicit "only the limit filter is supported" error.

`rows_seen` counts rows read, `rows_added` new indicators, `rows_updated`
existing indicators enriched, `rows_skipped` invalid/duplicate rows and
`rows_filtered` rows excluded by filters (including over-limit rows). Import
result schema is `ioc-import-v1` with feed metadata, canonical `filters`,
`filter_sha256`, counts, warnings and current `store_counts`.

## Scan and matching

`ioc_scan` / `scan_evidence` requires an existing local store and one or more
existing evidence files/folders (`path`, `paths`, or CLI paths). A search path
is read-only evidence; only the local IOC store (`ioc_observations`,
`ioc_matches`) is written.

### Scan and file filters

| Option | Behaviour |
| --- | --- |
| `hash_artifacts` | Default `true`. Hashes each scanned file (`file_sha256` observation) up to **256 MiB**; larger files skip hashing with a warning. |
| `scan_content` | Default `true`. Extracts 64-hex SHA-256 values from file content (`content_sha256` observations) up to **64 MiB** per file; larger files skip content scanning with a warning. |
| `max_files` | Integer ≥ 1, default **20,000**. Files beyond the cap are counted in `files_skipped` and not scanned. |
| `include_patterns` | Optional glob list. Only files matching at least one glob are scanned. |
| `exclude_patterns` | Optional glob list; exclude wins over include. Excluded files are counted in `files_filtered` and are never hashed or content-scanned. |

Glob matching is case-insensitive over the filename and the relative POSIX
path inside each input folder. Inputs are de-duplicated by resolved path;
folders are traversed in sorted order. Content scanning streams in 1 MiB chunks
and carries the trailing 63 bytes across chunk boundaries so a 64-hex value
split across a boundary is found once and deduplicated. Context snippets are
sanitised and bounded.

### Indicator match filters

Allowed match filter keys are `families`, `tags`, `file_types`,
`min_confidence` and `source_feed` (any-of lowercased lists, `min_confidence`
0–100; unknown keys rejected). Top-level payload keys override nested `filters`.

Every observed hash is written to `ioc_observations` (idempotent on case,
evidence path, kind, value, line and byte offset), even when the indicator does
not satisfy the match filters. For an observed hash present in
`ioc_indicators`:

- if it satisfies every populated match filter, a finding is emitted and an
  `ioc_matches` row stores the match with an enrichment snapshot;
- if it fails any match filter, findings and `ioc_matches` rows are suppressed,
  and the hash/observation are counted in `filtered_hashes` /
  `filtered_observations` instead of `matched_*`.

Findings are grouped by hash in sorted hash order; observations inside each
finding are sorted by evidence path, artifact name, line and byte offset.

### Report (`ioc-match-v1`)

The scan result/report is deterministic JSON with `schema: "ioc-match-v1"`,
`local_only: true`, `network_calls: 0`, `store_path`, optional `case_name`,
`inputs`, normalised `filters`, `summary`, `findings`, sorted
`unmatched_hashes`, bounded `warnings` and `generated_at`. `summary` contains
`files_scanned`, `files_hashed`, `files_skipped`, `files_filtered`,
`hashes_observed`, `matched_hashes`, `matched_observations`, `filtered_hashes`,
`filtered_observations` and `unmatched_hashes`. Each finding has an `indicator`
and its `observations` (path, evidence hash, artifact, kind, line, byte offset,
context). The sidecar job adds `report_markdown`, rendered by
`render_ioc_markdown()` as deterministic Markdown (summary, filters, findings,
warnings); the CLI writes it with `--report` and the JSON with `--json-out`.

## Read-only query layer

`ioc_status` (`ioc-status-v1`) and `ioc_query` (`ioc-query-v1`) are **one-shot
read-only actions**, not persisted jobs. They are deliberately absent from
`jobs.rs::ALLOWED_KINDS` (the persisted allow-list has 9 kinds including
`ioc_import` and `ioc_scan`), are never written to `ws_jobs`, and do not append
audit rows. Rust runs each through the sidecar's normal stdio JSON-lines
transport with a unique `oneshot-<uuid>` job id, `spawn_blocking`, and the
shared `require_elevated` guard; output must contain a `result`, no `error` and
a clean exit.

### Status

`run_ioc_status` returns `schema: "ioc-status-v1"`, `local_only`,
`network_calls: 0`, `read_only: true`, `store_path`, `exists`,
`schema_version`, `feeds` (public feed rows with parsed `filters`, `warnings`,
`metadata`, counts including `rows_filtered`/`filter_sha256`), `counts`
(`indicators`, `sha256`, `families`, `observations`, `matches`) and `facets`
(`families`, `tags`, `file_types`, `source_feeds`). A missing store returns
`exists: false` with zero counts, empty feeds and empty facets and creates
nothing. An existing file that is not an initialized IOC store fails closed.

### Indicator queries

`query_store(target="indicators")` accepts:

- Filters: `hash_prefix` (1–64 lowercase hex characters, prefix match),
  `family` (exact, case-insensitive), `tag` (case-insensitive tag match),
  `file_type` (exact, case-insensitive), `source_feed` (exact,
  case-insensitive), `min_confidence` (0–100, missing confidence excluded).
- Sorts (default `hash`): `hash`, `hash_desc`, `family`, `family_desc`,
  `file_type`, `file_type_desc`, `confidence`, `confidence_desc`, `first_seen`,
  `first_seen_desc`, `last_seen`, `last_seen_desc`, `source_feed`,
  `source_feed_desc`, `updated_at`, `updated_at_desc`.
- Pagination: `limit` default **100**, clamped to **500** maximum (non-integer
  or `< 1` rejected); `offset` ≥ 0 default 0.

### Match-history queries

`query_store(target="matches")` accepts:

- Filters: `case_name` (case-insensitive substring), `hash_prefix` (1–64 hex),
  `family` (exact, case-insensitive), `tag` (case-insensitive), `file_type`
  (exact, case-insensitive), `min_confidence` (0–100), `evidence_kind`
  (`file_sha256` or `content_sha256`), `evidence_path` (case-insensitive
  substring), `created_from` / `created_to` (ISO-8601/date, normalised to UTC;
  date-only `created_to` means end of day; `created_from > created_to`
  rejected).
- Sorts (default `newest`): `newest`, `oldest`, `hash`, `hash_desc`, `family`,
  `family_desc`, `confidence`, `confidence_desc`, `case_name`,
  `case_name_desc`.
- Same pagination defaults/clamp. Rows join `ioc_matches` with
  `ioc_observations` and `ioc_indicators`, exposing match snapshot fields,
  observation path/kind/line/offset/context and source feed/reference.

Both targets reject unknown filters/sorts and invalid targets. Nested `filters`
and top-level filter keys are both accepted by `run_ioc_query` (top-level keys
override). The response includes `schema: "ioc-query-v1"`, `local_only`,
`network_calls: 0`, `read_only: true`, `target`, `store_path`, `store_exists`,
`total`, `count`, `limit`, `offset`, `sort`, normalised `filters` and `items`.
If the store file is missing, the query returns an empty page with
`store_exists: false` without creating a database. Queries never modify the
store.

## Sidecar jobs, CLI and Rust bridge

### Persisted jobs

- `ioc_import` — payload `{ "source_path": "<file>" (or "path"), "format":
  "auto|malwarebazaar_sha256|malwarebazaar_recent|generic_csv|generic_json",
  "source"?: "...", "store_path"?: "...", "filters"?: {...}, ...top-level
  filter keys }`. Relative source/store paths resolve against the workspace /
  project roots.
- `ioc_scan` — payload `{ "path": "<file-or-folder>" | "paths": [...],
  "case_name"?: "...", "hash_artifacts"?: true, "scan_content"?: true,
  "max_files"?: 20000, "include_patterns"?: [...], "exclude_patterns"?: [...],
  "store_path"?: "...", "filters"?: {...}, ...top-level match filter keys }`.
  Store must exist.

Handlers live in `GUIWorkStation/engine/ioc_layer.py`
(`run_ioc_import`, `run_ioc_scan`, `run_ioc_status`, `run_ioc_query`) and are
registered in `engine/__main__.py`. `ioc_import` and `ioc_scan` are allowed
persisted jobs in `jobs.rs::ALLOWED_KINDS` and are recorded in `ws_jobs`;
`ioc_status` and `ioc_query` are only reachable through the one-shot bridge.

### Capabilities

The `ioc` block returned by the capability probe reports `store_schema:
"ioc-store-v2"`, `query_schema: "ioc-query-v1"`, `local_only: true`,
`network_calls: 0`, `deterministic: true`, `trains_models: false`,
`writes_integrated_db: false`, `indicator_types: ["sha256"]`, the four
`feed_formats`, `import_filters` (the seven keys), `scan_filters`
(`include_patterns`, `exclude_patterns`, `scan_content`, `hash_artifacts`,
`max_files`, `families`, `tags`, `file_types`, `min_confidence`,
`source_feed`), `query_targets: ["indicators", "matches"]` and
`read_only_actions: ["ioc_status", "ioc_query"]`.

### Rust commands

`ioc_store_status` sends `{}` and `ioc_query_store(query)` validates that
`query` is a JSON object (`payload` must be an object); both run the one-shot
engine request and return the `result` data. Output parsing requires a clean
exit, a `result` event, no `error` event and `done.ok != false`. Neither command
writes `ws_jobs`, the integrated DB or the IOC store for status/query.

### Developer CLI (`scripts/ioc_tool.py`)

Repository root, run with the local Python (not shipped in the installer):

```powershell
.venv\Scripts\python.exe scripts\ioc_tool.py import FEED --store STORE [--format auto] [--source-name NAME] [--family F]... [--tag T]... [--file-type FT]... [--min-confidence N] [--seen-since TS] [--seen-until TS] [--limit N]
.venv\Scripts\python.exe scripts\ioc_tool.py scan PATH [PATH...] --store STORE [--case NAME] [--no-file-hashes] [--no-content] [--max-files N] [--include GLOB]... [--exclude GLOB]... [--family F]... [--tag T]... [--file-type FT]... [--min-confidence N] [--source-feed S]... [--report FILE.md] [--json-out FILE.json]
.venv\Scripts\python.exe scripts\ioc_tool.py status --store STORE
.venv\Scripts\python.exe scripts\ioc_tool.py query indicators|matches --store STORE [--limit N] [--offset N] [--sort KEY] [--hash-prefix HEX] [--family F] [--tag T] [--file-type FT] [--min-confidence N] [--source-feed S] [--case NAME] [--evidence-kind file_sha256|content_sha256] [--evidence-path TEXT] [--created-from TS] [--created-to TS]
```

`import`, `status` and `query` print JSON; `scan` prints deterministic Markdown
and optionally writes `--report` Markdown and `--json-out` JSON. `--store` is
required for every CLI command. `IocError` prints `error: ...` to stderr and
exits `2`.

## IOC Lab page (`/ioc-lab`)

The **Engine Room → IOC Lab** page (`src/pages/IocLab.tsx`) is a desktop-only
workspace over the local store; it does not alter Machine Test, Test Bench or
Trace Lab:

- **Local IOC store panel:** schema/version pill, local-only/0 network calls,
  store path, exists/not-created status, count tiles (indicators, SHA-256,
  families, observations, matches), imported feed table (seen/added/updated/
  skipped/filtered, canonical filters, filter SHA-256) and a Refresh button.
  Missing store shows an explicit "No local IOC store yet" state. There is no
  store-path picker and no feed delete/clear control.
- **Import local IOC feed panel:** file picker/path, format (`auto` or one of
  the four formats), optional filters (families, tags, file types, minimum
  confidence, seen since/until, row limit). Runs an `ioc_import` job through the
  job store, streams the console, and shows counts/filter digest/warnings.
  Filters are sent as a nested `filters` object only when non-empty.
- **Scan evidence panel:** file/folder picker/path, optional case name, hash
  files and scan content toggles, max files, include/exclude globs and match
  filters (families, tags, file types, min confidence, source feeds). Disabled
  until a local store exists. Runs an `ioc_scan` job, shows summary/findings and
  exports the returned JSON or Markdown via `api.exportReport`
  (`ioc-match-report.json` / `ioc-match-report.md`).
- **Indicators and match-history browsers:** server-side filtered/sorted/paged
  read-only queries (`ioc_query`, 25 rows per page) with local validation before
  Apply; invalid input never issues a query. Queries are
  `["ioc-status"]` and `["ioc-query", target, filters, sort, offset]` with
  `retry: false`. A succeeded import or scan invalidates both status and query
  keys; Refresh refetches status and invalidates browser queries.
- **Browser preview:** shows the explicit notice test id `ioc-preview-notice`
  ("Browser preview shows an empty, read-only IOC Lab..."), disables every
  action/input, composes no indicator/match queries and displays honest empty
  read-only browser states. `api.iocStatus()` / `api.iocQuery()` return
  empty `ioc-status-v1` / `ioc-query-v1` stubs with `exists: false` /
  `store_exists: false` and no fake data. `public/dev-data.json` is untouched by
  IOC Lab.

Discord Rich Presence adds only the allow-listed `ioc_lab` route token with
generic copy ("In IOC Lab" / "Local IOC matching").

## Verification references

- `GUIWorkStation/engine/tests/test_ioc_layer.py`: 29 tests covering import
  formats/filters/digests/idempotency, `malwarebazaar_sha256` restriction, v1→v2
  migration, globs/toggles/bounds, match-filter suppression with observations
  retained, query filters/sorts/pagination/read-only missing store, sidecar
  one-shot and filter round-trips, and capabilities.
- `tests/test_ioc_tool_cli.py`: 2 tests for the root CLI `import|scan|status|
  query` round-trip and error handling.
- `GUIWorkStation/src/test/ioc-lab.test.tsx`: 9 tests for preview empty state,
  desktop store/import/scan flows, validation, browser queries, exports and
  invalidation; `api.test.ts` covers status/query preview stubs and desktop
  commands; Discord tests cover the `ioc_lab` token.
- Rust `jobs.rs` tests cover one-shot output parsing/request wiring; `discord.rs`
  tests cover the `ioc_lab` token/copy; `lib.rs` registers both commands.
