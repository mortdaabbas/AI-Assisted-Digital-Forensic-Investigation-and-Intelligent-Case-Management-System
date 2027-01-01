# IOC Layer

The IOC layer is an offline, deterministic sidecar over a user-local SQLite
store. It is not a model, never calls the network and never writes to the
integrated workstation database. Indicator data is never used for training.

## Store

Default location: `<workspace>/data/ioc_store.db` (override with
`IOC_STORE_PATH`, `--store`, or `payload.store_path`). Keep real feeds and
stores outside the repository and never commit them.

Tables (`ioc-store-v1`):

| Table | Purpose |
| --- | --- |
| `ioc_meta` | schema version |
| `ioc_feeds` | one row per imported feed file, source SHA-256 and counts |
| `ioc_indicators` | canonical `sha256` rows plus optional family/type/tag enrichment |
| `ioc_observations` | hashes observed in evidence (`file_sha256` or `content_sha256`) |
| `ioc_matches` | joins an observation to a matched indicator with an enrichment snapshot |

## Import

Supported formats: `malwarebazaar_sha256` (plain or `.zip` `full_sha256.txt`),
`malwarebazaar_recent` (`recent.csv`, 14 positional fields), `generic_csv`,
`generic_json`. Imports are idempotent by `(source, feed_format, source_sha256)`.

## Scan

Evidence traversal hashes files (bounded by 256 MiB) and extracts 64-hex
SHA-256 values from text content with a 64 MiB scan cap and 1 MiB streaming
chunks (matches are deduplicated across chunk boundaries). Every run enforces
`max_files` (default 20,000) and emits a `ioc-match-v1` JSON report with a
deterministic Markdown rendering.

## Sidecar jobs

- `ioc_import` - payload `{ "source_path": "...", "store_path": "...", "format": "auto" }`
- `ioc_scan` - payload `{ "path" | "paths": [...], "store_path": "...", "case_name": "...", "hash_artifacts": true }`

CLI: `python scripts/ioc_tool.py import|scan|status`.

## Boundaries

- No network calls at import or scan time (`network_calls: 0`).
- No runtime lookup of external APIs.
- No IOC data in the repository, seed database, Sync Data Packs or model
  training datasets.
- MalwareBazaar/abuse.ch data is user-supplied and subject to its own terms;
  do not redistribute or use it for model training.
