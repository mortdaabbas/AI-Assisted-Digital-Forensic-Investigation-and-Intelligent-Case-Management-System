# Prompt: export the missing training data as small JSON/CSV

Paste everything below into the agent that has access to `E:/AI-dataset`.

---

You are exporting three training datasets from a machine that has the raw files, so that another machine can retrain models without receiving the raw images or archives.

Raw source root: `E:/AI-dataset`

Produce only compressed, training-ready feature tables plus one manifest. Do not send raw memory images, `.E01`, `.raw`, `.dd`, `.vmdk`, whole parquet files, or the whole tar.gz archive. Target less than ~50 MB per exported file.

Write outputs into `data/results/` in the project (create it if missing):

1. `memory_training_data.csv.gz`
2. `cmdline_training_data.csv.gz`
3. `host_web_training_data.csv.gz`
4. `manifest.json`

Use gzip-compressed CSV (UTF-8, comma separated, header row). If a dataset is genuinely easier to stream as JSON, use `*.jsonl.gz` with one JSON object per row instead — but keep the same columns.

## 1. Memory dataset

Source: `E:/AI-dataset/archive/Obfuscated-MalMem2022.parquet`

Export every row, with:
- `label` (normalize to 0 = benign/normal/clean, 1 = malicious)
- every one of the 57 model features below, as numeric columns (empty cell if truly missing; do not impute or invent values)
- any identifier/case/category column that already exists in the parquet (for example `Category`, `case_id`, `file`, `filename`) — include it so splits can be made by case
- optionally `source_file`

Required feature columns (exact names):

```
pslist.nproc, pslist.nppid, pslist.avg_threads, pslist.nprocs64bit,
pslist.avg_handlers, dlllist.ndlls, dlllist.avg_dlls_per_proc,
handles.nhandles, handles.avg_handles_per_proc, handles.nport,
handles.nfile, handles.nevent, handles.ndesktop, handles.nkey,
handles.nthread, handles.ndirectory, handles.nsemaphore, handles.ntimer,
handles.nsection, handles.nmutant, ldrmodules.not_in_load,
ldrmodules.not_in_init, ldrmodules.not_in_mem,
ldrmodules.not_in_load_avg, ldrmodules.not_in_init_avg,
ldrmodules.not_in_mem_avg, malfind.ninjections, malfind.commitCharge,
malfind.protection, malfind.uniqueInjections, psxview.not_in_pslist,
psxview.not_in_eprocess_pool, psxview.not_in_ethread_pool,
psxview.not_in_csrss_handles, psxview.not_in_pslist_false_avg,
psxview.not_in_eprocess_pool_false_avg,
psxview.not_in_ethread_pool_false_avg,
psxview.not_in_csrss_handles_false_avg, modules.nmodules,
svcscan.nservices, svcscan.kernel_drivers, svcscan.fs_drivers,
svcscan.process_services, svcscan.shared_process_services,
svcscan.interactive_process_services, svcscan.nactive,
callbacks.ncallbacks, callbacks.nanonymous, callbacks.ngeneric,
netscan.nconns, netscan.nconns_tcp, netscan.nconns_udp,
netscan.nconns_listening, netscan.nconns_established,
netscan.unique_remote_ports, netscan.suspicious_ports,
netscan.avg_conns_per_proc
```

Report the real row count and label counts. The expected count is about 57,866, but export what the file actually contains.

## 2. Command-line dataset

Source: `E:/AI-dataset/ast_ps1_by_label.tar.gz`

Do not export the `.ps1` bodies alone; the model trains on command lines. For each script in the archive, build a launcher command string exactly like `scripts/train_cmdline_xgb.py` does in `archive_positives()`:

- if a script is positive (path contains a `1` label directory): with 50% probability export
  `powershell.exe -NoP -W Hidden -EncodedCommand <base64 of the first 1200 bytes>`,
  otherwise export
  `powershell.exe -ExecutionPolicy Bypass -File "C:\Users\analyst\AppData\Local\Temp\<stem>.ps1"`
- label = 1 for the positive directory, 0 for scripts under a benign/`0` directory if one exists
- skip scripts shorter than 20 bytes

Preferred output columns:
- `command` (full command line, required)
- `label` (0/1)
- `source` (`archive` or `synthetic`)

If raw commands make the file too large, instead export the 10 precomputed numeric features plus `label`:
`length, entropy, special_ratio, token_hits, upper_ratio, has_b64, is_system32_binary, references_user_writable_dir, has_script_extension_arg, arg_count`.
Use `CommandLineEngine.extract_features()` from the project so the features match inference exactly, and say so in the manifest.

Do not include the synthetic negatives generated inside the training script; they are rebuilt locally. Only archive rows are missing.

## 3. Host & Web dataset

Source: `E:/AI-dataset/host_artifacts`

This one does not exist as a ready CSV. Build one row per case:
- For each case directory, run `HostWebParser` from the project against its extracted artifacts.
- Take the single output row.
- Add `case_id` (the directory name) and `label` (0/1).
- If labels are not present in folder names, look for a `labels.csv`, `label.txt`, or a parent directory such as `malicious/` or `benign/`. If a case's label cannot be determined, leave `label` empty and list that case in the manifest — do not guess.

Required columns (59) after `case_id` and `label`:

```
exec.prefetch_count, exec.prefetch_unique_binaries, exec.prefetch_recent_24h,
exec.userassist_entries, exec.userassist_suspicious, exec.shimcache_entries,
exec.shimcache_executed, exec.amcache_entries, exec.amcache_unbacked,
exec.bam_dam_entries, exec.jumplist_entries, exec.recentdocs_entries,
exec.suspicious_exec_paths, exec.lolbin_executions, exec.unsigned_binaries,
activity.lnk_count, activity.lnk_remote_targets, activity.lnk_usb_targets,
activity.jumplist_count, activity.recentdocs_count, activity.shellbags_count,
activity.shellbags_usb, activity.mru_entries, activity.office_mru,
activity.activitiescache_entries, activity.opened_from_temp,
activity.opened_from_usb, activity.archive_files_opened, fs.mft_records,
fs.deleted_files, fs.ads_count, fs.ads_executable, fs.timestomp_suspected,
fs.suspicious_extensions, fs.hidden_files, fs.usn_journal_records,
fs.vss_snapshots, fs.entropy_outliers, fs.size_outliers,
fs.path_depth_outliers, web.history_entries, web.unique_domains, web.downloads,
web.downloads_executables, web.cookies, web.sessions, web.saved_logins,
web.autofill_entries, web.extensions, web.suspicious_domains,
web.typosquat_domains, web.file_scheme_visits, web.data_uri_visits,
web.night_activity_ratio, meta.sqlite_files_parsed, meta.registry_hives_parsed,
meta.families_present, meta.missing_families, meta.feature_coverage
```

If the artifact directory is not laid out as one folder per case, stop and report the actual layout instead of inventing a dataset.

## 4. Manifest

`data/results/manifest.json` must contain, for each exported file:
- dataset name (`memory_training_data`, `cmdline_training_data`, `host_web_training_data`)
- file name and size in bytes
- source path used on `E:/AI-dataset`
- export timestamp (UTC, ISO 8601)
- row count
- label counts
- full column list
- count of empty cells per required column (or at least the total)
- SHA-256 of the exported file
- label normalization rule used
- anything skipped or uncertain

## Acceptance checks

Before finishing, verify and print:
1. Each `.csv.gz` opens with pandas and has the expected number of columns.
2. `label` contains only 0 and 1 in memory and host_web; report cmdline if it differs.
3. No required feature column is entirely empty.
4. Row counts in the manifest match the files.
5. SHA-256 values in the manifest match freshly computed hashes.
6. The exported directory contains no raw images, archives, parquet, or scripts.

Finally, print a short summary: the three files, their sizes, row counts, and label counts, so they can be dropped into `data/results/` and imported with `python scripts\db_sync.py --once`.
