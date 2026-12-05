# Troubleshooting

## "The Host model says MALICIOUS on everything"

Expected for the old deployment. The 15 lifetime features are nearly identical
across snapshots of one machine, and the training labels are campaign labels,
not configuration labels. The engine is now context-only: verdict capped at
SUSPICIOUS, never `corroborated`, and excluded from the case-level
"two suspicious engines" lift. If you see a Host MALICIOUS, the engine cap or
the policy change is missing.

Do not "fix" this by training on the five evaluation captures or by relabelling
configuration counts. Collect distinct machines or per-window host snapshots.

## "TestBenign is still SUSPICIOUS/HIGH"

Check which engines contributed:

```powershell
python -X utf8 -c "import json; d=json.load(open('data/results/test_samples_results.json',encoding='utf-8')); print(json.dumps(d['cases']['TestBenign']['case_assessment'],indent=2))"
```

With the context-only Host fix the case should be BENIGN (only Event Log
SUSPICIOUS). The Event Log engine itself still scores 0.9240 and shows
SUSPICIOUS/HIGH; that is a separate data-coverage issue. Fix only with benign
same-host Event Log windows; do not move the gate.

## "MOMO is not in the Event Log training hosts, so why call it same-machine?"

Training host labels are `Part1..Part6`, not `MOMO`. But the Atomic KAPE trees
and all five captures contain `Users\momo1\...\prefs.js` with the same mtime
(2026-11-20 20:31). They are the same physical machine. Always record the
captures as `holdout_same_machine_suspected`.

## Memory engine detects nothing (0/4)

- Check the Volatility JSON exists in `data/parsed_json/<case>/` for all 11
  plugins.
- Test3's dump has no kernel layer with Volatility 3.2.28. That is an image
  acquisition problem; do not synthesize a layer. Re-acquire the dump.
- The engine prefers `xgboost_memory_full_model.json` +
  `memory_feature_stats_full.json`; check `model_audit` in the results JSON.

## `verify_exports.py` fails

Expected 26/28 in the current tree. Two pre-existing failures:

1. Blank Memory columns in the exported CSV.
2. Untracked `data/results/*_engine_results.json` files.

Do not fill blanks with fabricated values. Fix the export source or leave the
failure documented.

## Paths with invisible characters

Windows "Copy as path" can prefix U+202A/U+202B/U+2066/U+FEFF. A path that looks
fine then points nowhere and produces a silent zero-event score.
`run_engine_tests.py::clean_path` strips them. If you call another script
directly, strip them yourself or copy the path via the shell.

## KAPE copy stopped early

Example: Part5 (315 MB, missing `SRUDB.dat`). Exclude that host row rather than
imputing SRUM size. Its Event Log row can still be valid if the EVTX export is
complete.

## A model downloads as LFS pointer or is missing

Deployed artifacts live in `backend/app/models/`:
`xgboost_*_model.json`, `*_feature_stats*.json`, `*.manifest.json`. Restore by
re-running the trainer; do not hand-edit a model JSON.

## "python -c" breaks under PowerShell

PowerShell mangles quotes and `*` in inline Python. Write a temporary `.py` file
under `C:\Users\user\AppData\Local\Temp\opencode\` and run it, or use
`python -X utf8 -c` with single-quoted PowerShell strings and no globs.

## SMOTE looks great

Check that it was applied only to the training side of each split. If synthetic
rows reached the held-out side, the score is invalid. With 3 benign Host rows
SMOTE cannot help; see the experiment numbers.

## Quick smoke test

```powershell
python -m py_compile backend\app\engines\host_engine.py backend\app\engines\policy.py
python -m unittest discover -s tests
```
