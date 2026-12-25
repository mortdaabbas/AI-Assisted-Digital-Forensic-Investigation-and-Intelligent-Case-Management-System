# Troubleshooting

## "TestBenign is still SUSPICIOUS/HIGH"

Check which engines contributed:

```powershell
python -X utf8 -c "import json; d=json.load(open('data/results/test_samples_results.json',encoding='utf-8')); print(json.dumps(d['cases']['TestBenign']['case_assessment'],indent=2))"
```

Under the corroboration policy the case should be BENIGN (only Event Log
SUSPICIOUS, no concrete artefact). After the OTRF Security-Datasets retrain the
Event Log engine scores 0.8828 SUSPICIOUS/HIGH (up from 0.8538 after Splunk and
0.7087 after Atomic-EVTX; 0.9240 before Atomic-EVTX), because Splunk and
Security-Datasets add attack-only rows and no benign examples. That is a
data-coverage issue. Fix only with benign same-host Event Log windows; do not
move the gate or tune against TestBenign.

## "Test3 is malicious but the case verdict is BENIGN"

This was the case after the Splunk `attack_data` retrain (Event Log 0.7689
SUSPICIOUS/HIGH even though `flag_analysis` found dense PowerShell script
blocks; Memory is unavailable for Test3). After the OTRF Security-Datasets
retrain Test3 recovered to 0.8706 MALICIOUS/CRITICAL and the case verdict is
MALICIOUS. If it regresses again, check whether no engine is MALICIOUS and
fewer than two are SUSPICIOUS (`assess_case` returns BENIGN); do not
special-case the capture or lower the gate.

## "MOMO is not in the Event Log training hosts, so why call it same-machine?"

Training host labels are `Part1..Part6`, not `MOMO`. But the Atomic KAPE trees
and all five captures contain `Users\momo1\...\prefs.js` with the same mtime
(2026-11-20 20:31). They are the same physical machine. Always record the
captures as `holdout_same_machine_suspected`.

## Memory engine detects nothing on external captures (0/3)

- Grouped OOF on MalMem2022 is ROC AUC ~1.0, so the model is not untrained; the
  domain gap is the problem. Test1/Test2/Test4 score 0.03-0.05 (BENIGN) and have
  33 of 49 features clamped (bounds from MalMem2022, missing Volatility-2-only
  columns).
- Check the Volatility JSON exists in `data/parsed_json/<case>/` for all 11
  plugins.
- Test3's dump has no kernel layer with Volatility 3.2.28. That is an image
  acquisition problem; do not synthesize a layer. Re-acquire the dump.
- The engine prefers `xgboost_memory_full_model.json` +
  `memory_feature_stats_full.json`; check `model_audit` in the results JSON.
- Keep `MODEL_VALIDATION["memory"] = failed_test` until an external test
  actually detects malicious captures.

## `verify_exports.py` fails

On a clean export directory all dataset checks pass (memory 63 columns, cmdline
10 columns, eventlog 40 columns). The only expected local failure is untracked
`data/results/*_engine_results.json` scratch files left by `run_engine_tests.py`.
Do not delete user scratch files or fabricate values to hide it.

## Paths with invisible characters

Windows "Copy as path" can prefix U+202A/U+202B/U+2066/U+FEFF. A path that looks
fine then points nowhere and produces a silent zero-event score.
`run_engine_tests.py::clean_path` strips them. If you call another script
directly, strip them yourself or copy the path via the shell.

## KAPE copy stopped early

Example: Part5 (315 MB, missing `SRUDB.dat`). Its Event Log row can still be
valid if the EVTX export is complete.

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
rows reached the held-out side, the score is invalid; see the experiment
numbers.

## Quick smoke test

```powershell
python -m py_compile backend\app\engines\policy.py
python -m unittest discover -s tests
```
