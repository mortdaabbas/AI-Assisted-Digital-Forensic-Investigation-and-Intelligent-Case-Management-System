# ROADMAP — Pre-Plan (Standby Execution Model)

This is the operating plan behind `PROJECT_MODEL.html`. Every block in the
diagram is pre-planned here. **Nothing runs until you give an order.** Each
order executes at most one stage, stops at its gate, reports, and waits.

---

## 1. Operating rules

| # | Rule |
|---|------|
| 1 | One order = one gate (G0–G9). No stage starts on its own. |
| 2 | Every stage ends in one of: `DONE`, `BLOCKED`, `FAILED`. Then **STOP**. |
| 3 | State is written to `plan/STATUS.json` and `plan/LOG.md` after every stage. |
| 4 | `resume` reads those two files — no re-planning, no repeated work. |
| 5 | Engines 1–3 (Memory, Event Log, Host & Web) are **frozen**: their behavior is not changed by later stages. |
| 6 | Raw forensic images are never committed. Only features / labels / hashes. |
| 7 | Training splits are **by case**, never by row. |
| 8 | Verdict thresholds stay 80 / 65 / 55 (MALICIOUS / SUSPICIOUS / BENIGN). |

### Order vocabulary

| You say | I do |
|---------|------|
| `status` / `where are we` | Print plan status + blockers + next action (no work). |
| `start G4` / `run training` | Execute that one stage, stop at its gate. |
| `resume` | Continue from `current_stage` in `plan/STATUS.json`. |
| `hold` | Stop at the current gate; change nothing else. |
| `skip G1` | Mark skipped with a reason; move pointer to next stage. |
| `plan only` | Update the plan/estimates; execute nothing. |
| `status --json` | Machine-readable state for tooling. |

If an order is ambiguous, I ask **one** question before touching anything.

---

## 2. Gate map (matches the diagram)

```
Evidence Inputs ──► G0 Intake ──► G1 Extraction ──► G2 Features
                                                          │
                        G3 Dataset assembly ◄─────────────┘
                                 │
                        G4 Train & validate
                                 │
                        G5 Case scoring / verdict
                                 │
                        G6 SQLite case store + API   ← database block
                                 │
                 ┌───────────────┴───────────────┐
            G7 Frontend                     G8 Chatbot (variant)
                 └───────────────┬───────────────┘
                        G9 Packaging (.exe + MSI)
```

---

## 3. Stage details

### G0 — Case intake & evidence registry
**Diagram block:** Evidence Inputs
**Purpose:** register each image as an immutable case with verified integrity.
**Entry:** raw image (or 7z parts) available locally.
**Steps:**
1. Combine parts if needed: `7z x pc.7z.001 -o datasets/host_web/raw/cfreds_pc`
2. Hash: `Get-FileHash <image> -Algorithm SHA256`
3. Fill `datasets/host_web/MANIFEST.csv` (case_id, sha256, size, source, label, path)
4. Mount read-only (OSFMount / FTK Imager / Autopsy) and record OS build
**Outputs:** MANIFEST row + case_id + OS metadata.
**Gate:** hash recorded; image mounts read-only; `os_version` recorded; case_id never reused.
**If it fails:** stop, keep partial download, log the exact failing part.
**Estimate:** 1–2 h per image.

---

### G1 — Artifact extraction
**Diagram block:** Phases 1–3 inputs
**Purpose:** build the per-case artifact tree the parser expects.
**Entry:** G0 done, image mounted.
**Target layout:** `data/parsed_json/<case>/host_web/`

```
host_web/
├── Prefetch/
├── Users/<user>/NTUSER.DAT
├── Users/<user>/AppData/Local/Microsoft/Windows/UsrClass.dat
├── Windows/System32/config/SYSTEM
├── Windows/System32/config/SOFTWARE
├── ProgramData/Amcache.hve
├── AutomaticDestinations/
├── Recent/
├── $MFT
├── $UsnJrnl:$J
└── <browser profiles>/   (History, Cookies, Downloads, places.sqlite ...)
```

**Steps:** copy (never move) artifacts, preserve timestamps, record what is missing.
**Outputs:** artifact tree + family checklist for the case.
**Gate:** all 4 families present **or** each missing artifact listed with a reason.
**Estimate:** 2–4 h per image.

---

### G2 — Feature build
**Diagram block:** ML feature layer
**Purpose:** convert artifacts into one case-level feature vector.
**Command:**
```powershell
python scripts/build_host_web_features.py --case <case>
```
**Outputs:** `data/parsed_json/<case>/host_web/host_web_features.json`
**Gate:** JSON written; completeness printed; missing features explained; runtime < 5 min.
**Estimate:** 30–60 min (mostly waiting on $MFT / $UsnJrnl).

---

### G3 — Dataset assembly & labeling
**Diagram block:** Datasets — Training & Testing
**Purpose:** produce the case-level training table with zero leakage.
**Steps:** fill `labels_template.csv`; assign each case to train/val/test; aggregate feature JSONs into `datasets/host_web/host_web_training_data.csv`.
**Gate:** ≥ 1 malicious and ≥ 3 benign cases; no case_id appears in two splits; schema = features + `label` + `case_id`; raw images untracked by git.
**If it fails:** add cases, do not duplicate rows to balance classes.
**Estimate:** 1–2 h + acquisition time.

---

### G4 — Train & validate
**Diagram block:** Machine Learning Layer
**Purpose:** fit and honestly evaluate the case-level model.
**Commands:**
```powershell
pip install xgboost scikit-learn pandas numpy
python scripts/train_host_web_xgb.py
python scripts/validate_host_web_detection.py
```
**Outputs:** `backend/app/models/xgboost_host_web_model.json`, feature stats, metrics report.
**Gate:** held-out ROC-AUC / PR-AUC reported per split; no case leakage; family ablation table produced; model artifact saved and versioned.
**If it fails:** report the metric gap; do not tune on the test split.
**Estimate:** 2–4 h.

---

### G5 — Case scoring & verdict
**Diagram block:** Fusion & Verdict
**Purpose:** score a case end-to-end and emit an explainable verdict.
**Command:**
```powershell
python scripts/run_host_web_pipeline.py --case <case>
```
**Outputs:** `host_web_investigation_case_summary.json` (risk 0–100, verdict, reasons, family contributions).
**Gate:** CFReDS case scores MALICIOUS/SUSPICIOUS with readable reasons; benign case does not score MALICIOUS; two runs are deterministic.
**Estimate:** 1 h.

---

### G6 — SQLite case store + API
**Diagram block:** Database — SQLite
**Purpose:** persist cases, runs, features and alerts; expose them over HTTP.
**Steps:** schema (`cases`, `artifacts`, `features`, `runs`, `alerts`), migration file, FastAPI app wrapping the three engines.
**Endpoints:** `POST /cases`, `POST /cases/{id}/run/{engine}`, `GET /cases/{id}`, `GET /alerts`.
**Gate:** run → store → read survives restart; 5 API tests pass; no engine logic changed.
**Estimate:** 2–3 days.

---

### G7 — Frontend
**Diagram block:** Phase 4 — Frontend
**Purpose:** the visual investigation cockpit.
**Stack:** Tauri v2 + React + Tailwind + Framer Motion + Three.js + Recharts.
**Scope:** case picker, pipeline progress, risk gauge, family donut, evidence table, report export.
**Gate:** one real case runs end-to-end from the UI; 60 fps background; no console errors; dev build packaged.
**Estimate:** 1–2 weeks.

---

### G8 — Chatbot agent (variant)
**Diagram block:** Phase 5 — Chatbot Agent
**Purpose:** investigator Q&A over the same API.
**Gate:** answers "what happened", "why is this malicious", "show the evidence" with citations; refuses when no case is loaded; tool calls go only through the API.
**Estimate:** 3–5 days.

---

### G9 — Packaging & deployment
**Diagram block:** Phase 6 — Packaging
**Purpose:** one offline Windows app.
**Steps:** PyInstaller/Nuitka sidecar for the Python backend; `cargo tauri build`; MSI + portable.
**Gate:** installs on a clean Windows 10/11 VM with no Python; runs fully offline; < 150 MB; uninstall is clean.
**Estimate:** 2–3 days.

---

## 4. Current state (2026-11-05)

| Gate | Stage | State | Blocker |
|------|-------|-------|---------|
| G0 | Case intake | **BLOCKED** | Benign image not acquired; CFReDS parts not combined |
| G1 | Artifact extraction | waiting on G0 | — |
| G2 | Feature build | waiting on G1 | — |
| G3 | Dataset assembly | waiting on G2 | — |
| G4 | Train & validate | waiting on G3 | ML deps not installed |
| G5 | Case scoring | waiting on G4 | — |
| G6 | SQLite + API | not started | — |
| G7 | Frontend | not started | — |
| G8 | Chatbot | not started (variant) | — |
| G9 | Packaging | not started | — |

Code status: engines 1–3 complete; Host & Web parsers + engine complete;
host-web model artifact **absent**; no API, no case DB, no frontend yet.

---

## 5. What I need from you at each gate

| Gate | From you |
|------|----------|
| G0 | Path to the image/parts + permission to extract |
| G1 | Nothing (I mount/extract locally) |
| G4 | Approval to install `xgboost`, `scikit-learn`, `pandas`, `numpy` |
| G6 | Nothing |
| G7 | Visual direction approval before build |
| G9 | A clean VM for the install test (or approval to test locally) |

---

## 6. Resume protocol

1. Read `plan/STATUS.json`.
2. Run `python scripts/plan_status.py` (human) or `--json` (tooling).
3. Execute only `next_action`.
4. Append to `plan/LOG.md`, update `STATUS.json`, report the gate, stop.

No stage is ever inferred from chat history alone — the JSON is the source of truth.
