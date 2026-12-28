export interface ChangelogRelease {
  /** Full semantic/prerelease version shown by the updater/build. */
  version: string;
  /** Short display label shown in the top bar version badge. */
  label: string;
  /** Release date in ISO format (YYYY-MM-DD). */
  date: string;
  /** Human-readable change log entries for the latest update. */
  changes: string[];
}

/**
 * Bundled change log for the current release. Keep the newest release first;
 * newer entries announced by the signed update channel override this list in
 * the top-bar Log Changes dropdown.
 */
export const CHANGELOG: ChangelogRelease[] = [
  {
    version: "1.1.2-beta.1",
    label: "1.1.2beta",
    date: "2026-12-28",
    changes: [
      "Hardened Volatility 3 memory scanning with a curated plugin allow-list: Fast profile = windows.info + windows.pslist + windows.malfind (10-feature partial model); Full profile = windows.info + nine scoring plugins (pslist, malfind, dlllist, handles, ldrmodules, psxview, modules, svcscan, callbacks; 49-feature model).",
      "Added optional deep memory plugins (netscan, psscan, pstree, cmdline, netstat, privileges, modscan, driverscan, mutantscan, svclist, vadinfo, filescan) selectable at scan time; gated YARA plugins are listed but never run without analyst-supplied rules.",
      "Each memory plugin runs in an isolated process with a configurable 5-30 minute timeout, 10-second elapsed heartbeats, per-plugin output caps and process-tree cleanup on timeout or cap breach. Required failures fail memory with the plugin named; optional failures/skips continue with explicit warnings and incomplete coverage, never silent zero-fill.",
      "Memory scans now write raw memory_<plugin>.vol.json artifacts and memory_features.json with SHA-256 hashes, report per-plugin status/rows/elapsed/error and profile coverage in Machine Test, and surface informative netscan details separately from model features.",
      "Includes all new training/retrain work on main: Memory models #18/#19 retrained on 58,611 real rows (MalMem2022 plus Volatility-3-extracted dump rows; 49-feature full and 10-feature partial; validation remains failed_test — external captures were not re-scored after retrain, 0/3 parseable malicious captures detected before it), Command Line retrained on real MalMem2022, Cerberus Trace NLME and attack_data-only rows, and Event Log retrained with Splunk attack_data plus OTRF Security-Datasets rows. Event Log and Command Line remain validated_oof; thresholds stay 80 MALICIOUS / 65-55 SUSPICIOUS.",
      "Frozen forensic-engine sidecar capability probe now reports the parsed Volatility 3 plugin catalog (discovered/available/missing/gated) and the PyInstaller spec bundles the new curated plugin registry.",
      "Version bumped to 1.1.2beta (1.1.2-beta.1); signed beta-channel update from 1.1.1-beta.1.",
    ],
  },
  {
    version: "1.1.1-beta.1",
    label: "1.1.1beta",
    date: "2026-12-28",
    changes: [
      "Fixed version reporting so 1.1.1-beta.1 builds report 1.1.1-beta.1 instead of 1.1.0-beta.1 (Cargo package version and lockfiles now match tauri.conf.json).",
      "Added an Install update button to the top-bar update banner and the Settings update callout; the Log Changes popover now always shows the installed build's bundled change log.",
      "Reorganized the Sync Data Pack section with stacked full-width channel cards, a labelled selected-pack block, verified pack summary grid and bordered status callouts.",
      "Improved validation and policy presentation: model validation scope is shown as a neutral caveat, honest Command Line unvalidated and Memory failed_test warnings remain visible, and corroboration-policy downgrades appear as a distinct policy notice instead of an error.",
      "Clarified Model Vault active model counts as active engines and active slots (3 active engines across 4 active slots), without hiding Memory's two failed_test variants.",
      "Volatility 3 memory scans now log plugin start, finish and timeout details with the image size, emit heartbeat progress while windows.pslist and windows.malfind run, and support a configurable per-plugin timeout (5-30 minutes) in Machine Test.",
      "Fixed packaged-build handling of Volatility 3 .py entrypoints: the frozen sidecar now requires a real Python interpreter with volatility3 installed (or FORENSIC_VOLATILITY_PYTHON) and gives an actionable error; vol.exe remains the recommended standalone choice.",
      "The job console elapsed timer now updates every second while a job is running, including long Volatility phases.",
      "Retrained the Event Log model on 6,049 rows (3,620 malicious / 2,429 benign), adding 310 attack rows from OTRF Security-Datasets (Security-Datasets-master.zip), read in place with Windows host captures only and duplicate inner logs skipped. Host-grouped OOF ROC AUC rose to 0.9891; external captures moved to Test1 93.17, Test2 92.75, Test3 87.06 (recovered to MALICIOUS/CRITICAL) and Test4 97.12, while TestBenign rose to 88.28 SUSPICIOUS (case BENIGN under corroboration); thresholds and policy are unchanged.",
      "Validation statuses remain explicit: Event Log validated_oof (grouped 5-fold by host only; 6,049 rows; TestBenign 88.28 SUSPICIOUS/HIGH with case BENIGN), Command Line validated_oof (plus same-dataset held-out host), Memory failed_test (0/3 parseable external malicious captures; 33/49 features clamped).",
      "Discord Rich Presence, session timer, privacy restrictions, branding/credits and the 80 MALICIOUS / 65-55 SUSPICIOUS thresholds are unchanged.",
      "Version bumped to 1.1.1beta (1.1.1-beta.1), enabling signed beta-channel updates from 1.1.0-beta.1.",
    ],
  },
  {
    version: "1.0.0-beta.1",
    label: "1.0beta",
    date: "2026-12-24",
    changes: [
      "Retrained the Event Log model on 3,950 windows (1,521 malicious / 2,429 benign), adding 1,128 Atomic-EVTX archive rows. Host-grouped 5-fold validation: ROC AUC 0.9746, PR AUC 0.9544, out-of-fold accuracy 0.9261; cross-environment transfer remains limited and TestBenign is still flagged SUSPICIOUS at 70.87 (down from 92.40).",
      "Fixed provenance display and unscored scan reporting: historical scoring runs keep their recorded model links instead of being reassigned to the newest active model, dataset origins show the Atomic-EVTX archive, and timing-mismatched model links are marked historical/unverified in the case graph and Model Vault.",
      "Fixed the Sysmon installation confirmation dialog so it opens centered in the viewport, with a fixed header/footer and a scrollable body; it can no longer be clipped or covered by page panels.",
      "Added the clickable Log Changes menu beside the 1.0beta version badge in the top bar to review the latest update notes anytime.",
      "Optional Sysmon installation remains a separate explicit action with EULA acceptance, confirmation, official HTTPS download, Microsoft signature verification, a conservative config and audit logging. Machine Test scans stay non-modifying.",
      "Automatic signed updater checks follow the beta channel; installing any update still requires explicit analyst confirmation and signature verification.",
      "Bundled active model artifacts (eventlog, command-line and memory) are verified by SHA-256 so Machine Test scoring works on an empty workspace; unvalidated / failed_test warnings remain visible.",
      "Discord Rich Presence, branding/credits and the 80 MALICIOUS / 65-55 SUSPICIOUS thresholds are unchanged.",
      "This refreshed build keeps version 1.0.0-beta.1, so same-version installations require a manual re-download and reinstall.",
    ],
  },
];

export function currentChangelog(
  version: string | null | undefined,
  label?: string | null,
): ChangelogRelease {
  return (
    CHANGELOG.find(
      (entry) =>
        (version && entry.version === version) || (label && entry.label === label),
    ) ?? CHANGELOG[0]
  );
}

/** Split updater release notes (plain text or bullet lines) into change entries. */
export function parseReleaseNotes(notes: string | null | undefined): string[] {
  if (!notes) return [];
  return notes
    .split(/\r?\n/)
    .map((line) => line.trim().replace(/^[-*•]\s*/, "").trim())
    .filter(Boolean);
}
