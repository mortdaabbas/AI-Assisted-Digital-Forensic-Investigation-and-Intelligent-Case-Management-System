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
