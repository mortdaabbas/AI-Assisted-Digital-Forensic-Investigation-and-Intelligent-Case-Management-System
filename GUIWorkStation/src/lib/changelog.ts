import changelogData from "./changelog.json";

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
 * Canonical changelog data lives in changelog.json so the app, release
 * automation, and NSIS installer all render the same release notes.
 * Keep the newest release first; the top entry must match the build version.
 */
export const CHANGELOG: ChangelogRelease[] = changelogData as ChangelogRelease[];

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
    .map((line) => line.trim())
    .filter((line) => line && !/^#{1,6}\s/.test(line))
    .map((line) => line.replace(/^(?:[-*•]\s+)/, "").trim())
    .filter(Boolean);
}
