export interface CmdlineProcessBreakdown {
  scanned: number;
  scored: number;
  notScored: number;
  withCommandLine: number;
  withoutCommandLine: number;
  otherUnscored: number;
  flagged: number;
}

export interface FlaggedProcessRow {
  processId: string;
  name: string;
  verdict: string;
  risk: number | null;
  probability: number | null;
  flags: string[];
  command: string;
}

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function records(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is Record<string, unknown> =>
      Boolean(item) && typeof item === "object" && !Array.isArray(item),
  );
}

export function flagText(value: unknown): string {
  if (typeof value === "string") return value;
  if (!value || typeof value !== "object") return String(value ?? "");
  const record = value as Record<string, unknown>;
  const label = String(record.label || record.flag || record.reason || "flag");
  const reason = record.reason ? String(record.reason) : "";
  const severity = record.severity ? String(record.severity) : "";
  const prefix = severity ? `${severity}: ` : "";
  return `${prefix}${label}${reason && !label.includes(reason) ? ` — ${reason}` : ""}`;
}

/**
 * Interpret command-line process counts from both new scan payloads (explicit
 * scored/unscored fields) and older saved scan reports (process rows only).
 */
export function cmdlineProcessBreakdown(
  data: Record<string, unknown> | null | undefined,
): CmdlineProcessBreakdown {
  if (!data) {
    return {
      scanned: 0,
      scored: 0,
      notScored: 0,
      withCommandLine: 0,
      withoutCommandLine: 0,
      otherUnscored: 0,
      flagged: 0,
    };
  }
  const processRows = records(data.processes);
  const explicitScanned = finiteNumber(data.processes_scanned);
  const scanned = explicitScanned ?? processRows.length;
  const explicitScored = finiteNumber(data.processes_scored);
  let scored: number;
  if (explicitScored !== null) {
    scored = explicitScored;
  } else if (processRows.length > 0) {
    scored = processRows.filter((row) => row.scored === true || Boolean(row.verdict)).length;
  } else {
    scored = finiteNumber(data.processes_with_command_line) ?? 0;
  }

  let withoutCommandLine: number;
  const explicitWithout = finiteNumber(data.processes_without_command_line);
  if (explicitWithout !== null) {
    withoutCommandLine = explicitWithout;
  } else if (processRows.length > 0) {
    withoutCommandLine = processRows.filter(
      (row) =>
        row.unscored_reason === "no_command_line" ||
        (row.scored !== true &&
          !Boolean(row.verdict) &&
          !String(row.command ?? "").trim()),
    ).length;
  } else {
    withoutCommandLine = Math.max(0, scanned - scored);
  }

  const explicitNotScored = finiteNumber(data.processes_not_scored);
  const notScored = explicitNotScored ?? Math.max(0, scanned - scored);
  const flagged = finiteNumber(data.flagged_count) ?? records(data.flagged).length;
  return {
    scanned,
    scored,
    notScored,
    withCommandLine: Math.max(0, scanned - withoutCommandLine),
    withoutCommandLine,
    otherUnscored: Math.max(0, notScored - withoutCommandLine),
    flagged,
  };
}

export function cmdlineUnscoredReasons(
  data: Record<string, unknown> | null | undefined,
  breakdown: CmdlineProcessBreakdown,
): Array<{ reason: string; count: number }> {
  const labels: Record<string, string> = {
    no_command_line: "no command line",
    model_unavailable: "model unavailable",
    scoring_error: "scoring error",
  };
  const raw =
    data && data.unscored_breakdown && typeof data.unscored_breakdown === "object"
      ? (data.unscored_breakdown as Record<string, unknown>)
      : null;
  const entries: Array<{ reason: string; count: number }> = [];
  if (raw) {
    for (const [key, value] of Object.entries(raw)) {
      const count = finiteNumber(value);
      if (count && count > 0) {
        entries.push({ reason: labels[key] || key.replaceAll("_", " "), count });
      }
    }
  }
  if (entries.length === 0) {
    if (breakdown.withoutCommandLine > 0) {
      entries.push({ reason: "no command line", count: breakdown.withoutCommandLine });
    }
    if (breakdown.otherUnscored > 0) {
      entries.push({ reason: "not scored", count: breakdown.otherUnscored });
    }
  }
  return entries;
}

export function flaggedProcessRows(
  data: Record<string, unknown> | null | undefined,
): FlaggedProcessRow[] {
  if (!data) return [];
  return records(data.flagged).map((row) => ({
    processId: String(row.process_id ?? "unknown"),
    name: String(row.name || "process"),
    verdict: String(row.verdict || "SUSPICIOUS"),
    risk: finiteNumber(row.risk),
    probability: finiteNumber(row.probability),
    flags: Array.isArray(row.flags) ? row.flags.map(flagText).filter(Boolean) : [],
    command: String(row.command || ""),
  }));
}
