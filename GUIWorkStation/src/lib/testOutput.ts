import type { TestCaptureResult } from "@/types";

export interface CaptureSummary {
  total: number;
  scored: number;
  unscored: number;
  labelled: number;
  unscoredNames: string[];
}

export function isCaptureScored(
  capture: Pick<TestCaptureResult, "verdict" | "risk"> | null | undefined,
): boolean {
  return Boolean(capture?.verdict) && typeof capture?.risk === "number";
}

export function summarizeCaptures(captures: TestCaptureResult[] | null | undefined): CaptureSummary {
  const rows = captures || [];
  const unscoredRows = rows.filter((capture) => !isCaptureScored(capture));
  const scored = rows.length - unscoredRows.length;
  const labelled = rows.filter((capture) => capture.label === 0 || capture.label === 1).length;
  return {
    total: rows.length,
    scored,
    unscored: unscoredRows.length,
    labelled,
    unscoredNames: unscoredRows.map((capture) => capture.capture || "unnamed capture"),
  };
}

export function unscoredCaptureNotice(captures: TestCaptureResult[] | null | undefined): string | null {
  const summary = summarizeCaptures(captures);
  if (summary.unscored === 0) return null;
  return `${summary.unscored} of ${summary.total} capture${summary.total === 1 ? "" : "s"} were not scored and have no verdict or risk score. Unscored captures are left null rather than treated as benign; see each capture's warnings for the specific reason.`;
}

export function captureUnscoredDetail(
  capture: Pick<TestCaptureResult, "warnings" | "evidence" | "reasons"> | null | undefined,
): string {
  const warnings = (capture?.warnings || []).map((warning) => String(warning).trim()).filter(Boolean);
  if (warnings.length > 0) return warnings.join(" ");
  const evidence = capture?.evidence;
  if (evidence && typeof evidence === "object") {
    const note = (evidence as Record<string, unknown>).note;
    if (typeof note === "string" && note.trim()) return note.trim();
  }
  return "The engine produced no verdict or risk score for this capture. Required feature evidence may be missing or the active model could not score it.";
}
