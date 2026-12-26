import type { UpdateProgressEvent } from "@/types";
import { formatBytes } from "@/lib/format";

export type UpdateDialogStage =
  | "checking"
  | "downloading"
  | "verifying"
  | "installing"
  | "completed"
  | "failed";

export type UpdateActiveStage = Exclude<UpdateDialogStage, "failed" | "completed">;

const KNOWN_STAGES: readonly UpdateDialogStage[] = [
  "checking",
  "downloading",
  "verifying",
  "installing",
  "completed",
  "failed",
];

export const UPDATE_STAGE_LABELS: Record<UpdateDialogStage, string> = {
  checking: "Fetching signed release info",
  downloading: "Downloading signed installer",
  verifying: "Verifying publisher signature",
  installing: "Installing and restarting",
  completed: "Handed to installer",
  failed: "Update failed",
};

export const UPDATE_STEPS: Array<{ id: UpdateActiveStage; label: string; detail: string }> = [
  { id: "checking", label: "Release info", detail: "Fetch signed manifest" },
  { id: "downloading", label: "Download", detail: "Stream installer from GitHub" },
  { id: "verifying", label: "Verify", detail: "Check embedded signing key" },
  { id: "installing", label: "Install", detail: "Launch installer and restart" },
];

export interface UpdateDialogInitial {
  channel: string;
  currentVersion?: string | null;
  version?: string | null;
  releaseNotes?: string | null;
}

export interface UpdateDialogState {
  stage: UpdateDialogStage;
  failedStage: UpdateActiveStage | null;
  channel: string;
  currentVersion: string;
  version: string | null;
  target: string | null;
  endpoint: string | null;
  downloadUrl: string | null;
  fileName: string | null;
  publishedAt: string | null;
  releaseNotes: string;
  bytesDownloaded: number;
  contentLength: number | null;
  percent: number | null;
  speedBytesPerSec: number;
  etaSeconds: number | null;
  elapsedSeconds: number;
  message: string;
  error: string | null;
}

function cleanText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function finiteNonNegative(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
}

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function clampPercent(value: number | null): number | null {
  if (value === null) return null;
  return Math.max(0, Math.min(100, value));
}

function normalizeStage(value: unknown): UpdateDialogStage | null {
  return typeof value === "string" && (KNOWN_STAGES as readonly string[]).includes(value)
    ? (value as UpdateDialogStage)
    : null;
}

export function isUpdateRunning(stage: UpdateDialogStage): boolean {
  return stage !== "completed" && stage !== "failed";
}

export function channelLabel(channel: string): string {
  const normalized = channel.trim().toLowerCase();
  if (normalized === "beta") return "Beta channel";
  if (normalized === "stable") return "Stable channel";
  if (normalized === "auto") return "Automatic channel";
  return channel || "Unknown channel";
}

export function initialUpdateState(input: UpdateDialogInitial): UpdateDialogState {
  const channel = input.channel || "stable";
  const version = cleanText(input.version);
  return {
    stage: "checking",
    failedStage: null,
    channel,
    currentVersion: cleanText(input.currentVersion) ?? "",
    version,
    target: null,
    endpoint: null,
    downloadUrl: null,
    fileName: null,
    publishedAt: null,
    releaseNotes: typeof input.releaseNotes === "string" ? input.releaseNotes : "",
    bytesDownloaded: 0,
    contentLength: null,
    percent: null,
    speedBytesPerSec: 0,
    etaSeconds: null,
    elapsedSeconds: 0,
    message: `Fetching the signed ${channelLabel(channel).toLowerCase()} release manifest from GitHub...`,
    error: null,
  };
}

/**
 * Merge one backend progress event into the dialog state. Fields the backend
 * has not reported yet (for example version or target during the first
 * manifest check) keep their previous or pre-check values.
 */
export function applyUpdateProgress(
  state: UpdateDialogState,
  event: UpdateProgressEvent,
): UpdateDialogState {
  const eventStage = normalizeStage(event.stage);
  const stage = eventStage ?? state.stage;
  const channel = cleanText(event.channel) ?? state.channel;
  const version = cleanText(event.version) ?? state.version;
  const target = cleanText(event.target) ?? state.target;
  const endpoint = cleanText(event.endpoint) ?? state.endpoint;
  const downloadUrl = cleanText(event.download_url) ?? state.downloadUrl;
  const fileName =
    cleanText(event.file_name) ??
    state.fileName ??
    (downloadUrl ? fileNameFromUrl(downloadUrl) : null);
  const publishedAt = cleanText(event.published_at) ?? state.publishedAt;
  const releaseNotes =
    typeof event.release_notes === "string" && event.release_notes.trim()
      ? event.release_notes
      : state.releaseNotes;
  const currentVersion = cleanText(event.current_version) ?? state.currentVersion;

  const bytesDownloaded = finiteNonNegative(event.bytes_downloaded) ?? state.bytesDownloaded;
  const eventTotal = finiteNonNegative(event.content_length);
  const contentLength = eventTotal !== null && eventTotal > 0 ? eventTotal : state.contentLength;
  const elapsedSeconds = finiteNonNegative(event.elapsed_seconds) ?? state.elapsedSeconds;

  let percent: number | null;
  if (stage === "checking") {
    percent = null;
  } else if (stage === "verifying" || stage === "installing" || stage === "completed") {
    percent = 100;
  } else if (stage === "failed") {
    percent = clampPercent(finiteNumber(event.percent)) ?? state.percent;
  } else {
    const computed =
      contentLength !== null && contentLength > 0
        ? (bytesDownloaded / contentLength) * 100
        : null;
    percent = clampPercent(computed ?? finiteNumber(event.percent));
  }

  let speedBytesPerSec = state.speedBytesPerSec;
  const eventSpeed = finiteNonNegative(event.speed_bytes_per_sec);
  if (eventSpeed !== null && (eventSpeed > 0 || stage === "downloading" || stage === "checking")) {
    speedBytesPerSec = eventSpeed;
  }

  const eventEta = finiteNonNegative(event.eta_seconds);
  const computedEta =
    contentLength !== null && contentLength > bytesDownloaded && speedBytesPerSec > 0
      ? (contentLength - bytesDownloaded) / speedBytesPerSec
      : null;
  const etaSeconds = stage === "downloading" ? (eventEta ?? computedEta) : null;

  const failedStage =
    stage === "failed"
      ? state.stage !== "failed" && state.stage !== "completed"
        ? state.stage
        : state.failedStage
      : null;
  const error =
    stage === "failed"
      ? (cleanText(event.error) ??
        cleanText(event.message) ??
        state.error ??
        "The update did not complete.")
      : null;
  const message =
    cleanText(event.message) ??
    (stage === "completed"
      ? "Signed update installed. The workstation will restart if it has not already relaunched."
      : stage === "failed"
        ? (error ?? "The update did not complete.")
        : UPDATE_STAGE_LABELS[stage]);

  return {
    ...state,
    stage,
    failedStage,
    channel,
    currentVersion,
    version,
    target,
    endpoint,
    downloadUrl,
    fileName,
    publishedAt,
    releaseNotes,
    bytesDownloaded,
    contentLength,
    percent,
    speedBytesPerSec,
    etaSeconds,
    elapsedSeconds,
    message,
    error,
  };
}

export function fileNameFromUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    const segment = parsed.pathname.split("/").filter(Boolean).pop();
    return segment ? decodeURIComponent(segment) : null;
  } catch {
    const segment = url.split("?")[0].split("#")[0].split("/").filter(Boolean).pop();
    return segment || null;
  }
}

export function formatUpdateSpeed(bytesPerSecond: number | null | undefined): string {
  if (
    typeof bytesPerSecond !== "number" ||
    !Number.isFinite(bytesPerSecond) ||
    bytesPerSecond <= 0
  ) {
    return "—";
  }
  return `${formatBytes(bytesPerSecond)}/s`;
}

export function formatEta(seconds: number | null | undefined): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "—";
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  const remainder = total % 60;
  if (minutes < 60) return `${minutes}m ${String(remainder).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
}

export function formatElapsed(seconds: number | null | undefined): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "0.0s";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const total = Math.floor(seconds);
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

export function progressWidth(percent: number | null): string {
  if (percent === null) return "0%";
  return `${Math.max(0, Math.min(100, percent)).toFixed(1)}%`;
}
