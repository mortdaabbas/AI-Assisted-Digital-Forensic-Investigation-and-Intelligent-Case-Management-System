import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  AlertTriangle,
  CheckCircle2,
  CloudDownload,
  Download,
  Loader2,
  RefreshCw,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatBytes, formatDateTime } from "@/lib/format";
import { parseReleaseNotes } from "@/lib/changelog";
import {
  applyUpdateProgress,
  channelLabel,
  formatElapsed,
  formatEta,
  formatUpdateSpeed,
  initialUpdateState,
  isUpdateRunning,
  progressWidth,
  UPDATE_STEPS,
  UPDATE_STAGE_LABELS,
  type UpdateActiveStage,
  type UpdateDialogInitial,
  type UpdateDialogState,
  type UpdateDialogStage,
} from "@/lib/updateProgress";
import type { UpdateChannelPreference, UpdateProgressEvent } from "@/types";

function defaultInstall(channel: string): Promise<void> {
  return api.installUpdate(channel as UpdateChannelPreference);
}

interface ProcessLogEntry {
  stage: UpdateDialogStage;
  message: string;
  elapsedSeconds: number;
  bytesDownloaded: number;
  contentLength: number | null;
  speedBytesPerSec: number;
}

interface DialogModel {
  state: UpdateDialogState;
  history: ProcessLogEntry[];
}

function logEntry(state: UpdateDialogState): ProcessLogEntry {
  return {
    stage: state.stage,
    message: state.message,
    elapsedSeconds: state.elapsedSeconds,
    bytesDownloaded: state.bytesDownloaded,
    contentLength: state.contentLength,
    speedBytesPerSec: state.speedBytesPerSec,
  };
}

function mergeModel(previous: DialogModel, event: UpdateProgressEvent): DialogModel {
  const next = applyUpdateProgress(previous.state, event);
  const changed =
    next.stage !== previous.state.stage ||
    next.message !== previous.state.message ||
    next.error !== previous.state.error;
  return changed ? { state: next, history: [...previous.history, logEntry(next)] } : { ...previous, state: next };
}

function failModel(previous: DialogModel, message: string): DialogModel {
  if (previous.state.stage === "failed" || previous.state.stage === "completed") return previous;
  const next: UpdateDialogState = {
    ...previous.state,
    stage: "failed",
    failedStage:
      previous.state.stage === "checking" ||
      previous.state.stage === "downloading" ||
      previous.state.stage === "verifying" ||
      previous.state.stage === "installing"
        ? previous.state.stage
        : null,
    error: message,
    message,
    etaSeconds: null,
  };
  return { state: next, history: [...previous.history, logEntry(next)] };
}

function completeModel(previous: DialogModel): DialogModel {
  if (previous.state.stage === "failed" || previous.state.stage === "completed") return previous;
  const next = applyUpdateProgress(previous.state, {
    stage: "completed",
    channel: previous.state.channel,
    current_version: previous.state.currentVersion,
    version: previous.state.version,
    target: previous.state.target,
    endpoint: previous.state.endpoint,
    download_url: previous.state.downloadUrl,
    file_name: previous.state.fileName,
    published_at: previous.state.publishedAt,
    release_notes: previous.state.releaseNotes,
    bytes_downloaded: previous.state.bytesDownloaded,
    content_length: previous.state.contentLength,
    percent: 100,
    speed_bytes_per_sec: previous.state.speedBytesPerSec,
    eta_seconds: null,
    elapsed_seconds: previous.state.elapsedSeconds,
    message:
      "Signed update installed. The workstation will restart if it has not already relaunched.",
    error: null,
  });
  return { state: next, history: [...previous.history, logEntry(next)] };
}

export interface UpdateInstallDialogProps extends UpdateDialogInitial {
  /** Preference sent to the backend command ("auto", "stable" or "beta"). */
  requestedChannel?: string;
  preview?: boolean;
  onClose: (result: { stage: UpdateDialogStage; message: string; error: string | null }) => void;
  /** Test seam: override the command invocation. */
  install?: (channel: string) => Promise<void>;
  /** Test seam: override event subscription. */
  subscribe?: (handler: (event: UpdateProgressEvent) => void) => Promise<() => void>;
}

function stepState(
  stepId: UpdateActiveStage,
  state: UpdateDialogState,
): "pending" | "active" | "done" | "failed" {
  const order: UpdateActiveStage[] = ["checking", "downloading", "verifying", "installing"];
  if (state.stage === "failed") {
    if (state.failedStage === stepId) return "failed";
    if (state.failedStage === null) return "pending";
    return order.indexOf(stepId) < order.indexOf(state.failedStage) ? "done" : "pending";
  }
  if (state.stage === "completed") return "done";
  const currentIndex = order.indexOf(state.stage);
  const index = order.indexOf(stepId);
  if (index < currentIndex) return "done";
  if (index === currentIndex) return "active";
  return "pending";
}

function stageIcon(stage: UpdateDialogStage) {
  switch (stage) {
    case "completed":
      return <CheckCircle2 className="h-5 w-5 text-mint-300" />;
    case "failed":
      return <AlertTriangle className="h-5 w-5 text-coral-300" />;
    case "downloading":
      return <Download className="h-5 w-5 text-pulse-300" />;
    case "verifying":
      return <ShieldCheck className="h-5 w-5 text-pulse-300" />;
    case "installing":
      return <RefreshCw className="h-5 w-5 animate-spin text-bronze-300" />;
    default:
      return <CloudDownload className="h-5 w-5 text-pulse-300" />;
  }
}

export function UpdateInstallDialog({
  channel,
  currentVersion,
  version,
  releaseNotes,
  requestedChannel,
  preview = false,
  onClose,
  install,
  subscribe,
}: UpdateInstallDialogProps) {
  const [model, setModel] = useState<DialogModel>(() => {
    const initial = initialUpdateState({ channel, currentVersion, version, releaseNotes });
    return { state: initial, history: [logEntry(initial)] };
  });
  const state = model.state;
  const history = model.history;
  const stateRef = useRef(state);
  stateRef.current = state;
  const disposedRef = useRef(false);
  const unlistenRef = useRef<(() => void) | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const installRef = useRef<(channel: string) => Promise<void>>(install ?? defaultInstall);
  installRef.current = install ?? defaultInstall;
  const subscribeRef = useRef(subscribe ?? api.subscribeUpdateEvents);
  subscribeRef.current = subscribe ?? api.subscribeUpdateEvents;

  const applyEvent = useCallback((event: UpdateProgressEvent) => {
    if (disposedRef.current) return;
    setModel((previous) => mergeModel(previous, event));
  }, []);

  const failLocally = useCallback((message: string) => {
    if (disposedRef.current) return;
    setModel((previous) => failModel(previous, message));
  }, []);

  useEffect(() => {
    disposedRef.current = false;
    if (preview) {
      failLocally("Updates can only be installed in the desktop app.");
      return () => {
        disposedRef.current = true;
      };
    }

    let cancelled = false;
    const start = async () => {
      try {
        const unlisten = await subscribeRef.current(applyEvent);
        if (cancelled || disposedRef.current) {
          unlisten();
          return;
        }
        unlistenRef.current = unlisten;
        await installRef.current(requestedChannel || channel);
        if (cancelled || disposedRef.current) return;
        // The Windows installer normally exits this process before the command
        // resolves. If it does resolve, only mark completion when the backend
        // did not already report a failure.
        setModel((previous) => completeModel(previous));
      } catch (error) {
        if (cancelled || disposedRef.current) return;
        const message = error instanceof Error ? error.message : String(error);
        failLocally(message || "The update did not complete.");
      }
    };
    void start();

    return () => {
      cancelled = true;
      disposedRef.current = true;
      const unlisten = unlistenRef.current;
      unlistenRef.current = null;
      if (unlisten) unlisten();
    };
  }, [applyEvent, channel, failLocally, preview, requestedChannel]);

  const running = isUpdateRunning(state.stage);

  const requestClose = () => {
    if (running) return;
    onCloseRef.current({
      stage: stateRef.current.stage,
      message: stateRef.current.message,
      error: stateRef.current.error,
    });
  };

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !isUpdateRunning(stateRef.current.stage)) {
        requestClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
    // requestClose reads current state from refs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, []);

  const releaseNotesItems = useMemo(() => parseReleaseNotes(state.releaseNotes), [state.releaseNotes]);
  const percent = state.percent;
  const progressLabel = UPDATE_STAGE_LABELS[state.stage];
  const totalKnown = state.contentLength !== null && state.contentLength > 0;
  const bytesText = totalKnown
    ? `${formatBytes(state.bytesDownloaded)} / ${formatBytes(state.contentLength)}`
    : `${formatBytes(state.bytesDownloaded)} downloaded`;

  return createPortal(
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-ink-950/80 p-4 backdrop-blur-sm"
      data-testid="update-progress-overlay"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="update-dialog-title"
        aria-describedby="update-dialog-summary"
        className="panel flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden p-5 sm:p-6"
      >
        <div className="flex shrink-0 items-start justify-between gap-4">
          <div className="flex min-w-0 items-start gap-3">
            <span
              className={cn(
                "mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border",
                state.stage === "failed"
                  ? "border-coral-400/25 bg-coral-500/10"
                  : state.stage === "completed"
                    ? "border-mint-400/25 bg-mint-400/10"
                    : "border-pulse-400/25 bg-pulse-400/10",
              )}
            >
              {stageIcon(state.stage)}
            </span>
            <div className="min-w-0">
              <div className="eyebrow text-[9.5px] text-bronze-300/90">Signed application update</div>
              <h3 id="update-dialog-title" className="display mt-1 truncate text-lg font-semibold text-mist-50">
                {state.stage === "failed"
                  ? "Update did not complete"
                  : state.stage === "completed"
                    ? `Update v${state.version || ""} handed to installer`
                    : `Installing update${state.version ? ` v${state.version}` : ""}`}
              </h3>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[10.5px] text-mist-400">
                <span className="rounded-md border border-bronze-300/20 bg-bronze-400/10 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-bronze-200">
                  {channelLabel(state.channel)}
                </span>
                {state.currentVersion && (
                  <span className="font-mono">
                    v{state.currentVersion} {"->"} v{state.version || "latest"}
                  </span>
                )}
                {state.target && <span className="font-mono">{state.target}</span>}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost !p-1.5"
            onClick={requestClose}
            disabled={running}
            aria-label="Close update progress dialog"
            title={running ? "Keep this window open while the update is running" : "Close"}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain pr-1 text-xs leading-relaxed text-mist-300">
          <div
            id="update-dialog-summary"
            className={cn(
              "flex items-start gap-2 rounded-xl border px-3 py-2.5 text-[11px] leading-relaxed",
              state.stage === "failed"
                ? "border-coral-400/20 bg-coral-500/8 text-coral-200"
                : state.stage === "completed"
                  ? "border-mint-400/20 bg-mint-400/[0.05] text-mint-200"
                  : "border-white/8 bg-white/[0.025] text-mist-200",
            )}
            role={state.stage === "failed" ? "alert" : "status"}
          >
            {state.stage === "failed" ? (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            ) : state.stage === "completed" ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            ) : (
              <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin" />
            )}
            <span className="min-w-0 break-words">
              {state.stage === "failed" ? state.error || state.message : state.message}
            </span>
          </div>

          <div className="rounded-xl border border-white/8 bg-ink-950/45 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[11px] font-semibold text-mist-100">{progressLabel}</div>
              <div className="font-mono text-[11px] text-mist-200" data-testid="update-progress-percent">
                {percent === null ? "In progress" : `${percent.toFixed(1)}%`}
              </div>
            </div>
            <div
              className="mt-2 h-2 overflow-hidden rounded-full bg-white/8"
              role="progressbar"
              aria-label="Update progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent === null ? undefined : Math.round(percent)}
              data-testid="update-progress-bar"
            >
              {percent === null ? (
                state.stage === "failed" ? (
                  <div className="h-full w-full rounded-full bg-coral-400/30" />
                ) : (
                  <div className="shimmer h-full w-full rounded-full" />
                )
              ) : (
                <div
                  className={cn(
                    "h-full rounded-full transition-[width] duration-300",
                    state.stage === "failed"
                      ? "bg-gradient-to-r from-coral-500 to-coral-300"
                      : state.stage === "completed"
                        ? "bg-gradient-to-r from-mint-500 to-mint-300"
                        : "bg-gradient-to-r from-pulse-500 via-pulse-400 to-pulse-200",
                  )}
                  style={{ width: progressWidth(percent) }}
                />
              )}
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-4">
              <div className="rounded-lg border border-white/6 bg-white/[0.02] px-2.5 py-2">
                <div className="text-[9.5px] uppercase tracking-wide text-mist-500">Downloaded</div>
                <div className="mt-0.5 font-mono text-[10.5px] text-mist-100" data-testid="update-bytes">
                  {bytesText}
                </div>
              </div>
              <div className="rounded-lg border border-white/6 bg-white/[0.02] px-2.5 py-2">
                <div className="text-[9.5px] uppercase tracking-wide text-mist-500">Speed</div>
                <div className="mt-0.5 font-mono text-[10.5px] text-mist-100" data-testid="update-speed">
                  {state.stage === "downloading" || state.stage === "verifying" || state.stage === "installing" || state.stage === "completed"
                    ? formatUpdateSpeed(state.speedBytesPerSec)
                    : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-white/6 bg-white/[0.02] px-2.5 py-2">
                <div className="text-[9.5px] uppercase tracking-wide text-mist-500">ETA</div>
                <div className="mt-0.5 font-mono text-[10.5px] text-mist-100" data-testid="update-eta">
                  {state.stage === "downloading" ? formatEta(state.etaSeconds) : "—"}
                </div>
              </div>
              <div className="rounded-lg border border-white/6 bg-white/[0.02] px-2.5 py-2">
                <div className="text-[9.5px] uppercase tracking-wide text-mist-500">Elapsed</div>
                <div className="mt-0.5 font-mono text-[10.5px] text-mist-100" data-testid="update-elapsed">
                  {formatElapsed(state.elapsedSeconds)}
                </div>
              </div>
            </div>
          </div>

          <ol className="grid gap-2 sm:grid-cols-4" aria-label="Update stages">
            {UPDATE_STEPS.map((step, index) => {
              const status = stepState(step.id, state);
              return (
                <li
                  key={step.id}
                  data-testid={`update-step-${step.id}`}
                  data-state={status}
                  className={cn(
                    "rounded-xl border px-2.5 py-2.5",
                    status === "active"
                      ? "border-pulse-400/35 bg-pulse-400/[0.08]"
                      : status === "done"
                        ? "border-mint-400/20 bg-mint-400/[0.045]"
                        : status === "failed"
                          ? "border-coral-400/30 bg-coral-500/[0.08]"
                          : "border-white/6 bg-white/[0.015] opacity-65",
                  )}
                >
                  <div className="flex items-center gap-1.5">
                    {status === "done" ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-mint-300" />
                    ) : status === "failed" ? (
                      <XCircle className="h-3.5 w-3.5 shrink-0 text-coral-300" />
                    ) : status === "active" ? (
                      <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-pulse-300" />
                    ) : (
                      <span className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border border-white/20 font-mono text-[8px] text-mist-500">
                        {index + 1}
                      </span>
                    )}
                    <span
                      className={cn(
                        "text-[10.5px] font-semibold",
                        status === "active" ? "text-pulse-100" : status === "done" ? "text-mint-100" : status === "failed" ? "text-coral-200" : "text-mist-400",
                      )}
                    >
                      {step.label}
                    </span>
                  </div>
                  <div className="mt-1 text-[9.5px] leading-snug text-mist-500">{step.detail}</div>
                </li>
              );
            })}
          </ol>

          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <div className="rounded-xl border border-white/6 bg-white/[0.018] p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">Release</div>
              <dl className="mt-2 space-y-1.5 text-[10.5px]">
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Version</dt>
                  <dd className="min-w-0 break-words font-mono text-mist-100">
                    {state.version ? `v${state.version}` : "resolving..."}
                    {state.currentVersion ? ` (from v${state.currentVersion})` : ""}
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Channel</dt>
                  <dd className="min-w-0 break-words text-mist-200">{channelLabel(state.channel)}</dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Published</dt>
                  <dd className="min-w-0 break-words text-mist-200">
                    {state.publishedAt ? formatDateTime(state.publishedAt) : "not reported"}
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Target</dt>
                  <dd className="min-w-0 break-words font-mono text-mist-200">{state.target || "not reported"}</dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Installer</dt>
                  <dd className="min-w-0 break-all font-mono text-mist-200" data-testid="update-file-name">
                    {state.fileName || "resolving..."}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="rounded-xl border border-white/6 bg-white/[0.018] p-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">
                Fetch / download / install details
              </div>
              <dl className="mt-2 space-y-1.5 text-[10.5px]">
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Manifest</dt>
                  <dd className="min-w-0 break-all font-mono text-[9.5px] text-mist-300" data-testid="update-endpoint">
                    {state.endpoint || "resolving..."}
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Download URL</dt>
                  <dd className="min-w-0 break-all font-mono text-[9.5px] text-mist-300" data-testid="update-download-url">
                    {state.downloadUrl || "resolving..."}
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Signature</dt>
                  <dd className="min-w-0 text-mist-200">
                    {state.stage === "checking" || state.stage === "downloading"
                      ? "Pending verification with embedded updater public key"
                      : state.stage === "failed" && (state.failedStage === "checking" || state.failedStage === "downloading")
                        ? "Not verified"
                        : state.stage === "failed"
                          ? "Verification did not complete"
                          : "Verified with embedded updater public key"}
                  </dd>
                </div>
                <div className="flex gap-2">
                  <dt className="w-24 shrink-0 text-mist-500">Transfer</dt>
                  <dd className="min-w-0 text-mist-200">
                    {totalKnown
                      ? `${formatBytes(state.bytesDownloaded)} of ${formatBytes(state.contentLength)}`
                      : `${formatBytes(state.bytesDownloaded)} received`}
                    {state.speedBytesPerSec > 0 ? ` at ${formatUpdateSpeed(state.speedBytesPerSec)}` : ""}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          <div className="rounded-xl border border-white/6 bg-white/[0.018] p-3.5">
            <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">
              Version notes & changelog
            </div>
            {releaseNotesItems.length > 0 ? (
              <ul className="mt-2 space-y-1.5">
                {releaseNotesItems.map((change, index) => (
                  <li key={index} className="flex gap-2 text-[10.5px] leading-relaxed text-mist-300">
                    <span className="mt-[6px] h-1 w-1 shrink-0 rounded-full bg-bronze-300" aria-hidden="true" />
                    <span>{change}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-2 text-[10.5px] leading-relaxed text-mist-500">
                {state.stage === "checking"
                  ? "Release notes will appear after the signed manifest is fetched."
                  : "The signed release manifest did not include release notes."}
              </p>
            )}
          </div>

          <details className="rounded-xl border border-white/6 bg-white/[0.018] p-3.5" open>
            <summary className="cursor-pointer text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">
              Process log ({history.length})
            </summary>
            <ol className="mt-2 space-y-1.5 font-mono text-[9.5px] leading-relaxed text-mist-400" data-testid="update-process-log">
              {history.map((entry, index) => (
                <li key={index} className="flex gap-2">
                  <span className="shrink-0 text-mist-500">[{formatElapsed(entry.elapsedSeconds)}]</span>
                  <span
                    className={cn(
                      "shrink-0 uppercase",
                      entry.stage === "failed"
                        ? "text-coral-300"
                        : entry.stage === "completed"
                          ? "text-mint-300"
                          : "text-pulse-300",
                    )}
                  >
                    {entry.stage}
                  </span>
                  <span className="min-w-0 break-words text-mist-300">{entry.message}</span>
                </li>
              ))}
            </ol>
          </details>

          <p className="text-[10px] leading-relaxed text-mist-500">
            No evidence, data packs or workspace files are uploaded. The signed installer is launched only after
            signature verification; closing this window is disabled while the update is running.
          </p>
        </div>

        <div className="mt-5 flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-4">
          <div className="text-[10px] text-mist-500">
            {running ? "Keep this window open. The installer will restart the workstation." : state.stage === "failed" ? "Nothing was installed. Review the error above before retrying." : "Update handed off to the signed installer."}
          </div>
          <button
            type="button"
            className="btn !py-1.5 !text-[11px]"
            onClick={requestClose}
            disabled={running}
          >
            {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            {running ? "Updating..." : "Close"}
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
