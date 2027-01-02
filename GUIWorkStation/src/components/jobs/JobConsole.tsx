import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Copy, Download, Loader2, Square, TerminalSquare, X } from "lucide-react";
import { useJobStore, type JobState } from "@/store/jobs";
import { cn } from "@/lib/cn";
import { ProgressBar } from "@/components/ui/Meter";
import { useAppStore } from "@/store/app";
import { humanize } from "@/lib/format";

const LEVEL_STYLES: Record<string, string> = {
  info: "text-mist-300",
  debug: "text-mist-500",
  warn: "text-amber-300",
  warning: "text-amber-300",
  error: "text-coral-300",
  success: "text-mint-300",
  phase: "text-pulse-200",
};

function logTone(level: string): string {
  return LEVEL_STYLES[level.toLowerCase()] || LEVEL_STYLES.info;
}

export function JobConsole({ job, onClose, className, maxHeight = 300 }: { job: JobState; onClose?: () => void; className?: string; maxHeight?: number }) {
  const logRef = useRef<HTMLDivElement>(null);
  const follow = useAppStore((state) => state.settings.consoleFollow);
  const cancelJob = useJobStore((state) => state.cancelJob);
  const [copied, setCopied] = useState(false);
  const [paused, setPaused] = useState(false);
  const [, setClockTick] = useState(0);

  useEffect(() => {
    if (follow && !paused && logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [job.logs.length, follow, paused]);

  useEffect(() => {
    if (job.status !== "running") return;
    const timer = window.setInterval(() => setClockTick((value) => value + 1), 1000);
    return () => window.clearInterval(timer);
  }, [job.status]);

  const logText = useMemo(
    () => job.logs.map((entry) => `[${entry.ts}] [${entry.level.toUpperCase()}] ${entry.message}`).join("\n"),
    [job.logs],
  );

  const copyLogs = async () => {
    try {
      await navigator.clipboard.writeText(logText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* ignore */
    }
  };

  const downloadLogs = () => {
    const blob = new Blob([logText || "(no log output)"], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${job.kind.replace(/\./g, "-")}-${job.jobId}.log`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const running = job.status === "running";
  const duration = ((job.finishedAt || Date.now()) - job.startedAt) / 1000;

  return (
    <div className={cn("overflow-hidden rounded-2xl border border-fg/9 bg-ink-950", className)}>
      <div className="flex flex-wrap items-center gap-3 border-b border-fg/7 bg-gradient-to-r from-pulse-400/[0.07] via-transparent to-transparent px-4 py-3">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-pulse-400/20 bg-pulse-400/10 text-pulse-300">
          {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <TerminalSquare className="h-4 w-4" />}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13px] font-semibold text-mist-50">{job.title}</div>
          <div className="mt-0.5 flex items-center gap-2 font-mono text-[10px] text-mist-500">
            <span>{job.kind}</span>
            <span>·</span>
            <span>{job.phaseLabel}</span>
            <span>·</span>
            <span>{duration.toFixed(1)}s</span>
          </div>
        </div>
        <span
          className={cn(
            "rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider",
            job.status === "running" && "border-pulse-400/30 bg-pulse-400/10 text-pulse-200",
            job.status === "succeeded" && "border-mint-400/30 bg-mint-400/10 text-mint-300",
            job.status === "failed" && "border-coral-400/30 bg-coral-500/10 text-coral-300",
            job.status === "cancelled" && "border-amber-400/30 bg-amber-400/10 text-amber-300",
          )}
        >
          {job.status}
        </span>
        {running && (
          <button type="button" onClick={() => cancelJob(job.jobId)} className="btn btn-danger !px-2.5 !py-1.5 !text-[11px]">
            <Square className="h-3 w-3" /> Cancel
          </button>
        )}
        {onClose && (
          <button type="button" onClick={onClose} className="icon-btn !h-8 !w-8" aria-label="Close console">
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      <div className="border-b border-fg/6 px-4 py-3">
        <ProgressBar value={job.progress} label={`${humanize(job.phase)} — ${job.phaseLabel}`} indeterminate={running && job.progress === null} />
      </div>

      <div className="relative">
        <div
          ref={logRef}
          onScroll={(event) => {
            const target = event.currentTarget;
            const atBottom = target.scrollHeight - target.scrollTop - target.clientHeight < 26;
            setPaused(!atBottom);
          }}
          className="scroll-slim overflow-y-auto px-4 py-3 font-mono text-[11.5px] leading-[1.75]"
          style={{ maxHeight, backgroundImage: "linear-gradient(color-mix(in srgb, var(--fw-fg) 1.8%, transparent) 1px, transparent 1px)", backgroundSize: "100% 22px" }}
        >
          {job.logs.length === 0 ? (
            <div className="text-mist-500">
              <span className="text-pulse-300">›</span> Waiting for engine output…
            </div>
          ) : (
            job.logs.map((entry, index) => (
              <div key={`${entry.ts}-${index}`} className="flex gap-2">
                <span className="shrink-0 select-none text-mist-600">{entry.ts}</span>
                <span className={cn("shrink-0 select-none uppercase", logTone(entry.level))}>{entry.level.padEnd(5, " ")}</span>
                <span className={cn("min-w-0 whitespace-pre-wrap break-words", logTone(entry.level))}>{entry.message}</span>
              </div>
            ))
          )}
        </div>
        {paused && running && (
          <button type="button" onClick={() => { setPaused(false); if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }} className="absolute bottom-2 right-3 rounded-lg border border-pulse-400/25 bg-ink-900/95 px-2.5 py-1 text-[10px] font-semibold text-pulse-200 shadow-lg">
            Follow output
          </button>
        )}
      </div>

      <div className="flex items-center justify-between gap-2 border-t border-fg/6 bg-fg/[0.018] px-3 py-2">
        <span className="font-mono text-[10px] text-mist-500">job {job.jobId.slice(0, 18)}</span>
        <div className="flex items-center gap-1">
          <button type="button" onClick={copyLogs} className="btn btn-ghost !px-2.5 !py-1.5 !text-[11px]">
            {copied ? <Check className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />} {copied ? "Copied" : "Copy"}
          </button>
          <button type="button" onClick={downloadLogs} className="btn btn-ghost !px-2.5 !py-1.5 !text-[11px]">
            <Download className="h-3 w-3" /> Save log
          </button>
        </div>
      </div>
    </div>
  );
}
