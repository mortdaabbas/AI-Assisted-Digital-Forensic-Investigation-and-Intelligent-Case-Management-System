import { useState } from "react";
import { ChevronUp, TerminalSquare } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useJobStore } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { cn } from "@/lib/cn";

/** Persistent console dock: a slim live strip that expands into the full engine console. */
export function JobDock() {
  const jobs = useJobStore((state) => state.jobs);
  const activeJobId = useJobStore((state) => state.activeJobId);
  const clearJob = useJobStore((state) => state.clearJob);
  const [expanded, setExpanded] = useState(false);
  const job = activeJobId ? jobs[activeJobId] : undefined;

  if (!job) return null;
  const running = job.status === "running";

  return (
    <>
      <div className="pointer-events-none fixed inset-x-0 bottom-0 z-40 flex justify-center px-4 pb-4 lg:pl-[280px]">
        <button
          type="button"
          onClick={() => setExpanded(true)}
          className="pointer-events-auto flex w-full max-w-2xl items-center gap-3 rounded-2xl border border-white/10 bg-ink-900/95 px-4 py-3 text-left shadow-[0_24px_80px_-20px_rgba(0,0,0,0.9)] backdrop-blur-xl transition hover:border-pulse-400/35"
        >
          <div className={cn("flex h-9 w-9 items-center justify-center rounded-xl border", running ? "border-pulse-400/25 bg-pulse-400/10 text-pulse-300" : job.status === "failed" ? "border-coral-400/25 bg-coral-500/10 text-coral-300" : "border-mint-400/25 bg-mint-400/10 text-mint-300")}>
            <TerminalSquare className={cn("h-4 w-4", running && "animate-pulse")} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-3">
              <span className="truncate text-xs font-semibold text-mist-100">{job.title}</span>
              <span className="font-mono text-[10px] uppercase tracking-wider text-mist-400">{job.status} · {job.phaseLabel}</span>
            </div>
            <div className="mt-2 h-1 overflow-hidden rounded-full bg-white/6">
              <div
                className={cn("h-full rounded-full transition-all duration-500", job.status === "failed" ? "bg-coral-400" : job.status === "succeeded" ? "bg-mint-400" : "shimmer bg-pulse-400/60")}
                style={{ width: job.progress !== null ? `${Math.round(job.progress * 100)}%` : running ? "38%" : "100%" }}
              />
            </div>
          </div>
          <ChevronUp className="h-4 w-4 shrink-0 text-mist-400" />
        </button>
      </div>

      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[70] flex items-end justify-center bg-ink-950/70 p-4 backdrop-blur-sm sm:items-center"
          >
            <button type="button" aria-label="Close console overlay" className="absolute inset-0" onClick={() => setExpanded(false)} />
            <motion.div
              initial={{ y: 24, opacity: 0, scale: 0.98 }}
              animate={{ y: 0, opacity: 1, scale: 1 }}
              exit={{ y: 18, opacity: 0, scale: 0.98 }}
              className="relative w-full max-w-4xl"
            >
              <JobConsole job={job} onClose={() => setExpanded(false)} maxHeight={380} />
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </>
  );
}
