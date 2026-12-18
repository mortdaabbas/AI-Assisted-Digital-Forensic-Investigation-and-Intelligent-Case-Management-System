import { create } from "zustand";
import { api } from "@/lib/api";
import type { JobEvent } from "@/types";

export type JobStatus = "running" | "succeeded" | "failed" | "cancelled";

export interface JobState {
  jobId: string;
  kind: string;
  title: string;
  status: JobStatus;
  phase: string;
  phaseLabel: string;
  progress: number | null;
  logs: Array<{ ts: string; level: string; message: string }>;
  result: unknown;
  error: string | null;
  startedAt: number;
  finishedAt: number | null;
}

interface JobStoreState {
  jobs: Record<string, JobState>;
  activeJobId: string | null;
  order: string[];
  startJob: (kind: string, title: string, payload: Record<string, unknown>) => Promise<string | null>;
  cancelJob: (jobId?: string) => Promise<void>;
  handleEvent: (event: JobEvent) => void;
  clearJob: (jobId: string) => void;
  reset: () => void;
}

let unsubscribe: (() => void) | null = null;

function nowLabel(): string {
  return new Date().toLocaleTimeString(undefined, { hour12: false });
}

export const useJobStore = create<JobStoreState>((set, get) => ({
  jobs: {},
  activeJobId: null,
  order: [],

  startJob: async (kind, title, payload) => {
    // Subscribe once to the Tauri job event stream.
    if (!unsubscribe) {
      unsubscribe = await api.subscribeJobEvents((event) => get().handleEvent(event));
    }
    try {
      const { job_id } = await api.startJob(kind, payload);
      const job: JobState = {
        jobId: job_id,
        kind,
        title,
        status: "running",
        phase: "queued",
        phaseLabel: "Queued",
        progress: null,
        logs: [],
        result: null,
        error: null,
        startedAt: Date.now(),
        finishedAt: null,
      };
      set((state) => ({
        jobs: { ...state.jobs, [job_id]: job },
        activeJobId: job_id,
        order: [job_id, ...state.order.filter((id) => id !== job_id)],
      }));
      return job_id;
    } catch (error) {
      // A local synthetic failed job keeps the console honest when the engine is unavailable.
      const jobId = `local-${Date.now()}`;
      const message = error instanceof Error ? error.message : String(error);
      const job: JobState = {
        jobId,
        kind,
        title,
        status: "failed",
        phase: "unavailable",
        phaseLabel: "Engine unavailable",
        progress: null,
        logs: [{ ts: nowLabel(), level: "error", message }],
        result: null,
        error: message,
        startedAt: Date.now(),
        finishedAt: Date.now(),
      };
      set((state) => ({
        jobs: { ...state.jobs, [jobId]: job },
        activeJobId: jobId,
        order: [jobId, ...state.order.filter((id) => id !== jobId)],
      }));
      return null;
    }
  },

  cancelJob: async (jobId) => {
    const id = jobId || get().activeJobId;
    if (!id) return;
    try {
      await api.cancelJob(id);
    } catch {
      /* the process may already have exited */
    }
    set((state) => {
      const job = state.jobs[id];
      if (!job || job.status !== "running") return state;
      return {
        jobs: {
          ...state.jobs,
          [id]: {
            ...job,
            status: "cancelled",
            phaseLabel: "Cancelled",
            finishedAt: Date.now(),
            logs: [...job.logs, { ts: nowLabel(), level: "warn", message: "Cancellation requested." }],
          },
        },
      };
    });
  },

  handleEvent: (event) => {
    if (!event || !event.job_id) return;
    const id = event.job_id;
    set((state) => {
      const existing = state.jobs[id];
      if (!existing) return state;
      let next: JobState = { ...existing };
      if (event.type === "phase") {
        next.phase = String(event.phase || next.phase);
        next.phaseLabel = String(event.label || event.phase || next.phaseLabel);
        if (typeof event.progress === "number") next.progress = event.progress;
      } else if (event.type === "progress") {
        if (typeof event.progress === "number") next.progress = Math.max(0, Math.min(1, event.progress));
        if (event.label) next.phaseLabel = String(event.label);
      } else if (event.type === "log") {
        next.logs = [
          ...next.logs,
          {
            ts: nowLabel(),
            level: String(event.level || "info"),
            message: String(event.message || ""),
          },
        ];
      } else if (event.type === "result") {
        next.result = event.data;
      } else if (event.type === "error") {
        next.error = String(event.message || "Job failed");
        next.logs = [...next.logs, { ts: nowLabel(), level: "error", message: next.error }];
      } else if (event.type === "done") {
        next.status = event.ok === false ? "failed" : "succeeded";
        next.finishedAt = Date.now();
        next.phaseLabel = event.ok === false ? "Failed" : "Completed";
        if (event.ok !== false) next.progress = 1;
      }
      if (event.type === "done") {
        window.setTimeout(() => {
          window.dispatchEvent(
            new CustomEvent("workstation:job-finished", {
              detail: { jobId: id, kind: existing.kind, ok: event.ok !== false },
            }),
          );
        }, 0);
      }
      return { jobs: { ...state.jobs, [id]: next } };
    });
  },

  clearJob: (jobId) => {
    set((state) => {
      const jobs = { ...state.jobs };
      delete jobs[jobId];
      return {
        jobs,
        order: state.order.filter((id) => id !== jobId),
        activeJobId: state.activeJobId === jobId ? state.order.find((id) => id !== jobId) || null : state.activeJobId,
      };
    });
  },

  reset: () => set({ jobs: {}, activeJobId: null, order: [] }),
}));
