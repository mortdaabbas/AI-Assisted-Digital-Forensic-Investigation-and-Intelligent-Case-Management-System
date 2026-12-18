import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "@/lib/api";
import { useJobStore, type JobState } from "@/store/jobs";

function seedJob(overrides: Partial<JobState> = {}): JobState {
  const job: JobState = {
    jobId: "job-1",
    kind: "test_single",
    title: "Test single capture",
    status: "running",
    phase: "queued",
    phaseLabel: "Queued",
    progress: null,
    logs: [],
    result: null,
    error: null,
    startedAt: Date.now(),
    finishedAt: null,
    ...overrides,
  };
  useJobStore.setState({
    jobs: { [job.jobId]: job },
    activeJobId: job.jobId,
    order: [job.jobId],
  });
  return job;
}

describe("job store event protocol", () => {
  beforeEach(() => {
    useJobStore.getState().reset();
    vi.restoreAllMocks();
  });

  it("ignores events without a job_id or for unknown jobs", () => {
    seedJob();
    useJobStore.getState().handleEvent({ type: "log", message: "global noise" });
    useJobStore.getState().handleEvent({ type: "log", job_id: "other", message: "other job" });
    const job = useJobStore.getState().jobs["job-1"];
    expect(job.logs).toHaveLength(0);
    expect(job.status).toBe("running");
  });

  it("streams phase, progress, logs and result into the target job", () => {
    seedJob();
    const store = useJobStore.getState();
    store.handleEvent({ type: "phase", job_id: "job-1", phase: "validate", label: "Validating schema", progress: 0.1 });
    store.handleEvent({ type: "progress", job_id: "job-1", progress: 0.42, label: "Validating rows" });
    store.handleEvent({ type: "log", job_id: "job-1", level: "info", message: "hash verified" });
    store.handleEvent({ type: "result", job_id: "job-1", data: { verdict: "BENIGN" } });

    const job = useJobStore.getState().jobs["job-1"];
    expect(job.phase).toBe("validate");
    expect(job.phaseLabel).toBe("Validating rows");
    expect(job.progress).toBeCloseTo(0.42);
    expect(job.logs.map((line) => line.message)).toEqual(["hash verified"]);
    expect(job.result).toEqual({ verdict: "BENIGN" });
    expect(job.status).toBe("running");
  });

  it("marks done events as succeeded or failed and emits a completion event", async () => {
    seedJob();
    const finished: unknown[] = [];
    const listener = (event: Event) => finished.push((event as CustomEvent).detail);
    window.addEventListener("workstation:job-finished", listener);
    useJobStore.getState().handleEvent({ type: "done", job_id: "job-1", ok: true });
    await new Promise((resolve) => window.setTimeout(resolve, 10));
    window.removeEventListener("workstation:job-finished", listener);

    const job = useJobStore.getState().jobs["job-1"];
    expect(job.status).toBe("succeeded");
    expect(job.progress).toBe(1);
    expect(job.finishedAt).not.toBeNull();
    expect(finished).toEqual([{ jobId: "job-1", kind: "test_single", ok: true }]);

    seedJob({ jobId: "job-2", kind: "train" });
    useJobStore.getState().handleEvent({ type: "error", job_id: "job-2", message: "schema validation failed" });
    useJobStore.getState().handleEvent({ type: "done", job_id: "job-2", ok: false });
    const failed = useJobStore.getState().jobs["job-2"];
    expect(failed.status).toBe("failed");
    expect(failed.error).toBe("schema validation failed");
  });

  it("cancels the active job through the sidecar command and keeps logs", async () => {
    seedJob({ jobId: "job-3" });
    const cancel = vi.spyOn(api, "cancelJob").mockResolvedValue(undefined);
    await useJobStore.getState().cancelJob();
    expect(cancel).toHaveBeenCalledWith("job-3");
    const job = useJobStore.getState().jobs["job-3"];
    expect(job.status).toBe("cancelled");
    expect(job.logs.at(-1)?.message).toContain("Cancellation requested");
  });
});
