import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { TrainingStudio } from "@/pages/TrainingStudio";
import { api } from "@/lib/api";
import type { TrainingResult } from "@/types";

const mocks = vi.hoisted(() => ({
  bootstrapData: null as Record<string, unknown> | null,
}));

vi.mock("@/lib/queries", () => ({
  useBootstrap: () => ({ data: mocks.bootstrapData }),
}));

const jobStore = vi.hoisted(() => ({
  activeJobId: null as string | null,
  jobs: {} as Record<string, FakeJob>,
  startJob: vi.fn(),
  clearJob: vi.fn(),
}));

vi.mock("@/store/jobs", () => {
  const hook = (selector: (state: typeof jobStore) => unknown) => selector(jobStore);
  return { useJobStore: Object.assign(hook, { getState: () => jobStore }) };
});

vi.mock("@/components/jobs/JobConsole", () => ({
  JobConsole: () => <div data-testid="job-console" />,
}));

vi.mock("@tauri-apps/api/webview", () => ({
  getCurrentWebview: () => ({ onDragDropEvent: async () => () => undefined }),
}));

interface FakeJob {
  jobId: string;
  kind: string;
  title: string;
  status: "running" | "succeeded" | "failed" | "cancelled";
  phase: string;
  phaseLabel: string;
  progress: number | null;
  logs: unknown[];
  result: unknown;
  error: string | null;
  startedAt: number;
  finishedAt: number | null;
}

const DATASET = {
  id: 1,
  name: "Registered Binary Dataset",
  path: "C:/data/binary.csv",
  rows: 100,
  created_at: "2027-01-01T00:00:00Z",
  summary: {},
  status: "ready",
  label_counts: { "1": 60, "0": 40 },
};

const TRACE_RESULT: TrainingResult = {
  candidate_id: "candidate-trace-20270101",
  engine: "trace",
  name: "trace-candidate-20270101",
  model_path: "C:/models/candidates/trace/model.json",
  manifest_path: "C:/models/candidates/trace/manifest.json",
  manifest: { schema_version: 1, engine: "trace", family_only: true },
  metrics: {
    test_rows: 40,
    class_count: 4,
    accuracy: 0.75,
    macro_f1: 0.72,
    weighted_f1: 0.71,
    top3_accuracy: 0.9,
    confusion_offdiag_total: 10,
    per_family: {
      dridex: { precision: 0.9, recall: 0.95, f1: 0.924, support: 10 },
      emotet: { precision: 0.8, recall: 0.4, f1: 0.533, support: 10 },
      qakbot: { precision: 0.85, recall: 0.9, f1: 0.874, support: 10 },
      trickbot: { precision: 0.4, recall: 0.6, f1: 0.48, support: 10 },
    },
    confusion_top_offdiag: [
      { actual: "emotet", predicted: "qakbot", count: 3 },
      { actual: "trickbot", predicted: "dridex", count: 2 },
    ],
    roc_auc: null,
    pr_auc: null,
  },
  warnings: ["Family 'trickbot' has only 4 samples; metrics for this class are unreliable."],
  dataset_path: "C:/WinMET/trace_feature_store.jsonl",
  dataset_sha256: "f".repeat(64),
  validation_status: "validated_oof",
  rows: 80,
  raw_rows: 85,
  label_counts: { qakbot: 15, emotet: 12, trickbot: 4, dridex: 9 },
  classes: ["dridex", "emotet", "qakbot", "trickbot"],
  class_count: 4,
  min_class_count: 4,
  duplicate_rows_dropped: 3,
  created_at: "2027-01-01T00:00:00Z",
  feature_schema: "trace-behavior-v1",
  candidate_only: true,
  family_only: true,
};

function setTauriRuntime(enabled: boolean) {
  if (enabled) {
    window.__TAURI_INTERNALS__ = {};
  } else {
    delete window.__TAURI_INTERNALS__;
  }
}

function setBootstrap(overrides: Record<string, unknown> = {}) {
  mocks.bootstrapData = {
    preview: false,
    datasets: [DATASET],
    models: [],
    ...overrides,
  };
}

function renderStudio() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <TrainingStudio />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Training Studio Behavior Trace mode", () => {
  beforeEach(() => {
    jobStore.activeJobId = null;
    jobStore.jobs = {};
    jobStore.startJob.mockReset();
    jobStore.clearJob.mockReset();
    setTauriRuntime(false);
    setBootstrap({ preview: true });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("adds Behavior Trace as the fourth engine and swaps the binary dataset picker for trace inputs", () => {
    renderStudio();

    const eventlogButton = screen.getByRole("button", { name: /Event Log/ });
    const memoryButton = screen.getByRole("button", { name: /Memory/ });
    const cmdlineButton = screen.getByRole("button", { name: /Command Line/ });
    const traceButton = screen.getByRole("button", { name: /Behavior Trace/ });
    expect(eventlogButton).toHaveAttribute("aria-pressed", "true");
    expect(memoryButton).toBeInTheDocument();
    expect(cmdlineButton).toBeInTheDocument();
    expect(traceButton).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByText("Registered Binary Dataset")).toBeInTheDocument();
    expect(screen.queryByTestId("trace-training-input")).not.toBeInTheDocument();
    expect((screen.getByLabelText("Max depth") as HTMLInputElement).value).toBe("3");

    fireEvent.click(traceButton);

    expect(traceButton).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("trace-training-input")).toBeInTheDocument();
    expect(screen.queryByText("Registered Binary Dataset")).not.toBeInTheDocument();
    expect(screen.getByText(/Behavior Trace ignores registered binary datasets/)).toBeInTheDocument();
    expect(screen.getByText(/trace-behavior-v1: 84 deterministic features/)).toBeInTheDocument();
    expect(screen.getByLabelText("Trace feature store")).toBeInTheDocument();
    // Raw-report-only fields stay hidden in feature-store mode.
    expect(screen.queryByLabelText("Label source")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Consensus labels JSON (optional)")).not.toBeInTheDocument();
    expect((screen.getByLabelText("Max depth") as HTMLInputElement).value).toBe("5");
    expect(screen.getByTestId("train-candidate-button")).toHaveTextContent("Train family candidate");

    fireEvent.click(screen.getByRole("button", { name: /Raw CAPE reports folder/ }));
    expect(screen.getByLabelText("Extracted reports folder (or a single CAPE .json report)")).toBeInTheDocument();
    expect(screen.getByLabelText("Label source")).toHaveValue("auto");
    expect(screen.getByLabelText("Max reports (optional)")).toBeInTheDocument();
    expect(screen.getByLabelText("Consensus labels JSON (optional)")).toBeInTheDocument();

    fireEvent.click(eventlogButton);
    expect(screen.getByText("Registered Binary Dataset")).toBeInTheDocument();
    expect(screen.queryByTestId("trace-training-input")).not.toBeInTheDocument();
    expect((screen.getByLabelText("Max depth") as HTMLInputElement).value).toBe("3");
  });

  it("keeps training disabled in browser preview even after a trace path is entered", () => {
    renderStudio();
    fireEvent.click(screen.getByRole("button", { name: /Behavior Trace/ }));
    fireEvent.change(screen.getByLabelText("Trace feature store"), {
      target: { value: "C:\\WinMET\\trace_feature_store.jsonl" },
    });
    expect(screen.getByTestId("train-candidate-button")).toBeDisabled();
  });

  it("rejects .7z archives before starting a trace training job", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    renderStudio();

    fireEvent.click(screen.getByRole("button", { name: /Behavior Trace/ }));
    fireEvent.click(screen.getByRole("button", { name: /Raw CAPE reports folder/ }));
    fireEvent.change(screen.getByLabelText("Extracted reports folder (or a single CAPE .json report)"), {
      target: { value: "C:\\WinMET\\vol1.7z" },
    });

    const trainButton = screen.getByTestId("train-candidate-button");
    expect(trainButton).toBeEnabled();
    fireEvent.click(trainButton);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/7z archives cannot be trained on directly/);
    expect(jobStore.startJob).not.toHaveBeenCalled();
  });

  it("posts the trace_train payload for a raw reports folder with label options", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    jobStore.startJob.mockResolvedValue("job-trace-raw");
    renderStudio();

    fireEvent.click(screen.getByRole("button", { name: /Behavior Trace/ }));
    fireEvent.click(screen.getByRole("button", { name: /Raw CAPE reports folder/ }));
    fireEvent.change(screen.getByLabelText("Extracted reports folder (or a single CAPE .json report)"), {
      target: { value: "C:\\WinMET\\reports" },
    });
    fireEvent.change(screen.getByLabelText("Label source"), { target: { value: "cape" } });
    fireEvent.change(screen.getByLabelText("Max reports (optional)"), { target: { value: "25" } });
    fireEvent.change(screen.getByLabelText("Consensus labels JSON (optional)"), {
      target: { value: "C:\\WinMET\\reports_consensus_label.json" },
    });
    fireEvent.change(screen.getByLabelText("Trees (n_estimators)"), { target: { value: "400" } });
    fireEvent.click(screen.getByTestId("train-candidate-button"));

    await waitFor(() =>
      expect(jobStore.startJob).toHaveBeenCalledWith(
        "trace_train",
        "Trace candidate — Behavior Trace (family-only)",
        {
          dataset_path: "C:\\WinMET\\reports",
          label_source: "cape",
          consensus_labels_path: "C:\\WinMET\\reports_consensus_label.json",
          max_files: 25,
          params: { n_estimators: 400, max_depth: 5, learning_rate: 0.05, seed: 42 },
        },
      ),
    );
  });

  it("posts a feature-store trace_train payload without raw-only label fields", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    jobStore.startJob.mockResolvedValue("job-trace-store");
    renderStudio();

    fireEvent.click(screen.getByRole("button", { name: /Behavior Trace/ }));
    fireEvent.change(screen.getByLabelText("Trace feature store"), {
      target: { value: "C:\\WinMET\\trace_feature_store.jsonl" },
    });
    fireEvent.click(screen.getByTestId("train-candidate-button"));

    await waitFor(() => expect(jobStore.startJob).toHaveBeenCalledTimes(1));
    const [kind, title, payload] = jobStore.startJob.mock.calls[0] as [string, string, Record<string, unknown>];
    expect(kind).toBe("trace_train");
    expect(title).toBe("Trace candidate — Behavior Trace (family-only)");
    expect(payload).toEqual({
      dataset_path: "C:\\WinMET\\trace_feature_store.jsonl",
      params: { n_estimators: 300, max_depth: 5, learning_rate: 0.05, seed: 42 },
    });
    expect(payload).not.toHaveProperty("label_source");
    expect(payload).not.toHaveProperty("consensus_labels_path");
    expect(payload).not.toHaveProperty("max_files");
  });

  it("renders multiclass trace metrics, per-family table, confusions and family-only guardrails for a finished job", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    const saveSpy = vi.spyOn(api, "saveCandidate").mockResolvedValue(undefined);
    const finishedJob: FakeJob = {
      jobId: "job-trace-done",
      kind: "trace_train",
      title: "Trace candidate",
      status: "succeeded",
      phase: "complete",
      phaseLabel: "Completed",
      progress: 1,
      logs: [],
      result: TRACE_RESULT,
      error: null,
      startedAt: 0,
      finishedAt: 1,
    };
    jobStore.activeJobId = "job-trace-done";
    jobStore.jobs = { "job-trace-done": finishedJob };

    renderStudio();

    expect(screen.getAllByText("candidate-trace-20270101").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("4 families").length).toBeGreaterThan(0);
    for (const label of ["Accuracy", "Macro F1", "Weighted F1", "Top-3 accuracy"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    expect(screen.getByText("75.0%")).toBeInTheDocument();
    expect(screen.getByText("72.0%")).toBeInTheDocument();
    expect(screen.getByText("71.0%")).toBeInTheDocument();
    expect(screen.getAllByText("90.0%").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("family-only · no verdict, threat level or risk score")).toBeInTheDocument();
    expect(screen.getByText("3 duplicate rows dropped")).toBeInTheDocument();

    // Per-family table shows precision / recall / F1 / support for every class.
    expect(screen.getByText("Out-of-fold per-family metrics")).toBeInTheDocument();
    const table = screen.getByRole("table");
    const qakbotRow = within(table).getByText("qakbot").closest("tr");
    expect(qakbotRow).not.toBeNull();
    expect(qakbotRow).toHaveTextContent("85.0%");
    expect(qakbotRow).toHaveTextContent("90.0%");
    expect(qakbotRow).toHaveTextContent("87.4%");
    expect(qakbotRow).toHaveTextContent("10");
    const trickbotRow = within(table).getByText("trickbot").closest("tr");
    expect(trickbotRow).not.toBeNull();
    expect(trickbotRow).toHaveTextContent("48.0%");

    // Top off-diagonal confusions.
    expect(screen.getByText("Top off-diagonal confusions")).toBeInTheDocument();
    expect(screen.getByTitle("emotet → qakbot")).toBeInTheDocument();
    expect(screen.getByTitle("trickbot → dridex")).toBeInTheDocument();
    expect(screen.getByText("×3")).toBeInTheDocument();
    expect(screen.getByText("×2")).toBeInTheDocument();

    // Trace-specific provenance and warning notes.
    expect(screen.getByText("trace-behavior-v1")).toBeInTheDocument();
    expect(screen.getByText("family-only (no verdict / risk)")).toBeInTheDocument();
    expect(
      screen.getByText(/Family 'trickbot' has only 4 samples; metrics for this class are unreliable/),
    ).toBeInTheDocument();
    // Binary-only headings must not appear for trace candidates.
    expect(screen.queryByText("Out-of-fold confusion matrix")).not.toBeInTheDocument();
    expect(screen.queryByText("Malicious recall")).not.toBeInTheDocument();

    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1));
    const candidate = saveSpy.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(candidate).toMatchObject({
      candidate_id: "candidate-trace-20270101",
      engine: "trace",
      model_path: "C:/models/candidates/trace/model.json",
      manifest_path: "C:/models/candidates/trace/manifest.json",
      validation_status: "validated_oof",
      status: "candidate",
    });
    expect(candidate).not.toHaveProperty("verdict");
    expect(candidate).not.toHaveProperty("risk_score");
    expect(candidate).not.toHaveProperty("threat_level");
    expect(
      await screen.findByText(/Candidate saved to the workspace registry/),
    ).toBeInTheDocument();
  });
});
