import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { TraceLab, traceAnalysisId } from "@/pages/TraceLab";
import { api } from "@/lib/api";
import { isTraceFolderResult } from "@/types";
import type {
  TraceAnalysis,
  TraceAnalysisPayload,
  TraceFolderResult,
  TraceScore,
} from "@/types";
import { makeModel } from "./model-fixtures";

const mocks = vi.hoisted(() => ({
  bootstrapData: null as Record<string, unknown> | null,
}));

vi.mock("@/lib/queries", () => ({
  queryKeys: { bootstrap: ["bootstrap"] },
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

function job(jobId: string, kind: string, result: unknown): FakeJob {
  return {
    jobId,
    kind,
    title: "trace job",
    status: "succeeded",
    phase: "complete",
    phaseLabel: "Completed",
    progress: 1,
    logs: [],
    result,
    error: null,
    startedAt: 0,
    finishedAt: 1,
  };
}

const SAMPLE_SHA = "a".repeat(64);
const SECOND_SHA = "2".repeat(64);
const ANALYSIS_ID = `trace-${SAMPLE_SHA.slice(0, 16)}`;

const PAYLOAD: TraceAnalysisPayload = {
  kind: "trace_analysis",
  generated_at: "2027-01-01T00:00:00Z",
  sample_sha256: SAMPLE_SHA,
  report_sha256: "b".repeat(64),
  file_name: "report.json",
  file_size: 12345,
  label: "qakbot",
  label_display: "Qakbot",
  label_source: "consensus_avclass",
  feature_schema: "trace-behavior-v1",
  features: { "proc.count": 3, "calls.total": 12 },
  summary: {
    processes: { count: 3, max_depth: 2 },
    calls: { total: 12, bucket_counts: { process: 5, network: 7 } },
    pe: { present: true },
  },
  view: { processes: [] },
  family_only: true,
  warnings: [],
};

const SCORE: TraceScore = {
  engine: "trace",
  mode: "trace_test",
  family_only: true,
  semantics: "Family-only classification. Not a benign/malicious verdict or risk score.",
  generated_at: "2027-01-01T00:01:00Z",
  sample_sha256: SAMPLE_SHA,
  report_sha256: "b".repeat(64),
  file_name: "report.json",
  feature_schema: "trace-behavior-v1",
  model: { id: 9, version: "trace-v1", class_count: 3, artifact_name: "trace_model.json", sha256: "c".repeat(64) },
  predicted_family: "qakbot",
  top_probability: 0.88,
  top_families: [
    { rank: 1, family: "qakbot", probability: 0.88 },
    { rank: 2, family: "emotet", probability: 0.09 },
    { rank: 3, family: "trickbot", probability: 0.03 },
  ],
  probabilities: [
    { rank: 1, family: "qakbot", probability: 0.88 },
    { rank: 2, family: "emotet", probability: 0.09 },
    { rank: 3, family: "trickbot", probability: 0.03 },
  ],
  feature_contributions: {
    qakbot: {
      bias: 0.1,
      features: [{ feature: "calls.total", value: 12, contribution: 0.4 }],
    },
  },
  warnings: [],
};

const SAVED_RECORD: TraceAnalysis = {
  id: 1,
  analysis_id: ANALYSIS_ID,
  created_at: "2027-01-01T00:00:00Z",
  updated_at: "2027-01-01T00:01:00Z",
  mode: "single",
  file_name: "report.json",
  input_path: "C:\\WinMET\\reports\\report.json",
  sample_sha256: SAMPLE_SHA,
  report_sha256: "b".repeat(64),
  label: "qakbot",
  label_source: "consensus_avclass",
  feature_schema: "trace-behavior-v1",
  payload: PAYLOAD,
  score: SCORE,
  scored_at: "2027-01-01T00:01:00Z",
};

const ACTIVE_TRACE_MODEL = makeModel({
  id: 9,
  engine: "trace",
  version: "trace-v1",
  feature_schema_version: "trace-behavior-v1",
  metrics: { class_count: 3, accuracy: 0.8 },
  manifest: { engine: "trace", family_only: true },
});

const FOLDER_RESULT: TraceFolderResult = {
  mode: "folder",
  kind: "trace_analysis_batch",
  generated_at: "2027-01-01T00:00:00Z",
  input_path: "C:\\WinMET\\reports",
  total_files: 2,
  selected_files: 2,
  processed: 2,
  failed: 0,
  skipped_oversized: 0,
  omitted: 0,
  unlabeled: 0,
  label_counts: { qakbot: 1, emotet: 1 },
  consensus_labels_used: false,
  label_source_mode: "auto",
  analyses: [
    { ...PAYLOAD, file_name: "a.json", label: "qakbot", label_display: "Qakbot" },
    {
      ...PAYLOAD,
      file_name: "b.json",
      sample_sha256: SECOND_SHA,
      label: "emotet",
      label_display: "Emotet",
    },
  ],
  errors: [],
  warnings: [],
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
    models: [],
    trace_analyses: [],
    ...overrides,
  };
}

function renderTraceLab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <TraceLab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Trace Lab helpers", () => {
  it("derives deterministic analysis ids from the sample hash prefix", () => {
    expect(traceAnalysisId({ sample_sha256: SAMPLE_SHA })).toBe("trace-aaaaaaaaaaaaaaaa");
    expect(traceAnalysisId({ sample_sha256: SAMPLE_SHA.toUpperCase() })).toBe("trace-aaaaaaaaaaaaaaaa");
    expect(traceAnalysisId({ sample_sha256: SECOND_SHA })).toBe("trace-2222222222222222");
    expect(traceAnalysisId({ sample_sha256: SAMPLE_SHA })).not.toBe(traceAnalysisId({ sample_sha256: SECOND_SHA }));
  });

  it("distinguishes folder batch results from single analysis payloads", () => {
    expect(isTraceFolderResult(FOLDER_RESULT)).toBe(true);
    expect(isTraceFolderResult(PAYLOAD)).toBe(false);
    expect(isTraceFolderResult(null)).toBe(false);
  });
});

describe("Trace Lab workspace", () => {
  beforeEach(() => {
    jobStore.activeJobId = null;
    jobStore.jobs = {};
    jobStore.startJob.mockReset();
    jobStore.clearJob.mockReset();
    setTauriRuntime(false);
    setBootstrap({ preview: true, models: [], trace_analyses: [SAVED_RECORD] });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("shows the no-model notice and static saved history in preview without enabling writes", () => {
    renderTraceLab();

    expect(screen.getByTestId("trace-no-model-notice")).toHaveTextContent(
      "No active Behavior Trace model is registered",
    );
    expect(screen.getByText(/Browser preview shows the Trace Lab workspace/)).toBeInTheDocument();

    // Extract controls are disabled and writes are refused in browser preview.
    expect(screen.getByLabelText("CAPE JSON report")).toBeDisabled();
    const extractButton = screen.getByRole("button", { name: /Extract features/i });
    expect(extractButton).toBeDisabled();

    // Saved library record renders label and scored pills; delete is disabled.
    const library = screen.getByTestId("trace-library");
    expect(library).toHaveTextContent("1 saved");
    expect(library).toHaveTextContent("report.json");
    expect(library).toHaveTextContent("Qakbot");
    expect(library).toHaveTextContent("scored · qakbot");
    expect(screen.getByRole("button", { name: `Delete ${ANALYSIS_ID}` })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: /report\.json/ }));

    expect(screen.getByText("Malware-family score")).toBeInTheDocument();
    expect(screen.getByText("family-only · no verdict")).toBeInTheDocument();
    expect(screen.getByText("#1 qakbot · 88.0%")).toBeInTheDocument();
    expect(screen.getByText("#2 emotet · 9.0%")).toBeInTheDocument();
    expect(screen.getByText("#3 trickbot · 3.0%")).toBeInTheDocument();
    expect(screen.getByText("Family probabilities")).toBeInTheDocument();
    expect(screen.getByText("Top feature contributions")).toBeInTheDocument();
    expect(screen.getByText("calls.total")).toBeInTheDocument();
    expect(screen.getByText("+0.400")).toBeInTheDocument();
    // Family-only semantics: no verdict or risk wording is rendered as an outcome.
    expect(screen.queryByText("MALICIOUS")).not.toBeInTheDocument();
    expect(screen.queryByText("BENIGN")).not.toBeInTheDocument();

    const scoreButton = screen.getByTestId("trace-score-button");
    expect(scoreButton).toBeDisabled();
    expect(scoreButton).toHaveAttribute("title", "Scoring runs in the desktop app");
    expect(screen.queryByTestId("trace-save-button")).not.toBeInTheDocument();
  });

  it("extracts a single report, requires saving before scoring, and persists the analysis without a score", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false, models: [], trace_analyses: [] });
    const saveSpy = vi.spyOn(api, "saveTraceAnalysis").mockResolvedValue({
      analysis_id: ANALYSIS_ID,
      updated: false,
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
      has_score: false,
      scored_at: null,
    });
    jobStore.startJob.mockImplementation(async (kind: string, _title: string, _payload: unknown) => {
      jobStore.activeJobId = "job-extract";
      jobStore.jobs["job-extract"] = job("job-extract", kind, PAYLOAD);
      return "job-extract";
    });

    renderTraceLab();

    expect(screen.getByTestId("trace-no-model-notice")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("CAPE JSON report"), {
      target: { value: "C:\\WinMET\\reports\\report.json" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Extract features/i }));

    expect(await screen.findByRole("heading", { name: "report.json" })).toBeInTheDocument();
    expect(jobStore.startJob).toHaveBeenCalledWith("trace_extract", "Trace Lab - extract report (auto)", {
      path: "C:\\WinMET\\reports\\report.json",
      label_source: "auto",
    });
    expect(screen.getByText("label · Qakbot")).toBeInTheDocument();
    expect(screen.getByText("trace-aaaaaaaaaaaaaaaa")).toBeInTheDocument();

    const scoreButton = screen.getByTestId("trace-score-button");
    expect(scoreButton).toBeDisabled();
    expect(scoreButton).toHaveAttribute("title", "Save this analysis to the library first");
    expect(screen.getByText(/Family scoring is only available after the analysis is saved to the library/)).toBeInTheDocument();

    const saveButton = screen.getByTestId("trace-save-button");
    expect(saveButton).toBeEnabled();
    fireEvent.click(saveButton);

    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1));
    expect(saveSpy).toHaveBeenCalledWith({
      analysis_id: ANALYSIS_ID,
      mode: "single",
      file_name: "report.json",
      input_path: null,
      payload: PAYLOAD,
    });
    expect(await screen.findByText(`Saved ${ANALYSIS_ID} to the Trace library.`)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByTestId("trace-save-button")).not.toBeInTheDocument());
    expect(screen.getByText("in library")).toBeInTheDocument();

    // Still no active trace model: scoring stays disabled with the model-specific title.
    const blockedScore = screen.getByTestId("trace-score-button");
    expect(blockedScore).toBeDisabled();
    expect(blockedScore).toHaveAttribute("title", "No active Behavior Trace model is registered");
  });

  it("enables family scoring for a saved record only when an active trace model exists", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false, models: [ACTIVE_TRACE_MODEL], trace_analyses: [SAVED_RECORD] });
    jobStore.startJob.mockResolvedValue("job-score");

    renderTraceLab();

    expect(screen.queryByTestId("trace-no-model-notice")).not.toBeInTheDocument();
    expect(screen.getByText("Active Behavior Trace model:")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /report\.json/ }));
    const scoreButton = screen.getByTestId("trace-score-button");
    expect(scoreButton).toBeEnabled();
    expect(scoreButton).toHaveAttribute(
      "title",
      "Score malware-family probabilities with the active Behavior Trace model",
    );
    // Saved record already carries a score.
    expect(scoreButton).toHaveTextContent("Rescore families");

    fireEvent.click(scoreButton);
    await waitFor(() =>
      expect(jobStore.startJob).toHaveBeenCalledWith("trace_test", "Trace Lab - score report.json", {
        analysis: PAYLOAD,
        top_features: 8,
      }),
    );
  });

  it("saves every unique analysis in a folder batch with folder metadata", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false, models: [], trace_analyses: [] });
    const saveSpy = vi.spyOn(api, "saveTraceAnalysis").mockImplementation(async (analysis: Record<string, unknown>) => ({
      analysis_id: String(analysis.analysis_id),
      updated: false,
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
      has_score: false,
      scored_at: null,
    }));
    jobStore.startJob.mockImplementation(async (kind: string) => {
      jobStore.activeJobId = "job-folder";
      jobStore.jobs["job-folder"] = job("job-folder", kind, FOLDER_RESULT);
      return "job-folder";
    });

    renderTraceLab();

    fireEvent.click(screen.getByRole("button", { name: "Extract folder" }));
    fireEvent.change(screen.getByLabelText("Extracted reports folder"), {
      target: { value: "C:\\WinMET\\reports" },
    });
    fireEvent.change(screen.getByLabelText("Max files (optional)"), { target: { value: "50" } });
    fireEvent.click(screen.getByRole("button", { name: /Extract features/i }));

    const saveAll = await screen.findByTestId("trace-save-all-button");
    expect(saveAll).toHaveTextContent("Save all 2");
    expect(screen.getByText("Folder extraction batch")).toBeInTheDocument();
    expect(screen.getByText("qakbot 1")).toBeInTheDocument();
    expect(screen.getByText("emotet 1")).toBeInTheDocument();
    expect(jobStore.startJob).toHaveBeenCalledWith("trace_extract", "Trace Lab - extract folder (auto)", {
      path: "C:\\WinMET\\reports",
      label_source: "auto",
      max_files: 50,
    });

    fireEvent.click(saveAll);

    expect(await screen.findByText("Saved 2 analyses to the Trace library.")).toBeInTheDocument();
    expect(saveSpy).toHaveBeenCalledTimes(2);
    const calls = saveSpy.mock.calls.map(([arg]) => arg);
    expect(calls).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          analysis_id: "trace-aaaaaaaaaaaaaaaa",
          mode: "folder",
          file_name: "a.json",
          input_path: "C:\\WinMET\\reports\\a.json",
        }),
        expect.objectContaining({
          analysis_id: "trace-2222222222222222",
          mode: "folder",
          file_name: "b.json",
          input_path: "C:\\WinMET\\reports\\b.json",
        }),
      ]),
    );
  });
});
