import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ModelVault } from "@/pages/ModelVault";
import type { CandidateModel } from "@/types";
import { makeModel } from "./model-fixtures";

const mocks = vi.hoisted(() => ({
  bootstrapData: null as Record<string, unknown> | null,
  isLoading: false,
}));

vi.mock("@/lib/queries", () => ({
  useBootstrap: () => ({ data: mocks.bootstrapData, isLoading: mocks.isLoading }),
}));

const EVENTLOG_MODEL = makeModel({
  id: 1,
  engine: "eventlog",
  version: "eventlog-v1",
  metrics: {
    accuracy: 0.9,
    macro_f1: 0.88,
    recall_malicious: 0.81,
    precision_malicious: 0.79,
    roc_auc: 0.95,
    pr_auc: 0.93,
    f1_benign: 0.91,
    confusion_matrix: { tn: 10, fp: 2, fn: 1, tp: 12 },
  },
});

const MEMORY_MODEL = makeModel({ id: 2, engine: "memory", version: "memory-v1" });
const CMDLINE_MODEL = makeModel({ id: 3, engine: "cmdline", version: "cmdline-v1" });

const TRACE_METRICS = {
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
};

const TRACE_MODEL = makeModel({
  id: 4,
  engine: "trace",
  version: "trace-v1",
  validation_status: "validated_oof",
  validation_note: "Out-of-fold stratified metrics over 4 families.",
  feature_schema_version: "trace-behavior-v1",
  dataset_name: "winmet-trace-fixture",
  metrics: TRACE_METRICS,
  manifest: { schema_version: 1, engine: "trace", family_only: true },
});

const TRACE_CANDIDATE: CandidateModel = {
  candidate_id: "cand-trace-1",
  engine: "trace",
  name: "trace-candidate-1",
  model_path: "C:/models/candidates/trace/model.json",
  manifest_path: "C:/models/candidates/trace/manifest.json",
  manifest: { engine: "trace", family_only: true },
  status: "candidate",
  created_at: "2027-01-01T00:00:00Z",
  activated_at: null,
  metrics: TRACE_METRICS,
  warnings: ["Family 'trickbot' has only 4 samples."],
  dataset_path: "C:/WinMET/trace_feature_store.jsonl",
  dataset_sha256: "f".repeat(64),
  validation_status: "validated_oof",
};

const BINARY_CANDIDATE: CandidateModel = {
  candidate_id: "cand-binary-1",
  engine: "eventlog",
  name: "eventlog-candidate-1",
  model_path: "C:/models/candidates/eventlog/model.json",
  manifest_path: "C:/models/candidates/eventlog/manifest.json",
  manifest: { engine: "eventlog" },
  status: "candidate",
  created_at: "2027-01-01T00:00:00Z",
  activated_at: null,
  metrics: { accuracy: 0.9, macro_f1: 0.88, recall_malicious: 0.81 },
  warnings: [],
  dataset_path: "C:/data/binary.csv",
  dataset_sha256: "e".repeat(64),
  validation_status: "validated_oof",
};

function setBootstrap(overrides: Record<string, unknown> = {}) {
  mocks.bootstrapData = {
    preview: false,
    models: [],
    candidates: [],
    registry: [],
    ...overrides,
  };
  mocks.isLoading = false;
}

function renderVault(entry = "/models") {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <ModelVault />
    </MemoryRouter>,
  );
}

describe("Model Vault engine classification and trace metrics", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("always shows four engine cards, including the trace card with no active model", () => {
    setBootstrap({ models: [EVENTLOG_MODEL, MEMORY_MODEL, CMDLINE_MODEL] });
    renderVault();

    const section = screen.getByTestId("engine-classification");
    expect(section).toHaveTextContent("Four engine slots");
    expect(section).toHaveTextContent("3 of 4 engines active");

    for (const engine of ["eventlog", "memory", "cmdline", "trace"]) {
      expect(screen.getByTestId(`engine-card-${engine}`)).toBeInTheDocument();
    }

    const traceCard = screen.getByTestId("engine-card-trace");
    expect(traceCard).toHaveTextContent("Behavior Trace — Malware Family Classifier");
    expect(traceCard).toHaveTextContent("no active model");
    expect(traceCard).toHaveTextContent("malware-family classification only");
    expect(traceCard).toHaveTextContent("Extraction and saved history stay usable in Trace Lab");
    expect(traceCard).not.toHaveTextContent("on record");
    expect(within(traceCard).queryByRole("button", { name: "Show models" })).not.toBeInTheDocument();
    const link = within(traceCard).getByTestId("open-trace-lab-link");
    expect(link).toHaveAttribute("href", "/trace-lab");
    expect(link).toHaveTextContent("Open Trace Lab");

    const eventlogCard = screen.getByTestId("engine-card-eventlog");
    expect(eventlogCard).toHaveTextContent("1 active");
    expect(within(eventlogCard).getByRole("button", { name: "Show models" })).toBeInTheDocument();

    // Engine filter always offers the trace engine even without any trace model.
    const filter = screen.getByLabelText("Filter by engine") as HTMLSelectElement;
    const options = Array.from(filter.options).map((option) => option.value);
    expect(options).toEqual(expect.arrayContaining(["eventlog", "memory", "cmdline", "trace"]));
  });

  it("shows trace model metrics as family-only multiclass with per-family table and confusions", () => {
    setBootstrap({ models: [EVENTLOG_MODEL, TRACE_MODEL], candidates: [] });
    renderVault("/models?model=4");

    expect(
      screen.getByRole("heading", { level: 1, name: /Behavior Trace trace-v1/ }),
    ).toBeInTheDocument();
    expect(screen.getByText("family-only · no verdict")).toBeInTheDocument();
    expect(screen.getByText("Recorded validation metrics · family-only multiclass")).toBeInTheDocument();
    expect(screen.getByText(/Family-only classifier:/)).toBeInTheDocument();
    expect(screen.getByText("family-only · no verdict or risk score")).toBeInTheDocument();
    expect(screen.getByText("Output scope")).toBeInTheDocument();
    expect(screen.getByText("family-only · no benign/malicious verdict or risk score")).toBeInTheDocument();

    // Multiclass metric tiles.
    for (const label of ["Accuracy", "Macro F1", "Weighted F1", "Top-3 accuracy"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    expect(screen.getByText("75.0%")).toBeInTheDocument();
    expect(screen.getByText("72.0%")).toBeInTheDocument();
    expect(screen.getByText("71.0%")).toBeInTheDocument();
    expect(screen.getAllByText("90.0%").length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText("4 families").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("40 test rows")).toBeInTheDocument();
    expect(screen.getByText("10 off-diagonal errors")).toBeInTheDocument();

    // Per-family metrics table.
    expect(screen.getByText("Per-family metrics (as recorded)")).toBeInTheDocument();
    const table = screen.getByRole("table");
    const qakbotRow = within(table).getByText("qakbot").closest("tr");
    expect(qakbotRow).not.toBeNull();
    expect(qakbotRow).toHaveTextContent("85.0%");
    expect(qakbotRow).toHaveTextContent("90.0%");
    expect(qakbotRow).toHaveTextContent("87.4%");
    const emotetRow = within(table).getByText("emotet").closest("tr");
    expect(emotetRow).not.toBeNull();
    expect(emotetRow).toHaveTextContent("40.0%");
    expect(emotetRow).toHaveTextContent("53.3%");
    const trickbotRow = within(table).getByText("trickbot").closest("tr");
    expect(trickbotRow).toHaveTextContent("48.0%");

    // Off-diagonal confusion list.
    expect(screen.getByText("Off-diagonal confusions (as recorded)")).toBeInTheDocument();
    expect(screen.getByTitle("emotet → qakbot")).toBeInTheDocument();
    expect(screen.getByTitle("trickbot → dridex")).toBeInTheDocument();
    expect(screen.getByText("×3")).toBeInTheDocument();
    expect(screen.getByText("×2")).toBeInTheDocument();

    // Trace models link to Trace Lab, never to Test Bench decisioning.
    expect(screen.queryByRole("link", { name: "Test in Test Bench" })).not.toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Open Trace Lab" }).length).toBeGreaterThanOrEqual(2);
    // Binary-only recorded metric titles are absent.
    expect(screen.queryByText("Malicious recall")).not.toBeInTheDocument();
    expect(screen.queryByText("Recorded validation metrics")).not.toBeInTheDocument();
  });

  it("keeps the existing binary recorded metrics and Test Bench link for non-trace models", () => {
    setBootstrap({ models: [EVENTLOG_MODEL], candidates: [] });
    renderVault("/models?model=1");

    expect(screen.getByText("Recorded validation metrics")).toBeInTheDocument();
    expect(screen.queryByText("Recorded validation metrics · family-only multiclass")).not.toBeInTheDocument();
    expect(screen.getByText("Malicious recall")).toBeInTheDocument();
    expect(screen.getByText("Confusion matrix (as recorded)")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Test in Test Bench" })).toHaveAttribute("href", "/test-bench");
    expect(screen.queryByText("Top-3 accuracy")).not.toBeInTheDocument();
  });

  it("shows trace candidates with multiclass pills and filters models from the trace card", () => {
    setBootstrap({
      models: [EVENTLOG_MODEL, TRACE_MODEL],
      candidates: [TRACE_CANDIDATE, BINARY_CANDIDATE],
    });
    renderVault();

    const traceCard = screen.getByTestId("engine-card-trace");
    expect(traceCard).toHaveTextContent("1 active");
    expect(traceCard).toHaveTextContent("Active: #4 trace-v1");
    expect(traceCard).toHaveTextContent("1 on record");
    expect(screen.getByText("2 of 4 engines active")).toBeInTheDocument();

    fireEvent.click(within(traceCard).getByRole("button", { name: "Show models" }));
    expect(screen.getByLabelText("Filter by engine")).toHaveValue("trace");
    expect(screen.getByText("Showing 1 of 2 models")).toBeInTheDocument();

    // Candidate registry: trace keeps multiclass pills; binary keeps recall.
    expect(screen.getByText("Candidate models (2)")).toBeInTheDocument();
    const traceCandidateCard = screen.getByText("cand-trace-1").closest(".rounded-2xl");
    expect(traceCandidateCard).not.toBeNull();
    expect(traceCandidateCard).toHaveTextContent("family-only");
    expect(traceCandidateCard).toHaveTextContent("weighted F1 71.0%");
    expect(traceCandidateCard).toHaveTextContent("top-3 90.0%");
    expect(traceCandidateCard).toHaveTextContent("4 families");
    expect(traceCandidateCard).not.toHaveTextContent("recall 81.0%");

    const binaryCandidateCard = screen.getByText("cand-binary-1").closest(".rounded-2xl");
    expect(binaryCandidateCard).not.toBeNull();
    expect(binaryCandidateCard).toHaveTextContent("recall 81.0%");
    expect(binaryCandidateCard).not.toHaveTextContent("weighted F1");
    expect(binaryCandidateCard).not.toHaveTextContent("top-3");
  });
});
