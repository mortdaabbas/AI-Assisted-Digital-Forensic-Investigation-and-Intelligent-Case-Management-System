import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { IocLab } from "@/pages/IocLab";
import { api } from "@/lib/api";
import type {
  IocFacets,
  IocImportResult,
  IocIndicator,
  IocMatchRecord,
  IocQueryResult,
  IocScanResult,
  IocStoreStatus,
} from "@/types";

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

function makeJob(jobId: string, kind: string, result: unknown): FakeJob {
  return {
    jobId,
    kind,
    title: "ioc job",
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
const SECOND_SHA = "b".repeat(64);
const THIRD_SHA = "c".repeat(64);
const FILTER_SHA = "e".repeat(64);

const FACETS: IocFacets = {
  families: ["AgentTesla", "Qakbot"],
  tags: ["loader", "banking"],
  file_types: ["exe", "dll"],
  source_feeds: ["local:watchlist"],
};

const EMPTY_STATUS: IocStoreStatus = {
  schema: "ioc-status-v1",
  local_only: true,
  network_calls: 0,
  read_only: true,
  store_path: "C:\\workspace\\data\\ioc_store.db",
  exists: false,
  schema_version: "ioc-store-v2",
  feeds: [],
  counts: { indicators: 0, sha256: 0, families: 0, observations: 0, matches: 0 },
  facets: { families: [], tags: [], file_types: [], source_feeds: [] },
};

const STORE_STATUS: IocStoreStatus = {
  schema: "ioc-status-v1",
  local_only: true,
  network_calls: 0,
  read_only: true,
  store_path: "C:\\workspace\\data\\ioc_store.db",
  exists: true,
  schema_version: "ioc-store-v2",
  feeds: [
    {
      id: 1,
      source: "local:watchlist",
      feed_format: "generic_csv",
      source_path: "C:\\IOC\\watchlist.csv",
      source_sha256: "f".repeat(64),
      source_bytes: 2048,
      feed_timestamp: "2027-01-01T00:00:00Z",
      imported_at: "2027-01-01T00:01:00Z",
      rows_seen: 10,
      rows_added: 3,
      rows_updated: 0,
      rows_skipped: 2,
      rows_filtered: 5,
      filters: { families: ["AgentTesla"] },
      filter_sha256: FILTER_SHA,
      warnings: [],
      metadata: {},
    },
  ],
  counts: { indicators: 3, sha256: 3, families: 2, observations: 4, matches: 1 },
  facets: FACETS,
};

const INDICATOR: IocIndicator = {
  id: 1,
  type: "sha256",
  value: SAMPLE_SHA,
  malware_family: "AgentTesla",
  signature: "AgentTesla",
  file_type: "exe",
  mime_type: "application/octet-stream",
  tags: ["loader"],
  confidence: 90,
  first_seen: "2027-01-01T00:00:00Z",
  last_seen: "2027-01-02T00:00:00Z",
  source_feed: "local:watchlist",
  reference: null,
  extra: {},
  reporter: null,
  imported_at: "2027-01-01T00:01:00Z",
  updated_at: "2027-01-01T00:01:00Z",
};

const SECOND_INDICATOR: IocIndicator = {
  ...INDICATOR,
  id: 2,
  value: SECOND_SHA,
  malware_family: "Qakbot",
  signature: "Qakbot",
  file_type: "dll",
  tags: ["banking"],
  confidence: 70,
};

const MATCH: IocMatchRecord = {
  id: 1,
  match_id: 1,
  observation_id: 1,
  indicator_id: 1,
  match_type: "sha256",
  match_value: SAMPLE_SHA,
  malware_family: "AgentTesla",
  file_type: "exe",
  tags: ["loader"],
  confidence: 90,
  created_at: "2027-01-02T00:00:00Z",
  case_name: "Case01",
  evidence_path: "C:\\evidence\\case01\\sample.bin",
  evidence_sha256: SAMPLE_SHA,
  evidence_kind: "file_sha256",
  artifact_name: "sample.bin",
  line_number: null,
  byte_offset: null,
  context: null,
  observed_at: "2027-01-02T00:00:00Z",
  source_feed: "local:watchlist",
  reference: null,
};

function queryResult<T>(
  target: string,
  items: T[],
  overrides: Partial<IocQueryResult<T>> = {},
): IocQueryResult<T> {
  return {
    schema: "ioc-query-v1",
    local_only: true,
    network_calls: 0,
    read_only: true,
    target,
    store_path: STORE_STATUS.store_path,
    store_exists: true,
    total: items.length,
    count: items.length,
    limit: 25,
    offset: 0,
    sort: target === "matches" ? "newest" : "hash",
    filters: {},
    items,
    ...overrides,
  };
}

const IMPORT_RESULT: IocImportResult = {
  schema: "ioc-import-v1",
  local_only: true,
  store_path: STORE_STATUS.store_path,
  already_imported: false,
  feed_id: 2,
  source: "local:sha256",
  format: "malwarebazaar_sha256",
  source_path: "C:\\IOC\\sha256_full.txt.zip",
  source_sha256: "d".repeat(64),
  source_bytes: 4096,
  feed_timestamp: null,
  imported_at: "2027-01-02T00:02:00Z",
  filters: { families: ["AgentTesla"], min_confidence: 70, limit: 100 },
  filter_sha256: "c".repeat(64),
  rows_seen: 100,
  rows_added: 4,
  rows_updated: 0,
  rows_skipped: 96,
  rows_filtered: 0,
  warnings: [],
  store_counts: STORE_STATUS.counts,
};

const SCAN_RESULT: IocScanResult = {
  schema: "ioc-scan-v1",
  local_only: true,
  network_calls: 0,
  store_path: STORE_STATUS.store_path,
  case_name: "Case01",
  inputs: ["C:\\evidence\\case01"],
  filters: {
    include_patterns: ["*.bin"],
    exclude_patterns: ["*.tmp"],
    hash_artifacts: true,
    scan_content: true,
    max_files: 50,
    families: ["AgentTesla"],
    tags: ["loader"],
    file_types: ["exe"],
    min_confidence: 80,
    source_feed: ["local:watchlist"],
  },
  summary: {
    files_scanned: 2,
    files_hashed: 2,
    files_skipped: 0,
    files_filtered: 1,
    hashes_observed: 2,
    matched_hashes: 1,
    matched_observations: 1,
    filtered_hashes: 0,
    filtered_observations: 0,
    unmatched_hashes: 1,
  },
  findings: [
    {
      indicator: INDICATOR,
      observations: [
        {
          evidence_path: "C:\\evidence\\case01\\sample.bin",
          evidence_sha256: SAMPLE_SHA,
          artifact_name: "sample.bin",
          evidence_kind: "file_sha256",
          line_number: null,
          byte_offset: null,
          context: null,
        },
      ],
    },
  ],
  unmatched_hashes: [THIRD_SHA],
  warnings: [],
  generated_at: "2027-01-02T00:03:00Z",
  report_markdown: "# IOC Match Report\n\n- Case: Case01\n",
};

function setTauriRuntime(enabled: boolean) {
  if (enabled) {
    window.__TAURI_INTERNALS__ = {};
  } else {
    delete window.__TAURI_INTERNALS__;
  }
}

function setBootstrap(overrides: Record<string, unknown> = {}) {
  mocks.bootstrapData = { preview: false, ...overrides };
}

function renderIocLab() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <IocLab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function mockQueries(empty = false) {
  return vi.spyOn(api, "iocQuery").mockImplementation((async (query: Record<string, unknown>) => {
    const target = query.target === "matches" ? "matches" : "indicators";
    if (empty) {
      return queryResult(target, [], {
        total: 0,
        count: 0,
        store_exists: false,
        offset: Number(query.offset ?? 0),
      });
    }
    if (target === "matches") {
      return queryResult("matches", [MATCH]);
    }
    return queryResult("indicators", [INDICATOR, SECOND_INDICATOR]);
  }) as never);
}

describe("IOC Lab workspace", () => {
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

  it("shows an empty read-only workspace in browser preview and never queries indicators", async () => {
    const querySpy = vi.spyOn(api, "iocQuery");

    renderIocLab();

    expect(screen.getByTestId("ioc-preview-notice")).toHaveTextContent(
      "Browser preview shows an empty, read-only IOC Lab",
    );
    expect(await screen.findByTestId("ioc-store-empty")).toHaveTextContent(
      "No local IOC store yet",
    );

    // All mutating controls stay disabled in preview.
    expect(screen.getByTestId("ioc-status-refresh")).toBeDisabled();
    expect(screen.getByTestId("ioc-import-run")).toBeDisabled();
    expect(screen.getByTestId("ioc-scan-run")).toBeDisabled();
    expect(screen.getByTestId("ioc-indicators-apply")).toBeDisabled();
    expect(screen.getByTestId("ioc-matches-apply")).toBeDisabled();
    expect(screen.getByLabelText("Feed file")).toBeDisabled();
    expect(within(screen.getByTestId("ioc-scan-panel")).getByLabelText("Evidence path")).toBeDisabled();

    // No fake data: read-only browser panels show explicit empty states.
    expect(screen.getByTestId("ioc-indicators-preview")).toBeInTheDocument();
    expect(screen.getByTestId("ioc-matches-preview")).toBeInTheDocument();
    expect(screen.queryByTestId("ioc-indicators-empty")).not.toBeInTheDocument();
    expect(screen.queryByText(SAMPLE_SHA)).not.toBeInTheDocument();
    expect(querySpy).not.toHaveBeenCalled();
    expect(jobStore.startJob).not.toHaveBeenCalled();
  });

  it("reports an empty desktop store, disables scans, and refreshes on demand", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    const statusSpy = vi.spyOn(api, "iocStatus").mockResolvedValue(EMPTY_STATUS);
    mockQueries(true);

    renderIocLab();

    expect(await screen.findByTestId("ioc-store-empty")).toHaveTextContent(
      "No local IOC store yet",
    );
    expect(screen.queryByTestId("ioc-preview-notice")).not.toBeInTheDocument();

    // Scan stays disabled until a feed creates the store.
    const scanButton = screen.getByTestId("ioc-scan-run");
    expect(scanButton).toBeDisabled();
    expect(scanButton).toHaveAttribute("title", "Import a local feed before scanning evidence");

    // Import stays disabled until a feed file is chosen.
    const importButton = screen.getByTestId("ioc-import-run");
    expect(importButton).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Feed file"), {
      target: { value: "C:\\IOC\\watchlist.csv" },
    });
    expect(importButton).toBeEnabled();

    // Empty indicator and match browsers explain there is nothing to show.
    expect(await screen.findByTestId("ioc-indicators-empty")).toHaveTextContent(
      "No local IOC store yet. Import a local feed first.",
    );
    expect(screen.getByTestId("ioc-matches-empty")).toHaveTextContent(
      "No local IOC store yet. Import a local feed and scan evidence first.",
    );

    const before = statusSpy.mock.calls.length;
    fireEvent.click(screen.getByTestId("ioc-status-refresh"));
    await waitFor(() => expect(statusSpy.mock.calls.length).toBeGreaterThan(before));
  });

  it("renders store status, imported feed filters, indicators and match history", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    mockQueries();

    renderIocLab();

    const status = screen.getByTestId("ioc-store-status");
    await waitFor(() => expect(status).toHaveTextContent("local:watchlist"));
    expect(status).toHaveTextContent("generic_csv");
    expect(status).toHaveTextContent("families=AgentTesla");
    expect(status).toHaveTextContent("Store path");
    expect(status).not.toHaveTextContent("No local IOC store yet");
    expect(status).toHaveTextContent("3");
    expect(status).toHaveTextContent("Imported feeds");

    const indicators = screen.getByTestId("ioc-indicators");
    await waitFor(() => expect(indicators).toHaveTextContent(SAMPLE_SHA));
    expect(indicators).toHaveTextContent("AgentTesla");
    expect(indicators).toHaveTextContent("Qakbot");
    expect(indicators).toHaveTextContent("loader");
    expect(indicators).toHaveTextContent("banking");
    expect(indicators).toHaveTextContent("local:watchlist");

    const matches = screen.getByTestId("ioc-matches");
    await waitFor(() => expect(matches).toHaveTextContent("Case01"));
    expect(matches).toHaveTextContent("C:\\evidence\\case01\\sample.bin");
    expect(matches).toHaveTextContent("file_sha256");
  });

  it("imports a feed with filters, shows the result, and invalidates read-only queries", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    const statusSpy = vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    const querySpy = mockQueries();
    jobStore.startJob.mockImplementation(async (kind: string) => {
      jobStore.activeJobId = "job-import";
      jobStore.jobs["job-import"] = makeJob("job-import", kind, IMPORT_RESULT);
      return "job-import";
    });

    renderIocLab();
    await waitFor(() => expect(statusSpy).toHaveBeenCalled());
    await waitFor(() => expect(querySpy).toHaveBeenCalled());
    const statusCalls = statusSpy.mock.calls.length;
    const queryCalls = querySpy.mock.calls.length;

    const importPanel = screen.getByTestId("ioc-import-panel");
    fireEvent.change(within(importPanel).getByLabelText("Feed file"), {
      target: { value: "C:\\IOC\\sha256_full.txt.zip" },
    });
    fireEvent.change(within(importPanel).getByLabelText("Families (any-of)"), {
      target: { value: "AgentTesla" },
    });
    fireEvent.change(within(importPanel).getByLabelText("Min confidence (0–100)"), {
      target: { value: "70" },
    });
    fireEvent.change(within(importPanel).getByLabelText("Row limit"), {
      target: { value: "100" },
    });
    fireEvent.click(screen.getByTestId("ioc-import-run"));

    await waitFor(() =>
      expect(jobStore.startJob).toHaveBeenCalledWith(
        "ioc_import",
        "IOC Lab - import sha256_full.txt.zip",
        {
          source_path: "C:\\IOC\\sha256_full.txt.zip",
          format: "auto",
          filters: { families: ["AgentTesla"], min_confidence: 70, limit: 100 },
        },
      ),
    );

    const result = await screen.findByTestId("ioc-import-result");
    expect(result).toHaveTextContent("Feed #2 · local:sha256");
    expect(result).toHaveTextContent("malwarebazaar_sha256");
    expect(result).toHaveTextContent("added 4");
    expect(result).toHaveTextContent("skipped 96");
    expect(result).toHaveTextContent("filtered 0");
    expect(result).toHaveTextContent("families=AgentTesla · min_confidence=70 · limit=100");

    // Successful import invalidates store status and browser queries.
    await waitFor(() => expect(statusSpy.mock.calls.length).toBeGreaterThan(statusCalls));
    await waitFor(() => expect(querySpy.mock.calls.length).toBeGreaterThan(queryCalls));
  });

  it("imports without a filters object when no import filters are set", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    mockQueries();
    jobStore.startJob.mockResolvedValue("job-import-plain");

    renderIocLab();
    fireEvent.change(screen.getByLabelText("Feed file"), {
      target: { value: "C:\\IOC\\watchlist.csv" },
    });
    fireEvent.click(screen.getByTestId("ioc-import-run"));

    await waitFor(() =>
      expect(jobStore.startJob).toHaveBeenCalledWith("ioc_import", "IOC Lab - import watchlist.csv", {
        source_path: "C:\\IOC\\watchlist.csv",
        format: "auto",
      }),
    );
  });

  it("scans evidence with file and match filters, renders findings, and exports reports", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    mockQueries();
    const exportSpy = vi.spyOn(api, "exportReport").mockResolvedValue("C:\\out\\report");
    jobStore.startJob.mockImplementation(async (kind: string) => {
      jobStore.activeJobId = "job-scan";
      jobStore.jobs["job-scan"] = makeJob("job-scan", kind, SCAN_RESULT);
      return "job-scan";
    });

    renderIocLab();

    const scanPanel = screen.getByTestId("ioc-scan-panel");
    // The scan button needs a path and an existing store.
    expect(screen.getByTestId("ioc-scan-run")).toBeDisabled();
    await waitFor(() => expect(screen.getByTestId("ioc-store-status")).toHaveTextContent("exists"));
    fireEvent.change(within(scanPanel).getByLabelText("Evidence path"), {
      target: { value: "C:\\evidence\\case01" },
    });
    expect(screen.getByTestId("ioc-scan-run")).toBeEnabled();

    fireEvent.change(within(scanPanel).getByLabelText("Case name (optional)"), {
      target: { value: "Case01" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Max files (optional)"), {
      target: { value: "50" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Include patterns"), {
      target: { value: "*.bin" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Exclude patterns"), {
      target: { value: "*.tmp" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Families (any-of)"), {
      target: { value: "AgentTesla" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Tags (any-of)"), {
      target: { value: "loader" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("File types (any-of)"), {
      target: { value: "exe" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Min confidence (0–100)"), {
      target: { value: "80" },
    });
    fireEvent.change(within(scanPanel).getByLabelText("Source feeds (any-of)"), {
      target: { value: "local:watchlist" },
    });
    fireEvent.click(screen.getByTestId("ioc-scan-run"));

    await waitFor(() =>
      expect(jobStore.startJob).toHaveBeenCalledWith("ioc_scan", "IOC Lab - scan Case01", {
        path: "C:\\evidence\\case01",
        hash_artifacts: true,
        scan_content: true,
        case_name: "Case01",
        max_files: 50,
        include_patterns: ["*.bin"],
        exclude_patterns: ["*.tmp"],
        filters: {
          families: ["AgentTesla"],
          tags: ["loader"],
          file_types: ["exe"],
          min_confidence: 80,
          source_feed: ["local:watchlist"],
        },
      }),
    );

    const result = await screen.findByTestId("ioc-scan-result");
    expect(result).toHaveTextContent("Scan · Case01");
    expect(result).toHaveTextContent("matched 1");
    expect(result).toHaveTextContent("files filtered 1");
    expect(result).toHaveTextContent(SAMPLE_SHA);
    expect(result).toHaveTextContent("AgentTesla");
    expect(result).toHaveTextContent("C:\\evidence\\case01\\sample.bin");
    expect(result).toHaveTextContent("Unmatched observed hashes (1)");
    expect(result).toHaveTextContent(THIRD_SHA);
    expect(result).toHaveTextContent("families=AgentTesla; tags=loader; file_types=exe; min_confidence=80; source_feed=local:watchlist");

    fireEvent.click(screen.getByTestId("ioc-scan-export-json"));
    await waitFor(() =>
      expect(exportSpy).toHaveBeenCalledWith(
        "ioc-match-report.json",
        JSON.stringify(SCAN_RESULT, null, 2),
        "application/json",
      ),
    );
    fireEvent.click(screen.getByTestId("ioc-scan-export-markdown"));
    await waitFor(() =>
      expect(exportSpy).toHaveBeenCalledWith(
        "ioc-match-report.md",
        SCAN_RESULT.report_markdown,
        "text/markdown",
      ),
    );
  });

  it("applies indicator filters and paginates the indicator browser", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    const querySpy = vi.spyOn(api, "iocQuery").mockImplementation((async (
      query: Record<string, unknown>,
    ) => {
      if (query.target === "matches") return queryResult("matches", [MATCH]);
      const offset = Number(query.offset ?? 0);
      return queryResult("indicators", offset === 0 ? [INDICATOR, SECOND_INDICATOR] : [INDICATOR], {
        total: 60,
        count: 25,
        limit: 25,
        offset,
        sort: String(query.sort ?? "hash"),
      });
    }) as never);

    renderIocLab();

    const panel = screen.getByTestId("ioc-indicators");
    await waitFor(() => expect(panel).toHaveTextContent(SAMPLE_SHA));
    expect(querySpy).toHaveBeenCalledWith({
      target: "indicators",
      filters: {},
      sort: "hash",
      limit: 25,
      offset: 0,
    });

    fireEvent.change(within(panel).getByLabelText("Hash prefix"), { target: { value: "AB" } });
    fireEvent.change(within(panel).getByLabelText("Family"), { target: { value: "AgentTesla" } });
    fireEvent.change(within(panel).getByLabelText("Tag"), { target: { value: "loader" } });
    fireEvent.change(within(panel).getByLabelText("File type"), { target: { value: "exe" } });
    fireEvent.change(within(panel).getByLabelText("Source feed"), {
      target: { value: "local:watchlist" },
    });
    fireEvent.change(within(panel).getByLabelText("Min confidence (0–100)"), {
      target: { value: "80" },
    });
    fireEvent.change(within(panel).getByLabelText("Sort"), {
      target: { value: "confidence_desc" },
    });
    fireEvent.click(screen.getByTestId("ioc-indicators-apply"));

    await waitFor(() =>
      expect(querySpy).toHaveBeenCalledWith({
        target: "indicators",
        filters: {
          hash_prefix: "ab",
          family: "AgentTesla",
          tag: "loader",
          file_type: "exe",
          source_feed: "local:watchlist",
          min_confidence: 80,
        },
        sort: "confidence_desc",
        limit: 25,
        offset: 0,
      }),
    );

    await waitFor(() => expect(panel).toHaveTextContent("1–25 of 60"));
    fireEvent.click(within(panel).getByRole("button", { name: /Next/ }));
    await waitFor(() =>
      expect(querySpy).toHaveBeenCalledWith({
        target: "indicators",
        filters: {
          hash_prefix: "ab",
          family: "AgentTesla",
          tag: "loader",
          file_type: "exe",
          source_feed: "local:watchlist",
          min_confidence: 80,
        },
        sort: "confidence_desc",
        limit: 25,
        offset: 25,
      }),
    );
    await waitFor(() => expect(panel).toHaveTextContent("26–50 of 60"));
  });

  it("validates indicator filters locally before querying", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    const querySpy = mockQueries();

    renderIocLab();

    const panel = screen.getByTestId("ioc-indicators");
    await waitFor(() => expect(panel).toHaveTextContent(SAMPLE_SHA));
    const before = querySpy.mock.calls.length;

    fireEvent.change(within(panel).getByLabelText("Hash prefix"), { target: { value: "zzzz" } });
    fireEvent.click(screen.getByTestId("ioc-indicators-apply"));
    expect(await screen.findByTestId("ioc-indicators-error")).toHaveTextContent(
      "Hash prefix must be 1–64 hexadecimal characters.",
    );
    expect(querySpy.mock.calls.length).toBe(before);

    fireEvent.change(within(panel).getByLabelText("Hash prefix"), { target: { value: "" } });
    fireEvent.change(within(panel).getByLabelText("Min confidence (0–100)"), {
      target: { value: "101" },
    });
    fireEvent.click(screen.getByTestId("ioc-indicators-apply"));
    expect(await screen.findByTestId("ioc-indicators-error")).toHaveTextContent(
      "Min confidence must be between 0 and 100.",
    );
    expect(querySpy.mock.calls.length).toBe(before);
  });

  it("applies match history filters to the read-only match query", async () => {
    setTauriRuntime(true);
    setBootstrap({ preview: false });
    vi.spyOn(api, "iocStatus").mockResolvedValue(STORE_STATUS);
    const querySpy = mockQueries();

    renderIocLab();

    const panel = screen.getByTestId("ioc-matches");
    await waitFor(() => expect(panel).toHaveTextContent("Case01"));

    fireEvent.change(within(panel).getByLabelText("Case name"), { target: { value: "Case" } });
    fireEvent.change(within(panel).getByLabelText("Hash prefix"), { target: { value: "A1" } });
    fireEvent.change(within(panel).getByLabelText("Family"), { target: { value: "AgentTesla" } });
    fireEvent.change(within(panel).getByLabelText("Tag"), { target: { value: "loader" } });
    fireEvent.change(within(panel).getByLabelText("File type"), { target: { value: "exe" } });
    fireEvent.change(within(panel).getByLabelText("Min confidence (0–100)"), {
      target: { value: "60" },
    });
    fireEvent.change(within(panel).getByLabelText("Evidence kind"), {
      target: { value: "file_sha256" },
    });
    fireEvent.change(within(panel).getByLabelText("Evidence path"), {
      target: { value: "sample" },
    });
    fireEvent.change(within(panel).getByLabelText("Created from (UTC)"), {
      target: { value: "2027-01-01" },
    });
    fireEvent.change(within(panel).getByLabelText("Created to (UTC)"), {
      target: { value: "2027-01-31" },
    });
    fireEvent.change(within(panel).getByLabelText("Sort"), { target: { value: "oldest" } });
    fireEvent.click(screen.getByTestId("ioc-matches-apply"));

    await waitFor(() =>
      expect(querySpy).toHaveBeenCalledWith({
        target: "matches",
        filters: {
          case_name: "Case",
          hash_prefix: "a1",
          family: "AgentTesla",
          tag: "loader",
          file_type: "exe",
          min_confidence: 60,
          evidence_kind: "file_sha256",
          evidence_path: "sample",
          created_from: "2027-01-01",
          created_to: "2027-01-31",
        },
        sort: "oldest",
        limit: 25,
        offset: 0,
      }),
    );
  });
});
