import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryResultDetails } from "@/components/MemoryResultDetails";
import {
  memoryCatalog,
  memoryCoverageSummary,
  memoryGatedPlugins,
  memoryOptionalPlugins,
  memoryPluginStatusRows,
  memoryProfileOptions,
  percentLabel,
} from "@/lib/memoryPlugins";
import type { MachineCapabilities, MemoryPluginCatalogSummary } from "@/types";

function summary(overrides: Partial<MemoryPluginCatalogSummary> = {}): MemoryPluginCatalogSummary {
  return {
    discovered: true,
    catalog_parsed: true,
    discovered_count: 183,
    profiles: {
      fast: {
        label: "Fast (10-feature partial)",
        description: "fast profile",
        schema: "memory-partial-v1",
        feature_count: 10,
        available: true,
        missing_plugins: [],
        plugins: [
          { name: "windows.info", label: "Kernel details", available: true, required: true },
        ],
      },
      full: {
        label: "Full (49-feature model)",
        description: "full profile",
        schema: "memory-full-v1",
        feature_count: 49,
        available: false,
        missing_plugins: ["windows.callbacks", "windows.svcscan"],
        plugins: [
          { name: "windows.callbacks", label: "Kernel callbacks", available: false, required: true },
        ],
      },
    },
    optional_plugins: [
      {
        name: "windows.netscan",
        label: "Network connections",
        purpose: "Network endpoints",
        available: true,
        selectable: true,
        required: false,
      },
      {
        name: "windows.vadinfo",
        label: "Virtual address descriptors",
        purpose: "VADs",
        available: false,
        selectable: true,
        required: false,
      },
    ],
    gated_plugins: [
      {
        name: "windows.yarascan",
        label: "YARA memory scan",
        available: false,
        selectable: false,
        requires_config: true,
        required: false,
      },
    ],
    error: null,
    ...overrides,
  };
}

function capabilities(memory_plugins?: MemoryPluginCatalogSummary): MachineCapabilities {
  return {
    backend_available: true,
    xgboost_available: true,
    evtx_available: true,
    volatility_available: true,
    wevtutil_available: true,
    powershell_available: true,
    memory_requires_volatility: true,
    read_only: true,
    memory_plugins,
  };
}

describe("memoryPlugins helpers", () => {
  it("falls back to both known profiles when the catalog is absent", () => {
    const options = memoryProfileOptions(undefined);
    expect(options.map((item) => item.id)).toEqual(["fast", "full"]);
    expect(options.map((item) => item.featureCount)).toEqual([10, 49]);
    expect(options.every((item) => item.available === null)).toBe(true);
    expect(memoryCatalog(capabilities())).toBeUndefined();
  });

  it("maps live capability availability and preserves missing plugin names", () => {
    const live = summary();
    const options = memoryProfileOptions(live);
    const fast = options.find((item) => item.id === "fast");
    const full = options.find((item) => item.id === "full");
    expect(fast?.available).toBe(true);
    expect(fast?.plugins.map((item) => item.name)).toEqual(["windows.info"]);
    expect(full?.available).toBe(false);
    expect(full?.missingPlugins).toEqual(["windows.callbacks", "windows.svcscan"]);
    expect(memoryCatalog(capabilities(live))?.discovered_count).toBe(183);
  });

  it("filters malformed optional and gated plugin entries", () => {
    const live = summary();
    live.optional_plugins.push(null as unknown as MemoryPluginCatalogSummary["optional_plugins"][number]);
    live.optional_plugins.push({ name: "", label: "bad", available: true });
    expect(memoryOptionalPlugins(live).map((item) => item.name)).toEqual([
      "windows.netscan",
      "windows.vadinfo",
    ]);
    expect(memoryGatedPlugins(live).map((item) => item.name)).toEqual(["windows.yarascan"]);
    expect(memoryOptionalPlugins(undefined)).toEqual([]);
    expect(memoryGatedPlugins(undefined)).toEqual([]);
  });

  it("normalizes plugin status rows and coverage payloads defensively", () => {
    const rows = memoryPluginStatusRows([
      null,
      { name: "" },
      {
        name: "windows.pslist",
        label: "Process list",
        required: true,
        status: "success",
        rows: 95,
        elapsed_seconds: 63.2,
        artifact: "memory_pslist.vol.json",
        sha256: "abc123",
      },
      {
        name: "windows.netscan",
        label: "",
        required: false,
        status: "failed",
        error: "timed out",
        rows: "bad",
      },
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      name: "windows.pslist",
      required: true,
      status: "success",
      rows: 95,
      elapsedSeconds: 63.2,
      artifact: "memory_pslist.vol.json",
      error: null,
    });
    expect(rows[1]).toMatchObject({
      name: "windows.netscan",
      label: "windows.netscan",
      required: false,
      status: "failed",
      rows: null,
      error: "timed out",
    });
    expect(memoryPluginStatusRows({})).toEqual([]);

    const coverage = memoryCoverageSummary({
      profile: "fast",
      required_plugins: ["windows.info", "windows.pslist", "windows.malfind"],
      completed_required_plugins: ["windows.info", "windows.pslist", "windows.malfind"],
      optional_plugins_requested: ["windows.netscan", "windows.psscan"],
      completed_optional_plugins: ["windows.netscan"],
      skipped_optional_plugins: ["windows.psscan"],
      plugin_completeness: 0.8,
      model_feature_completeness: 1,
      catalog_discovered_count: 183,
    });
    expect(coverage).toMatchObject({
      profile: "fast",
      pluginCompleteness: 0.8,
      modelFeatureCompleteness: 1,
      catalogDiscoveredCount: 183,
    });
    expect(coverage?.optionalSkipped).toEqual(["windows.psscan"]);
    expect(memoryCoverageSummary("bad")).toBeNull();
    expect(percentLabel(null)).toBe("unknown");
    expect(percentLabel(0.834)).toBe("83.4%");
  });
});

describe("MemoryResultDetails", () => {
  it("shows profile coverage, per-plugin statuses, failures and informative netscan", () => {
    render(
      <MemoryResultDetails
        data={{
          memory_profile: "fast",
          volatility_version: "Volatility 3 Framework 2.28.2",
          coverage: {
            profile: "fast",
            required_plugins: ["windows.info", "windows.pslist", "windows.malfind"],
            completed_required_plugins: ["windows.info", "windows.pslist", "windows.malfind"],
            optional_plugins_requested: ["windows.netscan", "windows.psscan"],
            completed_optional_plugins: ["windows.netscan"],
            skipped_optional_plugins: ["windows.psscan"],
            plugin_completeness: 0.8,
            model_feature_completeness: 1,
            catalog_discovered_count: 183,
          },
          plugin_statuses: [
            {
              name: "windows.info",
              label: "Kernel and symbol details",
              required: true,
              status: "success",
              rows: 1,
              elapsed_seconds: 12.4,
              artifact: "memory_info.vol.json",
              sha256: "0123456789abcdef0000",
            },
            {
              name: "windows.psscan",
              label: "Pool-scan process list",
              required: false,
              status: "failed",
              error: "timed out after 300 seconds",
            },
          ],
          netscan_features: { "netscan.nconns": 4, "netscan.nconns_tcp": 3 },
        }}
      />,
    );
    expect(screen.getByText("profile fast")).toBeInTheDocument();
    expect(screen.getByText("required 3/3")).toBeInTheDocument();
    expect(screen.getByText("model vector 100%")).toBeInTheDocument();
    expect(screen.getByText("optional 1/2")).toBeInTheDocument();
    expect(screen.getByText(/Volatility 3 Framework 2\.28\.2/)).toBeInTheDocument();
    expect(screen.getByText(/Skipped optional diagnostics: windows\.psscan/)).toBeInTheDocument();
    expect(screen.getByText("windows.info")).toBeInTheDocument();
    expect(screen.getByText("12.4s")).toBeInTheDocument();
    expect(screen.getByText(/memory_info\.vol\.json/)).toBeInTheDocument();
    expect(screen.getByText("windows.psscan")).toBeInTheDocument();
    expect(screen.getByText("timed out after 300 seconds")).toBeInTheDocument();
    expect(screen.getByText(/Informative netscan features/)).toBeInTheDocument();
    expect(screen.getByText("netscan.nconns")).toBeInTheDocument();
  });

  it("renders nothing when no memory plugin metadata is present", () => {
    const { container } = render(<MemoryResultDetails data={{ summary: "legacy result" }} />);
    expect(container.firstChild).toBeNull();
  });
});
