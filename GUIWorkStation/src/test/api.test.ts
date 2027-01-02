import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "@/lib/api";

const PREVIEW = {
  schema_version: 1,
  generated_at: "2026-01-01T00:00:00Z",
  preview: true,
  workspace: { name: "demo", path: "C:/demo", db_path: "C:/demo/cases.db", mode: "preview" },
  app: { version: "1.1.0-beta.1", display_version: "1.1beta", brand: "AI-Assisted Digital Forensic Investigation and Intelligent Case Management System", name: "Forensic Workstation", meta: {} },
  sync: { state: "synced", last_synced_at: null, data_version: "abc", source_commit: null, message: "Preview", changed: 0 },
  health: { integrity: "ok", foreign_key_issues: 0, schema_version: 6, audit: [], audit_ok: true, seed_sha256: "abc" },
  stats: { cases: 2, runs: 1, models: 1, active_models: 1, registry: 1, datasets: 1, documents: 0, features: 0, alerts: 0, artifacts: 0, feature_values: 0, scans: 0, candidates: 0 },
  models: [],
  registry: [],
  datasets: [],
  cases: [],
  runs: [],
  alerts: [],
  artifacts: [],
  documents: [],
  timeline: [],
  graph: { nodes: [], links: [] },
  tables: [
    {
      name: "cases",
      columns: [
        { name: "id", type: "INTEGER", pk: true, notnull: false },
        { name: "name", type: "TEXT", pk: false, notnull: true },
      ],
      rows: [[1, "Alpha"], [2, "Beta"], [3, "Gamma"]],
      row_count: 3,
      truncated: false,
    },
  ],
  scans: [],
  candidates: [],
  jobs: [],
  audit_log: [],
};

describe("api preview adapter", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("loads bootstrap, paginates and filters preview tables, and refuses execution", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: true,
        status: 200,
        json: async () => PREVIEW,
      })),
    );

    expect(api.isTauri()).toBe(false);
    const data = await api.bootstrap();
    expect(data.preview).toBe(true);
    expect(data.stats.cases).toBe(2);

    const page = await api.getTableRows("cases", 2, 0, "");
    expect(page.row_count).toBe(3);
    expect(page.rows).toEqual([[1, "Alpha"], [2, "Beta"]]);
    expect(page.truncated).toBe(true);

    const filtered = await api.getTableRows("cases", 10, 0, "gamma");
    expect(filtered.row_count).toBe(1);
    expect(filtered.rows).toEqual([[3, "Gamma"]]);

    await expect(api.getTableRows("missing", 10, 0, "")).rejects.toThrow("Unknown table: missing");
    await expect(api.startJob("train", {})).rejects.toThrow("Browser preview cannot execute");
    await expect(api.labelScan("scan-1", 1, "note", "analyst")).rejects.toThrow("desktop app");

    const chain = await api.verifyAuditChain();
    expect(chain.ok).toBe(true);
    expect(chain.entries).toBe(0);
  });
});

describe("api sysmon optional installation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("reports Sysmon unavailable in preview and refuses installation", async () => {
    const status = await api.sysmonStatus();
    expect(status.supported).toBe(false);
    expect(status.installed).toBe(false);
    expect(status.channel_available).toBe(false);
    expect(status.note).toMatch(/Browser preview/i);
    await expect(api.installSysmon(true)).rejects.toThrow("Windows desktop app");
  });

  it("uses explicit EULA-gated sysmon commands in the desktop runtime", async () => {
    const invoke = vi.fn(async (command: string, _args?: unknown) => {
      if (command === "get_sysmon_status") {
        return { supported: true, installed: false, channel_available: false };
      }
      if (command === "install_sysmon") {
        return { message: "installed", status: { installed: true } };
      }
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = {
      invoke,
    } as unknown as typeof window.__TAURI_INTERNALS__;

    const status = await api.sysmonStatus();
    expect(status.installed).toBe(false);
    expect(invoke.mock.calls[0]?.[0]).toBe("get_sysmon_status");

    await api.installSysmon(true);
    expect(invoke.mock.calls[1]?.[0]).toBe("install_sysmon");
    expect(invoke.mock.calls[1]?.[1]).toEqual({ acceptEula: true });
  });
});

describe("api tauri error normalization", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("wraps plain-string command rejections in Error with the real message", async () => {
    window.__TAURI_INTERNALS__ = {
      invoke: vi.fn(async () => {
        throw "database is locked";
      }),
    } as unknown as typeof window.__TAURI_INTERNALS__;

    expect(api.isTauri()).toBe(true);
    await expect(api.checkForUpdates()).rejects.toBeInstanceOf(Error);
    await expect(api.checkForUpdates()).rejects.toThrow("database is locked");
  });

  it("keeps existing Error rejections intact", async () => {
    const original = new Error("network unreachable");
    window.__TAURI_INTERNALS__ = {
      invoke: vi.fn(async () => {
        throw original;
      }),
    } as unknown as typeof window.__TAURI_INTERNALS__;

    await expect(api.syncNow()).rejects.toBe(original);
  });

  it("passes the selected release channel to the signed updater commands", async () => {
    const invoke = vi.fn(async (command: string, _args?: unknown) =>
      command === "check_for_updates"
        ? { state: "synced", last_synced_at: null, data_version: null, source_commit: null, message: "ok", changed: 0 }
        : undefined,
    );
    window.__TAURI_INTERNALS__ = {
      invoke,
    } as unknown as typeof window.__TAURI_INTERNALS__;

    await api.checkForUpdates("beta");
    expect(invoke.mock.calls[0]?.[0]).toBe("check_for_updates");
    expect(invoke.mock.calls[0]?.[1]).toEqual({ channel: "beta" });

    await api.installUpdate("stable");
    expect(invoke.mock.calls[1]?.[0]).toBe("install_update");
    expect(invoke.mock.calls[1]?.[1]).toEqual({ channel: "stable" });
  });
});

describe("api system tray integration", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("mirrors the close-to-tray preference into the Rust runtime", async () => {
    const invoke = vi.fn(async (_command: string, _args?: unknown) => undefined);
    window.__TAURI_INTERNALS__ = {
      invoke,
    } as unknown as typeof window.__TAURI_INTERNALS__;

    await api.setCloseToTray(false);
    expect(invoke.mock.calls[0]?.[0]).toBe("set_close_to_tray");
    expect(invoke.mock.calls[0]?.[1]).toEqual({ enabled: false });

    await api.setCloseToTray(true);
    expect(invoke.mock.calls[1]?.[0]).toBe("set_close_to_tray");
    expect(invoke.mock.calls[1]?.[1]).toEqual({ enabled: true });
  });

  it("does nothing in the browser preview", async () => {
    await expect(api.setCloseToTray(false)).resolves.toBeUndefined();
    const unlisten = await api.subscribeTrayEvents(() => undefined);
    expect(typeof unlisten).toBe("function");
    expect(() => unlisten()).not.toThrow();
  });
});

describe("api trace analysis persistence", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("refuses trace persistence in browser preview", async () => {
    await expect(api.saveTraceAnalysis({ analysis_id: "trace-abc" })).rejects.toThrow(
      "Trace analysis persistence is available in the desktop app.",
    );
    await expect(api.deleteTraceAnalysis("trace-abc")).rejects.toThrow(
      "Trace analysis persistence is available in the desktop app.",
    );
  });

  it("invokes the trace persistence commands with the expected argument names", async () => {
    const saved = {
      analysis_id: "trace-abc",
      updated: false,
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
      has_score: false,
      scored_at: null,
    };
    const invoke = vi.fn(async (command: string, _args?: unknown) => {
      if (command === "save_trace_analysis") return saved;
      if (command === "delete_trace_analysis") return undefined;
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = {
      invoke,
    } as unknown as typeof window.__TAURI_INTERNALS__;

    const analysis = { analysis_id: "trace-abc", sample_sha256: "a".repeat(64) };
    await expect(api.saveTraceAnalysis(analysis)).resolves.toEqual(saved);
    expect(invoke.mock.calls[0]?.[0]).toBe("save_trace_analysis");
    expect(invoke.mock.calls[0]?.[1]).toEqual({ analysis });

    await expect(api.deleteTraceAnalysis("trace-abc")).resolves.toBeUndefined();
    expect(invoke.mock.calls[1]?.[0]).toBe("delete_trace_analysis");
    expect(invoke.mock.calls[1]?.[1]).toEqual({ analysisId: "trace-abc" });
  });
});

describe("api local IOC layer", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("returns honest empty read-only stubs in browser preview", async () => {
    const status = await api.iocStatus();
    expect(status).toMatchObject({
      schema: "ioc-status-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      exists: false,
      schema_version: "ioc-store-v2",
      feeds: [],
    });
    expect(status.counts).toEqual({
      indicators: 0,
      sha256: 0,
      families: 0,
      observations: 0,
      matches: 0,
    });
    expect(status.facets).toEqual({ families: [], tags: [], file_types: [], source_feeds: [] });

    const firstPage = await api.iocQuery({ target: "indicators", filters: {}, limit: 25, offset: 0 });
    expect(firstPage).toMatchObject({
      schema: "ioc-query-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      target: "indicators",
      store_exists: false,
      total: 0,
      count: 0,
      limit: 25,
      offset: 0,
      sort: "hash",
      items: [],
    });

    const matches = await api.iocQuery({ target: "matches", limit: 10, offset: 20 });
    expect(matches).toMatchObject({
      target: "matches",
      store_exists: false,
      limit: 10,
      offset: 20,
      sort: "newest",
      items: [],
    });
  });

  it("invokes the one-shot read-only IOC commands with the expected argument names", async () => {
    const status = {
      schema: "ioc-status-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      store_path: "C:/ws/data/ioc_store.db",
      exists: false,
      schema_version: "ioc-store-v2",
      feeds: [],
      counts: { indicators: 0, sha256: 0, families: 0, observations: 0, matches: 0 },
      facets: { families: [], tags: [], file_types: [], source_feeds: [] },
    };
    const page = {
      schema: "ioc-query-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      target: "indicators",
      store_path: "C:/ws/data/ioc_store.db",
      store_exists: false,
      total: 0,
      count: 0,
      limit: 25,
      offset: 0,
      sort: "hash",
      filters: {},
      items: [],
    };
    const invoke = vi.fn(async (command: string, _args?: unknown) => {
      if (command === "ioc_store_status") return status;
      if (command === "ioc_query_store") return page;
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = {
      invoke,
    } as unknown as typeof window.__TAURI_INTERNALS__;

    await expect(api.iocStatus()).resolves.toEqual(status);
    expect(invoke.mock.calls[0]?.[0]).toBe("ioc_store_status");
    expect(invoke.mock.calls[0]?.[1]).toEqual({});

    const query = { target: "indicators", filters: { family: "AgentTesla" }, limit: 25, offset: 0 };
    await expect(api.iocQuery(query)).resolves.toEqual(page);
    expect(invoke.mock.calls[1]?.[0]).toBe("ioc_query_store");
    expect(invoke.mock.calls[1]?.[1]).toEqual({ query });
  });
});
