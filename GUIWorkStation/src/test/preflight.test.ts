import { describe, expect, it } from "vitest";
import { evaluatePreflight, type PreflightInput } from "@/lib/preflight";
import type { BootstrapData, MachineCapabilities } from "@/types";

function bootstrap(overrides: Partial<BootstrapData["health"]> = {}): BootstrapData {
  return {
    preview: false,
    workspace: { name: "demo", path: "C:/demo", db_path: "C:/demo/workstation.db", mode: "sqlite" },
    app: { version: "1.0.0-beta.1", display_version: "1.0beta", brand: "AI-Assisted", name: "Forensic Workstation", meta: {} },
    sync: { state: "synced", last_synced_at: null, data_version: "v1", source_commit: null, message: "Ready", changed: 0 },
    health: {
      integrity: "ok",
      foreign_key_issues: 0,
      schema_version: 6,
      audit: [],
      audit_ok: true,
      seed_sha256: "abc",
      ...overrides,
    },
    stats: {
      cases: 0,
      runs: 0,
      models: 0,
      active_models: 0,
      registry: 0,
      datasets: 0,
      documents: 0,
      features: 0,
      alerts: 0,
      artifacts: 0,
      feature_values: 0,
      scans: 0,
      candidates: 0,
    },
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
    tables: [],
    scans: [],
    candidates: [],
    jobs: [],
    audit_log: [],
  } as unknown as BootstrapData;
}

function capabilities(overrides: Partial<MachineCapabilities> = {}): MachineCapabilities {
  return {
    platform: "Windows 10 (AMD64)",
    python_version: "3.12.10",
    backend_available: true,
    xgboost_available: true,
    xgboost_version: "3.4.1",
    evtx_available: true,
    volatility_available: false,
    volatility_version: null,
    wevtutil_available: true,
    powershell_available: true,
    memory_requires_volatility: true,
    read_only: true,
    reasons: [],
    tools: {
      wevtutil: "C:\\Windows\\System32\\wevtutil.exe",
      powershell: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      volatility: null,
      volatility_prefix: [],
    },
    ...overrides,
  };
}

function input(overrides: Partial<PreflightInput> = {}): PreflightInput {
  return {
    desktop: true,
    loading: false,
    bootstrap: bootstrap(),
    capabilities: capabilities(),
    elevated: true,
    ...overrides,
  };
}

describe("startup requirement evaluation", () => {
  it("keeps the static browser preview enterable without pretending to probe the host", () => {
    const result = evaluatePreflight(input({ desktop: false, bootstrap: undefined, capabilities: undefined }));
    expect(result.desktop).toBe(false);
    expect(result.canEnter).toBe(true);
    expect(result.summary).toBe("Preview snapshot");
    expect(result.items[0].detail).toContain("static seed snapshot");
  });

  it("allows entry when required runtime and database checks are ready", () => {
    const result = evaluatePreflight(input());
    expect(result.canEnter).toBe(true);
    expect(result.summary).toBe("Ready to enter");
    expect(result.blockers).toEqual([]);
    expect(result.items.filter((item) => item.required).every((item) => item.status === "ready")).toBe(true);
    // Volatility is optional and absent from PATH until the analyst selects vol.exe.
    const volatility = result.items.find((item) => item.id === "volatility");
    expect(volatility?.status).toBe("optional");
    expect(volatility?.blocking).toBe(false);
  });

  it("blocks a non-elevated desktop launch with an explicit Administrator requirement", () => {
    const denied = evaluatePreflight(input({ elevated: false }));
    expect(denied.canEnter).toBe(false);
    expect(denied.blockers.join(" ")).toContain("Access Denied");
    expect(denied.blockers.join(" ")).toContain("Administrator");
    const item = denied.items.find((entry) => entry.id === "administrator");
    expect(item?.status).toBe("missing");
    expect(item?.required).toBe(true);
    expect(item?.blocking).toBe(true);

    const runtimeFailed = evaluatePreflight(input({ elevated: undefined, runtimeError: "privilege query failed" }));
    expect(runtimeFailed.canEnter).toBe(false);
    expect(runtimeFailed.blockers.join(" ")).toContain("privilege query failed");

    expect(input().elevated).toBe(true);
    const ready = evaluatePreflight(input());
    expect(ready.items.find((entry) => entry.id === "administrator")?.status).toBe("ready");
  });

  it("blocks entry while loading or when core requirements fail", () => {
    expect(evaluatePreflight(input({ loading: true, bootstrap: undefined, capabilities: undefined })).canEnter).toBe(false);

    const noEngine = evaluatePreflight(input({ capabilities: capabilities({ backend_available: false }) }));
    expect(noEngine.canEnter).toBe(false);
    expect(noEngine.blockers.join(" ")).toContain("Python engine sidecar");

    const unsafe = evaluatePreflight(input({ capabilities: capabilities({ read_only: false }) }));
    expect(unsafe.canEnter).toBe(false);
    expect(unsafe.blockers.join(" ")).toContain("Read-only host guard");

    const noMl = evaluatePreflight(input({ capabilities: capabilities({ xgboost_available: false }) }));
    expect(noMl.canEnter).toBe(false);
    expect(noMl.blockers.join(" ")).toContain("XGBoost");

    const noEvtx = evaluatePreflight(input({ capabilities: capabilities({ evtx_available: false }) }));
    expect(noEvtx.canEnter).toBe(false);
    expect(noEvtx.blockers.join(" ")).toContain("EVTX");
  });

  it("surfaces probe and bootstrap failures instead of showing ready", () => {
    const probeFailed = evaluatePreflight(input({ capabilities: undefined, capabilitiesError: "sidecar crashed" }));
    expect(probeFailed.canEnter).toBe(false);
    expect(probeFailed.blockers.join(" ")).toContain("sidecar crashed");
    expect(probeFailed.items.find((item) => item.id === "volatility")?.detail).toContain("capability probe failed");

    const dbFailed = evaluatePreflight(input({ bootstrap: undefined, bootstrapError: "database is locked" }));
    expect(dbFailed.canEnter).toBe(false);
    expect(dbFailed.blockers.join(" ")).toContain("database is locked");

    const corrupt = evaluatePreflight(input({ bootstrap: bootstrap({ integrity: "corrupt" }) }));
    expect(corrupt.canEnter).toBe(false);
    expect(corrupt.blockers.join(" ")).toContain('reported "corrupt"');
  });

  it("reports audit-chain issues honestly without trapping the analyst outside Audit Health", () => {
    const result = evaluatePreflight(
      input({
        bootstrap: bootstrap({
          audit_ok: false,
          audit: [{ kind: "broken_link", detail: "hash mismatch" } as BootstrapData["health"]["audit"][number]],
        }),
      }),
    );
    expect(result.canEnter).toBe(true);
    const database = result.items.find((item) => item.id === "database");
    expect(database?.status).toBe("warning");
    expect(database?.detail).toContain("audit chain has 1 issue");

    const foreignKeys = evaluatePreflight(
      input({ bootstrap: bootstrap({ foreign_key_issues: 2 }) }),
    );
    expect(foreignKeys.canEnter).toBe(true);
    const fkItem = foreignKeys.items.find((item) => item.id === "database");
    expect(fkItem?.status).toBe("warning");
    expect(fkItem?.detail).toContain("2 foreign-key issues");
  });

  it("reports Volatility status honestly without blocking non-memory workflows", () => {
    const invalid = evaluatePreflight(input({ volatilityPath: "C:\\Tools\\missing-vol.exe" }));
    expect(invalid.canEnter).toBe(true);
    const missing = invalid.items.find((item) => item.id === "volatility");
    expect(missing?.status).toBe("warning");
    expect(missing?.detail).toContain("C:\\Tools\\missing-vol.exe");

    const ready = evaluatePreflight(
      input({
        volatilityPath: "C:\\Users\\SSD\\Downloads\\Compressed\\vol.exe",
        capabilities: capabilities({
          volatility_available: true,
          volatility_version: "Volatility 3 Framework 2.28.2",
          tools: {
            wevtutil: "C:\\Windows\\System32\\wevtutil.exe",
            powershell: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            volatility: "C:\\Users\\SSD\\Downloads\\Compressed\\vol.exe",
            volatility_prefix: [],
          },
        }),
      }),
    );
    expect(ready.canEnter).toBe(true);
    const volatility = ready.items.find((item) => item.id === "volatility");
    expect(volatility?.status).toBe("ready");
    expect(volatility?.detail).toContain("Volatility 3 Framework 2.28.2");
    expect(volatility?.detail).toContain("vol.exe");
  });

  it("marks missing host tools as optional warnings", () => {
    const result = evaluatePreflight(
      input({ capabilities: capabilities({ wevtutil_available: false, powershell_available: false }) }),
    );
    expect(result.canEnter).toBe(true);
    expect(result.items.find((item) => item.id === "wevtutil")?.status).toBe("warning");
    expect(result.items.find((item) => item.id === "powershell")?.status).toBe("warning");
  });
});
