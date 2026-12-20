import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { Welcome } from "@/pages/Welcome";
import { useAppStore } from "@/store/app";

const BOOTSTRAP = {
  preview: false,
  workspace: { name: "demo", path: "C:/demo", db_path: "C:/demo/workstation.db", mode: "sqlite" },
  app: { version: "1.0.0-beta.1", display_version: "1.0beta", brand: "AI-Assisted", name: "Forensic Workstation", meta: {} },
  sync: { state: "synced", last_synced_at: null, data_version: "v1", source_commit: null, message: "Ready", changed: 0 },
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
  tables: [],
  scans: [],
  candidates: [],
  jobs: [],
  audit_log: [],
};

const RUNTIME_STATUS = { elevated: true, admin_required: true, platform: "win32 (x86_64)" };

function capabilityResponse(overrides: Record<string, unknown> = {}) {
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

function renderWelcome(onEnter: () => void, invoke: ReturnType<typeof vi.fn>) {
  window.__TAURI_INTERNALS__ = { invoke } as unknown as typeof window.__TAURI_INTERNALS__;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Welcome onEnter={onEnter} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Welcome pre-flight gate (desktop runtime)", () => {
  beforeEach(() => {
    try {
      window.localStorage.clear();
    } catch {
      /* jsdom may not expose storage in every runtime */
    }
    useAppStore.setState((state) => ({ settings: { ...state.settings, volatilityPath: "" } }));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("waits for the live requirement probe and only then enters the workstation", async () => {
    const onEnter = vi.fn();
    const invoke = vi.fn(async (command: string, _args?: { volatilityPath?: string | null }) => {
      if (command === "get_bootstrap") return BOOTSTRAP;
      if (command === "get_runtime_status") return RUNTIME_STATUS;
      if (command === "machine_capabilities") return capabilityResponse();
      throw new Error(`unexpected command: ${command}`);
    });
    renderWelcome(onEnter, invoke);

    expect(await screen.findByText("Ready to enter", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByTestId("welcome-dynamic-emblem")).toBeInTheDocument();
    const button = screen.getByRole("button", { name: /Enter Workstation/i });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    expect(onEnter).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(window, { key: "Enter" });
    expect(onEnter).toHaveBeenCalledTimes(2);
    expect(
      invoke.mock.calls.some(
        (call) => call[0] === "machine_capabilities" && call[1]?.volatilityPath === null,
      ),
    ).toBe(true);
  });

  it("blocks entry and ignores Enter when required checks fail", async () => {
    const onEnter = vi.fn();
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_bootstrap") return BOOTSTRAP;
      if (command === "get_runtime_status") return RUNTIME_STATUS;
      if (command === "machine_capabilities") {
        return capabilityResponse({ backend_available: false, read_only: false, xgboost_available: false });
      }
      throw new Error(`unexpected command: ${command}`);
    });
    renderWelcome(onEnter, invoke);

    expect(await screen.findByText("Action required before entering", {}, { timeout: 5000 })).toBeInTheDocument();
    const button = screen.getByRole("button", { name: /Resolve requirements to enter/i });
    expect(button).toBeDisabled();
    fireEvent.click(button);
    fireEvent.keyDown(window, { key: "Enter" });
    expect(onEnter).not.toHaveBeenCalled();
    expect(screen.getByText(/Entry is blocked until the required checks pass/i)).toBeInTheDocument();
  });

  it("lets the analyst locate vol.exe before entering and re-probes with that path", async () => {
    const onEnter = vi.fn();
    const volPath = "C:\\Users\\SSD\\Downloads\\Compressed\\vol.exe";
    const invoke = vi.fn(async (command: string, args?: { volatilityPath?: string | null }) => {
      if (command === "get_bootstrap") return BOOTSTRAP;
      if (command === "get_runtime_status") return RUNTIME_STATUS;
      if (command === "machine_capabilities") {
        if (args?.volatilityPath === volPath) {
          return capabilityResponse({
            volatility_available: true,
            volatility_version: "Volatility 3 Framework 2.28.2",
            tools: {
              wevtutil: "C:\\Windows\\System32\\wevtutil.exe",
              powershell: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
              volatility: volPath,
              volatility_prefix: [],
            },
          });
        }
        return capabilityResponse();
      }
      throw new Error(`unexpected command: ${command}`);
    });
    renderWelcome(onEnter, invoke);

    expect(await screen.findByText("Ready to enter", {}, { timeout: 5000 })).toBeInTheDocument();
    const input = screen.getByLabelText("Volatility 3 executable path");
    fireEvent.change(input, { target: { value: volPath } });
    fireEvent.click(screen.getByRole("button", { name: /Use path/i }));

    await waitFor(() => {
      expect(
        invoke.mock.calls.some(
          (call) => call[0] === "machine_capabilities" && call[1]?.volatilityPath === volPath,
        ),
      ).toBe(true);
    }, { timeout: 5000 });
    expect(await screen.findByText("detected", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(await screen.findAllByText(/Volatility 3 Framework 2\.28\.2/, {}, { timeout: 5000 })).not.toHaveLength(0);
    expect(useAppStore.getState().settings.volatilityPath).toBe(volPath);
    expect(screen.getByRole("button", { name: /Enter Workstation/i })).toBeEnabled();
  });

  it("shows a clear Starting engine... progress state while the capability probe is pending", async () => {
    const onEnter = vi.fn();
    let resolveCapabilities: (value: unknown) => void = () => undefined;
    const pending = new Promise((resolve) => {
      resolveCapabilities = resolve;
    });
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_bootstrap") return BOOTSTRAP;
      if (command === "get_runtime_status") return RUNTIME_STATUS;
      if (command === "machine_capabilities") return pending;
      throw new Error(`unexpected command: ${command}`);
    });
    renderWelcome(onEnter, invoke);

    expect(await screen.findByTestId("engine-start-progress", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getAllByText(/Starting engine\.\.\./i).length).toBeGreaterThan(0);
    expect(screen.getByTestId("engine-starting-note")).toHaveTextContent(/elapsed/);
    expect(screen.getByTestId("engine-starting-note")).toHaveTextContent(/no extraction/i);
    expect(screen.getByRole("button", { name: /Starting engine/i })).toBeDisabled();
    expect(screen.getByText(/Starting engine\.\.\. the bundled sidecar/i)).toBeInTheDocument();

    resolveCapabilities(capabilityResponse());
    expect(await screen.findByText("Ready to enter", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Enter Workstation/i })).toBeEnabled();
  });
});
