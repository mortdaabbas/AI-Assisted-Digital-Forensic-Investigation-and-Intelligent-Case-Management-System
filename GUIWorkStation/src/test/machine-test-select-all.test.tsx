import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { MachineTest } from "@/pages/MachineTest";
import { api } from "@/lib/api";
import type { MachineCapabilities } from "@/types";

vi.mock("@/lib/queries", () => ({
  useBootstrap: () => ({ data: { preview: true } }),
}));

vi.mock("@/components/SysmonPanel", () => ({
  SysmonPanel: () => <div data-testid="sysmon-panel" />,
}));

vi.mock("@/components/jobs/JobConsole", () => ({
  JobConsole: () => <div data-testid="job-console" />,
}));

const CAPS: MachineCapabilities = {
  backend_available: true,
  xgboost_available: true,
  evtx_available: true,
  volatility_available: true,
  wevtutil_available: true,
  powershell_available: true,
  memory_requires_volatility: true,
  read_only: true,
  memory_plugins: {
    discovered: true,
    catalog_parsed: true,
    discovered_count: 192,
    profiles: {},
    optional_plugins: [
      { name: "windows.netscan", label: "Network connections", available: true, selectable: true, required: false },
      { name: "windows.psscan", label: "Pool scan", available: true, selectable: true, required: false },
      { name: "windows.vadinfo", label: "Virtual address descriptors", available: false, selectable: true, required: false },
    ],
    gated_plugins: [],
    error: null,
  },
};

function renderMachineTest() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <MachineTest />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function checkboxForText(text: string, kind: string): HTMLInputElement {
  for (const node of screen.getAllByText(text)) {
    const input = node.closest("label")?.querySelector("input[type=checkbox]");
    if (input) return input as HTMLInputElement;
  }
  throw new Error(`${kind} checkbox not found: ${text}`);
}

function channelInput(label: string): HTMLInputElement {
  return checkboxForText(label, "channel");
}

function optionalInput(name: string): HTMLInputElement {
  return checkboxForText(name, "optional plugin");
}

describe("Machine Test Select All controls", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("toggles every event channel and reports the partial state on Select All", () => {
    vi.spyOn(api, "machineCapabilities").mockResolvedValue(CAPS);
    renderMachineTest();

    const selectAll = screen.getByLabelText("Select all event channels") as HTMLInputElement;
    expect(selectAll.checked).toBe(false);
    expect(selectAll.indeterminate).toBe(true);
    expect(channelInput("Application").checked).toBe(false);

    fireEvent.click(selectAll);
    expect(selectAll.checked).toBe(true);
    expect(selectAll.indeterminate).toBe(false);
    for (const label of ["Security", "System", "Application", "PowerShell", "Sysmon", "Defender", "Task Scheduler"]) {
      expect(channelInput(label).checked).toBe(true);
    }

    fireEvent.click(selectAll);
    expect(selectAll.checked).toBe(false);
    expect(selectAll.indeterminate).toBe(false);
    for (const label of ["Security", "System", "Application", "PowerShell", "Sysmon", "Defender", "Task Scheduler"]) {
      expect(channelInput(label).checked).toBe(false);
    }
  });

  it("selects only available optional memory plugins and leaves unavailable ones disabled", async () => {
    vi.spyOn(api, "machineCapabilities").mockResolvedValue(CAPS);
    renderMachineTest();

    const selectAll = (await screen.findByLabelText("Select all optional memory plugins")) as HTMLInputElement;
    expect(selectAll.checked).toBe(false);
    expect(selectAll.indeterminate).toBe(false);
    const unavailable = optionalInput("windows.vadinfo");
    expect(unavailable.disabled).toBe(true);

    fireEvent.click(optionalInput("windows.netscan"));
    expect(selectAll.indeterminate).toBe(true);

    fireEvent.click(selectAll);
    await waitFor(() => expect(selectAll.checked).toBe(true));
    expect(selectAll.indeterminate).toBe(false);
    expect(optionalInput("windows.netscan").checked).toBe(true);
    expect(optionalInput("windows.psscan").checked).toBe(true);
    expect(unavailable.checked).toBe(false);
    expect(unavailable.disabled).toBe(true);

    fireEvent.click(selectAll);
    expect(selectAll.checked).toBe(false);
    expect(optionalInput("windows.netscan").checked).toBe(false);
    expect(optionalInput("windows.psscan").checked).toBe(false);
  });

  it("disables optional-plugin Select All when no optional plugin is available", async () => {
    vi.spyOn(api, "machineCapabilities").mockResolvedValue({
      ...CAPS,
      memory_plugins: {
        ...CAPS.memory_plugins!,
        optional_plugins: [
          { name: "windows.vadinfo", label: "Virtual address descriptors", available: false, selectable: true, required: false },
        ],
      },
    });
    renderMachineTest();

    const selectAll = (await screen.findByLabelText("Select all optional memory plugins")) as HTMLInputElement;
    expect(selectAll.disabled).toBe(true);
    expect(selectAll.checked).toBe(false);
  });
});
