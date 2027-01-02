import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RuntimeGate } from "@/components/RuntimeGate";

function renderGate(invoke: ReturnType<typeof vi.fn>, children = <div>workstation content</div>) {
  window.__TAURI_INTERNALS__ = { invoke } as unknown as typeof window.__TAURI_INTERNALS__;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <RuntimeGate>{children}</RuntimeGate>
    </QueryClientProvider>,
  );
}

describe("RuntimeGate forced Administrator startup gate", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("shows Access Denied for a non-elevated desktop launch and never renders the workstation", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_runtime_status") {
        return { elevated: false, admin_required: true, platform: "windows (x86_64)" };
      }
      if (command === "restart_as_administrator") return null;
      if (command === "quit_app") return null;
      throw new Error(`unexpected command: ${command}`);
    });
    renderGate(invoke);

    expect(await screen.findByRole("heading", { name: "Access Denied" })).toBeInTheDocument();
    expect(screen.queryByText("workstation content")).not.toBeInTheDocument();
    expect(screen.getByText(/was not started as Administrator/i)).toBeInTheDocument();
    expect(screen.getByText(/Abdullah Fadil Korjy/)).toBeInTheDocument();
    expect(screen.getByText(/Mortada Abbas Fadil/)).toBeInTheDocument();
    expect(screen.getAllByText(/1\.2\.0beta\.2/).length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole("button", { name: /Restart as Administrator/i }));
    await waitFor(() => {
      expect(invoke.mock.calls.some((call) => call[0] === "restart_as_administrator")).toBe(true);
    });
    expect(screen.getByRole("button", { name: /Exit/i })).toBeInTheDocument();
  });

  it("surfaces an elevation relaunch failure instead of pretending to restart", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_runtime_status") {
        return { elevated: false, admin_required: true, platform: "windows (x86_64)" };
      }
      if (command === "restart_as_administrator") {
        throw new Error("Could not restart as Administrator: the elevation request was cancelled or denied.");
      }
      throw new Error(`unexpected command: ${command}`);
    });
    renderGate(invoke);

    expect(await screen.findByRole("heading", { name: "Access Denied" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Restart as Administrator/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/elevation request was cancelled or denied/i);
  });

  it("enters the workstation only after the elevated status is confirmed", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_runtime_status") {
        return { elevated: true, admin_required: true, platform: "windows (x86_64)" };
      }
      throw new Error(`unexpected command: ${command}`);
    });
    renderGate(invoke);

    expect(await screen.findByText("workstation content")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Access Denied" })).not.toBeInTheDocument();
  });

  it("fails closed with Access Denied when the privilege status check errors", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_runtime_status") throw new Error("runtime status unavailable");
      throw new Error(`unexpected command: ${command}`);
    });
    renderGate(invoke);

    expect(await screen.findByRole("heading", { name: "Access Denied" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/runtime status unavailable/i);
    expect(screen.queryByText("workstation content")).not.toBeInTheDocument();
  });
});
