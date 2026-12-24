import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SysmonPanel } from "@/components/SysmonPanel";
import type { SysmonInstallResult, SysmonStatus } from "@/types";

const MISSING_STATUS: SysmonStatus = {
  supported: true,
  installed: false,
  channel_available: false,
  service_installed: false,
  service_running: false,
  service_name: null,
  service_state: null,
  driver_installed: false,
  driver_running: false,
  driver_name: null,
  driver_state: null,
  binary_path: null,
  config_sha256: "a".repeat(64),
  download_url: "https://download.sysinternals.com/files/Sysmon.zip",
  eula_url: "https://learn.microsoft.com/sysinternals/license-terms",
  note: "Sysmon is not installed on this host. Machine Test will report the Sysmon event channel as unavailable until you explicitly install it.",
};

const INSTALLED_STATUS: SysmonStatus = {
  ...MISSING_STATUS,
  installed: true,
  channel_available: true,
  service_installed: true,
  service_running: true,
  service_name: "Sysmon64",
  service_state: "running",
  driver_installed: true,
  driver_running: true,
  driver_name: "SysmonDrv",
  driver_state: "running",
  binary_path: "C:\\Windows\\Sysmon64.exe",
  note: "Sysmon was detected through the Windows service controller and event channel (service state: running; driver state: running).",
};

function installResult(status: SysmonStatus): SysmonInstallResult {
  return {
    message: "Microsoft Sysmon was installed, verified and recorded in the audit log.",
    status,
    signature: { status: "Valid" },
    zip_sha256: "b".repeat(64),
    exe_sha256: "c".repeat(64),
    config_path: "C:\\data\\sysmon\\installs\\test\\sysmon-config.xml",
    config_sha256: "a".repeat(64),
    install_dir: "C:\\data\\sysmon\\installs\\test",
    installer_output: "Sysmon64 installed.",
    download_url: "https://download.sysinternals.com/files/Sysmon.zip",
    final_download_url: "https://download.sysinternals.com/files/Sysmon.zip",
    eula_url: "https://learn.microsoft.com/sysinternals/license-terms",
    audited: true,
  };
}

function renderPanel(props: { preview?: boolean; scanRunning?: boolean; onInstalled?: () => void } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <SysmonPanel preview={false} scanRunning={false} {...props} />
    </QueryClientProvider>,
  );
}

describe("SysmonPanel optional installation flow", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("never installs until the analyst accepts the EULA and confirms", async () => {
    let installed = false;
    const onInstalled = vi.fn();
    const invoke = vi.fn(async (command: string, args?: unknown) => {
      if (command === "get_sysmon_status") return installed ? INSTALLED_STATUS : MISSING_STATUS;
      if (command === "install_sysmon") {
        expect(args).toEqual({ acceptEula: true });
        installed = true;
        return installResult(INSTALLED_STATUS);
      }
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = { invoke } as unknown as typeof window.__TAURI_INTERNALS__;

    renderPanel({ onInstalled });
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    expect(onInstalled).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /^Install Sysmon$/i }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    const confirm = screen.getByRole("button", { name: /Confirm and install Sysmon/i });
    expect(confirm).toBeDisabled();
    fireEvent.click(confirm);
    expect(invoke.mock.calls.some(([command]) => command === "install_sysmon")).toBe(false);

    fireEvent.click(screen.getByRole("checkbox"));
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);

    expect(await screen.findByText("Sysmon detected", {}, { timeout: 3000 })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/installed, verified and recorded/i);
    expect(onInstalled).toHaveBeenCalledTimes(1);
    expect(invoke.mock.calls.filter(([command]) => command === "install_sysmon")).toHaveLength(1);
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("renders the confirmation dialog in a body portal so panel stacking contexts cannot clip it", async () => {
    window.__TAURI_INTERNALS__ = {
      invoke: vi.fn(async () => MISSING_STATUS),
    } as unknown as typeof window.__TAURI_INTERNALS__;

    const { container } = renderPanel();
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Install Sysmon$/i }));

    const dialog = await screen.findByRole("dialog");
    const overlay = screen.getByTestId("sysmon-dialog-overlay");
    expect(container.contains(dialog)).toBe(false);
    expect(dialog.closest('[data-testid="sysmon-panel"]')).toBeNull();
    expect(overlay.parentElement).toBe(document.body);
    expect(overlay).toHaveClass("fixed", "inset-0", "z-[100]");
    expect(dialog).toHaveClass("max-h-[90vh]");
    expect(document.body.style.overflow).toBe("hidden");

    fireEvent.click(screen.getByRole("button", { name: /^Cancel$/i }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(document.body.style.overflow).toBe("");
  });

  it("keeps the host unchanged and reports honest status when the analyst cancels", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_sysmon_status") return MISSING_STATUS;
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = { invoke } as unknown as typeof window.__TAURI_INTERNALS__;

    renderPanel();
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Install Sysmon$/i }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Cancel$/i }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByText("Sysmon not installed")).toBeInTheDocument();
    expect(screen.getByText(/continue to report the Sysmon channel as an unavailable source/i)).toBeInTheDocument();
    expect(invoke.mock.calls.some(([command]) => command === "install_sysmon")).toBe(false);
  });

  it("surfaces signature or install failures without claiming success", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "get_sysmon_status") return MISSING_STATUS;
      if (command === "install_sysmon") {
        throw "Microsoft Authenticode signature verification failed; Sysmon was not installed.";
      }
      throw new Error(`unexpected command: ${command}`);
    });
    window.__TAURI_INTERNALS__ = { invoke } as unknown as typeof window.__TAURI_INTERNALS__;

    renderPanel();
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Install Sysmon$/i }));
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /Confirm and install Sysmon/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/signature verification failed/i);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Confirm and install Sysmon/i })).toBeEnabled();
  });

  it("disables installation during preview or an active scan", async () => {
    window.__TAURI_INTERNALS__ = {
      invoke: vi.fn(async () => MISSING_STATUS),
    } as unknown as typeof window.__TAURI_INTERNALS__;

    const { unmount } = renderPanel({ scanRunning: true });
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Install Sysmon$/i })).toBeDisabled();
    expect(screen.getByText(/Wait for the active Machine Test scan/i)).toBeInTheDocument();
    unmount();

    renderPanel({ preview: true });
    expect(await screen.findByText("Sysmon not installed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Install Sysmon$/i })).toBeDisabled();
    expect(screen.getByText(/available in the Windows desktop app/i)).toBeInTheDocument();
  });
});
