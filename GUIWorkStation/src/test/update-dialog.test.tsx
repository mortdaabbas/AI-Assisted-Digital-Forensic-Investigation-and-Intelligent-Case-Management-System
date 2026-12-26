import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { UpdateInstallDialog } from "@/components/UpdateInstallDialog";
import {
  applyUpdateProgress,
  formatElapsed,
  formatEta,
  formatUpdateSpeed,
  initialUpdateState,
} from "@/lib/updateProgress";
import type { UpdateProgressEvent } from "@/types";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const RELEASE_EVENT: UpdateProgressEvent = {
  stage: "downloading",
  channel: "beta",
  endpoint: "https://github.com/org/repo/releases/download/beta/latest.json",
  current_version: "1.1.0-beta.1",
  version: "1.1.0-beta.2",
  target: "windows-x86_64",
  download_url:
    "https://github.com/org/repo/releases/download/v1.1.0-beta.2/App_1.1.0-beta.2_x64-setup.exe",
  file_name: "App_1.1.0-beta.2_x64-setup.exe",
  published_at: "2026-12-25T12:00:00Z",
  release_notes: "- Faster updater progress window\n- Fixed example",
  bytes_downloaded: 512 * 1024,
  content_length: 2 * 1024 * 1024,
  percent: 25,
  speed_bytes_per_sec: 256 * 1024,
  eta_seconds: 6,
  elapsed_seconds: 2,
  message: "Downloading signed update v1.1.0-beta.2...",
  error: null,
};

describe("update progress state helpers", () => {
  it("computes percent, speed and ETA without inventing a total size", () => {
    const initial = initialUpdateState({
      channel: "beta",
      currentVersion: "1.1.0-beta.1",
      version: "1.1.0-beta.2",
      releaseNotes: "- note",
    });
    const known = applyUpdateProgress(initial, RELEASE_EVENT);
    expect(known.stage).toBe("downloading");
    expect(known.percent).toBe(25);
    expect(known.etaSeconds).toBe(6);
    expect(known.speedBytesPerSec).toBe(256 * 1024);
    expect(known.fileName).toBe("App_1.1.0-beta.2_x64-setup.exe");
    expect(known.channel).toBe("beta");

    const unknown = applyUpdateProgress(initial, {
      ...RELEASE_EVENT,
      content_length: null,
      percent: null,
      eta_seconds: null,
      speed_bytes_per_sec: 0,
    });
    expect(unknown.contentLength).toBeNull();
    expect(unknown.percent).toBeNull();
    expect(unknown.etaSeconds).toBeNull();
    expect(unknown.speedBytesPerSec).toBe(0);

    const verifying = applyUpdateProgress(known, {
      ...RELEASE_EVENT,
      stage: "verifying",
      percent: null,
      eta_seconds: null,
      message: "Verifying signature...",
    });
    expect(verifying.percent).toBe(100);
    expect(verifying.etaSeconds).toBeNull();

    const failed = applyUpdateProgress(verifying, {
      ...RELEASE_EVENT,
      stage: "failed",
      percent: null,
      message: "Signature verification failed.",
      error: "Signature verification failed.",
    });
    expect(failed.failedStage).toBe("verifying");
    expect(failed.error).toBe("Signature verification failed.");
    expect(failed.percent).toBe(100);
  });

  it("formats speed, ETA and elapsed values honestly", () => {
    expect(formatUpdateSpeed(256 * 1024)).toBe("256.0 KB/s");
    expect(formatUpdateSpeed(0)).toBe("—");
    expect(formatUpdateSpeed(Number.NaN)).toBe("—");
    expect(formatEta(6)).toBe("6s");
    expect(formatEta(65)).toBe("1m 05s");
    expect(formatEta(null)).toBe("—");
    expect(formatElapsed(1.24)).toBe("1.2s");
    expect(formatElapsed(65.2)).toBe("1:05");
  });
});

describe("UpdateInstallDialog", () => {
  it("subscribes before installing, then reports progress, speed, ETA, changelog and stages", async () => {
    const installDeferred = deferred<void>();
    let handler: ((event: UpdateProgressEvent) => void) | null = null;
    const unlisten = vi.fn();
    const subscribe = vi.fn(async (next: (event: UpdateProgressEvent) => void) => {
      handler = next;
      return unlisten;
    });
    const install = vi.fn((_channel: string) => {
      expect(handler).toBeTypeOf("function");
      return installDeferred.promise;
    });
    const onClose = vi.fn();

    const { container } = render(
      <UpdateInstallDialog
        channel="beta"
        requestedChannel="beta"
        currentVersion="1.1.0-beta.1"
        version="1.1.0-beta.2"
        releaseNotes={"- Faster updater progress window\n- Fixed example"}
        onClose={onClose}
        install={install}
        subscribe={subscribe}
      />,
    );

    await waitFor(() => expect(install).toHaveBeenCalledTimes(1));
    expect(subscribe).toHaveBeenCalledTimes(1);
    expect(install).toHaveBeenCalledWith("beta");

    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(screen.getByTestId("update-progress-overlay").parentElement).toBe(document.body);
    expect(container.contains(dialog)).toBe(false);
    expect(document.body.style.overflow).toBe("hidden");
    expect(screen.getByText("v1.1.0-beta.1 -> v1.1.0-beta.2")).toBeInTheDocument();
    expect(screen.getByText("Faster updater progress window")).toBeInTheDocument();
    expect(screen.getByText("Fixed example")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /close update progress dialog/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /updating/i })).toBeDisabled();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();

    act(() => handler?.(RELEASE_EVENT));
    expect(screen.getByTestId("update-progress-percent")).toHaveTextContent("25.0%");
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "25");
    expect(screen.getByTestId("update-bytes")).toHaveTextContent("512.0 KB / 2.00 MB");
    expect(screen.getByTestId("update-speed")).toHaveTextContent("256.0 KB/s");
    expect(screen.getByTestId("update-eta")).toHaveTextContent("6s");
    expect(screen.getByTestId("update-elapsed")).toHaveTextContent("2.0s");
    expect(screen.getByTestId("update-file-name")).toHaveTextContent("App_1.1.0-beta.2_x64-setup.exe");
    expect(screen.getByTestId("update-endpoint")).toHaveTextContent(
      "https://github.com/org/repo/releases/download/beta/latest.json",
    );
    expect(screen.getByTestId("update-download-url")).toHaveTextContent(
      "https://github.com/org/repo/releases/download/v1.1.0-beta.2/App_1.1.0-beta.2_x64-setup.exe",
    );
    expect(screen.getByTestId("update-step-checking")).toHaveAttribute("data-state", "done");
    expect(screen.getByTestId("update-step-downloading")).toHaveAttribute("data-state", "active");
    expect(screen.getByTestId("update-step-verifying")).toHaveAttribute("data-state", "pending");
    expect(screen.getByTestId("update-process-log")).toHaveTextContent(
      "Downloading signed update v1.1.0-beta.2",
    );

    act(() =>
      handler?.({
        ...RELEASE_EVENT,
        stage: "verifying",
        bytes_downloaded: 2 * 1024 * 1024,
        percent: 100,
        eta_seconds: null,
        elapsed_seconds: 3.5,
        message:
          "Download complete. Verifying the update signature with the embedded updater public key...",
      }),
    );
    expect(screen.getByTestId("update-progress-percent")).toHaveTextContent("100.0%");
    expect(screen.getByTestId("update-step-downloading")).toHaveAttribute("data-state", "done");
    expect(screen.getByTestId("update-step-verifying")).toHaveAttribute("data-state", "active");
    expect(screen.getByTestId("update-eta")).toHaveTextContent("—");

    act(() =>
      handler?.({
        ...RELEASE_EVENT,
        stage: "installing",
        bytes_downloaded: 2 * 1024 * 1024,
        percent: 100,
        eta_seconds: null,
        elapsed_seconds: 4.2,
        message:
          "Signature verified. Launching the signed installer for v1.1.0-beta.2; the workstation will restart...",
      }),
    );
    expect(screen.getByTestId("update-step-verifying")).toHaveAttribute("data-state", "done");
    expect(screen.getByTestId("update-step-installing")).toHaveAttribute("data-state", "active");
    expect(screen.getByText(/Verified with embedded updater public key/)).toBeInTheDocument();

    act(() =>
      handler?.({
        ...RELEASE_EVENT,
        stage: "failed",
        bytes_downloaded: 2 * 1024 * 1024,
        percent: 100,
        eta_seconds: null,
        elapsed_seconds: 4.4,
        message: "Could not install the update: signature mismatch.",
        error: "Could not install the update: signature mismatch.",
      }),
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/signature mismatch/i);
    expect(screen.getByTestId("update-step-installing")).toHaveAttribute("data-state", "failed");
    expect(screen.getByTestId("update-process-log")).toHaveTextContent(/signature mismatch/i);
    const close = screen.getByRole("button", { name: /close update progress dialog/i });
    expect(close).toBeEnabled();
    fireEvent.click(close);
    expect(onClose).toHaveBeenCalledWith({
      stage: "failed",
      message: "Could not install the update: signature mismatch.",
      error: "Could not install the update: signature mismatch.",
    });
  });

  it("shows an indeterminate progress bar when the server does not send Content-Length", async () => {
    let handler: ((event: UpdateProgressEvent) => void) | null = null;
    const installDeferred = deferred<void>();
    render(
      <UpdateInstallDialog
        channel="stable"
        currentVersion="1.0.0"
        version="1.1.0"
        releaseNotes={null}
        onClose={vi.fn()}
        install={() => installDeferred.promise}
        subscribe={async (next) => {
          handler = next;
          return () => undefined;
        }}
      />,
    );

    await waitFor(() => expect(handler).toBeTypeOf("function"));
    act(() =>
      handler?.({
        stage: "downloading",
        channel: "stable",
        version: "1.1.0",
        bytes_downloaded: 1024,
        content_length: null,
        percent: null,
        speed_bytes_per_sec: 0,
        eta_seconds: null,
        elapsed_seconds: 1.2,
        message: "Downloading signed update v1.1.0...",
      }),
    );

    const bar = screen.getByRole("progressbar");
    expect(bar).not.toHaveAttribute("aria-valuenow");
    expect(bar.querySelector(".shimmer")).not.toBeNull();
    expect(screen.getByTestId("update-progress-percent")).toHaveTextContent("In progress");
    expect(screen.getByTestId("update-bytes")).toHaveTextContent("1.00 KB downloaded");
    expect(screen.getByTestId("update-speed")).toHaveTextContent("—");
    expect(screen.getByTestId("update-eta")).toHaveTextContent("—");
  });

  it("reports a rejected install command as a failure without claiming success", async () => {
    const onClose = vi.fn();
    render(
      <UpdateInstallDialog
        channel="stable"
        currentVersion="1.0.0"
        version="1.1.0"
        onClose={onClose}
        install={async () => {
          throw new Error("Network offline; no update was installed.");
        }}
        subscribe={async () => () => undefined}
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Network offline; no update was installed.",
    );
    expect(screen.getByTestId("update-step-checking")).toHaveAttribute("data-state", "failed");
    fireEvent.click(screen.getByRole("button", { name: /^Close$/i }));
    expect(onClose).toHaveBeenCalledWith({
      stage: "failed",
      message: "Network offline; no update was installed.",
      error: "Network offline; no update was installed.",
    });
  });

  it("completes honestly when the install command resolves", async () => {
    const onClose = vi.fn();
    render(
      <UpdateInstallDialog
        channel="stable"
        currentVersion="1.0.0"
        version="1.1.0"
        onClose={onClose}
        install={async () => undefined}
        subscribe={async () => () => undefined}
      />,
    );

    expect(await screen.findByText("Update v1.1.0 handed to installer")).toBeInTheDocument();
    expect(screen.getByTestId("update-progress-percent")).toHaveTextContent("100.0%");
    expect(screen.getByTestId("update-step-installing")).toHaveAttribute("data-state", "done");
    fireEvent.click(screen.getByRole("button", { name: /close update progress dialog/i }));
    expect(onClose).toHaveBeenCalledWith(
      expect.objectContaining({ stage: "completed", error: null }),
    );
  });

  it("refuses to simulate installation in browser preview", () => {
    const install = vi.fn(async () => undefined);
    const subscribe = vi.fn(async () => () => undefined);
    render(
      <UpdateInstallDialog
        preview
        channel="stable"
        currentVersion="1.0.0"
        version="1.1.0"
        onClose={vi.fn()}
        install={install}
        subscribe={subscribe}
      />,
    );

    expect(screen.getByRole("alert")).toHaveTextContent(/desktop app/i);
    expect(install).not.toHaveBeenCalled();
    expect(subscribe).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: /close update progress dialog/i })).toBeEnabled();
  });
});
