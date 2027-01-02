import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { TopBar } from "@/components/layout/TopBar";
import { currentChangelog, parseReleaseNotes } from "@/lib/changelog";
import { api } from "@/lib/api";

const BOOTSTRAP = {
  preview: false,
  workspace: { name: "demo", path: "C:/demo", db_path: "C:/demo/workstation.db", mode: "sqlite" },
  app: {
    version: "1.2.0-beta.2",
    display_version: "1.2.0beta.2",
    brand: "AI-Assisted",
    name: "Forensic Workstation",
    meta: {},
  },
  sync: {
    state: "synced",
    last_synced_at: null,
    data_version: "v1",
    source_commit: null,
    message: "Ready",
    changed: 0,
  },
};

const mocks = vi.hoisted(() => ({
  bootstrapData: null as unknown,
  checkState: {
    data: undefined as
      | {
          state: string;
          last_synced_at: string | null;
          data_version: string | null;
          source_commit: string | null;
          message: string;
          changed: number;
          update_available?: boolean;
          latest_app_version?: string | null;
          release_notes?: string | null;
        }
      | undefined,
    isPending: false,
    isError: false,
    isSuccess: false,
    error: null as unknown,
    mutate: () => undefined,
  },
}));

vi.mock("@/lib/queries", () => ({
  useBootstrap: () => ({ data: mocks.bootstrapData }),
  useSyncNow: () => ({ mutate: () => undefined, isPending: false }),
  useCheckUpdates: () => mocks.checkState,
}));

function LocationProbe() {
  const location = useLocation();
  return (
    <>
      <span data-testid="location-path">{location.pathname}</span>
      <span data-testid="location-state">{JSON.stringify(location.state)}</span>
    </>
  );
}

function renderTopBar() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/"]}>
        <TopBar />
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("TopBar Log Changes dropdown", () => {
  beforeEach(() => {
    mocks.bootstrapData = BOOTSTRAP;
    mocks.checkState = {
      data: undefined,
      isPending: false,
      isError: false,
      isSuccess: false,
      error: null,
      mutate: () => undefined,
    };
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("opens the bundled latest update change log from the version badge", () => {
    renderTopBar();
    const toggle = screen.getByTestId("changelog-toggle");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();

    fireEvent.click(toggle);

    expect(toggle).toHaveAttribute("aria-expanded", "true");
    const dropdown = screen.getByTestId("changelog-dropdown");
    expect(within(dropdown).getByText("Latest Update")).toBeInTheDocument();
    expect(within(dropdown).getByText("Log Changes")).toBeInTheDocument();
    expect(within(dropdown).getByText("1.2.0beta.2")).toBeInTheDocument();
    expect(within(dropdown).getByText(/Activated the first real Behavior Trace model in the bundled seed: model #23/i)).toBeInTheDocument();

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });

  it("closes when clicking outside and keeps the installed-version changelog when a newer release is available", () => {
    mocks.checkState = {
      ...mocks.checkState,
      isSuccess: true,
      data: {
        state: "synced",
        last_synced_at: null,
        data_version: "v1",
        source_commit: null,
        message: "Signed beta update 1.0.0-beta.2 is available.",
        changed: 0,
        update_available: true,
        latest_app_version: "1.0.0-beta.2",
        release_notes: "- First change in beta 2\n- Second change in beta 2",
      },
    };
    renderTopBar();
    fireEvent.click(screen.getByTestId("changelog-toggle"));

    const dropdown = screen.getByTestId("changelog-dropdown");
    // The popover next to the installed version badge must not present the
    // uninstalled release's notes as this build's change log.
    expect(within(dropdown).getByText("1.2.0beta.2")).toBeInTheDocument();
    expect(within(dropdown).getByText(/Activated the first real Behavior Trace model/i)).toBeInTheDocument();
    expect(within(dropdown).queryByText(/First change in beta 2/)).not.toBeInTheDocument();
    expect(within(dropdown).queryByText("1.0.0-beta.2")).not.toBeInTheDocument();
    expect(within(dropdown).getByRole("button", { name: "Check for updates" })).toBeInTheDocument();
    expect(within(dropdown).getByText("Signed build 1.2.0-beta.2")).toBeInTheDocument();

    fireEvent.mouseDown(document.body);
    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();
  });

  it("navigates from the Log Changes Check for updates action to the Settings updates section", () => {
    window.__TAURI_INTERNALS__ = {};
    renderTopBar();
    fireEvent.click(screen.getByTestId("changelog-toggle"));

    const dropdown = screen.getByTestId("changelog-dropdown");
    fireEvent.click(within(dropdown).getByRole("button", { name: "Check for updates" }));

    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();
    expect(screen.getByTestId("location-path")).toHaveTextContent("/settings");
    expect(screen.getByTestId("location-state")).toHaveTextContent('"focusUpdates":true');
  });

  it("navigates from Log Changes to Settings updates even when an update is already known", () => {
    window.__TAURI_INTERNALS__ = {};
    mocks.checkState = {
      ...mocks.checkState,
      isSuccess: true,
      data: UPDATE_AVAILABLE,
    };
    renderTopBar();
    fireEvent.click(screen.getByTestId("changelog-toggle"));

    const dropdown = screen.getByTestId("changelog-dropdown");
    fireEvent.click(within(dropdown).getByRole("button", { name: "Check for updates" }));

    expect(screen.getByTestId("location-path")).toHaveTextContent("/settings");
    expect(screen.getByTestId("location-state")).toHaveTextContent('"focusUpdates":true');
    expect(screen.queryByRole("dialog", { name: /install/i })).not.toBeInTheDocument();
  });

  it("parses bullet release notes and falls back to the bundled 1.2.0beta.2 change log", () => {
    expect(parseReleaseNotes("- One\n- Two\n- Three")).toEqual(["One", "Two", "Three"]);
    expect(parseReleaseNotes("• One\n\n* Two\nThree")).toEqual(["One", "Two", "Three"]);
    expect(
      parseReleaseNotes(
        "# Forensic Workstation 1.2.0-beta.2\n\n## What's changed in 1.2.0beta.2\n\n- Real change",
      ),
    ).toEqual(["Real change"]);
    expect(parseReleaseNotes(null)).toEqual([]);
    expect(currentChangelog("9.9.9").label).toBe("1.2.0beta.2");
    expect(currentChangelog("1.2.0-beta.2").changes.length).toBeGreaterThan(3);
    expect(
      currentChangelog("1.2.0-beta.2").changes.some((change) => /model #23/.test(change)),
    ).toBe(true);
    // Legacy releases remain addressable by exact version/label for historical records.
    expect(currentChangelog("1.2.0-beta.1").label).toBe("1.2.0beta");
    expect(
      currentChangelog("1.2.0-beta.1").changes.some((change) => /Trace Lab/.test(change)),
    ).toBe(true);
    expect(currentChangelog("1.1.2-beta.1").label).toBe("1.1.2beta");
    expect(currentChangelog(null, "1.1.2beta").label).toBe("1.1.2beta");
    expect(
      currentChangelog("1.1.2-beta.1").changes.some((change) => /What's new/.test(change)),
    ).toBe(true);
    expect(currentChangelog("1.0.0-beta.1").label).toBe("1.0beta");
  });
});

const UPDATE_AVAILABLE = {
  state: "synced",
  last_synced_at: null,
  data_version: "v1",
  source_commit: null,
  message:
    "Signed beta update 1.0.0-beta.2 is available (current v1.2.0-beta.2). Review the release notes and install only after explicit confirmation.",
  changed: 0,
  update_available: true,
  latest_app_version: "1.0.0-beta.2",
  release_notes: "- First change in beta 2\n- Second change in beta 2",
};

describe("TopBar install update button", () => {
  beforeEach(() => {
    mocks.bootstrapData = BOOTSTRAP;
    mocks.checkState = {
      data: undefined,
      isPending: false,
      isError: false,
      isSuccess: false,
      error: null,
      mutate: () => undefined,
    };
    window.__TAURI_INTERNALS__ = {};
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete window.__TAURI_INTERNALS__;
  });

  it("shows an Install update button beside the available-update message and opens the install dialog", async () => {
    mocks.checkState = {
      ...mocks.checkState,
      isSuccess: true,
      data: UPDATE_AVAILABLE,
    };
    const installUpdate = vi.spyOn(api, "installUpdate").mockReturnValue(new Promise<void>(() => undefined));
    const subscribe = vi.spyOn(api, "subscribeUpdateEvents").mockResolvedValue(() => undefined);

    renderTopBar();

    expect(screen.getByText(UPDATE_AVAILABLE.message)).toBeInTheDocument();
    const installButtons = screen.getAllByRole("button", { name: /install update/i });
    const bannerButton = installButtons[0];
    expect(bannerButton).toBeEnabled();

    fireEvent.click(bannerButton);

    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(within(dialog).getByText("v1.2.0-beta.2 -> v1.0.0-beta.2")).toBeInTheDocument();
    expect(within(dialog).getByText("First change in beta 2")).toBeInTheDocument();
    expect(subscribe).toHaveBeenCalledTimes(1);
    expect(installUpdate).toHaveBeenCalledWith("auto");
    expect(screen.getByTestId("update-progress-overlay").parentElement).toBe(document.body);
  });

  it("does not offer the install action when no update is available", () => {
    mocks.checkState = {
      ...mocks.checkState,
      isSuccess: true,
      data: { ...UPDATE_AVAILABLE, update_available: false, latest_app_version: null, release_notes: null },
    };

    renderTopBar();

    expect(screen.queryByRole("button", { name: /install update/i })).not.toBeInTheDocument();
  });

  it("disables install in browser preview where installation is unavailable", () => {
    delete window.__TAURI_INTERNALS__;
    mocks.checkState = {
      ...mocks.checkState,
      isSuccess: true,
      data: UPDATE_AVAILABLE,
    };

    renderTopBar();

    const bannerButton = screen.getAllByRole("button", { name: /install update/i })[0];
    expect(bannerButton).toBeDisabled();
    expect(bannerButton).toHaveAttribute(
      "title",
      "Updates can only be installed in the desktop app",
    );
  });
});
