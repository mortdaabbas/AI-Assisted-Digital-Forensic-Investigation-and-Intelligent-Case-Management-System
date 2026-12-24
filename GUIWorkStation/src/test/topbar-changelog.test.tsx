import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { TopBar } from "@/components/layout/TopBar";
import { currentChangelog, parseReleaseNotes } from "@/lib/changelog";

const BOOTSTRAP = {
  preview: false,
  workspace: { name: "demo", path: "C:/demo", db_path: "C:/demo/workstation.db", mode: "sqlite" },
  app: {
    version: "1.1.0-beta.1",
    display_version: "1.1beta",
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

function renderTopBar() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/"]}>
        <TopBar />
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
    expect(within(dropdown).getByText("1.1beta")).toBeInTheDocument();
    expect(within(dropdown).getByText(/Volatility 3 memory scans now log/i)).toBeInTheDocument();
    expect(within(dropdown).getByText(/80 MALICIOUS \/ 65-55 SUSPICIOUS thresholds are unchanged/i)).toBeInTheDocument();

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });

  it("closes when clicking outside and shows signed update notes when a newer release is available", () => {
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
    expect(within(dropdown).getByText(/First change in beta 2/)).toBeInTheDocument();
    expect(within(dropdown).getByText(/Second change in beta 2/)).toBeInTheDocument();
    expect(within(dropdown).getByText("1.0.0-beta.2")).toBeInTheDocument();
    expect(within(dropdown).queryByText(/Sysmon installation confirmation dialog/i)).not.toBeInTheDocument();

    fireEvent.mouseDown(document.body);
    expect(screen.queryByTestId("changelog-dropdown")).not.toBeInTheDocument();
  });

  it("parses bullet release notes and falls back to the bundled 1.1beta change log", () => {
    expect(parseReleaseNotes("• One\n\n- Two\nThree")).toEqual(["One", "Two", "Three"]);
    expect(parseReleaseNotes(null)).toEqual([]);
    expect(currentChangelog("9.9.9").label).toBe("1.1beta");
    expect(currentChangelog("1.1.0-beta.1").changes.length).toBeGreaterThan(3);
    expect(currentChangelog("1.0.0-beta.1").label).toBe("1.0beta");
  });
});
