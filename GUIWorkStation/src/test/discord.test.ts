import { describe, expect, it } from "vitest";
import {
  resolveDiscordActivity,
  routeDiscordActivity,
  runningJobDiscordActivity,
} from "@/lib/discord";
import { useAppStore } from "@/store/app";

describe("Discord presence activity mapping", () => {
  it("maps every workstation route to a fixed generic token", () => {
    expect(routeDiscordActivity("/")).toBe("dashboard");
    expect(routeDiscordActivity("/cases")).toBe("cases");
    expect(routeDiscordActivity("/cases/case-123")).toBe("case_detail");
    expect(routeDiscordActivity("/timeline")).toBe("timeline");
    expect(routeDiscordActivity("/evidence")).toBe("evidence");
    expect(routeDiscordActivity("/machine-test")).toBe("machine_test");
    expect(routeDiscordActivity("/scans")).toBe("scans");
    expect(routeDiscordActivity("/training")).toBe("training");
    expect(routeDiscordActivity("/test-bench")).toBe("test_bench");
    expect(routeDiscordActivity("/trace-lab")).toBe("trace_lab");
    expect(routeDiscordActivity("/ioc-lab")).toBe("ioc_lab");
    expect(routeDiscordActivity("/models")).toBe("models");
    expect(routeDiscordActivity("/datasets")).toBe("datasets");
    expect(routeDiscordActivity("/database")).toBe("database");
    expect(routeDiscordActivity("/audit")).toBe("audit");
    expect(routeDiscordActivity("/settings")).toBe("settings");
    expect(routeDiscordActivity("/unknown")).toBe("dashboard");
  });

  it("maps running job phases without exposing free-form phase labels", () => {
    expect(
      runningJobDiscordActivity({ kind: "machine_scan", status: "running", phase: "eventlog" }),
    ).toBe("machine_test:eventlog");
    expect(
      runningJobDiscordActivity({ kind: "machine_scan", status: "running", phase: "secret-case-name" }),
    ).toBe("machine_test:other");
    expect(runningJobDiscordActivity({ kind: "train", status: "running", phase: "fit" })).toBe(
      "training:fit",
    );
    expect(runningJobDiscordActivity({ kind: "test_batch", status: "running", phase: "score" })).toBe(
      "test_bench:score",
    );
    expect(runningJobDiscordActivity({ kind: "machine_scan", status: "succeeded", phase: "complete" })).toBeNull();
  });

  it("maps trace lab job phases without exposing free-form labels", () => {
    for (const phase of ["load", "parse", "features"]) {
      expect(runningJobDiscordActivity({ kind: "trace_extract", status: "running", phase })).toBe(
        "trace_lab:extract",
      );
    }
    expect(
      runningJobDiscordActivity({ kind: "trace_extract", status: "running", phase: "complete" }),
    ).toBe("trace_lab:complete");
    expect(
      runningJobDiscordActivity({ kind: "trace_extract", status: "running", phase: "secret-report-name" }),
    ).toBe("trace_lab:other");

    for (const phase of ["load", "score", "explain"]) {
      expect(runningJobDiscordActivity({ kind: "trace_test", status: "running", phase })).toBe(
        "trace_lab:score",
      );
    }
    expect(runningJobDiscordActivity({ kind: "trace_test", status: "running", phase: "complete" })).toBe(
      "trace_lab:complete",
    );
    expect(runningJobDiscordActivity({ kind: "trace_test", status: "running", phase: "custom" })).toBe(
      "trace_lab:other",
    );

    expect(
      runningJobDiscordActivity({ kind: "trace_train", status: "running", phase: "validate_split" }),
    ).toBe("training:validate");
    expect(runningJobDiscordActivity({ kind: "trace_train", status: "running", phase: "fit" })).toBe(
      "training:fit",
    );
    expect(
      runningJobDiscordActivity({ kind: "trace_train", status: "running", phase: "complete" }),
    ).toBe("training:complete");

    expect(runningJobDiscordActivity({ kind: "trace_extract", status: "succeeded", phase: "complete" })).toBeNull();
    expect(runningJobDiscordActivity({ kind: "trace_test", status: "failed", phase: "score" })).toBeNull();
  });

  it("gives a running job priority over the current route", () => {
    expect(resolveDiscordActivity("/settings", false, null)).toBe("settings");
    expect(resolveDiscordActivity("/", true, null)).toBe("welcome");
    expect(
      resolveDiscordActivity("/scans", false, {
        kind: "machine_scan",
        status: "running",
        phase: "cmdline",
      }),
    ).toBe("machine_test:cmdline");
  });

  it("enables Discord Rich Presence by default", () => {
    expect(useAppStore.getState().settings.discordPresence).toBe(true);
  });

  it("updates the Discord Rich Presence preference and restores it", () => {
    const store = useAppStore.getState();
    store.setSetting("discordPresence", false);
    expect(useAppStore.getState().settings.discordPresence).toBe(false);
    store.setSetting("discordPresence", true);
    expect(useAppStore.getState().settings.discordPresence).toBe(true);
  });
});
