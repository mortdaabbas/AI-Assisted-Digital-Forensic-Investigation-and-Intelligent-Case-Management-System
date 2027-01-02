import type { DiscordActivityToken } from "@/types";

export interface DiscordJobSnapshot {
  kind: string;
  status: string;
  phase: string;
}

/** Map a route to a fixed, generic activity token. */
export function routeDiscordActivity(pathname: string): DiscordActivityToken {
  if (pathname === "/") return "dashboard";
  if (pathname === "/cases") return "cases";
  if (pathname.startsWith("/cases/")) return "case_detail";
  if (pathname === "/timeline") return "timeline";
  if (pathname === "/evidence") return "evidence";
  if (pathname === "/machine-test") return "machine_test";
  if (pathname === "/scans") return "scans";
  if (pathname === "/training") return "training";
  if (pathname === "/test-bench") return "test_bench";
  if (pathname === "/trace-lab") return "trace_lab";
  if (pathname === "/ioc-lab") return "ioc_lab";
  if (pathname === "/models") return "models";
  if (pathname === "/datasets") return "datasets";
  if (pathname === "/database") return "database";
  if (pathname === "/audit") return "audit";
  if (pathname === "/settings") return "settings";
  return "dashboard";
}

/** Map a running engine job and its phase token to fixed generic activity copy. */
export function runningJobDiscordActivity(
  job: DiscordJobSnapshot | null | undefined,
): DiscordActivityToken | null {
  if (!job || job.status !== "running") return null;
  const phase = job.phase;

  if (job.kind === "machine_scan") {
    switch (phase) {
      case "prepare":
        return "machine_test:prepare";
      case "eventlog":
        return "machine_test:eventlog";
      case "cmdline":
        return "machine_test:cmdline";
      case "memory":
        return "machine_test:memory";
      case "combine":
        return "machine_test:combine";
      case "complete":
        return "machine_test:complete";
      default:
        return "machine_test:other";
    }
  }

  if (job.kind === "train" || job.kind === "trace_train") {
    switch (phase) {
      case "hash":
      case "load":
        return "training:prepare";
      case "validate":
        return "training:prepare";
      case "validate_split":
        return "training:validate";
      case "fit":
        return "training:fit";
      case "write":
        return "training:write";
      case "complete":
        return "training:complete";
      default:
        return "training:other";
    }
  }

  if (job.kind === "test_single" || job.kind === "test_batch") {
    switch (phase) {
      case "load":
      case "hash":
      case "derive":
        return "test_bench:prepare";
      case "score":
        return "test_bench:score";
      case "summarize":
        return "test_bench:summarize";
      case "complete":
        return "test_bench:complete";
      default:
        return "test_bench:other";
    }
  }

  if (job.kind === "trace_extract") {
    switch (phase) {
      case "complete":
        return "trace_lab:complete";
      case "load":
      case "parse":
      case "features":
        return "trace_lab:extract";
      default:
        return "trace_lab:other";
    }
  }

  if (job.kind === "trace_test") {
    switch (phase) {
      case "complete":
        return "trace_lab:complete";
      case "load":
      case "score":
      case "explain":
        return "trace_lab:score";
      default:
        return "trace_lab:other";
    }
  }

  return null;
}

/** Resolve the activity token sent to Rust; active jobs take priority over the route. */
export function resolveDiscordActivity(
  pathname: string,
  welcome: boolean,
  job: DiscordJobSnapshot | null | undefined,
): DiscordActivityToken {
  if (welcome) return "welcome";
  return runningJobDiscordActivity(job) ?? routeDiscordActivity(pathname);
}
