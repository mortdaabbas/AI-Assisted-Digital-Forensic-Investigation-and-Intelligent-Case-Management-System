import type { BootstrapData, MachineCapabilities } from "@/types";

export type RequirementStatus = "ready" | "checking" | "missing" | "warning" | "optional";

export interface RequirementItem {
  id: string;
  label: string;
  detail: string;
  status: RequirementStatus;
  required: boolean;
  blocking: boolean;
}

export interface PreflightInput {
  desktop: boolean;
  loading: boolean;
  bootstrap?: BootstrapData;
  capabilities?: MachineCapabilities;
  bootstrapError?: string | null;
  capabilitiesError?: string | null;
  volatilityPath?: string;
  /** Whether the desktop process runs elevated (Administrator). */
  elevated?: boolean;
  /** Error from the runtime privilege status query, if any. */
  runtimeError?: string | null;
}

export interface PreflightResult {
  desktop: boolean;
  loading: boolean;
  canEnter: boolean;
  summary: string;
  blockers: string[];
  items: RequirementItem[];
}

function errorText(error: unknown): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  if (typeof error === "string" && error.trim()) return error.trim();
  return "Unknown error";
}

/**
 * Evaluates the runtime requirements shown on the Welcome gate and Settings.
 * Required checks block entry when they fail; optional evidence tooling is
 * reported honestly but never pretends to be installed.
 */
export function evaluatePreflight(input: PreflightInput): PreflightResult {
  const { desktop, loading, bootstrap, capabilities } = input;
  const volatilityPath = (input.volatilityPath || "").trim();

  if (!desktop) {
    return {
      desktop: false,
      loading: false,
      canEnter: true,
      summary: "Preview snapshot",
      blockers: [],
      items: [
        {
          id: "preview",
          label: "Desktop runtime checks",
          detail:
            "This browser preview is a static seed snapshot. Engine, database and host-tool requirements are verified in the Windows desktop EXE before entry.",
          status: "optional",
          required: false,
          blocking: false,
        },
      ],
    };
  }

  const bootstrapError = input.bootstrapError ? errorText(input.bootstrapError) : null;
  const capabilitiesError = input.capabilitiesError ? errorText(input.capabilitiesError) : null;
  const runtimeError = input.runtimeError ? errorText(input.runtimeError) : null;
  const waitingForCapabilities = loading && !capabilities && !capabilitiesError;
  const waitingForBootstrap = loading && !bootstrap && !bootstrapError;
  const waitingForRuntime = loading && input.elevated === undefined && !runtimeError;
  const items: RequirementItem[] = [];

  // Required: forced Administrator startup gate.
  if (runtimeError) {
    items.push({
      id: "administrator",
      label: "Administrator privileges",
      detail: `Could not verify Administrator privileges: ${runtimeError}`,
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForRuntime) {
    items.push({
      id: "administrator",
      label: "Administrator privileges",
      detail: "Verifying Administrator privileges before starting the engine...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else if (input.elevated === true) {
    items.push({
      id: "administrator",
      label: "Administrator privileges",
      detail: "Running elevated as Administrator; host inspection and engine jobs are allowed.",
      status: "ready",
      required: true,
      blocking: true,
    });
  } else {
    items.push({
      id: "administrator",
      label: "Administrator privileges",
      detail:
        "Access Denied: the workstation was not started as Administrator. Restart it as Administrator to continue.",
      status: "missing",
      required: true,
      blocking: true,
    });
  }

  // Required: Python sidecar.
  if (capabilitiesError) {
    items.push({
      id: "engine",
      label: "Python engine sidecar",
      detail: `Capability probe failed: ${capabilitiesError}`,
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "engine",
      label: "Python engine sidecar",
      detail: "Starting engine... the bundled sidecar is warming up and probing host tools...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else if (capabilities?.backend_available) {
    items.push({
      id: "engine",
      label: "Python engine sidecar",
      detail: `Engine ready on ${capabilities.platform || "this host"}${
        capabilities.python_version ? ` · Python ${capabilities.python_version}` : ""
      }.`,
      status: "ready",
      required: true,
      blocking: true,
    });
  } else {
    items.push({
      id: "engine",
      label: "Python engine sidecar",
      detail: "The bundled sidecar did not report available. Reinstall or rebuild the desktop app.",
      status: "missing",
      required: true,
      blocking: true,
    });
  }

  // Required: host safety invariant (the engine capability flag is still `read_only`).
  if (capabilitiesError) {
    items.push({
      id: "read_only",
      label: "Host safety guard",
      detail: "Not verified because the capability probe failed.",
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "read_only",
      label: "Host safety guard",
      detail: "Waiting for the engine to confirm host safety protections...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else if (capabilities?.read_only) {
    items.push({
      id: "read_only",
      label: "Host safety guard",
      detail: "Engine confirms host safety protections; inspection never remediates or modifies this machine.",
      status: "ready",
      required: true,
      blocking: true,
    });
  } else {
    items.push({
      id: "read_only",
      label: "Host safety guard",
      detail: "The engine did not confirm host safety protections. Entry is blocked to protect this host.",
      status: "missing",
      required: true,
      blocking: true,
    });
  }

  // Required: ML runtime.
  if (capabilitiesError) {
    items.push({
      id: "ml_runtime",
      label: "XGBoost scoring runtime",
      detail: "Not verified because the capability probe failed.",
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "ml_runtime",
      label: "XGBoost scoring runtime",
      detail: "Checking model training and inference support...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else if (capabilities?.xgboost_available) {
    items.push({
      id: "ml_runtime",
      label: "XGBoost scoring runtime",
      detail: `XGBoost${capabilities.xgboost_version ? ` ${capabilities.xgboost_version}` : ""} ready for training and scoring.`,
      status: "ready",
      required: true,
      blocking: true,
    });
  } else {
    items.push({
      id: "ml_runtime",
      label: "XGBoost scoring runtime",
      detail: "XGBoost is unavailable. Model training and scoring require it.",
      status: "missing",
      required: true,
      blocking: true,
    });
  }

  // Required: EVTX parser.
  if (capabilitiesError) {
    items.push({
      id: "evtx",
      label: "EVTX event parser",
      detail: "Not verified because the capability probe failed.",
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "evtx",
      label: "EVTX event parser",
      detail: "Checking python-evtx support...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else if (capabilities?.evtx_available) {
    items.push({
      id: "evtx",
      label: "EVTX event parser",
      detail: "python-evtx ready to parse exported event channels.",
      status: "ready",
      required: true,
      blocking: true,
    });
  } else {
    items.push({
      id: "evtx",
      label: "EVTX event parser",
      detail: "python-evtx is unavailable. Event-log datasets and Machine Test event parsing require it.",
      status: "missing",
      required: true,
      blocking: true,
    });
  }

  // Required: database integrity.
  if (bootstrapError) {
    items.push({
      id: "database",
      label: "Workstation database & audit chain",
      detail: `Bootstrap failed: ${bootstrapError}`,
      status: "missing",
      required: true,
      blocking: true,
    });
  } else if (waitingForBootstrap || !bootstrap) {
    items.push({
      id: "database",
      label: "Workstation database & audit chain",
      detail: "Verifying SQLite integrity, schema and audit chain...",
      status: "checking",
      required: true,
      blocking: true,
    });
  } else {
    const health = bootstrap.health;
    const integrity = health?.integrity || "unknown";
    const auditIssues = health?.audit || [];
    const foreignKeyIssues = health?.foreign_key_issues ?? 0;
    if (integrity !== "ok") {
      items.push({
        id: "database",
        label: "Workstation database & audit chain",
        detail: `SQLite integrity check reported "${integrity}" instead of ok.`,
        status: "missing",
        required: true,
        blocking: true,
      });
    } else if (!health?.audit_ok || foreignKeyIssues > 0) {
      const issues: string[] = [];
      if (foreignKeyIssues > 0) {
        issues.push(`${foreignKeyIssues} foreign-key issue${foreignKeyIssues === 1 ? "" : "s"}`);
      }
      if (!health?.audit_ok) {
        issues.push(`the audit chain has ${auditIssues.length || "one or more"} issue${auditIssues.length === 1 ? "" : "s"}`);
      }
      items.push({
        id: "database",
        label: "Workstation database & audit chain",
        detail: `SQLite integrity ok, but ${issues.join(" and ")}. Review Audit & Health after entering.`,
        status: "warning",
        required: true,
        blocking: false,
      });
    } else {
      items.push({
        id: "database",
        label: "Workstation database & audit chain",
        detail: `SQLite integrity ok · schema v${health?.schema_version ?? "?"} · audit chain intact.`,
        status: "ready",
        required: true,
        blocking: true,
      });
    }
  }

  // Optional: Volatility 3 for memory images.
  if (capabilitiesError) {
    items.push({
      id: "volatility",
      label: "Volatility 3 (memory scoring)",
      detail: "Not verified because the capability probe failed.",
      status: "warning",
      required: false,
      blocking: false,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "volatility",
      label: "Volatility 3 (memory scoring)",
      detail: "Checking PATH and the configured executable path...",
      status: "checking",
      required: false,
      blocking: false,
    });
  } else if (capabilities?.volatility_available) {
    items.push({
      id: "volatility",
      label: "Volatility 3 (memory scoring)",
      detail: `Ready${capabilities.volatility_version ? ` · ${capabilities.volatility_version}` : ""}${
        capabilities.tools?.volatility ? ` · ${capabilities.tools.volatility}` : ""
      }. Existing memory images can be parsed without modifying them.`,
      status: "ready",
      required: false,
      blocking: false,
    });
  } else if (volatilityPath) {
    items.push({
      id: "volatility",
      label: "Volatility 3 (memory scoring)",
      detail: `The configured path did not resolve to a working Volatility 3 executable: ${volatilityPath}. Choose vol.exe or vol.py again.`,
      status: "warning",
      required: false,
      blocking: false,
    });
  } else {
    items.push({
      id: "volatility",
      label: "Volatility 3 (memory scoring)",
      detail:
        "Not detected on PATH. Optional: browse to your local vol.exe or vol.py below to enable memory-image scoring.",
      status: "optional",
      required: false,
      blocking: false,
    });
  }

  // Optional: Windows event export tool.
  if (capabilitiesError) {
    items.push({
      id: "wevtutil",
      label: "Event log export (wevtutil)",
      detail: "Not verified because the capability probe failed.",
      status: "warning",
      required: false,
      blocking: false,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "wevtutil",
      label: "Event log export (wevtutil)",
      detail: "Checking Windows event export support...",
      status: "checking",
      required: false,
      blocking: false,
    });
  } else if (capabilities?.wevtutil_available) {
    items.push({
      id: "wevtutil",
      label: "Event log export (wevtutil)",
      detail: "Ready for event-channel export.",
      status: "ready",
      required: false,
      blocking: false,
    });
  } else {
    items.push({
      id: "wevtutil",
      label: "Event log export (wevtutil)",
      detail: "Not detected. Live event-channel export is unavailable; training and test bench remain usable.",
      status: "warning",
      required: false,
      blocking: false,
    });
  }

  // Optional: PowerShell / CIM command-line scan.
  if (capabilitiesError) {
    items.push({
      id: "powershell",
      label: "Command-line scan (PowerShell/CIM)",
      detail: "Not verified because the capability probe failed.",
      status: "warning",
      required: false,
      blocking: false,
    });
  } else if (waitingForCapabilities) {
    items.push({
      id: "powershell",
      label: "Command-line scan (PowerShell/CIM)",
      detail: "Checking PowerShell/CIM support...",
      status: "checking",
      required: false,
      blocking: false,
    });
  } else if (capabilities?.powershell_available) {
    items.push({
      id: "powershell",
      label: "Command-line scan (PowerShell/CIM)",
      detail: "Ready for command-line capture via CIM.",
      status: "ready",
      required: false,
      blocking: false,
    });
  } else {
    items.push({
      id: "powershell",
      label: "Command-line scan (PowerShell/CIM)",
      detail: "Not detected. Command-line capture is unavailable; other workstation features remain usable.",
      status: "warning",
      required: false,
      blocking: false,
    });
  }

  const blockers = items
    .filter((item) => item.blocking && item.status !== "ready")
    .map((item) => `${item.label}: ${item.detail}`);
  const canEnter = !loading && blockers.length === 0;
  const summary = loading
    ? "Checking requirements..."
    : canEnter
      ? "Ready to enter"
      : "Action required before entering";

  return {
    desktop: true,
    loading,
    canEnter,
    summary,
    blockers,
    items,
  };
}
