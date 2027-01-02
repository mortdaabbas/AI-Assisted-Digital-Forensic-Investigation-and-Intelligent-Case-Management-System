import type {
  AuditChainVerification,
  BootstrapData,
  DataPackCheck,
  DiscordActivityToken,
  DiscordStatus,
  IocIndicator,
  IocMatchRecord,
  IocQueryResult,
  IocStoreStatus,
  JobEvent,
  MachineCapabilities,
  RuntimeStatus,
  StageResult,
  SyncStatus,
  SysmonInstallResult,
  SysmonStatus,
  TableData,
  TraceSaveResult,
  TrayNavigationTarget,
  UpdateChannelPreference,
  UpdateProgressEvent,
} from "@/types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

let previewPromise: Promise<BootstrapData> | null = null;

async function loadPreview(): Promise<BootstrapData> {
  if (!previewPromise) {
    previewPromise = fetch("/dev-data.json", { cache: "no-store" }).then(async (response) => {
      if (!response.ok) throw new Error(`Preview data unavailable (${response.status})`);
      return (await response.json()) as BootstrapData;
    });
  }
  return previewPromise;
}

function errorMessage(value: unknown): string {
  if (typeof value === "string" && value.trim()) return value;
  if (value instanceof Error && value.message) return value.message;
  if (value && typeof value === "object" && "message" in value) {
    const message = (value as { message?: unknown }).message;
    if (typeof message === "string" && message.trim()) return message;
  }
  try {
    const serialized = JSON.stringify(value);
    if (serialized) return serialized;
  } catch {
    /* fall through to String(value) */
  }
  return String(value);
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    // Tauri commands reject with plain strings (`Err(String)`); normalize to
    // Error so every screen can render the real message from error.message.
    throw error instanceof Error ? error : new Error(errorMessage(error));
  }
}

export const api = {
  isTauri: isTauriRuntime,

  async openExternal(url: string): Promise<void> {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(url);
  },

  async bootstrap(): Promise<BootstrapData> {
    if (isTauriRuntime()) return call<BootstrapData>("get_bootstrap");
    return loadPreview();
  },

  async runtimeStatus(): Promise<RuntimeStatus> {
    if (isTauriRuntime()) return call<RuntimeStatus>("get_runtime_status");
    return { elevated: true, admin_required: false, platform: "browser preview" };
  },

  async restartAsAdministrator(): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error("Restarting as Administrator is only available in the Windows desktop app.");
    }
    await call<void>("restart_as_administrator");
  },

  async quitApp(): Promise<void> {
    if (!isTauriRuntime()) return;
    await call<void>("quit_app");
  },

  async setDiscordEnabled(enabled: boolean): Promise<void> {
    if (!isTauriRuntime()) return;
    await call<void>("set_discord_enabled", { enabled });
  },

  async setCloseToTray(enabled: boolean): Promise<void> {
    if (!isTauriRuntime()) return;
    await call<void>("set_close_to_tray", { enabled });
  },

  async setDiscordActivity(activity: DiscordActivityToken): Promise<void> {
    if (!isTauriRuntime()) return;
    await call<void>("set_discord_activity", { activity });
  },

  async discordStatus(): Promise<DiscordStatus> {
    if (isTauriRuntime()) return call<DiscordStatus>("get_discord_status");
    return { configured: false, enabled: false, connected: false };
  },

  async syncNow(): Promise<SyncStatus> {
    if (isTauriRuntime()) {
      await call<SyncStatus>("sync_now");
      return call<SyncStatus>("get_sync_status");
    }
    const data = await loadPreview();
    return {
      ...data.sync,
      state: "preview",
      message: "Browser preview is a snapshot. Sync runs inside the desktop workstation.",
    };
  },

  async setWorkspace(path: string): Promise<SyncStatus> {
    if (!isTauriRuntime()) throw new Error("Workspace switching is available in the desktop app.");
    return call<SyncStatus>("set_workspace", { path });
  },

  async getTableRows(table: string, limit = 250, offset = 0, search = ""): Promise<TableData> {
    if (isTauriRuntime()) {
      return call<TableData>("get_table_rows", { table, limit, offset, search });
    }
    const data = await loadPreview();
    const found = data.tables.find((item) => item.name === table);
    if (!found) throw new Error(`Unknown table: ${table}`);
    let rows = found.rows;
    const needle = search.trim().toLowerCase();
    if (needle) {
      rows = rows.filter((row) =>
        row.some((cell) => String(cell ?? "").toLowerCase().includes(needle)),
      );
    }
    return {
      ...found,
      rows: rows.slice(offset, offset + limit),
      row_count: rows.length,
      truncated: rows.length > offset + limit,
    };
  },

  async startJob(kind: string, payload: Record<string, unknown>): Promise<{ job_id: string }> {
    if (!isTauriRuntime()) {
      throw new Error(
        "The Python engine sidecar runs in the desktop app. Browser preview cannot execute training or machine scans.",
      );
    }
    return call<{ job_id: string }>("start_job", { kind, payload });
  },

  async cancelJob(jobId: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await call<void>("cancel_job", { jobId });
  },

  async getJob(jobId: string): Promise<Record<string, unknown> | null> {
    if (!isTauriRuntime()) return null;
    return call<Record<string, unknown> | null>("get_job", { jobId });
  },

  async saveScan(scan: Record<string, unknown>): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error("Scan persistence is available in the desktop app.");
    }
    await call<void>("save_scan", { scan });
  },

  async saveCandidate(candidate: Record<string, unknown>): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error("Candidate persistence is available in the desktop app.");
    }
    await call<void>("save_candidate", { candidate });
  },

  async saveTraceAnalysis(analysis: Record<string, unknown>): Promise<TraceSaveResult> {
    if (!isTauriRuntime()) {
      throw new Error("Trace analysis persistence is available in the desktop app.");
    }
    return call<TraceSaveResult>("save_trace_analysis", { analysis });
  },

  async deleteTraceAnalysis(analysisId: string): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error("Trace analysis persistence is available in the desktop app.");
    }
    await call<void>("delete_trace_analysis", { analysisId });
  },

  async checkForUpdates(channel: UpdateChannelPreference = "auto"): Promise<SyncStatus> {
    if (!isTauriRuntime()) {
      return {
        ...(await loadPreview()).sync,
        state: "preview",
        message: "Update checks are available in the desktop app.",
      };
    }
    return call<SyncStatus>("check_for_updates", { channel });
  },

  async subscribeJobEvents(handler: (event: JobEvent) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => undefined;
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<JobEvent>("job:event", (event) => handler(event.payload));
    return unlisten;
  },

  async subscribeSyncEvents(handler: (status: SyncStatus) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => undefined;
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<SyncStatus>("sync:status", (event) => handler(event.payload));
    return unlisten;
  },

  async subscribeUpdateEvents(handler: (event: UpdateProgressEvent) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => undefined;
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<UpdateProgressEvent>("update:progress", (event) => handler(event.payload));
    return unlisten;
  },

  async subscribeTrayEvents(handler: (target: TrayNavigationTarget) => void): Promise<() => void> {
    if (!isTauriRuntime()) return () => undefined;
    const { listen } = await import("@tauri-apps/api/event");
    const unlisten = await listen<TrayNavigationTarget>("tray:navigate", (event) => handler(event.payload));
    return unlisten;
  },

  async chooseWorkspace(): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({
      directory: true,
      multiple: false,
      title: "Select the project folder containing data/cases.db",
    });
    return typeof selected === "string" ? selected : null;
  },

  async chooseFile(title: string, filters: Array<{ name: string; extensions: string[] }>): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({ directory: false, multiple: false, title, filters });
    return typeof selected === "string" ? selected : null;
  },

  async chooseFolder(title: string): Promise<string | null> {
    if (!isTauriRuntime()) return null;
    const { open } = await import("@tauri-apps/plugin-dialog");
    const selected = await open({ directory: true, multiple: false, title });
    return typeof selected === "string" ? selected : null;
  },

  async machineCapabilities(volatilityPath?: string): Promise<MachineCapabilities> {
    if (isTauriRuntime()) {
      return call<MachineCapabilities>("machine_capabilities", {
        volatilityPath: volatilityPath?.trim() || null,
      });
    }
    return {
      preview: true,
      platform: "browser preview",
      python_version: null,
      backend_available: false,
      xgboost_available: false,
      xgboost_version: null,
      evtx_available: false,
      volatility_available: false,
      volatility_version: null,
      memory_plugins: {
        discovered: false,
        catalog_parsed: false,
        discovered_count: 0,
        profiles: {},
        optional_plugins: [],
        gated_plugins: [],
        error:
          "Browser preview is a static snapshot. Volatility plugin availability is probed only in the desktop app.",
      },
      wevtutil_available: false,
      powershell_available: false,
      memory_requires_volatility: true,
      read_only: true,
      reasons: [
        "Browser preview is a static snapshot. Live machine inspection and the Python engine sidecar run in the desktop app.",
      ],
    };
  },

  /**
   * Read-only IOC store status (`ioc_status` one-shot sidecar request).
   * Browser preview returns an honest empty stub: no fake indicators, no store.
   */
  async iocStatus(): Promise<IocStoreStatus> {
    if (isTauriRuntime()) return call<IocStoreStatus>("ioc_store_status");
    return {
      schema: "ioc-status-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      store_path: "data/ioc_store.db",
      exists: false,
      schema_version: "ioc-store-v2",
      feeds: [],
      counts: { indicators: 0, sha256: 0, families: 0, observations: 0, matches: 0 },
      facets: { families: [], tags: [], file_types: [], source_feeds: [] },
    };
  },

  /**
   * Read-only paginated IOC query (`ioc_query` one-shot sidecar request).
   * Browser preview returns an empty `ioc-query-v1` page.
   */
  async iocQuery<T = IocIndicator | IocMatchRecord>(
    query: Record<string, unknown>,
  ): Promise<IocQueryResult<T>> {
    if (isTauriRuntime()) return call<IocQueryResult<T>>("ioc_query_store", { query });
    const target = String(query.target || "indicators") === "matches" ? "matches" : "indicators";
    const limit = Number(query.limit);
    const offset = Number(query.offset);
    return {
      schema: "ioc-query-v1",
      local_only: true,
      network_calls: 0,
      read_only: true,
      target,
      store_path: "data/ioc_store.db",
      store_exists: false,
      total: 0,
      count: 0,
      limit: Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 100,
      offset: Number.isFinite(offset) && offset >= 0 ? Math.floor(offset) : 0,
      sort: String(query.sort || (target === "matches" ? "newest" : "hash")),
      filters: {},
      items: [],
    };
  },

  async sysmonStatus(): Promise<SysmonStatus> {
    if (isTauriRuntime()) return call<SysmonStatus>("get_sysmon_status");
    return {
      supported: false,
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
      config_sha256: "",
      download_url: "https://download.sysinternals.com/files/Sysmon.zip",
      eula_url: "https://learn.microsoft.com/sysinternals/license-terms",
      note: "Browser preview cannot inspect or change this host. Optional Sysmon installation runs only in the Windows desktop app.",
    };
  },

  async installSysmon(acceptEula: boolean): Promise<SysmonInstallResult> {
    if (!isTauriRuntime()) {
      throw new Error("Optional Sysmon installation is only available in the Windows desktop app.");
    }
    return call<SysmonInstallResult>("install_sysmon", { acceptEula });
  },

  async labelScan(scanId: string, label: number, note: string, analyst: string): Promise<void> {
    if (!isTauriRuntime()) {
      throw new Error("Scan labelling is available in the desktop app.");
    }
    await call<void>("label_scan", { scanId, label, note, analyst });
  },

  async stageLabeledScans(engine: string): Promise<StageResult> {
    if (!isTauriRuntime()) {
      throw new Error("Dataset staging is available in the desktop app.");
    }
    return call<StageResult>("stage_labeled_scans", { engine });
  },

  async verifyAuditChain(): Promise<AuditChainVerification> {
    if (isTauriRuntime()) return call<AuditChainVerification>("verify_audit_chain");
    const data = await loadPreview();
    const entries = [...(data.audit_log || [])].sort((a, b) => a.id - b.id);
    let previous: string | null = null;
    for (const entry of entries) {
      const linkedPrevious = entry.prev_hash || null;
      if (linkedPrevious !== previous) {
        return {
          ok: false,
          entries: entries.length,
          verified_hashes: false,
          broken_at: entry.id,
          detail: `Preview snapshot: chain link breaks at audit entry #${entry.id}.`,
        };
      }
      if (!entry.entry_hash) {
        return {
          ok: false,
          entries: entries.length,
          verified_hashes: false,
          broken_at: entry.id,
          detail: `Preview snapshot: audit entry #${entry.id} has no recorded hash.`,
        };
      }
      previous = entry.entry_hash;
    }
    return {
      ok: true,
      entries: entries.length,
      verified_hashes: false,
      detail:
        entries.length === 0
          ? "Preview snapshot: audit log is empty — no recorded entries to verify."
          : `Preview snapshot: ${entries.length} audit entries linked; full hash recomputation runs in the desktop runtime.`,
    };
  },

  async installUpdate(channel: UpdateChannelPreference = "auto"): Promise<void> {
    if (!isTauriRuntime()) throw new Error("Updates can only be installed in the desktop app.");
    await call<void>("install_update", { channel });
  },

  async checkDataPack(path: string): Promise<DataPackCheck> {
    if (!isTauriRuntime()) {
      throw new Error("Signed Sync Data Packs can only be checked in the desktop app.");
    }
    return call<DataPackCheck>("check_data_pack", { path });
  },

  async installDataPack(path: string): Promise<SyncStatus> {
    if (!isTauriRuntime()) {
      throw new Error("Signed Sync Data Packs can only be installed in the desktop app.");
    }
    return call<SyncStatus>("install_data_pack", { path });
  },

  async exportReport(
    fileName: string,
    content: string,
    mime = "application/json",
  ): Promise<string | null> {
    if (isTauriRuntime()) {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const extension = fileName.split(".").pop() || "txt";
      const path = await save({
        title: "Export report",
        defaultPath: fileName,
        filters: [{ name: extension.toUpperCase(), extensions: [extension] }],
      });
      if (!path) return null;
      await call<string>("write_report", { path, content });
      return path;
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = fileName;
    anchor.click();
    URL.revokeObjectURL(url);
    return fileName;
  },
};
