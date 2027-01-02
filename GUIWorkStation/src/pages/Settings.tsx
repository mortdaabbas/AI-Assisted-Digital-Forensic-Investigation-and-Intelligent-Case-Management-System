import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Accessibility,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CloudDownload,
  Copy,
  Database,
  Download,
  Eye,
  FolderOpen,
  Gamepad2,
  Gauge,
  HardDrive,
  Laptop,
  Layers3,
  Loader2,
  Lock,
  Minimize2,
  MonitorCog,
  RefreshCw,
  RotateCcw,
  Settings2,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap, useCheckUpdates, useSyncNow } from "@/lib/queries";
import { useAppStore, type BooleanSettingKey } from "@/store/app";
import { Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { Pill, StatusDot } from "@/components/ui/Badge";
import { Toggle } from "@/components/ui/Toggle";
import { RequirementsPanel } from "@/components/RequirementsPanel";
import { ThemeStudio } from "@/components/ThemeStudio";
import { UpdateInstallDialog } from "@/components/UpdateInstallDialog";
import { useRequirementCheck } from "@/lib/requirements";
import { formatDateTime, formatNumber, relativeTime, truncateMiddle } from "@/lib/format";
import { DEFAULT_THEME, normalizeThemeSettings } from "@/lib/theme";
import { cn } from "@/lib/cn";
import type { DataPackCheck, SyncStatus, UpdateChannelPreference } from "@/types";

interface UpdateDialogRequest {
  requestedChannel: UpdateChannelPreference;
  effectiveChannel: "stable" | "beta";
  currentVersion: string;
  version: string | null;
  releaseNotes: string | null;
}

const SETTING_META: Array<{
  key: BooleanSettingKey;
  label: string;
  hint: string;
  icon: typeof Eye;
  group: "appearance" | "workspace";
}> = [
  {
    key: "reducedMotion",
    label: "Reduce motion",
    hint: "Disable ambient animation, animated dials and scan-line effects across the workstation.",
    icon: Accessibility,
    group: "appearance",
  },
  {
    key: "ambientMotion",
    label: "Ambient 3D motion",
    hint: "Slow scene rotation and star drift in the Evidence Constellation. Ignored when reduced motion is on.",
    icon: Sparkles,
    group: "appearance",
  },
  {
    key: "disable3d",
    label: "Disable 3D constellation",
    hint: "Render the accessible 2D evidence map instead of WebGL for low-power or remote-desktop sessions.",
    icon: MonitorCog,
    group: "appearance",
  },
  {
    key: "denseTables",
    label: "Dense data tables",
    hint: "Compact row padding in Database Explorer and table views to fit more records on screen.",
    icon: Layers3,
    group: "appearance",
  },
  {
    key: "consoleFollow",
    label: "Follow job console output",
    hint: "Auto-scroll the streaming engine console as new log lines arrive. Pauses when you scroll up.",
    icon: TerminalSquare,
    group: "workspace",
  },
  {
    key: "closeToTray",
    label: "Close to tray",
    hint: "Closing the window hides the workstation to the system tray instead of quitting. Left-click the tray icon to restore it; right-click for Open, Settings and Exit.",
    icon: Minimize2,
    group: "workspace",
  },
  {
    key: "discordPresence",
    label: "Discord Rich Presence",
    hint: "Show generic workstation activity in Discord when the desktop app is running. Never includes case names, paths, hashes, usernames or scan results.",
    icon: Gamepad2,
    group: "workspace",
  },
];

export function Settings() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const { data } = useBootstrap();
  const settings = useAppStore((state) => state.settings);
  const setSetting = useAppStore((state) => state.setSetting);
  const syncNow = useSyncNow();
  const checkUpdates = useCheckUpdates();
  const requirements = useRequirementCheck();

  const [pendingWorkspace, setPendingWorkspace] = useState<string | null>(null);
  const [workspaceBusy, setWorkspaceBusy] = useState(false);
  const [workspaceMessage, setWorkspaceMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [updateResult, setUpdateResult] = useState<SyncStatus | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateDialog, setUpdateDialog] = useState<UpdateDialogRequest | null>(null);
  const [installMessage, setInstallMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [packPath, setPackPath] = useState<string | null>(null);
  const [packCheck, setPackCheck] = useState<DataPackCheck | null>(null);
  const [packBusy, setPackBusy] = useState(false);
  const [packInstalling, setPackInstalling] = useState(false);
  const [packError, setPackError] = useState<string | null>(null);
  const [packMessage, setPackMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [diagnosticsCopied, setDiagnosticsCopied] = useState(false);
  const [updatesHighlighted, setUpdatesHighlighted] = useState(false);
  const [appearanceHighlighted, setAppearanceHighlighted] = useState(false);
  const updatesSectionRef = useRef<HTMLDivElement>(null);
  const appearanceSectionRef = useRef<HTMLDivElement>(null);
  const appearanceTimers = useRef<number[]>([]);
  const appearanceNavHandled = useRef<string | null>(null);
  const updateCheckButtonRef = useRef<HTMLButtonElement>(null);
  const updateFocusHandled = useRef(false);

  const preview = Boolean(data?.preview || !api.isTauri());
  const discordStatus = useQuery({
    queryKey: ["discord-status"],
    queryFn: () => api.discordStatus(),
    enabled: !preview && settings.discordPresence,
    refetchInterval: 5_000,
    retry: false,
  });
  const discordStatusLabel = !settings.discordPresence
    ? "Disabled"
    : discordStatus.isError
      ? "Status unavailable"
      : !discordStatus.data
        ? "Checking..."
        : !discordStatus.data.configured
          ? "Unavailable in this build"
          : discordStatus.data.connected
            ? "Connected to Discord"
            : "Waiting for Discord desktop";
  const sync = data?.sync;
  const syncing = syncNow.isPending || sync?.state === "syncing";
  const updateInfo = updateResult || checkUpdates.data || null;
  const appVersion = data?.app.version || "";
  const autoUpdateChannel: "stable" | "beta" = appVersion.includes("-") ? "beta" : "stable";
  const effectiveUpdateChannel: "stable" | "beta" =
    settings.updateChannel === "auto" ? autoUpdateChannel : settings.updateChannel;

  const diagnostics = useMemo(
    () => ({
      generated_at: new Date().toISOString(),
      runtime: api.isTauri() ? "tauri-desktop" : "browser-preview",
      app: data?.app || null,
      workspace: data?.workspace || null,
      sync: data?.sync || null,
      stats: data?.stats || null,
      health: data?.health
        ? {
            integrity: data.health.integrity,
            foreign_key_issues: data.health.foreign_key_issues,
            schema_version: data.health.schema_version,
            audit_issue_count: (data.health.audit || []).length,
            audit_ok: data.health.audit_ok,
            seed_sha256: data.health.seed_sha256,
          }
        : null,
      preferences: settings,
      updates: updateInfo
        ? {
            update_available: updateInfo.update_available ?? false,
            latest_app_version: updateInfo.latest_app_version ?? null,
            channel: effectiveUpdateChannel,
            message: updateInfo.message,
          }
        : null,
    }),
    [data, settings, updateInfo, effectiveUpdateChannel],
  );

  const pickWorkspace = async () => {
    setWorkspaceMessage(null);
    const selected = await api.chooseWorkspace();
    if (selected) setPendingWorkspace(selected);
  };

  const applyWorkspace = async () => {
    if (!pendingWorkspace) return;
    setWorkspaceBusy(true);
    setWorkspaceMessage(null);
    try {
      const status = await api.setWorkspace(pendingWorkspace);
      await queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
      await queryClient.invalidateQueries({ queryKey: ["table-rows"] });
      setWorkspaceMessage({ tone: "ok", text: status.message || "Workspace switched. The integrated database was reloaded." });
      setPendingWorkspace(null);
    } catch (error) {
      setWorkspaceMessage({ tone: "error", text: error instanceof Error ? error.message : String(error) });
    } finally {
      setWorkspaceBusy(false);
    }
  };

  const changeUpdateChannel = (channel: UpdateChannelPreference) => {
    setSetting("updateChannel", channel);
    setUpdateResult(null);
    setUpdateError(null);
    setInstallMessage(null);
  };

  const runUpdateCheck = async () => {
    setUpdateError(null);
    setInstallMessage(null);
    try {
      const result = await checkUpdates.mutateAsync(settings.updateChannel);
      setUpdateResult(result);
    } catch (error) {
      setUpdateError(error instanceof Error ? error.message : String(error));
    }
  };

  useEffect(() => {
    const state = location.state as { focusUpdates?: boolean } | null;
    if (!state?.focusUpdates) return;
    setUpdatesHighlighted(true);
    if (!preview && !updateFocusHandled.current) {
      updateFocusHandled.current = true;
      void runUpdateCheck();
    }
    const scrollToUpdates = () => {
      updatesSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    };
    // Wait past the shell's route change and the async requirement/capability
    // cards so the target card has its final position before and after layout.
    const scrollTimers = [90, 450, 900].map((delay) => window.setTimeout(scrollToUpdates, delay));
    const focusTimer = window.setTimeout(() => {
      updateCheckButtonRef.current?.focus({ preventScroll: true });
    }, 160);
    const highlightTimer = window.setTimeout(() => setUpdatesHighlighted(false), 4500);
    const clearStateTimer = window.setTimeout(() => {
      navigate(location.pathname, { replace: true, state: null });
    }, 120);
    return () => {
      scrollTimers.forEach((timer) => window.clearTimeout(timer));
      window.clearTimeout(focusTimer);
      window.clearTimeout(highlightTimer);
      window.clearTimeout(clearStateTimer);
    };
    // Empty deps: the arrival state is cleared by the timer above, so the
    // effect must not re-run and restart the scroll/highlight cycle.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The tray menu asks for the Appearance panel, including when Settings is
  // already open (the route stays the same but the location key changes).
  useEffect(() => {
    const state = location.state as { focusAppearance?: boolean } | null;
    if (!state?.focusAppearance) return;
    if (appearanceNavHandled.current === location.key) return;
    appearanceNavHandled.current = location.key;
    appearanceTimers.current.forEach((timer) => window.clearTimeout(timer));
    setAppearanceHighlighted(true);
    const scrollToAppearance = () => {
      appearanceSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    };
    // Wait past the shell's route change so the panel has its final position.
    const scrollTimers = [90, 450, 900].map((delay) => window.setTimeout(scrollToAppearance, delay));
    const highlightTimer = window.setTimeout(() => setAppearanceHighlighted(false), 4500);
    const clearStateTimer = window.setTimeout(() => {
      navigate(location.pathname, { replace: true, state: null });
    }, 120);
    appearanceTimers.current = [...scrollTimers, highlightTimer, clearStateTimer];
  }, [location.state, location.key, location.pathname, navigate]);

  useEffect(() => {
    return () => {
      appearanceTimers.current.forEach((timer) => window.clearTimeout(timer));
    };
  }, []);

  const installUpdate = () => {
    if (preview || !updateInfo?.update_available) return;
    setInstallMessage(null);
    setUpdateDialog({
      requestedChannel: settings.updateChannel,
      effectiveChannel: effectiveUpdateChannel,
      currentVersion: appVersion,
      version: updateInfo.latest_app_version ?? null,
      releaseNotes: updateInfo.release_notes ?? null,
    });
  };

  const closeUpdateDialog = (result: {
    stage: string;
    message: string;
    error: string | null;
  }) => {
    setUpdateDialog(null);
    if (result.stage === "completed") {
      setInstallMessage({
        tone: "ok",
        text:
          result.message ||
          "Signed update installed. The app will restart if the updater did not already relaunch it.",
      });
    } else if (result.stage === "failed") {
      setInstallMessage({
        tone: "error",
        text: result.error || result.message || "The update did not complete. Nothing was installed.",
      });
    }
  };

  const checkPack = async () => {
    setPackError(null);
    setPackMessage(null);
    setPackCheck(null);
    const selected = await api.chooseFile("Select a signed Sync Data Pack (.zip)", [
      { name: "Sync Data Pack", extensions: ["zip"] },
    ]);
    if (!selected) return;
    setPackPath(selected);
    setPackBusy(true);
    try {
      const result = await api.checkDataPack(selected);
      setPackCheck(result);
    } catch (error) {
      setPackError(error instanceof Error ? error.message : String(error));
    } finally {
      setPackBusy(false);
    }
  };

  const installPack = async () => {
    if (!packPath || !packCheck) return;
    const confirmed = window.confirm(
      `Install verified Sync Data Pack ${packCheck.pack_version}?\n\nThe signed database snapshot and verified JSON model/result files will be merged atomically into the workstation database. Workstation scans, analyst labels, candidates and the audit chain are preserved. The pack is never executed as code and nothing is uploaded.`,
    );
    if (!confirmed) return;
    setPackInstalling(true);
    setPackError(null);
    setPackMessage(null);
    try {
      const status = await api.installDataPack(packPath);
      setPackMessage({ tone: "ok", text: status.message || "Verified Sync Data Pack installed." });
      setPackCheck(null);
      setPackPath(null);
      await queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
      await queryClient.invalidateQueries({ queryKey: ["table-rows"] });
      await queryClient.invalidateQueries({ queryKey: ["audit-chain"] });
    } catch (error) {
      setPackMessage({ tone: "error", text: error instanceof Error ? error.message : String(error) });
    } finally {
      setPackInstalling(false);
    }
  };

  const copyDiagnostics = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(diagnostics, null, 2));
      setDiagnosticsCopied(true);
      window.setTimeout(() => setDiagnosticsCopied(false), 1600);
    } catch {
      /* clipboard can be unavailable */
    }
  };

  const exportDiagnostics = async () => {
    await api.exportReport(
      `workstation-diagnostics-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(diagnostics, null, 2),
      "application/json",
    );
  };

  const resetPreferences = () => {
    (
      [
        ["reducedMotion", false],
        ["disable3d", false],
        ["ambientMotion", true],
        ["denseTables", false],
        ["consoleFollow", true],
        ["closeToTray", true],
        ["discordPresence", true],
      ] as Array<[BooleanSettingKey, boolean]>
    ).forEach(([key, value]) => setSetting(key, value));
    setSetting("volatilityPath", "");
    setSetting("updateChannel", "auto");
    setSetting("theme", normalizeThemeSettings(DEFAULT_THEME));
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="System"
        title="Settings"
        description="Application configuration."
        actions={
          <>
            {preview && (
              <Pill tone="bronze" icon={<Eye className="h-3 w-3" />}>Preview snapshot</Pill>
            )}
            <Pill tone="slate">v{data?.app.display_version || "1.2.0beta.2"}</Pill>
          </>
        }
      />

      {preview && (
        <Panel className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          <span>
            You are viewing the browser preview of the static seed snapshot. Workspace switching, local sync and signed
            updater installation are enabled in the Tauri desktop build — buttons that need the desktop runtime are
            disabled here rather than simulated.
          </span>
        </Panel>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.08fr)_minmax(0,0.92fr)]">
        <div className="space-y-5">
          {/* Appearance */}
          <Reveal>
            <div id="appearance" ref={appearanceSectionRef} className="scroll-mt-24">
              <ThemeStudio highlighted={appearanceHighlighted} />
            </div>
          </Reveal>

          {/* Workspace */}
          <Reveal>
            <Panel className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <HardDrive className="h-4 w-4 text-pulse-300" />
                  <h2 className="text-sm font-semibold text-mist-50">Workspace</h2>
                </div>
                <span className="font-mono text-[10px] text-mist-500">mode: {data?.workspace.mode || "—"}</span>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                Syncs the project database, model metadata, and results into the local workstation database without
                modifying source evidence.
              </p>

              <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <div className="min-w-0 rounded-xl border border-fg/6 bg-ink-950/45 px-3.5 py-3 sm:col-span-2">
                  <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Active workspace path</div>
                  <div className="mt-1 break-all font-mono text-[11px] leading-relaxed text-mist-100">{data?.workspace.path || "not set"}</div>
                </div>
                <div className="min-w-0 rounded-xl border border-fg/6 bg-ink-950/45 px-3.5 py-3">
                  <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Integrated database</div>
                  <div className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-mist-300">{data?.workspace.db_path || "—"}</div>
                </div>
                <div className="min-w-0 rounded-xl border border-fg/6 bg-ink-950/45 px-3.5 py-3">
                  <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Workspace name</div>
                  <div className="mt-1 break-all font-mono text-[11px] text-mist-300">{data?.workspace.name || "—"}</div>
                </div>
              </div>

              {!preview && (
                <div className="mt-4 rounded-xl border border-fg/6 bg-fg/[0.018] p-3.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void pickWorkspace()} disabled={workspaceBusy}>
                      <FolderOpen className="h-3.5 w-3.5" /> Choose project folder…
                    </button>
                    {pendingWorkspace && (
                      <>
                        <button type="button" className="btn btn-primary !py-1.5 !text-[11px]" onClick={() => void applyWorkspace()} disabled={workspaceBusy}>
                          {workspaceBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
                          {workspaceBusy ? "Switching…" : "Switch to this workspace"}
                        </button>
                        <button type="button" className="btn btn-ghost !py-1.5 !text-[11px]" onClick={() => setPendingWorkspace(null)} disabled={workspaceBusy}>
                          Cancel
                        </button>
                      </>
                    )}
                  </div>
                  {pendingWorkspace && (
                    <div className="mt-2 break-all font-mono text-[10.5px] text-mist-400">
                      Selected: {pendingWorkspace}
                      <div className="mt-1 font-sans text-[10.5px] text-amber-200/90">
                        The folder must contain data/cases.db (or a supported project DB). Switching reloads the integrated
                        database from that workspace; the previous workspace is not modified.
                      </div>
                    </div>
                  )}
                </div>
              )}

              {workspaceMessage && (
                <div
                  className={cn(
                    "mt-3 flex items-start gap-2 rounded-xl border px-3 py-2.5 text-[11px] leading-relaxed",
                    workspaceMessage.tone === "ok"
                      ? "border-mint-400/20 bg-mint-400/[0.05] text-mint-200"
                      : "border-coral-400/20 bg-coral-500/[0.07] text-coral-200",
                  )}
                >
                  {workspaceMessage.tone === "ok" ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                  {workspaceMessage.text}
                </div>
              )}
            </Panel>
          </Reveal>

          {/* Preferences */}
          <Reveal delay={0.04}>
            <Panel className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Settings2 className="h-4 w-4 text-bronze-300" />
                  <h2 className="text-sm font-semibold text-mist-50">Appearance & workflow</h2>
                </div>
                <button type="button" className="btn btn-ghost !py-1.5 !text-[11px]" onClick={resetPreferences}>
                  <RotateCcw className="h-3 w-3" /> Reset preferences
                </button>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                Stored locally. System reduced-motion settings always apply.
              </p>
              <div className="mt-4 space-y-2">
                {SETTING_META.map((item) => {
                  const Icon = item.icon;
                  const checked = settings[item.key];
                  const lockedByReducedMotion = item.key === "ambientMotion" && settings.reducedMotion;
                  return (
                    <div
                      key={item.key}
                      className={cn(
                        "flex items-start gap-3 rounded-xl border border-fg/6 bg-fg/[0.018] px-3.5 py-3",
                        item.key === "ambientMotion" && item.group === "appearance" && settings.reducedMotion ? "opacity-70" : "",
                      )}
                    >
                      <span className={cn("mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-fg/7 bg-fg/[0.03]", checked && !lockedByReducedMotion ? "text-pulse-300" : "text-mist-500")}>
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="text-[12px] font-semibold text-mist-100">{item.label}</div>
                        <div className="mt-0.5 text-[10.5px] leading-relaxed text-mist-500">
                          {item.hint}
                          {lockedByReducedMotion ? " Currently overridden by Reduce motion." : ""}
                        </div>
                        {item.key === "discordPresence" && !preview && (
                          <div className="mt-1 font-mono text-[9.5px] text-mist-500">
                            Status: {discordStatusLabel}
                          </div>
                        )}
                      </div>
                      <Toggle
                        checked={checked && !lockedByReducedMotion}
                        onChange={(value) => setSetting(item.key, value)}
                        label={item.label}
                        disabled={lockedByReducedMotion}
                      />
                    </div>
                  );
                })}
              </div>
            </Panel>
          </Reveal>
        </div>

        <div className="space-y-5">
          {/* Requirements */}
          <Reveal delay={0.03}>
            <RequirementsPanel check={requirements} />
          </Reveal>

          {/* Sync + updates */}
          <Reveal delay={0.05}>
            <Panel className="p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <RefreshCw className="h-4 w-4 text-pulse-300" />
                  <h2 className="text-sm font-semibold text-mist-50">Sync & updates</h2>
                </div>
                <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-mist-500">
                  <StatusDot tone={sync?.state === "error" ? "coral" : sync?.state === "syncing" ? "amber" : "mint"} pulse={sync?.state === "syncing"} />
                  {sync?.state || "unknown"}
                </span>
              </div>

              <div className="mt-4 rounded-xl border border-fg/6 bg-ink-950/45 p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[12px] font-semibold text-mist-100">Integrated data sync</div>
                    <div className="mt-1 text-[10.5px] leading-relaxed text-mist-400">{sync?.message || "No sync status recorded."}</div>
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[9.5px] text-mist-500">
                      <span>last synced {relativeTime(sync?.last_synced_at)}</span>
                      {sync?.data_version && <span>data {truncateMiddle(sync.data_version, 10, 4)}</span>}
                      {sync?.source_commit && <span>commit {truncateMiddle(sync.source_commit, 8, 6)}</span>}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn !py-1.5 !text-[11px]"
                    onClick={() => syncNow.mutate()}
                    disabled={syncing || preview}
                    title={preview ? "Sync runs in the desktop app" : "Sync the clean project database, results and models"}
                  >
                    {syncing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                    {syncing ? "Syncing…" : "Sync now"}
                  </button>
                </div>
                {syncNow.isError && (
                  <div className="mt-2 flex items-start gap-2 text-[10.5px] leading-relaxed text-coral-200">
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {syncNow.error instanceof Error ? syncNow.error.message : String(syncNow.error)}
                  </div>
                )}
              </div>

              <div
                id="updates"
                ref={updatesSectionRef}
                className={cn(
                  "mt-3 scroll-mt-24 rounded-xl border p-3.5 transition-all duration-500",
                  updatesHighlighted
                    ? "border-bronze-300/70 bg-bronze-400/[0.09] glow-bronze-ring"
                    : "border-bronze-300/15 bg-bronze-400/[0.035]",
                )}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-[12px] font-semibold text-mist-100">
                      <CloudDownload className="h-3.5 w-3.5 text-bronze-300" /> Signed updates
                    </div>
                    <div className="mt-1 text-[10.5px] leading-relaxed text-mist-400">
                      Checks the selected GitHub Releases channel. Installation requires explicit confirmation and
                      signature verification.
                    </div>
                    <div className="mt-3 rounded-lg border border-fg/6 bg-ink-950/35 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">Release channel</div>
                          <div className="mt-1 text-[10px] leading-relaxed text-mist-400">
                            {settings.updateChannel === "auto"
                              ? `Auto follows this build's prerelease version (currently ${autoUpdateChannel}).`
                              : effectiveUpdateChannel === "beta"
                                ? "Beta follows signed prerelease builds published to the rolling beta channel."
                                : "Stable follows only non-prerelease signed releases."}
                          </div>
                        </div>
                        <div role="group" aria-label="Update channel" className="inline-flex shrink-0 overflow-hidden rounded-lg border border-fg/8 bg-fg/[0.02] p-0.5">
                          {(["auto", "stable", "beta"] as const).map((channel) => (
                            <button
                              key={channel}
                              type="button"
                              onClick={() => changeUpdateChannel(channel)}
                              disabled={preview}
                              aria-pressed={settings.updateChannel === channel}
                              className={cn(
                                "rounded-md px-2.5 py-1 font-mono text-[10px] transition",
                                settings.updateChannel === channel ? "bg-bronze-400/15 text-bronze-200" : "text-mist-400 hover:text-mist-200",
                                preview && "cursor-not-allowed opacity-50",
                              )}
                            >
                              {channel === "auto" ? `Auto (${autoUpdateChannel})` : channel === "beta" ? "Beta" : "Stable"}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                    {updateInfo && (
                      <div className={cn("mt-3 flex items-start gap-2 rounded-lg border px-2.5 py-2 text-[10.5px] leading-relaxed", updateInfo.update_available ? "border-bronze-300/25 bg-bronze-400/[0.07] text-bronze-100" : "border-mint-400/15 bg-mint-400/[0.04] text-mist-300")}>
                        {updateInfo.update_available ? <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-bronze-300" /> : <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-400" />}
                        <span className="min-w-0 flex-1">
                          {updateInfo.message}
                          {updateInfo.latest_app_version && updateInfo.update_available ? ` Latest version: ${updateInfo.latest_app_version}.` : ""}
                        </span>
                        {updateInfo.update_available && (
                          <button
                            type="button"
                            className="btn btn-gold shrink-0 !px-2 !py-1 !text-[10px]"
                            onClick={installUpdate}
                            disabled={updateDialog !== null || preview}
                            title={preview ? "Updates can only be installed in the desktop app" : "Open the signed update install window"}
                          >
                            {updateDialog !== null ? <Loader2 className="h-3 w-3 animate-spin" /> : <Download className="h-3 w-3" />}
                            {updateDialog !== null ? "Installing…" : "Install update"}
                          </button>
                        )}
                      </div>
                    )}
                    {(updateError || checkUpdates.isError) && (
                      <div className="mt-2 flex items-start gap-2 text-[10.5px] leading-relaxed text-coral-200">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        {updateError || (checkUpdates.error instanceof Error ? checkUpdates.error.message : String(checkUpdates.error))}
                      </div>
                    )}
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-2">
                    <button ref={updateCheckButtonRef} type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void runUpdateCheck()} disabled={checkUpdates.isPending || preview}>
                      {checkUpdates.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                      {checkUpdates.isPending ? "Checking…" : "Check for updates"}
                    </button>
                    {updateInfo?.update_available && (
                      <button
                        type="button"
                        className="btn btn-gold !py-1.5 !text-[11px]"
                        onClick={installUpdate}
                        disabled={updateDialog !== null || preview}
                      >
                        {updateDialog !== null ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                        {updateDialog !== null ? "Installing…" : "Install update…"}
                      </button>
                    )}
                  </div>
                </div>
                {installMessage && (
                  <div className={cn("mt-2.5 flex items-start gap-2 rounded-lg border px-2.5 py-2 text-[10.5px] leading-relaxed", installMessage.tone === "ok" ? "border-mint-400/20 bg-mint-400/[0.05] text-mint-200" : "border-coral-400/20 bg-coral-500/[0.07] text-coral-200")}>
                    {installMessage.tone === "ok" ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                    {installMessage.text}
                  </div>
                )}
              </div>

              <div className="mt-3 grid gap-2.5">
                <div className="rounded-xl border border-fg/6 bg-fg/[0.018] p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-[11.5px] font-semibold text-mist-100">
                      <Download className="h-3.5 w-3.5 shrink-0 text-bronze-300" /> Update channel
                    </div>
                    <span className="rounded-md border border-bronze-300/20 bg-bronze-400/10 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase tracking-[0.12em] text-bronze-300">
                      {effectiveUpdateChannel}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-400">
                    Signed releases on the stable or beta channel. Publisher signature verified before installation.
                  </p>
                </div>
                <div className="rounded-xl border border-fg/6 bg-fg/[0.018] p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-[11.5px] font-semibold text-mist-100">
                      <Database className="h-3.5 w-3.5 shrink-0 text-pulse-300" /> Sync Data Pack
                    </div>
                    <button
                      type="button"
                      className="btn shrink-0 !px-2.5 !py-1.5 !text-[10.5px]"
                      onClick={() => void checkPack()}
                      disabled={packBusy || packInstalling || preview}
                      title={preview ? "Data packs are verified in the desktop app" : "Select and verify a signed Sync Data Pack (.zip) without installing it"}
                    >
                      {packBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
                      {packBusy ? "Verifying…" : "Check data pack…"}
                    </button>
                  </div>
                  <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-400">
                    Signed database, model, and result snapshots verified offline before an atomic install. Data packs
                    are never executed as code.
                  </p>
                  {packPath && (
                    <div className="mt-2.5 rounded-lg border border-fg/6 bg-ink-950/35 px-2.5 py-2">
                      <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Selected data pack</div>
                      <div className="mt-1 break-all font-mono text-[10px] leading-relaxed text-mist-300">{packPath}</div>
                    </div>
                  )}
                  {packCheck && (
                    <div className="mt-2.5 rounded-lg border border-mint-400/20 bg-mint-400/[0.04] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-300">
                      <div className="flex items-center gap-1.5 font-semibold text-mint-200">
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> Signature & hashes verified offline
                      </div>
                      <div className="mt-2 grid gap-1.5 sm:grid-cols-3">
                        <div className="min-w-0 rounded-md border border-fg/6 bg-ink-950/30 px-2.5 py-1.5">
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">Pack version</div>
                          <div className="mt-0.5 break-all font-mono text-[10px] text-mist-200">{packCheck.pack_version}</div>
                        </div>
                        <div className="min-w-0 rounded-md border border-fg/6 bg-ink-950/30 px-2.5 py-1.5">
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">Contents</div>
                          <div className="mt-0.5 font-mono text-[10px] text-mist-200">
                            {formatNumber(packCheck.file_count)} files · {formatNumber(packCheck.total_bytes)} bytes
                          </div>
                        </div>
                        <div className="min-w-0 rounded-md border border-fg/6 bg-ink-950/30 px-2.5 py-1.5">
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">Manifest SHA-256</div>
                          <div className="mt-0.5 font-mono text-[10px] text-mist-200" title={packCheck.manifest_sha256}>
                            {truncateMiddle(packCheck.manifest_sha256, 16, 8)}
                          </div>
                        </div>
                      </div>
                      {packCheck.note && <div className="mt-2 text-mist-400">{packCheck.note}</div>}
                      <button
                        type="button"
                        className="btn btn-gold mt-2.5 !py-1.5 !text-[10.5px]"
                        onClick={() => void installPack()}
                        disabled={packInstalling}
                      >
                        {packInstalling ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                        {packInstalling ? "Installing…" : "Install verified pack…"}
                      </button>
                    </div>
                  )}
                  {packError && (
                    <div className="mt-2.5 flex items-start gap-1.5 rounded-lg border border-coral-400/20 bg-coral-500/[0.07] px-2.5 py-2 text-[10.5px] leading-relaxed text-coral-200">
                      <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {packError}
                    </div>
                  )}
                  {packMessage && (
                    <div className={cn("mt-2.5 flex items-start gap-1.5 rounded-lg border px-2.5 py-2 text-[10.5px] leading-relaxed", packMessage.tone === "ok" ? "border-mint-400/20 bg-mint-400/[0.05] text-mint-200" : "border-coral-400/20 bg-coral-500/[0.07] text-coral-200")}>
                      {packMessage.tone === "ok" ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                      {packMessage.text}
                    </div>
                  )}
                </div>
              </div>
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-mint-400/15 bg-mint-400/[0.03] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-400">
                <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-400" />
                Scan evidence and analyst labels are never uploaded automatically. Exporting a report is always an explicit
                local action.
              </div>
            </Panel>
          </Reveal>

          {/* Runtime + diagnostics */}
          <Reveal delay={0.08}>
            <Panel className="p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Gauge className="h-4 w-4 text-mint-400" />
                  <h2 className="text-sm font-semibold text-mist-50">Runtime & diagnostics</h2>
                </div>
                <span className="font-mono text-[10px] text-mist-500">{api.isTauri() ? "Tauri desktop" : "web preview"}</span>
              </div>
              <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
                {[
                  ["Application version", `v${data?.app.version || "—"} (display ${data?.app.display_version || "—"})`],
                  ["Workspace data", `${formatNumber(data?.stats.cases || 0)} cases · ${formatNumber(data?.stats.runs || 0)} runs · ${formatNumber(data?.stats.active_models || 0)} active models`],
                  ["Database health", data?.health.integrity === "ok" && data?.health.audit_ok ? "Integrity OK · audit OK" : "See Audit & Health"],
                  ["Seed fingerprint", data?.health.seed_sha256 ? truncateMiddle(data.health.seed_sha256, 14, 8) : "not recorded"],
                ].map(([label, value]) => (
                  <div key={label} className="min-w-0 rounded-xl border border-fg/6 bg-fg/[0.018] px-3 py-2.5">
                    <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{label}</div>
                    <div className="mt-1 break-words font-mono text-[10.5px] leading-relaxed text-mist-300">{value}</div>
                  </div>
                ))}
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void copyDiagnostics()}>
                  {diagnosticsCopied ? <CheckCircle2 className="h-3.5 w-3.5 text-mint-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {diagnosticsCopied ? "Copied diagnostics" : "Copy diagnostics JSON"}
                </button>
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportDiagnostics()}>
                  <Download className="h-3.5 w-3.5" /> Export diagnostics
                </button>
                <Link to="/audit" className="btn btn-ghost !py-1.5 !text-[11px]">
                  Open Audit & Health <ArrowRight className="h-3 w-3" />
                </Link>
              </div>
              <p className="mt-2.5 text-[10px] leading-relaxed text-mist-500">
                Diagnostics contain app/workspace metadata, preference flags and counts only — no evidence contents, model
                blobs or raw host data.
              </p>
            </Panel>
          </Reveal>

          {/* About */}
          <Reveal delay={0.1}>
            <Panel className="relative overflow-hidden p-5">
              <div className="pointer-events-none absolute inset-0 bg-aurora-gold" />
              <div className="relative">
                <div className="flex items-start gap-3">
                  <img src="/logo.svg" alt="" className="mt-0.5 h-11 w-11 shrink-0" />
                  <div className="min-w-0">
                    <div className="display text-[11.5px] font-semibold leading-snug tracking-wide text-bronze-100">AI-Assisted Digital Forensic Investigation and Intelligent Case Management System</div>
                    <div className="mt-1 text-[10px] uppercase tracking-[0.2em] text-mist-500">Forensic Workstation · 1.2.0beta.2</div>
                  </div>
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-mist-400">
                  A digital forensics workstation for Windows event logs, memory images and command lines.
                  Built around honest evidence handling: calibrated thresholds, hash-chained audit, explicit analyst labels
                  and candidate-only machine learning.
                </p>
                <div className="mt-3 grid gap-2 sm:grid-cols-2">
                  <div className="rounded-xl border border-fg/6 bg-fg/[0.018] px-3 py-2.5">
                    <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Created by</div>
                    <div className="mt-1 text-[11.5px] font-semibold text-mist-100">
                      <a
                        href="https://github.com/lllFreemanlll"
                        target="_blank"
                        rel="noreferrer"
                        onClick={(event) => {
                          if (!api.isTauri()) return;
                          event.preventDefault();
                          void api.openExternal("https://github.com/lllFreemanlll");
                        }}
                        className="transition-colors hover:text-bronze-200"
                      >
                        Abdullah Fadil Korjy
                      </a>
                      <span className="ml-1.5 font-mono text-[9.5px] font-normal text-mist-500">@lllFreemanlll</span>
                    </div>
                    <div className="text-[11.5px] font-semibold text-mist-100">
                      <a
                        href="https://github.com/mortdaabbas"
                        target="_blank"
                        rel="noreferrer"
                        onClick={(event) => {
                          if (!api.isTauri()) return;
                          event.preventDefault();
                          void api.openExternal("https://github.com/mortdaabbas");
                        }}
                        className="transition-colors hover:text-bronze-200"
                      >
                        Mortada Abbas Fadil
                      </a>
                      <span className="ml-1.5 font-mono text-[9.5px] font-normal text-mist-500">@mortdaabbas · contributor</span>
                    </div>
                  </div>
                  <div className="rounded-xl border border-fg/6 bg-fg/[0.018] px-3 py-2.5">
                    <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Runtime stack</div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {["React 19", "Tauri v2", "Rust", "Three.js", "Python", "XGBoost", "SQLite"].map((tech) => (
                        <span key={tech} className="chip border-fg/8 font-mono text-[9.5px] text-mist-300">{tech}</span>
                      ))}
                    </div>
                  </div>
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[9.5px] text-mist-500">
                  <span>thresholds 80 MALICIOUS · 65 / 55 SUSPICIOUS</span>
                  <span className="inline-flex items-center gap-1"><ShieldCheck className="h-3 w-3 text-mint-400" /> host inspection without changes</span>
                  <span className="inline-flex items-center gap-1"><UploadCloud className="h-3 w-3 text-mist-500" /> no silent uploads</span>
                  <span className="inline-flex items-center gap-1"><Laptop className="h-3 w-3 text-mist-500" /> last check {formatDateTime(new Date().toISOString())}</span>
                </div>
              </div>
            </Panel>
          </Reveal>
        </div>
      </div>

      {updateDialog && (
        <UpdateInstallDialog
          channel={updateDialog.effectiveChannel}
          requestedChannel={updateDialog.requestedChannel}
          currentVersion={updateDialog.currentVersion}
          version={updateDialog.version}
          releaseNotes={updateDialog.releaseNotes}
          onClose={closeUpdateDialog}
        />
      )}
    </div>
  );
}
