import { useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Download,
  Eye,
  FileCode2,
  FileJson,
  FolderOpen,
  HardDriveDownload,
  Loader2,
  Lock,
  MemoryStick,
  Radar,
  RefreshCw,
  ShieldCheck,
  SquareTerminal,
  TerminalSquare,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { useAppStore } from "@/store/app";
import { useJobStore } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { MemoryResultDetails } from "@/components/MemoryResultDetails";
import { SysmonPanel } from "@/components/SysmonPanel";
import { Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { Pill, ValidationBadge, VerdictBadge } from "@/components/ui/Badge";
import { ScoreDial } from "@/components/ui/Meter";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { PolicyNotice, ValidationScopeNotice, ValidationWarningsNotice } from "@/components/ui/Notices";
import { buildReportHtml } from "@/lib/report";
import { validationScopeNote } from "@/lib/modelVault";
import { formatDateTime, formatNumber, humanize } from "@/lib/format";
import {
  cmdlineProcessBreakdown,
  cmdlineUnscoredReasons,
  flaggedProcessRows,
} from "@/lib/scanOutput";
import {
  memoryCatalog,
  memoryGatedPlugins,
  memoryOptionalPlugins,
  memoryProfileOptions,
} from "@/lib/memoryPlugins";
import { cn } from "@/lib/cn";
import type { MachineScanResult } from "@/types";

const CHANNELS: Array<{ id: string; label: string; channel: string }> = [
  { id: "Security", label: "Security", channel: "Security" },
  { id: "System", label: "System", channel: "System" },
  { id: "Application", label: "Application", channel: "Application" },
  { id: "PowerShell", label: "PowerShell", channel: "Microsoft-Windows-PowerShell/Operational" },
  { id: "Sysmon", label: "Sysmon", channel: "Microsoft-Windows-Sysmon/Operational" },
  { id: "Defender", label: "Defender", channel: "Microsoft-Windows-Windows Defender/Operational" },
  { id: "TaskScheduler", label: "Task Scheduler", channel: "Microsoft-Windows-TaskScheduler/Operational" },
];

function SelectAllCheckbox({
  checked,
  indeterminate,
  disabled = false,
  accentClassName,
  ariaLabel,
  onChange,
}: {
  checked: boolean;
  indeterminate: boolean;
  disabled?: boolean;
  accentClassName: string;
  ariaLabel: string;
  onChange: (checked: boolean) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (inputRef.current) inputRef.current.indeterminate = indeterminate;
  }, [indeterminate]);

  return (
    <label
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 text-[10.5px] font-semibold transition",
        disabled ? "cursor-not-allowed text-mist-500 opacity-70" : "cursor-pointer text-mist-300 hover:text-mist-100",
      )}
    >
      <input
        ref={inputRef}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-label={ariaLabel}
        onChange={(event) => onChange(event.target.checked)}
        className={cn("h-3.5 w-3.5", accentClassName)}
      />
      Select All
    </label>
  );
}

export function MachineTest() {
  const queryClient = useQueryClient();
  const { data: bootstrap } = useBootstrap();
  const volatilityPath = useAppStore((state) => state.settings.volatilityPath);
  const setSetting = useAppStore((state) => state.setSetting);
  const [volatilityDraft, setVolatilityDraft] = useState(volatilityPath);
  const capabilities = useQuery({
    queryKey: ["machine-capabilities", volatilityPath],
    queryFn: () => api.machineCapabilities(volatilityPath),
    staleTime: 30_000,
  });

  useEffect(() => {
    setVolatilityDraft(volatilityPath);
  }, [volatilityPath]);

  const [windowMinutes, setWindowMinutes] = useState(10);
  const [channels, setChannels] = useState<string[]>([
    "Security",
    "System",
    "PowerShell",
    "Sysmon",
    "Defender",
    "TaskScheduler",
  ]);
  const [scanCmdline, setScanCmdline] = useState(true);
  const [memoryDumpPath, setMemoryDumpPath] = useState("");
  const [memoryTimeoutSeconds, setMemoryTimeoutSeconds] = useState(300);
  const [memoryProfile, setMemoryProfile] = useState("fast");
  const [memoryOptionalSelection, setMemoryOptionalSelection] = useState<string[]>([]);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedJobId, setSavedJobId] = useState<string | null>(null);

  const jobId = useJobStore((state) => state.activeJobId);
  const job = useJobStore((state) => (state.activeJobId ? state.jobs[state.activeJobId] : undefined));
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);

  const activeJob = job && job.kind === "machine_scan" ? job : undefined;
  const preview = Boolean(bootstrap?.preview || !api.isTauri());
  const caps = capabilities.data;
  const engineReady = Boolean(caps?.backend_available) && !preview;
  const running = activeJob?.status === "running";
  const result = activeJob?.status === "succeeded" ? (activeJob.result as MachineScanResult | null) : null;

  const memoryPluginSummary = memoryCatalog(caps);
  const memoryProfiles = useMemo(() => memoryProfileOptions(memoryPluginSummary), [memoryPluginSummary]);
  const activeMemoryProfile = memoryProfiles.find((item) => item.id === memoryProfile) ?? memoryProfiles[0];
  const optionalMemoryPlugins = useMemo(
    () => memoryOptionalPlugins(memoryPluginSummary),
    [memoryPluginSummary],
  );
  const gatedMemoryPlugins = useMemo(
    () => memoryGatedPlugins(memoryPluginSummary),
    [memoryPluginSummary],
  );
  const memoryProfileUnavailable = activeMemoryProfile?.available === false;
  const memoryProfileBlocksScan = Boolean(memoryDumpPath.trim()) && memoryProfileUnavailable;
  const memoryProfileMissing = activeMemoryProfile?.missingPlugins ?? [];
  const selectableOptionalPlugins = useMemo(
    () => optionalMemoryPlugins.filter((plugin) => plugin.available).map((plugin) => plugin.name),
    [optionalMemoryPlugins],
  );
  const allChannelsSelected = channels.length === CHANNELS.length;
  const someChannelsSelected = channels.length > 0 && !allChannelsSelected;
  const allOptionalSelected =
    selectableOptionalPlugins.length > 0 &&
    selectableOptionalPlugins.every((name) => memoryOptionalSelection.includes(name));
  const someOptionalSelected =
    !allOptionalSelected && selectableOptionalPlugins.some((name) => memoryOptionalSelection.includes(name));

  const savingRef = useRef<string | null>(null);
  useEffect(() => {
    if (!activeJob || activeJob.status !== "succeeded" || !result || !result.scan_id) return;
    if (savedJobId === activeJob.jobId || savingRef.current === activeJob.jobId) return;
    savingRef.current = activeJob.jobId;
    setSaveError(null);
    const combinedFields = (result as unknown as {
      combined?: { verdict?: string | null; threat_level?: string | null; risk_score?: number | null; summary?: string | null };
    }).combined;
    api
      .saveScan({
        scan_id: result.scan_id,
        started_at: result.started_at,
        finished_at: result.finished_at ?? new Date().toISOString(),
        status: result.status || "completed",
        window_minutes: result.window_minutes ?? null,
        channels: result.channels || [],
        verdict: result.verdict ?? combinedFields?.verdict ?? null,
        threat_level: result.threat_level ?? combinedFields?.threat_level ?? null,
        risk_score: result.risk_score ?? combinedFields?.risk_score ?? null,
        summary: result.summary ?? combinedFields?.summary ?? null,
        report: result.report ?? result,
        evidence_dir: result.evidence_dir ?? null,
        artifacts: result.artifacts || [],
      })
      .then(() => {
        setSavedJobId(activeJob.jobId);
        void queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
      })
      .catch((error: unknown) => {
        setSaveError(error instanceof Error ? error.message : String(error));
      })
      .finally(() => {
        savingRef.current = null;
      });
  }, [activeJob, result, savedJobId, queryClient]);

  const toggleChannel = (id: string) => {
    setChannels((current) => (current.includes(id) ? current.filter((item) => item !== id) : [...current, id]));
  };

  const toggleOptionalPlugin = (name: string) => {
    setMemoryOptionalSelection((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    );
  };

  const toggleAllChannels = (checked: boolean) => {
    setChannels(checked ? CHANNELS.map((item) => item.id) : []);
  };

  const toggleAllOptionalPlugins = (checked: boolean) => {
    setMemoryOptionalSelection(checked ? [...selectableOptionalPlugins] : []);
  };

  const pickDump = async () => {
    const selected = await api.chooseFile("Select an existing memory image", [
      { name: "Memory images", extensions: ["raw", "dmp", "img", "mem", "vmem", "bin"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) setMemoryDumpPath(selected);
  };

  const applyVolatilityPath = () => {
    const next = volatilityDraft.trim();
    setSetting("volatilityPath", next);
    if (next === volatilityPath) void capabilities.refetch();
  };

  const pickVolatility = async () => {
    const selected = await api.chooseFile("Locate Volatility 3 executable (vol.exe or vol.py)", [
      { name: "Volatility executable", extensions: ["exe", "py", "bat", "cmd"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) {
      setVolatilityDraft(selected);
      setSetting("volatilityPath", selected);
    }
  };

  const clearVolatilityPath = () => {
    setVolatilityDraft("");
    setSetting("volatilityPath", "");
  };

  const startScan = async () => {
    setSaveError(null);
    setSavedJobId(null);
    await startJob("machine_scan", "Machine Test - live capture", {
      window_minutes: windowMinutes,
      channels: CHANNELS.filter((item) => channels.includes(item.id)),
      scan_cmdline: scanCmdline,
      memory_dump_path: memoryDumpPath.trim() || null,
      memory_timeout_seconds: memoryTimeoutSeconds,
      memory_profile: memoryProfile,
      memory_optional_plugins: memoryOptionalSelection,
      volatility_path: volatilityPath.trim() || null,
    });
  };

  const report = result?.report || result;
  const combined = (result?.combined || (report as Record<string, unknown> | null)?.combined) as
    | Record<string, unknown>
    | undefined;
  const verdict = (result?.verdict ?? combined?.verdict) as string | null | undefined;
  const riskScore = (result?.risk_score ?? combined?.risk_score) as number | null | undefined;
  const threatLevel = (result?.threat_level ?? combined?.threat_level) as string | undefined;
  const summary = (result?.summary ?? combined?.summary) as string | undefined;
  const engineReports = (report as Record<string, unknown> | null) || {};
  const engineSections = ["eventlog", "cmdline", "memory"].map((name) => ({
    name,
    data: (engineReports[name] as Record<string, unknown> | undefined) || (result?.[name] as Record<string, unknown> | undefined),
  }));
  const unavailable = (result?.unavailable_sources || (report as Record<string, unknown> | null)?.unavailable_sources || []) as Array<Record<string, unknown>>;
  const artifacts = (result?.artifacts || []) as Array<Record<string, unknown>>;

  const exportJson = async () => {
    if (!result) return;
    await api.exportReport(`${result.scan_id || "machine-scan"}.json`, JSON.stringify(result, null, 2), "application/json");
  };

  const exportHtml = async () => {
    if (!result) return;
    const html = buildReportHtml({
      title: "Machine Test Report",
      subtitle: `Live capture · ${result.scan_id}`,
      generatedAt: formatDateTime(result.finished_at || new Date().toISOString()),
      accent: verdict === "MALICIOUS" ? "coral" : verdict === "SUSPICIOUS" ? "amber" : "mint",
      sections: [
        {
          heading: "Combined verdict",
          rows: [
            ["Verdict", verdict || "—"],
            ["Threat level", threatLevel || "—"],
            ["Risk score", riskScore !== null && riskScore !== undefined ? riskScore.toFixed(2) : "—"],
            ["Summary", summary || "—"],
            ["Window (minutes)", result.window_minutes ?? "—"],
            ["Channels requested", (result.channels || []).join(", ") || "—"],
            ["Evidence directory", result.evidence_dir || "—"],
          ],
        },
        ...unavailable.map((item) => ({
          heading: `Unavailable source · ${String(item.source || "source")}`,
          body: String(item.reason || "Not available on this host."),
        })),
        { heading: "Full scan payload", json: result },
      ],
    });
    await api.exportReport(`${result.scan_id || "machine-scan"}.html`, html, "text/html");
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Live capture"
        title="Machine Test"
        description="Acquire evidence from this Windows host without changing it during a scan. Event channels are exported with wevtutil, command lines are read through CIM, and an existing memory image is scored only when Volatility is installed. Optional Microsoft Sysmon installation is a separate, explicitly confirmed action below; scans never install or reconfigure it. Nothing is remediated, deleted or uploaded."
        actions={
          <>
            <Pill tone="mint" icon={<Lock className="h-3 w-3" />}>Live capture</Pill>
            <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void capabilities.refetch()}>
              <RefreshCw className={cn("h-3.5 w-3.5", capabilities.isFetching && "animate-spin")} /> Refresh capabilities
            </button>
          </>
        }
      />

      {preview && (
        <Panel className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          <span>
            Browser preview is a static snapshot and cannot inspect this machine or run the Python engine. Configuration is
            inspectable, but starting a scan is disabled. Live Machine Test runs in the desktop EXE.
          </span>
        </Panel>
      )}

      {/* Capabilities */}
      <Reveal>
        <Panel className="p-4 sm:p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="eyebrow">Environment capabilities</div>
              <h2 className="display mt-1 text-lg font-semibold text-mist-50">What this host can honestly do</h2>
            </div>
            {capabilities.isLoading ? (
              <span className="inline-flex items-center gap-2 text-xs text-mist-400"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Probing engine…</span>
            ) : caps ? (
              <span className="font-mono text-[10px] text-mist-500">{caps.platform || "unknown platform"}{caps.python_version ? ` · Python ${caps.python_version}` : ""}</span>
            ) : null}
          </div>

          {capabilities.isError ? (
            <div className="mt-4 flex items-center gap-2 rounded-xl border border-coral-400/20 bg-coral-500/8 px-3 py-2.5 text-xs text-coral-200">
              <AlertTriangle className="h-4 w-4" /> Could not probe machine capabilities: {capabilities.error instanceof Error ? capabilities.error.message : String(capabilities.error)}
            </div>
          ) : (
            <>
              <div className="mt-4 grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                {[
                  { label: "Python engine", ok: Boolean(caps?.backend_available), hint: "Sidecar for ML scoring" },
                  { label: "XGBoost runtime", ok: Boolean(caps?.xgboost_available), hint: "Model inference & training" },
                  { label: "EVTX export (wevtutil)", ok: Boolean(caps?.wevtutil_available), hint: "Raw channel export" },
                  { label: "PowerShell / CIM", ok: Boolean(caps?.powershell_available), hint: "Optional command-line scan" },
                  { label: "Volatility (vol)", ok: Boolean(caps?.volatility_available), hint: caps?.volatility_version || "Memory image scoring" },
                ].map((item) => (
                  <div key={item.label} className="flex items-center gap-3 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                    {item.ok ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-mint-400" />
                    ) : (
                      <XCircle className="h-4 w-4 shrink-0 text-amber-400" />
                    )}
                    <div className="min-w-0">
                      <div className="truncate text-[11.5px] font-semibold text-mist-100">{item.label}</div>
                      <div className="truncate text-[10px] text-mist-500">{item.ok ? item.hint : "Unavailable on this host"}</div>
                    </div>
                  </div>
                ))}
              </div>
              {caps?.reasons && caps.reasons.length > 0 && (
                <ul className="mt-3 space-y-1.5 text-[11px] leading-relaxed text-mist-400">
                  {caps.reasons.map((reason, index) => (
                    <li key={index} className="flex items-start gap-2"><CircleSlash className="mt-0.5 h-3 w-3 shrink-0 text-mist-500" /> {reason}</li>
                  ))}
                </ul>
              )}
              <div className="mt-4 rounded-xl border border-white/6 bg-white/[0.018] p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[11.5px] font-semibold text-mist-100">Volatility 3 executable</div>
                    <p className="mt-1 text-[10.5px] leading-relaxed text-mist-500">
                      Select your local <span className="font-mono">vol.exe</span> or <span className="font-mono">vol.py</span> if it
                      is not on PATH. The path is stored only in this app&apos;s local settings and passed to the engine for
                      capability probes and memory-image scoring.
                    </p>
                  </div>
                  {caps?.volatility_available && <Pill tone="mint" dot>detected</Pill>}
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <input
                    value={volatilityDraft}
                    onChange={(event) => setVolatilityDraft(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") {
                        event.preventDefault();
                        applyVolatilityPath();
                      }
                    }}
                    aria-label="Volatility 3 executable path"
                    placeholder="C:\Tools\volatility3\vol.exe"
                    className="input min-w-[220px] flex-1 font-mono !text-[11px]"
                  />
                  <button
                    type="button"
                    className="btn shrink-0"
                    onClick={() => void pickVolatility()}
                    disabled={preview}
                    title={preview ? "File picker is available in the desktop app" : "Locate vol.exe or vol.py"}
                  >
                    <FolderOpen className="h-3.5 w-3.5" /> Browse
                  </button>
                  <button
                    type="button"
                    className="btn shrink-0"
                    onClick={applyVolatilityPath}
                    disabled={preview || volatilityDraft.trim() === volatilityPath}
                  >
                    Use path
                  </button>
                  {(volatilityPath || volatilityDraft) && (
                    <button type="button" className="btn btn-ghost shrink-0" onClick={clearVolatilityPath} disabled={preview}>
                      Clear
                    </button>
                  )}
                </div>
                {caps?.tools?.volatility && (
                  <div className="mt-2 break-all font-mono text-[10px] text-mist-500">
                    Using: {caps.tools.volatility}
                    {caps.volatility_version ? ` Â· ${caps.volatility_version}` : ""}
                  </div>
                )}
                {volatilityPath && !capabilities.isLoading && !capabilities.isError && !caps?.volatility_available && (
                  <div className="mt-2 text-[10.5px] leading-relaxed text-amber-300">
                    The configured path did not resolve to a working Volatility 3 executable. Check the path or choose
                    vol.exe again; memory scoring will report it honestly until fixed.
                  </div>
                )}
              </div>
              {memoryPluginSummary && (
                <div className="mt-3 rounded-xl border border-white/6 bg-white/[0.018] p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[11.5px] font-semibold text-mist-100">Curated Volatility plugin catalog</div>
                      <p className="mt-1 text-[10.5px] leading-relaxed text-mist-500">
                        Machine Test only runs allow-listed plugins.{" "}
                        {memoryPluginSummary.discovered_count} Volatility plugin path(s) were discovered through{" "}
                        <span className="font-mono">vol --help</span>.
                      </p>
                    </div>
                    <Pill tone={memoryPluginSummary.discovered ? "mint" : "amber"} dot>
                      {memoryPluginSummary.discovered
                        ? `${memoryPluginSummary.discovered_count} discovered`
                        : "not probed"}
                    </Pill>
                  </div>
                  {memoryPluginSummary.error && (
                    <p className="mt-2 text-[10.5px] leading-relaxed text-amber-300">
                      {memoryPluginSummary.error}
                    </p>
                  )}
                  {memoryPluginSummary.catalog_parsed && (
                    <div className="mt-3 grid gap-2 sm:grid-cols-2">
                      {memoryProfiles.map((profile) => (
                        <div key={profile.id} className="rounded-lg border border-white/6 bg-white/[0.02] px-3 py-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-[11px] font-semibold text-mist-100">{profile.label}</span>
                            <Pill tone={profile.available ? "mint" : "amber"}>
                              {profile.available ? "available" : "missing plugins"}
                            </Pill>
                          </div>
                          <div className="mt-1 text-[10px] leading-relaxed text-mist-500">
                            {profile.featureCount} feature(s) · {profile.schema}
                          </div>
                          {profile.available === false && profile.missingPlugins.length > 0 && (
                            <div className="mt-1 break-all font-mono text-[9.5px] text-amber-300">
                              Missing: {profile.missingPlugins.join(", ")}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {gatedMemoryPlugins.length > 0 && (
                    <p className="mt-2 text-[10px] leading-relaxed text-mist-500">
                      Gated, never selected automatically:{" "}
                      {gatedMemoryPlugins.map((item) => item.name).join(", ")} (require analyst-supplied YARA rules).
                    </p>
                  )}
                </div>
              )}
            </>
          )}
        </Panel>
      </Reveal>

      {/* Optional Sysmon installation — separate from non-modifying scans */}
      <Reveal delay={0.02}>
        <SysmonPanel
          preview={preview}
          scanRunning={running}
          onInstalled={() => {
            void capabilities.refetch();
          }}
        />
      </Reveal>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.08fr)_minmax(0,0.92fr)]">
        {/* Config */}
        <Reveal delay={0.04}>
          <Panel className="p-5">
            <div className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-pulse-300" />
              <h2 className="text-sm font-semibold text-mist-50">Capture configuration</h2>
            </div>

            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="scan-window">Investigation window</label>
                <select id="scan-window" value={windowMinutes} onChange={(event) => setWindowMinutes(Number(event.target.value))} className="input">
                  {[5, 10, 15, 30, 60].map((minutes) => (
                    <option key={minutes} value={minutes}>{minutes} minutes{minutes === 10 ? " (recommended)" : ""}</option>
                  ))}
                </select>
                <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-500">
                  An equal-length pre-window baseline is derived automatically so normal host activity can be compared.
                </p>
              </div>
              <div>
                <div className="label">Optional sources</div>
                <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                  <input type="checkbox" checked={scanCmdline} onChange={(event) => setScanCmdline(event.target.checked)} className="mt-0.5 h-3.5 w-3.5 accent-pulse-400" />
                  <span>
                    <span className="block text-[11.5px] font-semibold text-mist-100">Command-line scan</span>
                    <span className="block text-[10px] leading-relaxed text-mist-500">Reads Win32_Process command lines via CIM and scores them with the active Cmdline model.</span>
                  </span>
                </label>
              </div>
            </div>

            <div className="mt-4">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <div className="label !mb-0">Event channels to export</div>
                <SelectAllCheckbox
                  checked={allChannelsSelected}
                  indeterminate={someChannelsSelected}
                  accentClassName="accent-pulse-400"
                  ariaLabel="Select all event channels"
                  onChange={toggleAllChannels}
                />
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {CHANNELS.map((item) => (
                  <label
                    key={item.id}
                    className={cn(
                      "flex cursor-pointer items-center gap-2.5 rounded-xl border px-3 py-2 text-[11.5px] transition",
                      channels.includes(item.id)
                        ? "border-pulse-400/20 bg-pulse-400/[0.055] text-mist-100"
                        : "border-white/6 bg-white/[0.018] text-mist-400 hover:border-white/12",
                    )}
                  >
                    <input type="checkbox" checked={channels.includes(item.id)} onChange={() => toggleChannel(item.id)} className="h-3.5 w-3.5 accent-pulse-400" />
                    <span className="min-w-0 flex-1 truncate">{item.label}</span>
                    <span className="hidden max-w-[150px] truncate font-mono text-[9px] text-mist-500 lg:block" title={item.channel}>{item.channel.split("/")[0]}</span>
                  </label>
                ))}
              </div>
              {channels.length === 0 && scanCmdline === false && !memoryDumpPath.trim() && (
                <p className="mt-2 text-[11px] text-amber-300">Select at least one evidence source before starting a scan.</p>
              )}
            </div>

            <div className="mt-4">
              <label className="label" htmlFor="memory-dump">Memory image (optional, existing dump)</label>
              <div className="flex gap-2">
                <input
                  id="memory-dump"
                  value={memoryDumpPath}
                  onChange={(event) => setMemoryDumpPath(event.target.value)}
                  placeholder="Path to an existing .raw / .dmp image — never created automatically"
                  className="input font-mono !text-[11px]"
                />
                <button type="button" className="btn shrink-0" onClick={() => void pickDump()}>
                  <FolderOpen className="h-3.5 w-3.5" /> Browse
                </button>
              </div>
              <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-500">
                {caps?.volatility_available
                  ? `Volatility is available${caps.volatility_version ? ` (${caps.volatility_version})` : ""}. The existing image will be parsed without modifying it into an evidence subfolder.`
                  : "Volatility (vol) is not available yet. Locate vol.exe in the Volatility 3 field above (or add it to PATH), then refresh. A memory image can still be recorded as a path, but it will be reported as an unavailable source rather than silently skipped or fabricated."}
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="label" htmlFor="memory-profile">Memory analysis profile</label>
                  <select
                    id="memory-profile"
                    value={memoryProfile}
                    onChange={(event) => setMemoryProfile(event.target.value)}
                    className="input"
                  >
                    {memoryProfiles.map((profile) => (
                      <option key={profile.id} value={profile.id}>
                        {profile.label}
                        {profile.available === false ? " — unavailable" : ""}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="memory-timeout">Volatility timeout per plugin</label>
                  <select
                    id="memory-timeout"
                    value={memoryTimeoutSeconds}
                    onChange={(event) => setMemoryTimeoutSeconds(Number(event.target.value))}
                    className="input"
                  >
                    {[300, 600, 900, 1800].map((seconds) => (
                      <option key={seconds} value={seconds}>
                        {seconds / 60} minutes{seconds === 300 ? " (default)" : ""}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              {activeMemoryProfile && (
                <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-500">
                  {activeMemoryProfile.description}
                </p>
              )}
              {memoryProfileUnavailable && (
                <div className="mt-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber-200">
                  The selected memory profile is not fully available in this Volatility 3 build.
                  {memoryProfileMissing.length > 0 ? ` Missing: ${memoryProfileMissing.join(", ")}.` : ""} A memory
                  scan can still be attempted, and the engine will report the exact missing plugin(s) instead of
                  fabricating features.
                </div>
              )}
              <p className="mt-2 text-[10.5px] leading-relaxed text-mist-500">
                Each selected plugin runs in an isolated Volatility process. Raise the timeout for large images;
                elapsed heartbeats, per-plugin status and coverage are recorded while Volatility runs.
              </p>
              {optionalMemoryPlugins.length > 0 && (
                <div className="mt-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="label !mb-0">Optional deep diagnostics (not model inputs)</div>
                    <SelectAllCheckbox
                      checked={allOptionalSelected}
                      indeterminate={someOptionalSelected}
                      disabled={selectableOptionalPlugins.length === 0}
                      accentClassName="accent-violet-400"
                      ariaLabel="Select all optional memory plugins"
                      onChange={toggleAllOptionalPlugins}
                    />
                  </div>
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mist-500">
                    Selected plugins run in addition to the profile. Their failures are reported as incomplete
                    coverage with warnings; the model feature vector is unaffected.{" "}
                    <span className="font-mono">windows.netscan</span> adds informative network features only.
                  </p>
                  <div className="mt-2 grid gap-1.5">
                    {optionalMemoryPlugins.map((plugin) => {
                      const disabled = !plugin.available;
                      const checked = memoryOptionalSelection.includes(plugin.name);
                      return (
                        <label
                          key={plugin.name}
                          title={plugin.purpose || plugin.label}
                          className={cn(
                            "flex items-start gap-2.5 rounded-lg border px-2.5 py-2 text-[10.5px] transition",
                            disabled
                              ? "cursor-not-allowed border-white/5 bg-white/[0.01] text-mist-500 opacity-75"
                              : checked
                                ? "cursor-pointer border-violet-400/25 bg-violet-400/[0.06] text-mist-100"
                                : "cursor-pointer border-white/6 bg-white/[0.018] text-mist-300 hover:border-white/12",
                          )}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={disabled}
                            onChange={() => toggleOptionalPlugin(plugin.name)}
                            className="mt-0.5 h-3.5 w-3.5 accent-violet-400"
                          />
                          <span className="min-w-0">
                            <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
                              <span className="font-mono text-mist-100">{plugin.name}</span>
                              <span className="text-mist-400">{plugin.label}</span>
                              {!plugin.available && (
                                <span className="font-mono text-[9px] text-amber-300">
                                  not listed by vol --help
                                </span>
                              )}
                            </span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
              <button type="button" className="btn btn-primary" onClick={() => void startScan()} disabled={running || preview || !engineReady || memoryProfileBlocksScan || (channels.length === 0 && !scanCmdline && !memoryDumpPath.trim())}>
                {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Radar className="h-3.5 w-3.5" />}
                {running ? "Scan in progress…" : "Run Machine Test"}
              </button>
              {!preview && !caps?.backend_available && (
                <span className="text-[11px] text-amber-300">Engine sidecar is unavailable — check Settings / logs.</span>
              )}
              <span className="ml-auto inline-flex items-center gap-1.5 font-mono text-[10px] text-mist-500">
                <ShieldCheck className="h-3.5 w-3.5 text-mint-400" /> scan: no host changes · no uploads
              </span>
            </div>
          </Panel>
        </Reveal>

        {/* Guarantees */}
        <Reveal delay={0.08}>
          <Panel className="h-full p-5">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-mint-400" />
              <h2 className="text-sm font-semibold text-mist-50">Investigation contract</h2>
            </div>
            <ul className="mt-4 space-y-3">
              {[
                { icon: HardDriveDownload, title: "Raw evidence preserved locally", body: "Exported .evtx files, CIM JSON and derived payloads are written into a per-scan evidence folder with SHA-256 hashes." },
                { icon: Eye, title: "Unavailable sources are reported", body: "If Volatility, a channel, or a dump is missing, the report lists the source as unavailable with the reason — it is never counted as benign evidence." },
                { icon: Lock, title: "Scans do not modify the host", body: "A normal Machine Test scan never deletes logs, kills processes, changes services, clears history or alters host configuration. Optional Sysmon installation runs only from the separate Install Sysmon action after explicit analyst confirmation." },
                { icon: SquareTerminal, title: "No silent upload", body: "Machine evidence stays on this computer. Sharing a report is always an explicit analyst action." },
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.title} className="flex items-start gap-3">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-white/7 bg-white/[0.03] text-pulse-300">
                      <Icon className="h-3.5 w-3.5" />
                    </span>
                    <div>
                      <div className="text-[12px] font-semibold text-mist-100">{item.title}</div>
                      <div className="mt-0.5 text-[11px] leading-relaxed text-mist-400">{item.body}</div>
                    </div>
                  </li>
                );
              })}
            </ul>
          </Panel>
        </Reveal>
      </div>

      {/* Active job console */}
      {activeJob && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="eyebrow flex items-center gap-2"><TerminalSquare className="h-3.5 w-3.5 text-pulse-300" /> Engine console</div>
            {activeJob.status !== "running" && (
              <button type="button" className="btn btn-ghost !py-1 !text-[11px]" onClick={() => clearJob(activeJob.jobId)}>Dismiss console</button>
            )}
          </div>
          <JobConsole job={activeJob} maxHeight={280} />
          {saveError && (
            <div className="rounded-xl border border-coral-400/20 bg-coral-500/8 px-3 py-2 text-[11px] text-coral-200">
              Scan completed but could not be saved to Scan History: {saveError}
            </div>
          )}
          {savedJobId === activeJob.jobId && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-mint-300">
              <CheckCircle2 className="h-3.5 w-3.5" /> Scan saved to <Link to="/scans" className="underline hover:text-mint-200">Scan History</Link> for analyst review.
            </div>
          )}
        </div>
      )}

      {/* Result */}
      {result && (
        <div className="space-y-5">
          <Reveal>
            <Panel className="relative overflow-hidden p-5 sm:p-6">
              <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_90%_0%,rgba(78,210,228,0.13),transparent_55%)]" />
              <div className="relative flex flex-wrap items-start justify-between gap-5">
                <div className="min-w-0 flex-1">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <Pill tone="pulse" icon={<FileJson className="h-3 w-3" />}>machine scan</Pill>
                    {verdict ? (
                      <VerdictBadge verdict={verdict} size="lg" />
                    ) : (
                      <Pill tone="amber" icon={<CircleSlash className="h-3.5 w-3.5" />}>
                        not scored
                      </Pill>
                    )}
                    {threatLevel && <Pill tone="slate">threat {threatLevel}</Pill>}
                    <span className="font-mono text-[10px] text-mist-500">{result.scan_id}</span>
                  </div>
                  <div className="text-sm leading-relaxed text-mist-200">{summary || "No combined summary was produced."}</div>
                  {!verdict && (
                    <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.05] px-3 py-2.5 text-[11px] leading-relaxed text-amber-100">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
                      <span>
                        <span className="font-semibold text-amber-200">Combined scan not scored:</span> no source produced
                        a verdict or risk score. Null verdict/risk values mean the capture lacked scoreable evidence or a
                        scoring model; this is not a benign finding. See the per-source detail below for the exact reason.
                      </span>
                    </div>
                  )}
                  <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-mist-500">
                    <span>window {result.window_minutes ?? "—"} min</span>
                    <span>artefacts {artifacts.length}</span>
                    <span>{formatDateTime(result.finished_at || result.started_at)}</span>
                    {result.evidence_dir && <span className="break-all">evidence {result.evidence_dir}</span>}
                  </div>
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportJson()}>
                      <Download className="h-3.5 w-3.5" /> Export JSON
                    </button>
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportHtml()}>
                      <FileCode2 className="h-3.5 w-3.5" /> Export HTML report
                    </button>
                    <Link to="/scans" className="btn btn-ghost !py-1.5 !text-[11px]">Open Scan History</Link>
                  </div>
                </div>
                <ScoreDial value={typeof riskScore === "number" ? riskScore : null} label="combined risk" size={150} />
              </div>
            </Panel>
          </Reveal>

          {unavailable.length > 0 && (
            <Reveal delay={0.03}>
              <Panel className="border-amber-400/20 bg-amber-400/[0.035] p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                  <AlertTriangle className="h-4 w-4" /> Unavailable sources (not counted as evidence)
                </div>
                <div className="mt-2.5 grid gap-2 md:grid-cols-2">
                  {unavailable.map((item, index) => (
                    <div key={index} className="rounded-xl border border-amber-400/15 bg-ink-950/35 px-3 py-2.5">
                      <div className="font-mono text-[11px] font-semibold text-amber-200">{humanize(String(item.source || "source"))}</div>
                      <div className="mt-0.5 text-[11px] leading-relaxed text-mist-300">{String(item.reason || "Unavailable on this host.")}</div>
                      {String(item.source || "").toLowerCase().includes("sysmon") && (
                        <div className="mt-1 text-[10px] leading-relaxed text-amber-200/80">
                          Optional Install Sysmon is available in the Microsoft Sysmon section above. Normal scans never
                          install it automatically.
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </Panel>
            </Reveal>
          )}

          <div className="grid gap-4 xl:grid-cols-3">
            {engineSections.map(({ name, data }, index) => {
              const available = data ? data.available !== false : false;
              const cmdline = name === "cmdline" ? cmdlineProcessBreakdown(data) : null;
              const unscoredReasons = cmdline ? cmdlineUnscoredReasons(data, cmdline) : [];
              const flaggedRows = name === "cmdline" ? flaggedProcessRows(data) : [];
              const modelMeta = (data?.model && typeof data.model === "object" ? data.model : null) as {
                id?: number | null;
                version?: string | null;
                validation_status?: string | null;
                validation_note?: string | null;
              } | null;
              const scopeNote = validationScopeNote(
                modelMeta?.validation_status,
                modelMeta?.validation_note,
              );
              const engineWarnings = Array.isArray(data?.warnings)
                ? (data.warnings as unknown[]).map((warning) => String(warning))
                : [];
              return (
                <Reveal key={name} delay={0.05 + index * 0.03}>
                  <Panel className="h-full p-4">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {name === "eventlog" ? <Activity className="h-4 w-4 text-pulse-300" /> : name === "memory" ? <MemoryStick className="h-4 w-4 text-violet-300" /> : <SquareTerminal className="h-4 w-4 text-bronze-300" />}
                        <h3 className="text-[13px] font-semibold text-mist-50">{name === "eventlog" ? "Event Log engine" : name === "memory" ? "Memory engine" : "Command Line engine"}</h3>
                      </div>
                      {available ? <Pill tone="mint" dot>available</Pill> : <Pill tone="amber" dot>unavailable</Pill>}
                    </div>
                    {!data ? (
                      <p className="mt-3 text-xs text-mist-500">No result block returned for this source.</p>
                    ) : !available ? (
                      <div className="mt-3 space-y-3">
                        <p className="text-xs leading-relaxed text-mist-400">{String(data.reason || "Source was not available for this scan.")}</p>
                        {name === "memory" && <MemoryResultDetails data={data} />}
                      </div>
                    ) : (
                      <div className="mt-3 space-y-3">
                        {modelMeta && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <ValidationBadge status={modelMeta.validation_status} />
                            <span className="font-mono text-[10px] text-mist-500">
                              {modelMeta.id !== null && modelMeta.id !== undefined ? `#${modelMeta.id} · ` : ""}
                              {modelMeta.version || "active model"}
                            </span>
                          </div>
                        )}
                        {scopeNote && <ValidationScopeNotice note={scopeNote} compact />}
                        <div className="flex flex-wrap items-center gap-2">
                          {data.verdict ? (
                            <VerdictBadge verdict={String(data.verdict)} />
                          ) : (
                            <Pill tone="amber" icon={<CircleSlash className="h-3 w-3" />}>not scored</Pill>
                          )}
                          {data.threat_level ? <Pill tone="slate">{String(data.threat_level)}</Pill> : null}
                          {typeof data.risk_score === "number" && <span className="font-mono text-[11px] text-mist-300">risk {data.risk_score.toFixed(2)}</span>}
                        </div>
                        {!data.verdict && (
                          <p className="text-[10.5px] leading-relaxed text-amber-200/90">
                            This source produced no verdict or risk score. Null values are intentional when there is no
                            scoreable input and are not a benign finding.
                          </p>
                        )}
                        {Boolean(data.summary) && <p className="text-[11.5px] leading-relaxed text-mist-300">{String(data.summary)}</p>}
                        {name === "memory" && <MemoryResultDetails data={data} />}
                        {Array.isArray(data.corroboration_reasons) && data.corroboration_reasons.length > 0 && (
                          <ul className="space-y-1 text-[11px] text-mist-300">
                            {(data.corroboration_reasons as unknown[]).map((reason, i) => (
                              <li key={i} className="flex items-start gap-1.5"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> {String(reason)}</li>
                            ))}
                          </ul>
                        )}
                        {Boolean(data.policy_adjustment) && (
                          <PolicyNotice adjustment={String(data.policy_adjustment)} compact />
                        )}
                        {engineWarnings.length > 0 && (
                          <ValidationWarningsNotice warnings={engineWarnings} title="Warnings" compact />
                        )}
                        {cmdline && cmdline.scanned > 0 && (
                          <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                            <div className="font-mono text-[10.5px] text-mist-300">
                              {formatNumber(cmdline.scanned)} scanned · {formatNumber(cmdline.scored)} scored ·{" "}
                              {formatNumber(cmdline.notScored)} not scored
                              {unscoredReasons.length > 0
                                ? ` (${unscoredReasons.map((item) => `${formatNumber(item.count)} ${item.reason}`).join(" · ")})`
                                : ""}{" "}
                              · {formatNumber(cmdline.flagged)} flagged
                            </div>
                            {(cmdline.withoutCommandLine > 0 || cmdline.otherUnscored > 0) && (
                              <p className="mt-1.5 text-[10px] leading-relaxed text-mist-400">
                                Process rows without a command line (typically system/kernel processes) are listed for
                                completeness but intentionally left unscored — their null verdict/risk is not a benign
                                assessment.
                              </p>
                            )}
                          </div>
                        )}
                        {name === "cmdline" && flaggedRows.length > 0 && (
                          <details className="rounded-xl border border-amber-400/15 bg-amber-400/[0.035] px-3 py-2">
                            <summary className="cursor-pointer text-[11px] font-semibold text-amber-200">
                              Flagged process details ({formatNumber(cmdline?.flagged ?? flaggedRows.length)})
                            </summary>
                            <div className="mt-2 space-y-2">
                              {flaggedRows.map((process, i) => (
                                <div key={`${process.processId}-${i}`} className="rounded-lg border border-white/6 bg-ink-950/45 p-2">
                                  <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
                                    <span className="font-semibold text-mist-100">{process.name}</span>
                                    <span className="text-mist-500">PID {process.processId}</span>
                                    <Pill tone={process.verdict === "MALICIOUS" ? "coral" : "amber"}>{process.verdict}</Pill>
                                    {process.risk !== null && <span className="text-mist-300">risk {process.risk.toFixed(2)}</span>}
                                    {process.probability !== null && (
                                      <span className="text-mist-500">p {(process.probability * 100).toFixed(2)}%</span>
                                    )}
                                  </div>
                                  {process.command && (
                                    <div className="mt-1 break-all font-mono text-[9.5px] leading-relaxed text-mist-400">
                                      {process.command}
                                    </div>
                                  )}
                                  {process.flags.length > 0 && (
                                    <div className="mt-1.5 flex flex-wrap gap-1">
                                      {process.flags.map((flag, flagIndex) => (
                                        <span key={flagIndex} className="chip max-w-full border-amber-400/20 bg-amber-400/[0.055] text-[9.5px] text-amber-200">
                                          {flag}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              ))}
                              {cmdline && cmdline.flagged > flaggedRows.length && (
                                <div className="text-[10px] text-mist-500">
                                  Showing the top {formatNumber(flaggedRows.length)} of {formatNumber(cmdline.flagged)} flagged
                                  processes recorded in the report.
                                </div>
                              )}
                            </div>
                          </details>
                        )}
                        <JsonViewer label={`${name} detail`} value={data} maxHeight={260} defaultOpen={false} />
                      </div>
                    )}
                  </Panel>
                </Reveal>
              );
            })}
          </div>

          {artifacts.length > 0 && (
            <Reveal delay={0.12}>
              <Panel className="p-4 sm:p-5">
                <div className="eyebrow mb-3">Evidence written by this scan ({artifacts.length})</div>
                <div className="grid gap-2 md:grid-cols-2">
                  {artifacts.map((artifact, index) => (
                    <div key={index} className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-[11px] text-mist-100">{String(artifact.name || artifact.path || "artifact")}</span>
                        <Pill tone="slate">{String(artifact.kind || "file")}</Pill>
                      </div>
                      <div className="mt-1 break-all font-mono text-[9.5px] text-mist-500">{String(artifact.path || "")}</div>
                      <div className="mt-1 break-all font-mono text-[9.5px] text-pulse-300/80">sha256 {String(artifact.sha256 || "not recorded")}</div>
                    </div>
                  ))}
                </div>
              </Panel>
            </Reveal>
          )}

          <Reveal delay={0.14}>
            <Panel className="p-4">
              <JsonViewer label="Full scan report JSON" value={report ?? result} maxHeight={340} defaultOpen={false} />
            </Panel>
          </Reveal>
        </div>
      )}
    </div>
  );
}
