import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  Download,
  Eye,
  FileJson,
  Fingerprint,
  FolderOpen,
  History,
  Info,
  Loader2,
  Play,
  Save,
  ShieldCheck,
  TerminalSquare,
  Trash2,
  TriangleAlert,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { queryKeys, useBootstrap } from "@/lib/queries";
import { useJobStore, type JobState } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { EngineBadge, Pill } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { ValidationWarningsNotice } from "@/components/ui/Notices";
import {
  formatBytes,
  formatDateTime,
  formatNumber,
  formatPercent,
  humanize,
  truncateMiddle,
} from "@/lib/format";
import { cn } from "@/lib/cn";
import type {
  TraceAnalysis,
  TraceAnalysisPayload,
  TraceExtractResult,
  TraceFolderResult,
  TraceLabelSourceMode,
  TraceScore,
} from "@/types";
import { isTraceFolderResult } from "@/types";

export const TRACE_LABEL_SOURCES: Array<{ value: TraceLabelSourceMode; label: string }> = [
  { value: "auto", label: "auto — consensus avclass → embedded avclass → embedded CAPE → consensus cape" },
  { value: "avclass", label: "avclass" },
  { value: "cape", label: "cape" },
  { value: "embedded", label: "embedded" },
];

/** Deterministic library key for a trace analysis (sample hash prefix). */
export function traceAnalysisId(payload: Pick<TraceAnalysisPayload, "sample_sha256">): string {
  const sha = String(payload.sample_sha256 || "").trim().toLowerCase();
  return `trace-${sha.slice(0, 16)}`;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  return String(error);
}

function joinPath(root: string | null | undefined, relative: string | null | undefined): string | null {
  if (!root) return relative || null;
  if (!relative) return root;
  const separator = root.includes("\\") ? "\\" : "/";
  return `${root.replace(/[\\/]+$/, "")}${separator}${relative.replace(/^[\\/]+/, "")}`;
}

function payloadWrapperMeta(
  payload: TraceAnalysisPayload,
  batch: TraceFolderResult | null,
): { mode: "single" | "folder"; inputPath: string | null } {
  const mode = batch || payload.mode === "folder" ? "folder" : "single";
  const inputPath =
    payload.input_path ||
    (batch ? joinPath(batch.input_path, payload.relative_path || payload.file_name) : null);
  return { mode, inputPath };
}

function familyLabel(payload: TraceAnalysisPayload): string {
  return payload.label_display || payload.label || "";
}

export function TraceLab() {
  const { data: bootstrap } = useBootstrap();
  const queryClient = useQueryClient();
  const preview = Boolean(bootstrap?.preview || !api.isTauri());
  const models = useMemo(() => bootstrap?.models || [], [bootstrap]);
  const library = useMemo(() => bootstrap?.trace_analyses || [], [bootstrap]);
  const activeTraceModel = useMemo(
    () => models.find((item) => item.engine === "trace" && item.active && !item.retired_at) || null,
    [models],
  );
  const retiredTraceModels = useMemo(
    () => models.filter((item) => item.engine === "trace" && (!item.active || Boolean(item.retired_at))),
    [models],
  );

  const [mode, setMode] = useState<"single" | "folder">("single");
  const [inputPath, setInputPath] = useState("");
  const [labelSource, setLabelSource] = useState<TraceLabelSourceMode>("auto");
  const [consensusPath, setConsensusPath] = useState("");
  const [maxFiles, setMaxFiles] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const [extractJobId, setExtractJobId] = useState<string | null>(null);
  const [scoreJobId, setScoreJobId] = useState<string | null>(null);
  const extractJob = useJobStore((state) => (extractJobId ? state.jobs[extractJobId] : undefined));
  const scoreJob = useJobStore((state) => (scoreJobId ? state.jobs[scoreJobId] : undefined));
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);
  const activeJobId = useJobStore((state) => state.activeJobId);

  const [batchIndex, setBatchIndex] = useState(0);
  const [librarySelectionId, setLibrarySelectionId] = useState<string | null>(null);
  const [savedIds, setSavedIds] = useState<string[]>([]);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [savingSingle, setSavingSingle] = useState(false);
  const [savingAll, setSavingAll] = useState(false);
  const [saveProgress, setSaveProgress] = useState<{ done: number; total: number } | null>(null);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const [scoreTarget, setScoreTarget] = useState<{
    analysisId: string;
    payload: TraceAnalysisPayload;
    mode: "single" | "folder";
    inputPath: string | null;
  } | null>(null);
  const scoreSaveRef = useRef<string | null>(null);

  const extractRunning = extractJob?.status === "running";
  const scoreRunning = scoreJob?.status === "running";
  const running = extractRunning || scoreRunning || savingSingle || savingAll;

  // A new extraction result becomes the active view and clears prior library selection.
  useEffect(() => {
    if (extractJob?.status !== "succeeded") return;
    setLibrarySelectionId(null);
    setBatchIndex(0);
    setSavedNotice(null);
    setActionError(null);
  }, [extractJob?.jobId, extractJob?.status]);

  // Persist a finished family score onto the saved library record.
  useEffect(() => {
    if (preview) return;
    if (!scoreJob || scoreJob.status !== "succeeded" || !scoreTarget) return;
    if (scoreSaveRef.current === scoreJob.jobId) return;
    scoreSaveRef.current = scoreJob.jobId;
    const score = scoreJob.result as TraceScore | null;
    if (!score || typeof score !== "object") {
      setActionError("Family scoring finished without a score payload.");
      return;
    }
    const target = scoreTarget;
    void (async () => {
      try {
        await api.saveTraceAnalysis({
          analysis_id: target.analysisId,
          mode: target.mode,
          file_name: target.payload.file_name || null,
          input_path: target.inputPath,
          payload: target.payload,
          score,
          scored_at: score.generated_at || new Date().toISOString(),
        });
        setSavedIds((previous) =>
          previous.includes(target.analysisId) ? previous : [...previous, target.analysisId],
        );
        setSavedNotice(`Family score saved for ${target.analysisId}.`);
        setActionError(null);
        await queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      } catch (error) {
        setActionError(
          `Family score was computed but could not be saved: ${errorMessage(error)}`,
        );
      }
    })();
  }, [preview, queryClient, scoreJob, scoreTarget]);

  const extractResult: TraceExtractResult | null =
    extractJob?.status === "succeeded" ? (extractJob.result as TraceExtractResult | null) : null;
  const batch: TraceFolderResult | null =
    extractResult && isTraceFolderResult(extractResult) ? extractResult : null;
  const singleExtraction: TraceAnalysisPayload | null =
    extractResult && !isTraceFolderResult(extractResult) ? extractResult : null;
  const batchPayload = batch ? batch.analyses[batchIndex] || batch.analyses[0] || null : null;
  const extractionPayload = singleExtraction || batchPayload;

  const selectedRecord: TraceAnalysis | null = librarySelectionId
    ? library.find((item) => item.analysis_id === librarySelectionId) || null
    : null;
  const activePayload: TraceAnalysisPayload | null = selectedRecord
    ? selectedRecord.payload
    : extractionPayload;
  const activeAnalysisId = activePayload
    ? selectedRecord
      ? selectedRecord.analysis_id
      : traceAnalysisId(activePayload)
    : null;
  const savedRecord: TraceAnalysis | null = activePayload
    ? selectedRecord || library.find((item) => item.analysis_id === activeAnalysisId) || null
    : null;
  const isSaved = Boolean(savedRecord) || Boolean(activeAnalysisId && savedIds.includes(activeAnalysisId));

  const activeMeta = activePayload
    ? selectedRecord
      ? {
          mode: selectedRecord.mode === "folder" ? ("folder" as const) : ("single" as const),
          inputPath: selectedRecord.input_path || activePayload.input_path || null,
        }
      : payloadWrapperMeta(activePayload, batch)
    : null;

  const liveScore: TraceScore | null =
    scoreJob?.status === "succeeded" &&
    scoreTarget &&
    activeAnalysisId &&
    scoreTarget.analysisId === activeAnalysisId
      ? (scoreJob.result as TraceScore | null)
      : null;
  const displayScore: TraceScore | null = activePayload
    ? liveScore || savedRecord?.score || null
    : null;

  const consoleJob: JobState | undefined = useMemo(() => {
    const candidates = [scoreJob, extractJob].filter(Boolean) as JobState[];
    const failedOrRunning = candidates.find((job) => job.status === "running" || job.status === "failed");
    if (failedOrRunning) return failedOrRunning;
    const mostRecent = candidates.find((job) => job.jobId === activeJobId);
    return mostRecent || scoreJob || extractJob;
  }, [activeJobId, extractJob, scoreJob]);

  const libraryRecordIds = useMemo(() => new Set(library.map((item) => item.analysis_id)), [library]);
  const isMarkedSaved = (payload: TraceAnalysisPayload) => {
    const id = traceAnalysisId(payload);
    return libraryRecordIds.has(id) || savedIds.includes(id);
  };

  const pickInput = async () => {
    if (preview) return;
    setFormError(null);
    if (mode === "single") {
      const selected = await api.chooseFile("Select a CAPE JSON report", [
        { name: "CAPE JSON report", extensions: ["json"] },
        { name: "All files", extensions: ["*"] },
      ]);
      if (selected) setInputPath(selected);
    } else {
      const selected = await api.chooseFolder("Select an extracted WinMET/MALVADA reports folder");
      if (selected) setInputPath(selected);
    }
  };

  const pickConsensus = async () => {
    if (preview) return;
    const selected = await api.chooseFile("Select reports_consensus_label.json", [
      { name: "Consensus labels JSON", extensions: ["json"] },
    ]);
    if (selected) setConsensusPath(selected);
  };

  const startExtraction = async () => {
    const path = inputPath.trim();
    if (!path) {
      setFormError("Choose a CAPE JSON report or an extracted reports folder first.");
      return;
    }
    if (/\.7z$/i.test(path)) {
      setFormError(
        "7z archives cannot be read directly. Extract the WinMET/MALVADA archive first (Zenodo password: 'infected') and point Trace Lab at the extracted folder.",
      );
      return;
    }
    setFormError(null);
    setSavedNotice(null);
    setActionError(null);
    setLibrarySelectionId(null);
    setBatchIndex(0);
    const payload: Record<string, unknown> = { path, label_source: labelSource };
    if (consensusPath.trim()) payload.consensus_labels_path = consensusPath.trim();
    if (mode === "folder" && maxFiles.trim()) {
      const parsed = Number(maxFiles);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        setFormError("Max files must be a positive number when provided.");
        return;
      }
      payload.max_files = Math.floor(parsed);
    }
    const title =
      mode === "folder"
        ? `Trace Lab - extract folder (${labelSource})`
        : `Trace Lab - extract report (${labelSource})`;
    const jobId = await startJob("trace_extract", title, payload);
    setExtractJobId(jobId ?? useJobStore.getState().activeJobId);
  };

  const saveSingle = async () => {
    if (!activePayload || !activeAnalysisId || preview) return;
    setSavingSingle(true);
    setActionError(null);
    setSavedNotice(null);
    try {
      const meta = payloadWrapperMeta(activePayload, batch);
      const result = await api.saveTraceAnalysis({
        analysis_id: activeAnalysisId,
        mode: meta.mode,
        file_name: activePayload.file_name || null,
        input_path: meta.inputPath,
        payload: activePayload,
      });
      setSavedIds((previous) =>
        previous.includes(activeAnalysisId) ? previous : [...previous, activeAnalysisId],
      );
      setSavedNotice(
        result.updated
          ? `Updated ${result.analysis_id} in the Trace library.`
          : `Saved ${result.analysis_id} to the Trace library.`,
      );
      await queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    } catch (error) {
      setActionError(`Could not save trace analysis: ${errorMessage(error)}`);
    } finally {
      setSavingSingle(false);
    }
  };

  const saveAll = async () => {
    if (!batch || preview || savingAll) return;
    const unique = new Map<string, TraceAnalysisPayload>();
    for (const item of batch.analyses) unique.set(traceAnalysisId(item), item);
    const total = unique.size;
    if (total === 0) return;
    setSavingAll(true);
    setActionError(null);
    setSavedNotice(null);
    setSaveProgress({ done: 0, total });
    let savedCount = 0;
    const errors: string[] = [];
    for (const [id, payload] of unique) {
      try {
        const meta = payloadWrapperMeta(payload, batch);
        await api.saveTraceAnalysis({
          analysis_id: id,
          mode: meta.mode,
          file_name: payload.file_name || null,
          input_path: meta.inputPath,
          payload,
        });
        savedCount += 1;
        setSavedIds((previous) => (previous.includes(id) ? previous : [...previous, id]));
      } catch (error) {
        errors.push(`${payload.file_name || id}: ${errorMessage(error)}`);
      }
      setSaveProgress({ done: savedCount + errors.length, total });
    }
    await queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    setSavingAll(false);
    setSaveProgress(null);
    if (errors.length > 0) {
      setActionError(
        `Saved ${savedCount} of ${total} analyses. ${errors.slice(0, 3).join(" | ")}${
          errors.length > 3 ? " …" : ""
        }`,
      );
    } else {
      setSavedNotice(`Saved ${savedCount} ${savedCount === 1 ? "analysis" : "analyses"} to the Trace library.`);
    }
  };

  const startScoring = async () => {
    if (!activePayload || !activeAnalysisId || preview || scoreRunning) return;
    if (!isSaved) {
      setActionError("Save this analysis to the library before requesting family scoring.");
      return;
    }
    if (!activeTraceModel) {
      setActionError("No active Behavior Trace model is registered; family scoring is disabled.");
      return;
    }
    setActionError(null);
    setSavedNotice(null);
    const meta = activeMeta || payloadWrapperMeta(activePayload, batch);
    setScoreTarget({
      analysisId: activeAnalysisId,
      payload: activePayload,
      mode: meta.mode,
      inputPath: meta.inputPath,
    });
    const jobId = await startJob(
      "trace_test",
      `Trace Lab - score ${activePayload.file_name || activeAnalysisId}`,
      { analysis: activePayload, top_features: 8 },
    );
    setScoreJobId(jobId ?? useJobStore.getState().activeJobId);
  };

  const deleteRecord = async (analysisId: string) => {
    if (preview) return;
    setDeletingId(analysisId);
    setActionError(null);
    setSavedNotice(null);
    try {
      await api.deleteTraceAnalysis(analysisId);
      setDeleteConfirmId(null);
      if (librarySelectionId === analysisId) setLibrarySelectionId(null);
      setSavedIds((previous) => previous.filter((id) => id !== analysisId));
      setSavedNotice(`Deleted ${analysisId} from the Trace library.`);
      await queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    } catch (error) {
      setActionError(`Could not delete trace analysis: ${errorMessage(error)}`);
    } finally {
      setDeletingId(null);
    }
  };

  const exportActive = async () => {
    if (!activePayload || !activeAnalysisId) return;
    const content = JSON.stringify(
      {
        analysis_id: activeAnalysisId,
        family_only: true,
        semantics:
          "Family-only trace analysis; no benign/malicious verdict, threat level or risk score.",
        payload: activePayload,
        score: displayScore,
      },
      null,
      2,
    );
    await api.exportReport(`${activeAnalysisId}.json`, content, "application/json");
  };

  const dismissConsole = () => {
    if (!consoleJob) return;
    const { jobId, kind } = consoleJob;
    clearJob(jobId);
    if (kind === "trace_test") setScoreJobId(null);
    else if (kind === "trace_extract") setExtractJobId(null);
  };

  const extractDisabled = preview || extractRunning || !inputPath.trim();
  const scoreDisabled = preview || scoreRunning || !isSaved || !activeTraceModel;
  const scoreTitle = preview
    ? "Scoring runs in the desktop app"
    : !isSaved
      ? "Save this analysis to the library first"
      : !activeTraceModel
        ? "No active Behavior Trace model is registered"
        : "Score malware-family probabilities with the active Behavior Trace model";

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Behavior Trace (family-only)"
        title="Trace Lab"
        description="Offline workspace for extracted WinMET/MALVADA CAPE JSON reports. Extract the deterministic trace-behavior-v1 feature vector and a pruned process/API/registry summary, then score malware-family probabilities with an active Behavior Trace model. This is not a sandbox, does not execute samples, never produces a benign/malicious verdict, and is not connected to Machine Test."
        actions={
          <>
            <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>family-only output</Pill>
            <Pill tone="slate">trace-behavior-v1 · 84 features</Pill>
          </>
        }
      />

      {preview && (
        <Panel className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          <span>
            Browser preview shows the Trace Lab workspace and the saved library snapshot only. Feature extraction,
            family scoring, saving and deletion run inside the desktop app through the Python sidecar and the
            workstation database.
          </span>
        </Panel>
      )}

      {!activeTraceModel && (
        <Panel
          data-testid="trace-no-model-notice"
          className="flex flex-wrap items-start justify-between gap-3 border-amber-400/20 bg-amber-400/[0.055] p-4 text-xs leading-relaxed text-amber-100"
        >
          <div className="flex min-w-0 flex-1 items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
            <div>
              <div className="font-semibold text-amber-200">No active Behavior Trace model is registered</div>
              <p className="mt-1 text-mist-300">
                Feature extraction and the saved trace library remain available. Family scoring stays disabled
                until a trace model is trained in Training Studio and explicitly activated in the registry.
                {retiredTraceModels.length > 0
                  ? ` ${retiredTraceModels.length} retired trace model${retiredTraceModels.length === 1 ? "" : "s"} on record ${retiredTraceModels.length === 1 ? "is" : "are"} not active.`
                  : ""}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Link to="/training" className="btn !py-1.5 !text-[11px]">
              <BrainCircuit className="h-3.5 w-3.5" /> Training Studio
            </Link>
            <Link to="/models" className="btn btn-ghost !py-1.5 !text-[11px]">
              Model Vault <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
        </Panel>
      )}

      {activeTraceModel && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-mint-400/18 bg-mint-400/[0.045] px-3.5 py-2.5 text-[11px] text-mint-100">
          <CheckCircle2 className="h-3.5 w-3.5 text-mint-300" />
          <span className="font-semibold">Active Behavior Trace model:</span>
          <span className="font-mono">
            #{activeTraceModel.id} · {activeTraceModel.version || "unversioned"}
          </span>
          <span className="font-mono text-[10px] text-mist-500">
            {truncateMiddle(activeTraceModel.sha256 || "", 12, 8)}
          </span>
          <Pill tone="mint" className="ml-auto">segmentation ready</Pill>
        </div>
      )}

      {(actionError || savedNotice) && (
        <div
          role={actionError ? "alert" : "status"}
          className={cn(
            "flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-[11px] leading-relaxed",
            actionError
              ? "border-coral-400/20 bg-coral-500/[0.07] text-coral-200"
              : "border-mint-400/20 bg-mint-400/[0.05] text-mint-200",
          )}
        >
          {actionError ? (
            <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          ) : (
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          )}
          <span className="min-w-0 flex-1">{actionError || savedNotice}</span>
          <button
            type="button"
            aria-label="Dismiss message"
            className="shrink-0 text-mist-500 hover:text-mist-200"
            onClick={() => {
              setActionError(null);
              setSavedNotice(null);
            }}
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.88fr)_minmax(0,1.12fr)]">
        {/* Left: input + library */}
        <div className="min-w-0 space-y-5">
          <Reveal>
            <Panel className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Fingerprint className="h-4 w-4 text-mint-300" />
                  <h2 className="text-sm font-semibold text-mist-50">1 · Trace input</h2>
                </div>
                <div className="flex rounded-lg border border-white/8 bg-white/[0.02] p-0.5">
                  {(
                    [
                      { id: "single", label: "Single report" },
                      { id: "folder", label: "Extract folder" },
                    ] as const
                  ).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      disabled={preview}
                      aria-pressed={mode === item.id}
                      onClick={() => {
                        setMode(item.id);
                        setFormError(null);
                      }}
                      className={cn(
                        "rounded-md px-2.5 py-1 text-[10.5px] font-semibold transition disabled:opacity-50",
                        mode === item.id
                          ? "bg-mint-400/14 text-mint-100"
                          : "text-mist-400 hover:text-mist-100",
                      )}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                Point at one extracted CAPE JSON report, or an extracted WinMET/MALVADA folder. Archive files are
                never opened directly: extract <span className="font-mono">.7z</span> volumes first (Zenodo
                password <span className="font-mono">infected</span>).
              </p>

              <div className="mt-4 space-y-3">
                <div>
                  <label className="label" htmlFor="trace-input-path">
                    {mode === "folder" ? "Extracted reports folder" : "CAPE JSON report"}
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="trace-input-path"
                      value={inputPath}
                      disabled={preview}
                      onChange={(event) => setInputPath(event.target.value)}
                      placeholder={
                        mode === "folder"
                          ? "C:\\WinMET\\extracted\\reports"
                          : "C:\\WinMET\\extracted\\report.json"
                      }
                      className="input !py-2 font-mono !text-[11px]"
                    />
                    <button
                      type="button"
                      className="btn shrink-0 !py-2 !text-[11px]"
                      disabled={preview}
                      onClick={() => void pickInput()}
                    >
                      {mode === "folder" ? (
                        <FolderOpen className="h-3.5 w-3.5" />
                      ) : (
                        <FileJson className="h-3.5 w-3.5" />
                      )}
                      {mode === "folder" ? "Choose folder" : "Choose file"}
                    </button>
                    {inputPath && (
                      <button
                        type="button"
                        className="icon-btn shrink-0"
                        disabled={preview}
                        onClick={() => setInputPath("")}
                        aria-label="Clear trace input path"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="label" htmlFor="trace-label-source">
                      Label source
                    </label>
                    <select
                      id="trace-label-source"
                      value={labelSource}
                      disabled={preview}
                      onChange={(event) => setLabelSource(event.target.value as TraceLabelSourceMode)}
                      className="input !py-2 !text-xs"
                    >
                      {TRACE_LABEL_SOURCES.map((item) => (
                        <option key={item.value} value={item.value}>
                          {item.value === "auto" ? "auto (consensus → embedded)" : item.label}
                        </option>
                      ))}
                    </select>
                    <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
                      {TRACE_LABEL_SOURCES.find((item) => item.value === labelSource)?.label}
                    </p>
                  </div>
                  {mode === "folder" && (
                    <div>
                      <label className="label" htmlFor="trace-max-files">
                        Max files (optional)
                      </label>
                      <input
                        id="trace-max-files"
                        type="number"
                        min={1}
                        max={5000}
                        step={1}
                        value={maxFiles}
                        disabled={preview}
                        onChange={(event) => setMaxFiles(event.target.value)}
                        placeholder="All reports"
                        className="input !py-2 font-mono !text-xs"
                      />
                      <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
                        Bounds a large folder; omitted files are reported in the batch summary.
                      </p>
                    </div>
                  )}
                </div>

                <div>
                  <label className="label" htmlFor="trace-consensus-path">
                    Consensus labels JSON (optional)
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="trace-consensus-path"
                      value={consensusPath}
                      disabled={preview}
                      onChange={(event) => setConsensusPath(event.target.value)}
                      placeholder="Auto-discovers reports_consensus_label.json in the folder or parent"
                      className="input !py-2 font-mono !text-[11px]"
                    />
                    <button
                      type="button"
                      className="btn shrink-0 !py-2 !text-[11px]"
                      disabled={preview}
                      onClick={() => void pickConsensus()}
                    >
                      <FileJson className="h-3.5 w-3.5" /> Choose
                    </button>
                  </div>
                </div>
              </div>

              {formError && (
                <div className="mt-3 flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200">
                  <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {formError}
                </div>
              )}

              <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={extractDisabled}
                  onClick={() => void startExtraction()}
                >
                  {extractRunning ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {extractRunning ? "Extracting features…" : "Extract features"}
                </button>
                <span className="min-w-0 flex-1 truncate font-mono text-[10px] text-mist-500" title={inputPath}>
                  {inputPath || "No input selected"}
                </span>
              </div>
              <p className="mt-2 text-[10px] leading-relaxed text-mist-500">
                Labels are malware family names only. <span className="font-mono">(n/a)</span> and unlabeled reports
                are excluded from datasets; extraction still shows the features. Raw reports never leave this
                machine and no dataset is bundled with the installer.
              </p>
            </Panel>
          </Reveal>

          <Reveal delay={0.04}>
            <Panel className="p-5" data-testid="trace-library">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <History className="h-4 w-4 text-bronze-300" />
                  <h2 className="text-sm font-semibold text-mist-50">Trace library</h2>
                </div>
                <Pill tone="slate">{library.length} saved</Pill>
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                Local workstation records (<span className="font-mono">ws_trace_analyses</span>). Preserved across
                sync, never synced as data-pack content, and never imported into case data or model training
                automatically.
              </p>

              {library.length === 0 ? (
                <div className="mt-4 rounded-xl border border-dashed border-white/8 px-4 py-8 text-center text-xs text-mist-500">
                  No saved trace analyses yet. Extract a report and choose <span className="font-semibold text-mist-300">Save to library</span>.
                </div>
              ) : (
                <div className="scroll-slim mt-3 max-h-[440px] divide-y divide-white/[0.045] overflow-y-auto">
                  {library.map((record) => {
                    const selected = librarySelectionId === record.analysis_id;
                    const deleting = deletingId === record.analysis_id;
                    return (
                      <div
                        key={record.analysis_id}
                        className={cn(
                          "flex items-start gap-2 py-2.5 transition",
                          selected ? "bg-pulse-400/[0.06]" : "hover:bg-white/[0.02]",
                        )}
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setLibrarySelectionId(record.analysis_id);
                            setActionError(null);
                          }}
                          className="min-w-0 flex-1 rounded-lg px-2 py-1 text-left"
                        >
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-[12px] font-semibold text-mist-100">
                              {record.file_name || record.analysis_id}
                            </span>
                            {familyLabel(record.payload) ? (
                              <Pill tone="bronze">{familyLabel(record.payload)}</Pill>
                            ) : (
                              <Pill tone="slate">unlabeled</Pill>
                            )}
                            {record.score ? (
                              <Pill tone="mint">scored · {record.score.predicted_family}</Pill>
                            ) : (
                              <Pill tone="slate">unscored</Pill>
                            )}
                          </div>
                          <div className="mt-1 truncate font-mono text-[9.5px] text-mist-500">
                            {record.analysis_id} · {record.mode || "single"} · saved{" "}
                            {formatDateTime(record.created_at)}
                          </div>
                        </button>
                        <div className="flex shrink-0 items-center gap-1 pr-1">
                          {deleteConfirmId === record.analysis_id ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-danger !px-2 !py-1 !text-[10px]"
                                disabled={preview || deleting}
                                onClick={() => void deleteRecord(record.analysis_id)}
                              >
                                {deleting ? "Deleting…" : "Confirm"}
                              </button>
                              <button
                                type="button"
                                className="btn btn-ghost !px-2 !py-1 !text-[10px]"
                                onClick={() => setDeleteConfirmId(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="icon-btn !h-7 !w-7 text-mist-500 hover:text-coral-300"
                              aria-label={`Delete ${record.analysis_id}`}
                              disabled={preview || deleting}
                              title={preview ? "Deletion is available in the desktop app" : "Delete saved analysis"}
                              onClick={() => setDeleteConfirmId(record.analysis_id)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </Reveal>
        </div>

        {/* Right: console + analysis detail */}
        <div className="min-w-0 space-y-5">
          {consoleJob && (
            <Reveal delay={0.03}>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="eyebrow flex items-center gap-2">
                    <TerminalSquare className="h-3.5 w-3.5 text-pulse-300" />
                    {consoleJob.kind === "trace_test" ? "Family scoring console" : "Feature extraction console"}
                  </div>
                  {consoleJob.status !== "running" && (
                    <button type="button" className="btn btn-ghost !py-1 !text-[11px]" onClick={dismissConsole}>
                      Dismiss
                    </button>
                  )}
                </div>
                <JobConsole job={consoleJob} maxHeight={240} />
                {consoleJob.status === "failed" && (
                  <div className="flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200">
                    <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    {consoleJob.error || "The trace job failed."}
                  </div>
                )}
              </div>
            </Reveal>
          )}

          {!activePayload && (
            <Reveal delay={0.05}>
              <EmptyState
                icon={<Fingerprint className="h-6 w-6" />}
                className="min-h-[320px]"
                title="No trace analysis selected"
                description="Choose a CAPE JSON report or an extracted WinMET/MALVADA folder and extract trace-behavior-v1 features. Saved analyses from the library appear here with their family probabilities and feature contributions."
              />
            </Reveal>
          )}

          {activePayload && activeMeta && activeAnalysisId && (
            <>
              <Reveal delay={0.05}>
                <Panel className="relative overflow-hidden p-5">
                  <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_95%_0%,rgba(88,220,164,0.11),transparent_58%)]" />
                  <div className="relative">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <EngineBadge engine="trace" />
                          <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>family-only</Pill>
                          {familyLabel(activePayload) ? (
                            <Pill tone="bronze">label · {familyLabel(activePayload)}</Pill>
                          ) : (
                            <Pill tone="slate">unlabeled</Pill>
                          )}
                          {activePayload.label_source && (
                            <Pill tone="slate">source · {activePayload.label_source}</Pill>
                          )}
                          {isSaved && <Pill tone="pulse">in library</Pill>}
                          {selectedRecord && (
                            <Pill tone="slate">saved record</Pill>
                          )}
                        </div>
                        <h3 className="mt-2 break-all text-base font-semibold text-mist-50">
                          {activePayload.file_name || "Trace analysis"}
                        </h3>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[10px] text-mist-500">
                          <span>{activeAnalysisId}</span>
                          <span>·</span>
                          <span>{activeMeta.mode}</span>
                          {activePayload.file_size !== null && activePayload.file_size !== undefined && (
                            <>
                              <span>·</span>
                              <span>{formatBytes(activePayload.file_size)}</span>
                            </>
                          )}
                          {selectedRecord && (
                            <>
                              <span>·</span>
                              <span>{formatDateTime(selectedRecord.updated_at || selectedRecord.created_at)}</span>
                            </>
                          )}
                        </div>
                        {activeMeta.inputPath && (
                          <div className="mt-1 truncate font-mono text-[10px] text-mist-500" title={activeMeta.inputPath}>
                            {activeMeta.inputPath}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="mt-4 flex flex-wrap items-center gap-2">
                      {selectedRecord && extractionPayload && (
                        <button
                          type="button"
                          className="btn btn-ghost !py-1.5 !text-[11px]"
                          onClick={() => setLibrarySelectionId(null)}
                        >
                          Back to extraction
                        </button>
                      )}
                      {batch ? (
                        <button
                          type="button"
                          className="btn !py-1.5 !text-[11px]"
                          data-testid="trace-save-all-button"
                          disabled={preview || savingAll || extractRunning || batch.analyses.length === 0}
                          onClick={() => void saveAll()}
                        >
                          {savingAll ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Save className="h-3.5 w-3.5" />
                          )}
                          {savingAll && saveProgress
                            ? `Saving ${saveProgress.done}/${saveProgress.total}…`
                            : `Save all ${batch.analyses.length}`}
                        </button>
                      ) : !isSaved ? (
                        <button
                          type="button"
                          className="btn !py-1.5 !text-[11px]"
                          data-testid="trace-save-button"
                          disabled={preview || savingSingle || extractRunning}
                          onClick={() => void saveSingle()}
                        >
                          {savingSingle ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Save className="h-3.5 w-3.5" />
                          )}
                          {savingSingle ? "Saving…" : "Save to library"}
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="btn btn-primary !py-1.5 !text-[11px]"
                        data-testid="trace-score-button"
                        disabled={scoreDisabled}
                        title={scoreTitle}
                        onClick={() => void startScoring()}
                      >
                        {scoreRunning ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <BrainCircuit className="h-3.5 w-3.5" />
                        )}
                        {scoreRunning
                          ? "Scoring families…"
                          : displayScore
                            ? "Rescore families"
                            : "Score families"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost !py-1.5 !text-[11px]"
                        onClick={() => void exportActive()}
                      >
                        <Download className="h-3.5 w-3.5" /> Export JSON
                      </button>
                    </div>
                    {!isSaved && !preview && (
                      <p className="mt-2 text-[10px] leading-relaxed text-mist-500">
                        Family scoring is only available after the analysis is saved to the library.
                      </p>
                    )}
                    {activePayload.warnings && activePayload.warnings.length > 0 && (
                      <ValidationWarningsNotice
                        warnings={activePayload.warnings}
                        title="Extraction notes"
                        compact
                        className="mt-3"
                      />
                    )}
                  </div>
                </Panel>
              </Reveal>

              {batch && (
                <Reveal delay={0.06}>
                  <BatchSummary
                    batch={batch}
                    batchIndex={batchIndex}
                    onSelect={(index) => {
                      setBatchIndex(index);
                      setLibrarySelectionId(null);
                    }}
                    isSaved={isMarkedSaved}
                  />
                </Reveal>
              )}

              <Reveal delay={0.07}>
                <TraceSummaryPanel payload={activePayload} />
              </Reveal>

              <Reveal delay={0.09}>
                <TraceScorePanel
                  score={displayScore}
                  activeModel={Boolean(activeTraceModel)}
                  isSaved={isSaved}
                  preview={preview}
                  scoring={scoreRunning}
                />
              </Reveal>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function BatchSummary({
  batch,
  batchIndex,
  onSelect,
  isSaved,
}: {
  batch: TraceFolderResult;
  batchIndex: number;
  onSelect: (index: number) => void;
  isSaved: (payload: TraceAnalysisPayload) => boolean;
}) {
  const labelEntries = Object.entries(batch.label_counts || {});
  return (
    <Panel className="p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="eyebrow flex items-center gap-2">
          <FolderOpen className="h-3.5 w-3.5 text-mint-300" /> Folder extraction batch
        </div>
        <Pill tone={batch.consensus_labels_used ? "mint" : "slate"}>
          {batch.consensus_labels_used ? "consensus labels used" : "no consensus label file"}
        </Pill>
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5">
        <Pill tone="pulse">{formatNumber(batch.processed)} parsed</Pill>
        <Pill tone="slate">{formatNumber(batch.total_files)} JSON found</Pill>
        {batch.failed > 0 && <Pill tone="coral">{formatNumber(batch.failed)} failed</Pill>}
        {batch.skipped_oversized > 0 && <Pill tone="amber">{formatNumber(batch.skipped_oversized)} oversized</Pill>}
        {batch.omitted > 0 && <Pill tone="amber">{formatNumber(batch.omitted)} omitted by max files</Pill>}
        <Pill tone="slate">{formatNumber(batch.unlabeled)} unlabeled</Pill>
        {labelEntries.slice(0, 8).map(([family, count]) => (
          <Pill key={family} tone="bronze">
            {family} {formatNumber(count)}
          </Pill>
        ))}
        {labelEntries.length > 8 && <Pill tone="slate">+{labelEntries.length - 8} more families</Pill>}
      </div>
      {batch.warnings.length > 0 && (
        <ValidationWarningsNotice warnings={batch.warnings} title="Folder notes" compact className="mt-3" />
      )}
      {batch.errors.length > 0 && (
        <div className="mt-3 max-h-28 overflow-y-auto rounded-xl border border-coral-400/15 bg-coral-500/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-coral-200">
          {batch.errors.slice(0, 8).map((item, index) => (
            <div key={`${item.file}-${index}`} className="truncate font-mono">
              {item.file}: {item.error}
            </div>
          ))}
          {batch.errors.length > 8 && <div>+{batch.errors.length - 8} more errors</div>}
        </div>
      )}
      <div className="scroll-slim mt-3 grid max-h-[220px] gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2">
        {batch.analyses.map((item, index) => {
          const active = index === batchIndex;
          return (
            <button
              key={`${item.sample_sha256}-${index}`}
              type="button"
              onClick={() => onSelect(index)}
              className={cn(
                "flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-left transition",
                active
                  ? "border-mint-400/35 bg-mint-400/[0.07]"
                  : "border-white/6 bg-white/[0.02] hover:border-white/14",
              )}
            >
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[11px] font-medium text-mist-100">
                  {item.file_name || `analysis ${index + 1}`}
                </span>
                <span className="block truncate font-mono text-[9.5px] text-mist-500">
                  {familyLabel(item) || "unlabeled"} · {formatNumber(item.summary?.calls?.total ?? 0)} calls
                </span>
              </span>
              {isSaved(item) && <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-mint-300" />}
            </button>
          );
        })}
      </div>
    </Panel>
  );
}

function TraceSummaryPanel({ payload }: { payload: TraceAnalysisPayload }) {
  const summary = payload.summary || {};
  const processes = summary.processes || {};
  const calls = summary.calls || {};
  const registry = summary.registry || {};
  const command = summary.command || {};
  const behavior = summary.behavior || {};
  const view = payload.view || {};
  const pe = summary.pe || {};
  const bucketEntries = Object.entries(calls.bucket_counts || {})
    .filter(([, count]) => Number(count) > 0)
    .sort((left, right) => Number(right[1]) - Number(left[1]));
  const totalCalls = Number(calls.total || 0);
  const viewProcesses = view.processes || [];
  const summaryLists = Object.entries(view.summary || {}).filter(([, value]) => value && (value.total || 0) > 0);
  const featureCount = payload.features ? Object.keys(payload.features).length : 0;

  return (
    <Panel className="p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="eyebrow flex items-center gap-2">
          <Info className="h-3.5 w-3.5 text-pulse-300" /> Trace summary & pruned view
        </div>
        <div className="flex flex-wrap gap-1.5">
          <Pill tone="slate">{payload.feature_schema || "trace-behavior-v1"}</Pill>
          <Pill tone="slate">{featureCount} features</Pill>
          {pe.present ? <Pill tone="mint">PE present</Pill> : <Pill tone="slate">no PE object</Pill>}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-white/6 bg-white/[0.045] sm:grid-cols-4">
        {[
          {
            label: "Processes",
            value: formatNumber(processes.count ?? 0),
            hint: `${formatNumber(processes.root_count ?? 0)} root · max depth ${formatNumber(processes.max_depth ?? 0)}`,
          },
          {
            label: "API calls",
            value: formatNumber(calls.total ?? 0),
            hint: `${formatNumber(calls.distinct_api_count ?? 0)} APIs · failed ${formatPercent(calls.failed_share ?? 0)}`,
          },
          {
            label: "Registry entries",
            value: formatNumber(registry.entries ?? 0),
            hint: `${formatNumber(registry.autorun_hits ?? 0)} autorun hits`,
          },
          {
            label: "Commands",
            value: formatNumber(command.count ?? 0),
            hint: `PowerShell ${formatPercent(command.powershell_share ?? 0)} · encoded ${formatPercent(command.encoded_share ?? 0)}`,
          },
        ].map((metric) => (
          <div key={metric.label} className="bg-ink-900/95 px-3.5 py-3">
            <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{metric.label}</div>
            <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metric.value}</div>
            <div className="mt-0.5 font-mono text-[9.5px] text-mist-500">{metric.hint}</div>
          </div>
        ))}
      </div>

      {bucketEntries.length > 0 && (
        <div className="mt-4">
          <div className="eyebrow mb-2">API buckets</div>
          <div className="space-y-1.5">
            {bucketEntries.map(([bucket, count]) => {
              const share = totalCalls > 0 ? Number(count) / totalCalls : Number(calls.bucket_shares?.[bucket] ?? 0);
              return (
                <div key={bucket} className="flex items-center gap-2">
                  <span className="w-28 shrink-0 truncate font-mono text-[10px] text-mist-400">{bucket}</span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/[0.05]">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-mint-400/80 to-pulse-400/70"
                      style={{ width: `${Math.max(2, Math.min(100, share * 100))}%` }}
                    />
                  </div>
                  <span className="w-20 shrink-0 text-right font-mono text-[10px] text-mist-300">
                    {formatNumber(Number(count))} · {formatPercent(share, 0)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="mt-4 grid gap-2 sm:grid-cols-3">
        <KeyValue label="Sample SHA-256" mono>
          <span title={payload.sample_sha256}>{truncateMiddle(payload.sample_sha256 || "", 16, 10)}</span>
          {payload.sample_sha_derived && <span className="ml-2 text-[10px] text-amber-300">derived</span>}
        </KeyValue>
        <KeyValue label="Report SHA-256" mono>
          <span title={payload.report_sha256}>{truncateMiddle(payload.report_sha256 || "", 16, 10)}</span>
        </KeyValue>
        <KeyValue label="Behavior arrays" mono>
          anomaly {formatNumber(behavior.anomaly ?? 0)} · enhanced {formatNumber(behavior.enhanced ?? 0)} · enc buffers{" "}
          {formatNumber(behavior.encryptedbuffers ?? 0)}
        </KeyValue>
      </div>

      {viewProcesses.length > 0 && (
        <div className="mt-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="eyebrow">Processes</div>
            {typeof view.omitted_processes === "number" && view.omitted_processes > 0 && (
              <span className="font-mono text-[10px] text-mist-500">
                +{formatNumber(view.omitted_processes)} more processes omitted from view
              </span>
            )}
          </div>
          <div className="scroll-slim max-h-[260px] overflow-auto rounded-xl border border-white/6">
            <table className="w-full border-collapse text-left font-mono text-[10.5px]">
              <thead className="sticky top-0 bg-ink-900/95 text-[9px] uppercase tracking-wider text-mist-500">
                <tr>
                  <th className="px-3 py-2 font-semibold">Process</th>
                  <th className="px-2 py-2 font-semibold">PID / PPID</th>
                  <th className="px-2 py-2 font-semibold">Depth</th>
                  <th className="px-2 py-2 text-right font-semibold">Calls</th>
                  <th className="px-3 py-2 font-semibold">Top APIs</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.045] text-mist-300">
                {viewProcesses.slice(0, 12).map((process, index) => (
                  <tr key={`${process.process_id ?? "p"}-${index}`} className="align-top">
                    <td className="max-w-[190px] px-3 py-1.5">
                      <div className="truncate text-mist-100" title={process.process_name || ""}>
                        {process.process_name || "—"}
                      </div>
                      <div className="truncate text-[9.5px] text-mist-500" title={process.module_path || ""}>
                        {process.module_path || "no module path"}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-[10px]">
                      {String(process.process_id ?? "—")} / {String(process.parent_id ?? "—")}
                    </td>
                    <td className="px-2 py-1.5">{formatNumber(process.depth ?? 0)}</td>
                    <td className="px-2 py-1.5 text-right">{formatNumber(process.call_count ?? 0)}</td>
                    <td className="max-w-[220px] px-3 py-1.5 text-[9.5px] text-mist-400">
                      {(process.top_apis || [])
                        .slice(0, 3)
                        .map((item) => `${item.api} (${item.count})`)
                        .join(" · ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {summaryLists.length > 0 && (
        <div className="mt-4">
          <div className="eyebrow mb-2">Summary lists</div>
          <div className="grid gap-2 sm:grid-cols-2">
            {summaryLists.map(([name, entry]) => (
              <div key={name} className="rounded-xl border border-white/6 bg-white/[0.02] p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10.5px] font-semibold text-mist-200">{name}</span>
                  <span className="font-mono text-[9.5px] text-mist-500">
                    {formatNumber(entry?.total ?? 0)}
                    {entry?.truncated ? " · truncated" : ""}
                  </span>
                </div>
                <div className="mt-1.5 space-y-1">
                  {(entry?.samples || []).slice(0, 3).map((sample, index) => (
                    <div key={index} className="truncate font-mono text-[9.5px] text-mist-500" title={sample}>
                      {sample}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <JsonViewer
          label={`trace-behavior-v1 features (${featureCount})`}
          value={payload.features || {}}
          maxHeight={220}
          defaultOpen={false}
        />
        <JsonViewer
          label="Feature summary (full)"
          value={summary}
          maxHeight={220}
          defaultOpen={false}
        />
      </div>
    </Panel>
  );
}

function TraceScorePanel({
  score,
  activeModel,
  isSaved,
  preview,
  scoring,
}: {
  score: TraceScore | null;
  activeModel: boolean;
  isSaved: boolean;
  preview: boolean;
  scoring: boolean;
}) {
  if (!score) {
    return (
      <Panel className="p-5">
        <div className="eyebrow flex items-center gap-2">
          <BrainCircuit className="h-3.5 w-3.5 text-mint-300" /> Malware-family scoring
        </div>
        <div className="mt-3 rounded-xl border border-dashed border-white/10 bg-white/[0.018] px-4 py-6 text-center text-[11.5px] leading-relaxed text-mist-400">
          {scoring ? (
            <span className="inline-flex items-center gap-2 text-pulse-200">
              <Loader2 className="h-3.5 w-3.5 animate-spin" /> Computing family probabilities and feature contributions…
            </span>
          ) : preview ? (
            "Family scoring runs in the desktop app."
          ) : !isSaved ? (
            "Save this analysis to the library, then run family scoring. Scoring requires a saved analysis so the score can be linked to its library record."
          ) : !activeModel ? (
            "Family scoring is disabled because no active Behavior Trace model is registered. Train a candidate in Training Studio and activate it in the registry first."
          ) : (
            "Not scored yet. Run family scoring to rank the model's known malware families for this trace."
          )}
        </div>
      </Panel>
    );
  }

  const probabilities = Array.isArray(score.probabilities) ? score.probabilities : [];
  const topFamilies = score.top_families && score.top_families.length > 0 ? score.top_families : probabilities.slice(0, 3);
  const contributions = score.feature_contributions || {};
  const model = score.model || {};
  return (
    <Panel className="relative overflow-hidden p-5">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_10%_0%,rgba(88,220,164,0.1),transparent_55%)]" />
      <div className="relative">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="eyebrow flex items-center gap-2">
              <BrainCircuit className="h-3.5 w-3.5 text-mint-300" /> Malware-family score
            </div>
            <div className="mt-2 flex flex-wrap items-baseline gap-2">
              <span className="font-mono text-2xl font-semibold text-mint-100">{score.predicted_family}</span>
              <span className="font-mono text-sm text-mist-300">
                {formatPercent(score.top_probability ?? probabilities[0]?.probability ?? 0, 1)}
              </span>
              <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>family-only · no verdict</Pill>
            </div>
            <p className="mt-1.5 max-w-2xl text-[11px] leading-relaxed text-mist-400">
              {score.semantics ||
                "Malware-family classification only. Probabilities describe relative membership among the model's known families; they are not a benign/malicious verdict or risk score."}
            </p>
          </div>
          <div className="text-right font-mono text-[10px] text-mist-500">
            {score.generated_at && <div>{formatDateTime(score.generated_at)}</div>}
            {score.feature_schema && <div>{score.feature_schema}</div>}
          </div>
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5">
          {topFamilies.map((item, index) => (
            <Pill key={item.family} tone={index === 0 ? "mint" : "slate"}>
              #{item.rank ?? index + 1} {item.family} · {formatPercent(item.probability, 1)}
            </Pill>
          ))}
        </div>

        <div className="mt-4">
          <div className="eyebrow mb-2">Family probabilities</div>
          <div className="scroll-slim max-h-[300px] space-y-2 overflow-y-auto pr-1">
            {probabilities.map((item, index) => {
              const percent = Math.max(0, Math.min(1, Number(item.probability) || 0));
              const top = index === 0;
              return (
                <div key={item.family} className="flex items-center gap-2.5">
                  <span className="w-6 shrink-0 text-right font-mono text-[10px] text-mist-500">
                    {item.rank ?? index + 1}
                  </span>
                  <span
                    className={cn(
                      "w-36 shrink-0 truncate font-mono text-[11px]",
                      top ? "font-semibold text-mint-100" : "text-mist-300",
                    )}
                    title={item.family}
                  >
                    {item.family}
                  </span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/[0.05]">
                    <div
                      className={cn(
                        "h-full rounded-full",
                        top ? "bg-gradient-to-r from-mint-400 to-pulse-400" : "bg-mist-400/45",
                      )}
                      style={{ width: `${Math.max(1, percent * 100)}%` }}
                    />
                  </div>
                  <span className="w-16 shrink-0 text-right font-mono text-[10.5px] text-mist-200">
                    {formatPercent(percent, 1)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {Object.keys(contributions).length > 0 && (
          <div className="mt-4">
            <div className="eyebrow mb-2">Top feature contributions</div>
            <div className="grid gap-3 lg:grid-cols-3">
              {Object.entries(contributions).map(([family, group]) => (
                <div key={family} className="rounded-xl border border-white/6 bg-white/[0.02] p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[11px] font-semibold text-mist-100">{family}</span>
                    {typeof group.bias === "number" && (
                      <span className="font-mono text-[9.5px] text-mist-500">bias {group.bias.toFixed(3)}</span>
                    )}
                  </div>
                  <div className="mt-2 space-y-1">
                    {(group.features || []).slice(0, 8).map((row) => (
                      <div key={row.feature} className="flex items-center justify-between gap-2 font-mono text-[9.5px]">
                        <span className="truncate text-mist-400" title={row.feature}>
                          {row.feature}
                        </span>
                        <span className="shrink-0 text-mist-300">
                          {row.value.toFixed(3)}{" "}
                          <span className={row.contribution >= 0 ? "text-mint-300" : "text-coral-300"}>
                            {row.contribution >= 0 ? "+" : ""}
                            {row.contribution.toFixed(3)}
                          </span>
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {score.warnings && score.warnings.length > 0 && (
          <ValidationWarningsNotice warnings={score.warnings} title="Scoring warnings" compact className="mt-3" />
        )}

        <div className="mt-4 grid gap-2 sm:grid-cols-3">
          <KeyValue label="Model" mono>
            {model.id !== undefined ? `#${String(model.id)}` : "—"} {model.version ? `· ${String(model.version)}` : ""}
          </KeyValue>
          <KeyValue label="Family classes" mono>
            {String(model.class_count ?? probabilities.length)}
          </KeyValue>
          <KeyValue label="Artifact" mono>
            {String(model.artifact_name || truncateMiddle(String(model.sha256 || ""), 12, 8) || "—")}
          </KeyValue>
        </div>

        <div className="mt-3">
          <JsonViewer label="Full score payload" value={score} maxHeight={220} defaultOpen={false} />
        </div>
      </div>
    </Panel>
  );
}
