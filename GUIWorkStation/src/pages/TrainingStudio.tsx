import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  Database,
  Eye,
  FileJson,
  Fingerprint,
  FlaskConical,
  FolderOpen,
  Gauge,
  Loader2,
  Play,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  TriangleAlert,
  Upload,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { useJobStore } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { EngineBadge, Pill, SplitBadge, StatusBadge, ValidationBadge } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { formatDateTime, formatNumber, formatPercent, humanize } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { TraceLabelSourceMode, TrainingResult } from "@/types";

const ENGINES = [
  { id: "eventlog", label: "Event Log", schema: "Derived eventlog-v2 vector from host/window counts; grouped by host." },
  { id: "memory", label: "Memory", schema: "Volatility feature columns (55/63-feature dump schema); grouped by case." },
  { id: "cmdline", label: "Command Line", schema: "command, label, source columns; char/argv behavioural features." },
  {
    id: "trace",
    label: "Behavior Trace",
    schema:
      "trace-behavior-v1: 84 deterministic features from extracted WinMET/MALVADA CAPE JSON reports or a prebuilt trace feature store (.jsonl/.csv, optionally .gz). Multiclass malware-family labels only (2+ families); samples are grouped and deduplicated by sample_sha256.",
  },
] as const;

const TRACE_LABEL_SOURCES: Array<{ value: TraceLabelSourceMode; label: string; hint: string }> = [
  {
    value: "auto",
    label: "auto (consensus → embedded)",
    hint: "consensus avclass → embedded avclass_detection → embedded CAPE detections[].family → consensus cape",
  },
  { value: "avclass", label: "avclass", hint: "avclass labels only (consensus first, then embedded metadata)" },
  { value: "cape", label: "cape", hint: "CAPE family labels only (consensus first, then embedded detections)" },
  { value: "embedded", label: "embedded", hint: "embedded report labels only; ignores consensus label files" },
];

function isTracePath(path: string): boolean {
  return /\.(jsonl|csv)(\.gz)?$/i.test(path.trim());
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function TrainingStudio() {
  const queryClient = useQueryClient();
  const { data: bootstrap } = useBootstrap();
  const datasets = bootstrap?.datasets || [];
  const preview = Boolean(bootstrap?.preview || !api.isTauri());

  const [engine, setEngine] = useState<string>("eventlog");
  const [selectedDatasetId, setSelectedDatasetId] = useState<number | "custom" | null>(null);
  const [customPath, setCustomPath] = useState("");
  const [dropActive, setDropActive] = useState(false);

  // Behavior Trace inputs
  const [traceMode, setTraceMode] = useState<"feature_store" | "raw_folder">("feature_store");
  const [tracePath, setTracePath] = useState("");
  const [traceLabelSource, setTraceLabelSource] = useState<TraceLabelSourceMode>("auto");
  const [traceConsensusPath, setTraceConsensusPath] = useState("");
  const [traceMaxFiles, setTraceMaxFiles] = useState("");

  const [nEstimators, setNEstimators] = useState(300);
  const [maxDepth, setMaxDepth] = useState(3);
  const [learningRate, setLearningRate] = useState(0.05);
  const [seed, setSeed] = useState(42);
  const [formError, setFormError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedJobId, setSavedJobId] = useState<string | null>(null);

  const jobId = useJobStore((state) => state.activeJobId);
  const job = useJobStore((state) => (state.activeJobId ? state.jobs[state.activeJobId] : undefined));
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);
  const activeJob =
    job && (job.kind === "train" || job.kind === "trace_train") ? job : undefined;
  const running = activeJob?.status === "running";
  const result = activeJob?.status === "succeeded" ? (activeJob.result as TrainingResult | null) : null;
  const savingRef = useRef<string | null>(null);

  const isTrace = engine === "trace";
  const isTraceResult = Boolean(result && (result.engine === "trace" || activeJob?.kind === "trace_train"));

  const selectedDataset = datasets.find((item) => item.id === selectedDatasetId);
  const datasetPath = isTrace
    ? tracePath.trim()
    : selectedDatasetId === "custom"
      ? customPath.trim()
      : selectedDataset?.path || "";
  const datasetLabel = isTrace
    ? tracePath.trim() || "No trace dataset selected"
    : selectedDatasetId === "custom"
      ? customPath.trim() || "No file selected"
      : selectedDataset?.name || "Select a dataset";

  useEffect(() => {
    if (!api.isTauri()) return;
    let unlisten: (() => void) | undefined;
    let disposed = false;
    void (async () => {
      try {
        const { getCurrentWebview } = await import("@tauri-apps/api/webview");
        if (disposed) return;
        unlisten = await getCurrentWebview().onDragDropEvent((event) => {
          const payload = event.payload as { type?: string; paths?: string[] };
          if (payload.type === "drop") {
            setDropActive(false);
            if (engine === "trace") {
              const dropped = payload.paths?.[0];
              if (dropped) {
                setTracePath(dropped);
                setTraceMode(isTracePath(dropped) ? "feature_store" : "raw_folder");
                setFormError(null);
              }
              return;
            }
            const path = payload.paths?.find((entry) => /\.(csv|csv\.gz|gz|parquet|jsonl)$/i.test(entry)) || payload.paths?.[0];
            if (path) {
              setSelectedDatasetId("custom");
              setCustomPath(path);
            }
          } else if (payload.type === "over" || payload.type === "enter") {
            setDropActive(true);
          } else {
            setDropActive(false);
          }
        });
      } catch {
        /* drag-drop listener is best-effort; native picker remains available */
      }
    })();
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [engine]);

  useEffect(() => {
    if (!activeJob || activeJob.status !== "succeeded" || !result?.candidate_id) return;
    if (savedJobId === activeJob.jobId || savingRef.current === activeJob.jobId) return;
    savingRef.current = activeJob.jobId;
    setSaveError(null);
    api
      .saveCandidate({
        candidate_id: result.candidate_id,
        engine: result.engine,
        name: result.name || `${result.engine} candidate`,
        model_path: result.model_path,
        manifest_path: result.manifest_path,
        manifest: result.manifest || null,
        metrics: result.metrics || null,
        warnings: result.warnings || [],
        dataset_path: result.dataset_path,
        dataset_sha256: result.dataset_sha256,
        validation_status: result.validation_status || null,
        status: "candidate",
      })
      .then(async () => {
        setSavedJobId(activeJob.jobId);
        await queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
      })
      .catch((error: unknown) => setSaveError(errorMessage(error)))
      .finally(() => {
        savingRef.current = null;
      });
  }, [activeJob, result, savedJobId, queryClient]);

  const pickFile = async () => {
    if (isTrace) {
      setFormError(null);
      if (traceMode === "feature_store") {
        const selected = await api.chooseFile("Select a trace feature store (.jsonl / .csv / .gz)", [
          { name: "Trace feature store", extensions: ["jsonl", "gz", "csv"] },
          { name: "All files", extensions: ["*"] },
        ]);
        if (selected) setTracePath(selected);
      } else {
        const selected = await api.chooseFolder("Select an extracted WinMET/MALVADA reports folder");
        if (selected) setTracePath(selected);
      }
      return;
    }
    const selected = await api.chooseFile("Select a training dataset (CSV or CSV.GZ)", [
      { name: "Tabular dataset", extensions: ["csv", "gz"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) {
      setSelectedDatasetId("custom");
      setCustomPath(selected);
    }
  };

  const pickConsensus = async () => {
    setFormError(null);
    const selected = await api.chooseFile("Select reports_consensus_label.json", [
      { name: "Consensus labels JSON", extensions: ["json"] },
    ]);
    if (selected) setTraceConsensusPath(selected);
  };

  const chooseEngine = (next: string) => {
    if (next === engine) return;
    if (next === "trace") {
      setMaxDepth((depth) => (depth === 3 ? 5 : depth));
    } else if (engine === "trace") {
      setMaxDepth((depth) => (depth === 5 ? 3 : depth));
    }
    setEngine(next);
    setFormError(null);
  };

  const startTraining = async () => {
    if (!datasetPath) return;
    setFormError(null);
    setSaveError(null);
    setSavedJobId(null);
    if (isTrace) {
      if (/\.7z$/i.test(datasetPath)) {
        setFormError(
          "7z archives cannot be trained on directly. Extract the WinMET/MALVADA archive first (Zenodo password: 'infected') and point Training Studio at the extracted folder.",
        );
        return;
      }
      const payload: Record<string, unknown> = {
        dataset_path: datasetPath,
        params: {
          n_estimators: nEstimators,
          max_depth: maxDepth,
          learning_rate: learningRate,
          seed,
        },
      };
      if (traceMode === "raw_folder") {
        payload.label_source = traceLabelSource;
        if (traceConsensusPath.trim()) payload.consensus_labels_path = traceConsensusPath.trim();
        if (traceMaxFiles.trim()) {
          const parsed = Number(traceMaxFiles);
          if (!Number.isFinite(parsed) || parsed <= 0) {
            setFormError("Max files must be a positive number when provided.");
            return;
          }
          payload.max_files = Math.floor(parsed);
        }
      }
      await startJob("trace_train", "Trace candidate — Behavior Trace (family-only)", payload);
      return;
    }
    await startJob("train", `Training candidate — ${humanize(engine)}`, {
      engine,
      dataset_path: datasetPath,
      params: {
        n_estimators: nEstimators,
        max_depth: maxDepth,
        learning_rate: learningRate,
        seed,
      },
    });
  };

  const selectedSchema = ENGINES.find((item) => item.id === engine)?.schema || "";
  const engineLabelText = ENGINES.find((item) => item.id === engine)?.label || humanize(engine);
  const metrics = result?.metrics || null;
  const traceFamilyEntries = useMemo(() => {
    if (!isTraceResult || !result?.label_counts) return [];
    return Object.entries(result.label_counts).sort(
      (left, right) => right[1] - left[1] || left[0].localeCompare(right[0]),
    );
  }, [isTraceResult, result]);
  const perFamilyEntries = useMemo(() => {
    if (!isTraceResult || !metrics?.per_family) return [];
    return Object.entries(metrics.per_family);
  }, [isTraceResult, metrics]);
  const offDiagonal = metrics?.confusion_top_offdiag || [];

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Human-in-the-loop training"
        title="Training Studio"
        description="Validate a dataset, train a candidate model with grouped validation, and inspect every metric before anything touches the active registry. Candidates are written to a separate folder and never overwrite active models. Behavior Trace trains malware-family candidates only — no benign/malicious verdict."
        actions={<Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>candidate-only output</Pill>}
      />

      {preview && (
        <Panel className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          Browser preview shows the studio layout and registered datasets only. Dataset validation, training jobs and the
          streaming engine console run inside the desktop app through the Python sidecar.
        </Panel>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        {/* Left: dataset + config */}
        <div className="space-y-5">
          <Reveal>
            <Panel className="p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {isTrace ? (
                    <Fingerprint className="h-4 w-4 text-mint-300" />
                  ) : (
                    <Database className="h-4 w-4 text-pulse-300" />
                  )}
                  <h2 className="text-sm font-semibold text-mist-50">1 · Training dataset</h2>
                </div>
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void pickFile()}>
                  {isTrace && traceMode === "raw_folder" ? (
                    <FolderOpen className="h-3.5 w-3.5" />
                  ) : (
                    <FolderOpen className="h-3.5 w-3.5" />
                  )}
                  {isTrace ? (traceMode === "feature_store" ? "Choose file" : "Choose folder") : "Choose file"}
                </button>
              </div>

              {!isTrace ? (
                <>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                    Pick a registered dataset, or drop a <span className="font-mono">.csv</span> / <span className="font-mono">.csv.gz</span> file
                    here. The sidecar recomputes the SHA-256, checks the schema and label columns, and warns when a host/capture
                    group could leak across train and test.
                  </p>

                  <div className="mt-4 space-y-2">
                    {datasets.map((dataset) => {
                      const active = selectedDatasetId === dataset.id;
                      const malicious = dataset.label_counts?.["1"] ?? 0;
                      const benign = dataset.label_counts?.["0"] ?? 0;
                      return (
                        <button
                          key={dataset.id}
                          type="button"
                          onClick={() => setSelectedDatasetId(dataset.id)}
                          className={cn(
                            "flex w-full items-start gap-3 rounded-xl border p-3 text-left transition",
                            active ? "border-pulse-400/35 bg-pulse-400/[0.065]" : "border-white/6 bg-white/[0.02] hover:border-white/14",
                          )}
                        >
                          <span className={cn("mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border", active ? "border-pulse-300" : "border-white/20")}>
                            {active && <span className="h-2 w-2 rounded-full bg-pulse-300" />}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex flex-wrap items-center gap-2">
                              <span className="truncate text-[12px] font-semibold text-mist-100">{dataset.name}</span>
                              <span className="font-mono text-[10px] text-mist-500">#{dataset.id}</span>
                              {dataset.status && <StatusBadge status={dataset.status} />}
                            </span>
                            <span className="mt-0.5 block truncate font-mono text-[9.5px] text-mist-500">{dataset.path || "path not recorded"}</span>
                            <span className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-mist-400">
                              <span>{formatNumber(dataset.rows)} rows</span>
                              <span className="text-coral-300">malicious {formatNumber(malicious)}</span>
                              <span className="text-mint-300">benign {formatNumber(benign)}</span>
                            </span>
                          </span>
                        </button>
                      );
                    })}
                    {datasets.length === 0 && (
                      <p className="rounded-xl border border-dashed border-white/8 px-3 py-5 text-center text-[11px] text-mist-500">No registered datasets found in the integrated database.</p>
                    )}
                  </div>

                  <div
                    onDragOver={(event) => { event.preventDefault(); setDropActive(true); }}
                    onDragLeave={() => setDropActive(false)}
                    onDrop={(event) => {
                      event.preventDefault();
                      setDropActive(false);
                      const file = event.dataTransfer.files?.[0];
                      if (file) {
                        setSelectedDatasetId("custom");
                        setCustomPath(file.name);
                        // Browser file objects do not expose a filesystem path; the desktop build uses native drag-drop paths.
                      }
                    }}
                    className={cn(
                      "mt-4 rounded-2xl border-2 border-dashed p-4 transition",
                      selectedDatasetId === "custom" ? "border-pulse-400/40 bg-pulse-400/[0.045]" : dropActive ? "border-pulse-400/50 bg-pulse-400/[0.05]" : "border-white/10 bg-white/[0.015]",
                    )}
                  >
                    <div className="flex items-center gap-2 text-xs font-semibold text-mist-100">
                      <Upload className="h-3.5 w-3.5 text-pulse-300" /> Or use a custom dataset file
                    </div>
                    <div className="mt-2 flex gap-2">
                      <input
                        value={customPath}
                        onFocus={() => setSelectedDatasetId("custom")}
                        onChange={(event) => { setSelectedDatasetId("custom"); setCustomPath(event.target.value); }}
                        placeholder="C:\path\to\dataset.csv.gz"
                        className="input !py-2 font-mono !text-[11px]"
                        aria-label="Custom dataset path"
                      />
                      {customPath && (
                        <button type="button" className="icon-btn shrink-0" onClick={() => { setCustomPath(""); if (selectedDatasetId === "custom") setSelectedDatasetId(null); }} aria-label="Clear custom path">
                          <X className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                    <p className="mt-2 text-[10px] leading-relaxed text-mist-500">
                      Native drag-drop and file browsing provide a real filesystem path in the desktop app. Never uploads — the
                      file stays on this machine.
                    </p>
                  </div>
                </>
              ) : (
                <div className="mt-3 space-y-3" data-testid="trace-training-input">
                  <div className="flex items-start gap-2 rounded-xl border border-mint-400/18 bg-mint-400/[0.045] px-3 py-2.5 text-[11px] leading-relaxed text-mist-300">
                    <Fingerprint className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-300" />
                    <span>
                      <span className="font-semibold text-mist-100">Behavior Trace ignores registered binary datasets.</span>{" "}
                      Event Log, Memory and Command Line dataset rows are not used by this engine. Choose a prebuilt trace
                      feature store or an extracted WinMET/MALVADA reports folder; raw <span className="font-mono">.7z</span>{" "}
                      archives must be extracted first.
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {(
                      [
                        { id: "feature_store", label: "Feature-store file (.jsonl / .csv[.gz])" },
                        { id: "raw_folder", label: "Raw CAPE reports folder" },
                      ] as const
                    ).map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        aria-pressed={traceMode === item.id}
                        onClick={() => {
                          setTraceMode(item.id);
                          setFormError(null);
                        }}
                        className={cn(
                          "rounded-lg border px-2.5 py-1.5 text-[10.5px] font-semibold transition",
                          traceMode === item.id
                            ? "border-mint-400/35 bg-mint-400/12 text-mint-100"
                            : "border-white/6 bg-white/[0.02] text-mist-400 hover:text-mist-100",
                        )}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>

                  <div>
                    <label className="label" htmlFor="trace-training-path">
                      {traceMode === "feature_store"
                        ? "Trace feature store"
                        : "Extracted reports folder (or a single CAPE .json report)"}
                    </label>
                    <div className="flex gap-2">
                      <input
                        id="trace-training-path"
                        value={tracePath}
                        onChange={(event) => setTracePath(event.target.value)}
                        placeholder={
                          traceMode === "feature_store"
                            ? "C:\\WinMET\\trace_feature_store.jsonl"
                            : "C:\\WinMET\\extracted\\reports"
                        }
                        className="input !py-2 font-mono !text-[11px]"
                      />
                      <button
                        type="button"
                        className="btn shrink-0 !py-2 !text-[11px]"
                        onClick={() => void pickFile()}
                      >
                        {traceMode === "feature_store" ? (
                          <FileJson className="h-3.5 w-3.5" />
                        ) : (
                          <FolderOpen className="h-3.5 w-3.5" />
                        )}
                        {traceMode === "feature_store" ? "Choose file" : "Choose folder"}
                      </button>
                      {tracePath && (
                        <button
                          type="button"
                          className="icon-btn shrink-0"
                          aria-label="Clear trace dataset path"
                          onClick={() => setTracePath("")}
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                    <p className="mt-1.5 text-[10px] leading-relaxed text-mist-500">
                      {traceMode === "feature_store" ? (
                        <>
                          Feature-store rows need <span className="font-mono">sample_sha256</span>, a family label column
                          (<span className="font-mono">label</span> / <span className="font-mono">family</span> /{" "}
                          <span className="font-mono">family_label</span> / <span className="font-mono">class</span> /{" "}
                          <span className="font-mono">family_name</span>) and all 84{" "}
                          <span className="font-mono">trace-behavior-v1</span> feature columns. Build one offline with{" "}
                          <span className="font-mono">scripts/build_trace_dataset.py</span>.
                        </>
                      ) : (
                        <>
                          CAPE JSON reports extracted from WinMET/MALVADA (Zenodo password{" "}
                          <span className="font-mono">infected</span>). Labels are malware family names only;{" "}
                          <span className="font-mono">(n/a)</span> and unlabeled reports are skipped.
                        </>
                      )}
                    </p>
                  </div>

                  {traceMode === "raw_folder" && (
                    <>
                      <div className="grid gap-3 sm:grid-cols-2">
                        <div>
                          <label className="label" htmlFor="trace-training-label-source">
                            Label source
                          </label>
                          <select
                            id="trace-training-label-source"
                            value={traceLabelSource}
                            onChange={(event) => setTraceLabelSource(event.target.value as TraceLabelSourceMode)}
                            className="input !py-2 !text-xs"
                          >
                            {TRACE_LABEL_SOURCES.map((item) => (
                              <option key={item.value} value={item.value}>
                                {item.label}
                              </option>
                            ))}
                          </select>
                          <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
                            {TRACE_LABEL_SOURCES.find((item) => item.value === traceLabelSource)?.hint}
                          </p>
                        </div>
                        <div>
                          <label className="label" htmlFor="trace-training-max-files">
                            Max reports (optional)
                          </label>
                          <input
                            id="trace-training-max-files"
                            type="number"
                            min={1}
                            step={1}
                            value={traceMaxFiles}
                            onChange={(event) => setTraceMaxFiles(event.target.value)}
                            placeholder="All reports"
                            className="input !py-2 font-mono !text-xs"
                          />
                          <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
                            Bounds a large folder; omitted reports are listed in validation warnings and skipped counts.
                          </p>
                        </div>
                      </div>
                      <div>
                        <label className="label" htmlFor="trace-training-consensus">
                          Consensus labels JSON (optional)
                        </label>
                        <div className="flex gap-2">
                          <input
                            id="trace-training-consensus"
                            value={traceConsensusPath}
                            onChange={(event) => setTraceConsensusPath(event.target.value)}
                            placeholder="Auto-discovers reports_consensus_label.json in the folder or parent"
                            className="input !py-2 font-mono !text-[11px]"
                          />
                          <button
                            type="button"
                            className="btn shrink-0 !py-2 !text-[11px]"
                            onClick={() => void pickConsensus()}
                          >
                            <FileJson className="h-3.5 w-3.5" /> Choose
                          </button>
                        </div>
                      </div>
                    </>
                  )}

                  <p className="text-[10px] leading-relaxed text-mist-500">
                    Raw reports and feature stores never leave this machine and are never uploaded. No WinMET/MALVADA
                    dataset or trace model is bundled with the repository, installer or data pack; labels require at least
                    two malware families after deduplication.
                  </p>
                </div>
              )}

              {formError && (
                <div className="mt-3 flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200" role="alert">
                  <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {formError}
                </div>
              )}
            </Panel>
          </Reveal>

          <Reveal delay={0.04}>
            <Panel className="p-5">
              <div className="flex items-center gap-2">
                <BrainCircuit className={cn("h-4 w-4", isTrace ? "text-mint-300" : "text-violet-300")} />
                <h2 className="text-sm font-semibold text-mist-50">2 · Engine & candidate parameters</h2>
              </div>
              <div className="mt-4 grid gap-2 sm:grid-cols-2">
                {ENGINES.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => chooseEngine(item.id)}
                    className={cn(
                      "rounded-xl border px-3 py-2.5 text-left transition",
                      engine === item.id
                        ? item.id === "trace"
                          ? "border-mint-400/40 bg-mint-400/[0.09]"
                          : "border-violet-400/40 bg-violet-400/[0.09]"
                        : "border-white/6 bg-white/[0.02] hover:border-white/14",
                    )}
                    aria-pressed={engine === item.id}
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="block text-[12px] font-semibold text-mist-100">{item.label}</span>
                      {item.id === "trace" && <Pill tone="mint" className="!px-1.5 !py-0.5 !text-[8.5px]">family-only</Pill>}
                    </span>
                    <span className="mt-0.5 block font-mono text-[9px] uppercase tracking-wider text-mist-500">{item.id}</span>
                  </button>
                ))}
              </div>
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[11px] leading-relaxed text-mist-400">
                <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-bronze-300" />
                <span><span className="font-semibold text-mist-200">Expected schema for {engineLabelText}:</span> {selectedSchema}</span>
              </div>
              <div className="mt-4 grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="label" htmlFor="n-est">Trees (n_estimators)</label>
                  <input id="n-est" type="number" min={20} max={2000} step={10} value={nEstimators} onChange={(event) => setNEstimators(Number(event.target.value) || 300)} className="input font-mono !text-xs" />
                </div>
                <div>
                  <label className="label" htmlFor="max-depth">Max depth</label>
                  <input id="max-depth" type="number" min={1} max={12} value={maxDepth} onChange={(event) => setMaxDepth(Number(event.target.value) || 3)} className="input font-mono !text-xs" />
                </div>
                <div>
                  <label className="label" htmlFor="lr">Learning rate</label>
                  <input id="lr" type="number" min={0.005} max={0.5} step={0.005} value={learningRate} onChange={(event) => setLearningRate(Number(event.target.value) || 0.05)} className="input font-mono !text-xs" />
                </div>
                <div>
                  <label className="label" htmlFor="seed">Random seed</label>
                  <input id="seed" type="number" value={seed} onChange={(event) => setSeed(Number(event.target.value) || 42)} className="input font-mono !text-xs" />
                </div>
              </div>
              {isTrace ? (
                <p className="mt-3 text-[10.5px] leading-relaxed text-mist-500">
                  Behavior Trace is malware-family multiclass classification (<span className="font-mono">multi:softprob</span>).
                  The 80/65 decision thresholds and benign/malicious verdicts do not apply; no risk score is produced. Reported
                  metrics are out-of-fold when every family has enough samples for stratified folds, and the saved candidate is
                  refit on all deduplicated samples only after out-of-fold scoring. Class names are stored in the booster and
                  manifest. Candidates are never auto-promoted.
                </p>
              ) : (
                <p className="mt-3 text-[10.5px] leading-relaxed text-mist-500">
                  Thresholds stay at 80 MALICIOUS / 65-55 SUSPICIOUS for decisioning; reported metrics are out-of-fold when
                  grouping is available. Saved candidates are refit on all rows only after out-of-fold scoring.
                </p>
              )}
              <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
                <button
                  type="button"
                  className="btn btn-primary"
                  data-testid="train-candidate-button"
                  disabled={running || preview || !datasetPath}
                  onClick={() => void startTraining()}
                >
                  {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {running
                    ? isTrace
                      ? "Training trace candidate…"
                      : "Training candidate…"
                    : isTrace
                      ? "Train family candidate"
                      : "Train candidate model"}
                </button>
                <span className="min-w-0 flex-1 truncate font-mono text-[10px] text-mist-500" title={datasetPath}>{datasetLabel}</span>
              </div>
            </Panel>
          </Reveal>
        </div>

        {/* Right: job + result */}
        <div className="min-w-0 space-y-5">
          {!activeJob && !result && (
            <Reveal delay={0.06}>
              <EmptyState
                icon={<FlaskConical className="h-6 w-6" />}
                className="min-h-[320px]"
                title={isTrace ? "No trace training job in this session" : "No training job in this session"}
                description={
                  isTrace
                    ? "Choose a trace feature store or an extracted WinMET/MALVADA folder and train a multiclass family candidate. The streaming console shows validation, deduplication by sample_sha256, hashing, fold progress and artefact writing; active models are never modified."
                    : "Choose a dataset and train a candidate. The streaming console will show schema validation, hashing, split construction, fold progress and artefact writing. Active models are never modified."
                }
              />
            </Reveal>
          )}

          {activeJob && (
            <Reveal delay={0.06}>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="eyebrow flex items-center gap-2"><TerminalSquare className="h-3.5 w-3.5 text-pulse-300" /> Streaming training console</div>
                  {activeJob.status !== "running" && (
                    <button type="button" className="btn btn-ghost !py-1 !text-[11px]" onClick={() => clearJob(activeJob.jobId)}>Dismiss</button>
                  )}
                </div>
                <JobConsole job={activeJob} maxHeight={320} />
                {activeJob.status === "failed" && (
                  <div className="flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200">
                    <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    {activeJob.error || "The training job failed. No candidate was written."}
                  </div>
                )}
                {saveError && (
                  <div className="rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] text-coral-200">
                    Candidate was written to disk but could not be registered: {saveError}
                  </div>
                )}
                {savedJobId === activeJob.jobId && activeJob.status === "succeeded" && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-mint-300">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Candidate saved to the workspace registry. Active models remain untouched.
                  </div>
                )}
              </div>
            </Reveal>
          )}

          {result && activeJob?.status === "succeeded" && (
            <Reveal delay={0.08}>
              <Panel className="overflow-hidden">
                <div className="relative border-b border-white/6 bg-[radial-gradient(ellipse_at_85%_0%,rgba(155,140,255,0.15),transparent_60%)] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Pill tone="violet" icon={<BrainCircuit className="h-3 w-3" />}>candidate · not active</Pill>
                        <EngineBadge engine={result.engine} />
                        {isTraceResult && (
                          <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>family-only</Pill>
                        )}
                        {result.validation_status && <ValidationBadge status={result.validation_status} />}
                        {isTraceResult ? (
                          <>
                            <Pill tone="slate">{formatNumber(result.class_count ?? result.classes?.length ?? 0)} families</Pill>
                            {traceFamilyEntries.slice(0, 8).map(([family, value]) => (
                              <Pill key={family} tone="bronze">{family} {formatNumber(value)}</Pill>
                            ))}
                            {traceFamilyEntries.length > 8 && (
                              <Pill tone="slate">+{traceFamilyEntries.length - 8} more families</Pill>
                            )}
                          </>
                        ) : (
                          result.label_counts && Object.entries(result.label_counts).map(([key, value]) => (
                            <Pill key={key} tone={key === "1" ? "coral" : "mint"}>{key === "1" ? "malicious" : "benign"} {formatNumber(value)}</Pill>
                          ))
                        )}
                      </div>
                      <h3 className="mt-2 break-all font-mono text-[15px] font-semibold text-mist-50">{result.candidate_id}</h3>
                      <div className="mt-1 font-mono text-[10px] text-mist-500">
                        {formatNumber(result.rows)} {isTraceResult ? "deduplicated samples" : "rows"} · trained {formatDateTime(result.created_at || activeJob.finishedAt ? new Date(activeJob.finishedAt || Date.now()).toISOString() : null)}
                      </div>
                    </div>
                    <Link to="/scans" className="btn !py-1.5 !text-[11px]">
                      Candidate registry <ArrowRight className="h-3 w-3" />
                    </Link>
                  </div>
                </div>

                {metrics && isTraceResult && (
                  <>
                    <div className="grid grid-cols-2 gap-px border-b border-white/6 bg-white/[0.045] sm:grid-cols-4">
                      {[
                        { label: "Accuracy", value: formatPercent(metrics.accuracy) },
                        { label: "Macro F1", value: formatPercent(metrics.macro_f1) },
                        { label: "Weighted F1", value: formatPercent(metrics.weighted_f1) },
                        { label: "Top-3 accuracy", value: formatPercent(metrics.top3_accuracy) },
                      ].map((metric) => (
                        <div key={metric.label} className="bg-ink-900/95 px-4 py-3.5">
                          <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{metric.label}</div>
                          <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metric.value}</div>
                        </div>
                      ))}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 border-b border-white/6 px-4 py-3">
                      <Pill tone="mint">family-only · no verdict, threat level or risk score</Pill>
                      <Pill tone="slate">{formatNumber(metrics.test_rows ?? 0)} out-of-fold test rows</Pill>
                      {typeof result.min_class_count === "number" && (
                        <Pill tone="slate">smallest family {formatNumber(result.min_class_count)} samples</Pill>
                      )}
                      {typeof result.duplicate_rows_dropped === "number" && result.duplicate_rows_dropped > 0 && (
                        <Pill tone="amber">{formatNumber(result.duplicate_rows_dropped)} duplicate rows dropped</Pill>
                      )}
                      {typeof metrics.confusion_offdiag_total === "number" && (
                        <Pill tone="slate">{formatNumber(metrics.confusion_offdiag_total)} off-diagonal errors</Pill>
                      )}
                    </div>
                  </>
                )}

                {metrics && !isTraceResult && (
                  <div className="grid grid-cols-2 gap-px border-b border-white/6 bg-white/[0.045] sm:grid-cols-4">
                    {[
                      { label: "Accuracy", value: formatPercent(metrics.accuracy) },
                      { label: "Macro F1", value: formatPercent(metrics.macro_f1) },
                      { label: "Malicious recall", value: formatPercent(metrics.recall_malicious) },
                      { label: "Malicious precision", value: formatPercent(metrics.precision_malicious) },
                    ].map((metric) => (
                      <div key={metric.label} className="bg-ink-900/95 px-4 py-3.5">
                        <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{metric.label}</div>
                        <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metric.value}</div>
                      </div>
                    ))}
                  </div>
                )}

                {isTraceResult && perFamilyEntries.length > 0 && (
                  <div className="border-b border-white/6 p-4">
                    <div className="eyebrow mb-2">Out-of-fold per-family metrics</div>
                    <div className="scroll-slim max-h-[320px] overflow-auto rounded-xl border border-white/6">
                      <table className="w-full border-collapse text-left font-mono text-[10.5px]">
                        <thead className="sticky top-0 bg-ink-900/95 text-[9px] uppercase tracking-wider text-mist-500">
                          <tr>
                            <th className="px-3 py-2 font-semibold">Family</th>
                            <th className="px-2 py-2 text-right font-semibold">Precision</th>
                            <th className="px-2 py-2 text-right font-semibold">Recall</th>
                            <th className="px-2 py-2 text-right font-semibold">F1</th>
                            <th className="px-3 py-2 text-right font-semibold">Support</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.045] text-mist-300">
                          {perFamilyEntries.map(([family, row]) => {
                            const f1 = typeof row.f1 === "number" ? row.f1 : null;
                            return (
                              <tr key={family}>
                                <td className="max-w-[180px] truncate px-3 py-1.5 font-semibold text-mist-100" title={family}>
                                  {family}
                                </td>
                                <td className="px-2 py-1.5 text-right">{formatPercent(row.precision, 1)}</td>
                                <td className="px-2 py-1.5 text-right">{formatPercent(row.recall, 1)}</td>
                                <td
                                  className={cn(
                                    "px-2 py-1.5 text-right",
                                    f1 === null
                                      ? "text-mist-500"
                                      : f1 < 0.5
                                        ? "text-coral-300"
                                        : f1 >= 0.8
                                          ? "text-mint-300"
                                          : "text-amber-200",
                                  )}
                                >
                                  {formatPercent(f1, 1)}
                                </td>
                                <td className="px-3 py-1.5 text-right">{formatNumber(row.support ?? 0)}</td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                    <p className="mt-2 text-[10px] leading-relaxed text-mist-500">
                      Rows are the sorted family classes encoded for <span className="font-mono">multi:softprob</span>. Families
                      with little support or recall below 50% are highlighted in the table and in the validation notes.
                    </p>
                  </div>
                )}

                {isTraceResult && (
                  <div className="border-b border-white/6 p-4">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <div className="eyebrow">Top off-diagonal confusions</div>
                      <span className="font-mono text-[10px] text-mist-500">
                        {formatNumber(metrics?.confusion_offdiag_total ?? 0)} misclassified samples
                      </span>
                    </div>
                    {offDiagonal.length === 0 ? (
                      <div className="rounded-xl border border-dashed border-white/8 px-3 py-3 text-[11px] text-mist-500">
                        No off-diagonal confusions were recorded in the out-of-fold predictions.
                      </div>
                    ) : (
                      <div className="grid gap-1.5 sm:grid-cols-2">
                        {offDiagonal.slice(0, 12).map((item, index) => (
                          <div
                            key={`${item.actual}->${item.predicted}-${index}`}
                            className="flex items-center justify-between gap-2 rounded-lg border border-white/6 bg-white/[0.02] px-2.5 py-1.5 font-mono text-[10px]"
                          >
                            <span className="min-w-0 truncate text-mist-300" title={`${item.actual} → ${item.predicted}`}>
                              <span className="text-mist-100">{item.actual}</span>{" "}
                              <span className="text-mist-500">→</span>{" "}
                              <span className="text-amber-200">{item.predicted}</span>
                            </span>
                            <span className="shrink-0 text-coral-300">×{formatNumber(item.count)}</span>
                          </div>
                        ))}
                      </div>
                    )}
                    {offDiagonal.length > 12 && (
                      <p className="mt-2 text-[10px] text-mist-500">
                        Showing the top 12 of {formatNumber(offDiagonal.length)} recorded family-pair confusions in the result payload.
                      </p>
                    )}
                  </div>
                )}

                {!isTraceResult && metrics?.confusion_matrix && (
                  <div className="border-b border-white/6 p-4">
                    <div className="eyebrow mb-2">Out-of-fold confusion matrix</div>
                    <div className="grid max-w-sm grid-cols-3 gap-1.5 font-mono text-[11px]">
                      <span />
                      <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred benign</span>
                      <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred malicious</span>
                      <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual benign</span>
                      <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">{formatNumber(metrics.confusion_matrix.tn)} <span className="text-[9px] text-mist-500">TN</span></span>
                      <span className="rounded-lg border border-white/6 bg-amber-400/[0.06] px-2 py-1.5 text-center text-amber-200">{formatNumber(metrics.confusion_matrix.fp)} <span className="text-[9px] text-mist-500">FP</span></span>
                      <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual malicious</span>
                      <span className="rounded-lg border border-white/6 bg-coral-500/[0.07] px-2 py-1.5 text-center text-coral-200">{formatNumber(metrics.confusion_matrix.fn)} <span className="text-[9px] text-mist-500">FN</span></span>
                      <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">{formatNumber(metrics.confusion_matrix.tp)} <span className="text-[9px] text-mist-500">TP</span></span>
                    </div>
                  </div>
                )}

                {result.warnings && result.warnings.length > 0 && (
                  <div className="border-b border-white/6 p-4">
                    <div className="flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] p-3">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                      <div>
                        <div className="text-[11.5px] font-semibold text-amber-200">Validation notes to read before promotion</div>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] leading-relaxed text-mist-300">
                          {result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
                        </ul>
                      </div>
                    </div>
                  </div>
                )}

                <div className="grid gap-3 p-4 sm:grid-cols-2">
                  <KeyValue label="Candidate ID" mono>{result.candidate_id}</KeyValue>
                  <KeyValue label="Dataset SHA-256" mono>{result.dataset_sha256}</KeyValue>
                  <KeyValue label="Model path" mono>{result.model_path}</KeyValue>
                  <KeyValue label="Manifest path" mono>{result.manifest_path}</KeyValue>
                  {isTraceResult && (
                    <>
                      <KeyValue label="Feature schema" mono>{result.feature_schema || "trace-behavior-v1"}</KeyValue>
                      <KeyValue label="Family classes" mono>
                        {formatNumber(result.class_count ?? result.classes?.length ?? 0)}
                      </KeyValue>
                      <KeyValue label="Deduplicated samples" mono>{formatNumber(result.rows)}</KeyValue>
                      <KeyValue label="Raw rows" mono>
                        {typeof result.raw_rows === "number" ? formatNumber(result.raw_rows) : "—"}
                      </KeyValue>
                      <KeyValue label="Output scope">family-only (no verdict / risk)</KeyValue>
                      {typeof result.min_class_count === "number" && (
                        <KeyValue label="Smallest family" mono>{formatNumber(result.min_class_count)}</KeyValue>
                      )}
                    </>
                  )}
                  {typeof metrics?.roc_auc === "number" && <KeyValue label="ROC AUC" mono>{formatPercent(metrics.roc_auc)}</KeyValue>}
                  {typeof metrics?.pr_auc === "number" && <KeyValue label="PR AUC" mono>{formatPercent(metrics.pr_auc)}</KeyValue>}
                </div>

                <div className="border-t border-white/6 p-4">
                  <div className="mb-3 flex flex-wrap items-center gap-2">
                    <SplitBadge role="candidate" />
                    <Pill tone="amber" icon={<Gauge className="h-3 w-3" />}>Active model registry unchanged</Pill>
                    <Pill tone="slate">
                      {isTraceResult ? "Review metrics before any promotion" : "Verify on Test Bench before any promotion"}
                    </Pill>
                  </div>
                  <div className="grid gap-3 lg:grid-cols-2">
                    <JsonViewer label="Candidate manifest" value={result.manifest || {}} maxHeight={260} />
                    <JsonViewer label="Result payload" value={result} maxHeight={260} defaultOpen={false} />
                  </div>
                </div>
              </Panel>
            </Reveal>
          )}

          {!activeJob && (
            <Reveal delay={0.08}>
              <Panel className="p-4">
                <div className="eyebrow mb-3 flex items-center gap-2"><ShieldCheck className="h-3.5 w-3.5 text-mint-400" /> Training guardrails</div>
                <ul className="space-y-2 text-[11px] leading-relaxed text-mist-400">
                  {isTrace ? (
                    <>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> trace-behavior-v1 requires all 84 deterministic features; empty, NaN or non-numeric values are rejected rather than silently imputed.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Samples are deduplicated and grouped by sample_sha256 so one sample never appears in both train and out-of-fold test; conflicting labels are dropped with a warning.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Family labels are canonicalized case-insensitively; (n/a), empty and excluded labels are skipped, and at least two malware families are required.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Multiclass XGBoost (multi:softprob) reports accuracy, macro/weighted F1, top-3 accuracy, per-family metrics and top off-diagonal confusions; family names are stored in the booster and manifest.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Behavior Trace is family-only: no benign/malicious verdict, threat level or risk score is produced, thresholds do not apply, and candidates are never auto-promoted.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Raw WinMET/MALVADA reports and feature stores stay local; .7z archives are never opened directly, and cancelling the job terminates the sidecar without registering a candidate.</li>
                    </>
                  ) : (
                    <>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Schema validation rejects datasets without a usable label set or required feature columns before training starts.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Dataset content is hashed (SHA-256) and recorded in the candidate manifest and audit chain.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Duplicate host/capture groups are split together; if no group column exists a leakage warning is printed.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Candidate artefacts write to new versioned paths; an active model is never overwritten silently.</li>
                      <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Cancelling the job terminates the sidecar; partial candidate files are not registered.</li>
                    </>
                  )}
                </ul>
                <div className="mt-3 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-500">
                  <FileJson className="mr-1.5 inline h-3 w-3 text-pulse-300" />
                  Dataset source: {datasetLabel}. Engine: {engineLabelText}.
                </div>
              </Panel>
            </Reveal>
          )}
        </div>
      </div>
    </div>
  );
}
