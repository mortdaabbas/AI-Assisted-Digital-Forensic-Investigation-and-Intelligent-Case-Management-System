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
import { EngineBadge, Pill, SplitBadge, StatusBadge, ValidationBadge, VerdictBadge } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { formatDateTime, formatNumber, formatPercent, humanize } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { TrainingResult } from "@/types";

const ENGINES = [
  { id: "eventlog", label: "Event Log", schema: "Derived eventlog-v2 vector from host/window counts; grouped by host." },
  { id: "memory", label: "Memory", schema: "Volatility feature columns (55/63-feature dump schema); grouped by case." },
  { id: "cmdline", label: "Command Line", schema: "command, label, source columns; char/argv behavioural features." },
] as const;

export function TrainingStudio() {
  const queryClient = useQueryClient();
  const { data: bootstrap } = useBootstrap();
  const datasets = bootstrap?.datasets || [];
  const preview = Boolean(bootstrap?.preview || !api.isTauri());

  const [engine, setEngine] = useState<string>("eventlog");
  const [selectedDatasetId, setSelectedDatasetId] = useState<number | "custom" | null>(null);
  const [customPath, setCustomPath] = useState("");
  const [dropActive, setDropActive] = useState(false);
  const [nEstimators, setNEstimators] = useState(300);
  const [maxDepth, setMaxDepth] = useState(3);
  const [learningRate, setLearningRate] = useState(0.05);
  const [seed, setSeed] = useState(42);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedJobId, setSavedJobId] = useState<string | null>(null);

  const jobId = useJobStore((state) => state.activeJobId);
  const job = useJobStore((state) => (state.activeJobId ? state.jobs[state.activeJobId] : undefined));
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);
  const activeJob = job && job.kind === "train" ? job : undefined;
  const running = activeJob?.status === "running";
  const result = activeJob?.status === "succeeded" ? (activeJob.result as TrainingResult | null) : null;
  const savingRef = useRef<string | null>(null);

  const selectedDataset = datasets.find((item) => item.id === selectedDatasetId);
  const datasetPath = selectedDatasetId === "custom" ? customPath.trim() : selectedDataset?.path || "";
  const datasetLabel = selectedDatasetId === "custom" ? (customPath.trim() || "No file selected") : selectedDataset?.name || "Select a dataset";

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
            const path = payload.paths?.find((entry) => /\.(csv|csv\.gz|gz|parquet|jsonl)$/i.test(entry)) || payload.paths?.[0];
            setDropActive(false);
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
  }, []);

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
      .catch((error: unknown) => setSaveError(error instanceof Error ? error.message : String(error)))
      .finally(() => {
        savingRef.current = null;
      });
  }, [activeJob, result, savedJobId, queryClient]);

  const pickFile = async () => {
    const selected = await api.chooseFile("Select a training dataset (CSV or CSV.GZ)", [
      { name: "Tabular dataset", extensions: ["csv", "gz"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) {
      setSelectedDatasetId("custom");
      setCustomPath(selected);
    }
  };

  const startTraining = async () => {
    if (!datasetPath) return;
    setSaveError(null);
    setSavedJobId(null);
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
  const engineDatasets = useMemo(
    () => datasets.filter((item) => item.name.toLowerCase().includes(engine) || !item.name),
    [datasets, engine],
  );
  const metrics = result?.metrics || null;

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Human-in-the-loop training"
        title="Training Studio"
        description="Validate a dataset, train a candidate model with grouped validation, and inspect every metric before anything touches the active registry. Candidates are written to a separate folder and never overwrite active models."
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
                  <Database className="h-4 w-4 text-pulse-300" />
                  <h2 className="text-sm font-semibold text-mist-50">1 · Training dataset</h2>
                </div>
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void pickFile()}>
                  <FolderOpen className="h-3.5 w-3.5" /> Choose file
                </button>
              </div>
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
            </Panel>
          </Reveal>

          <Reveal delay={0.04}>
            <Panel className="p-5">
              <div className="flex items-center gap-2">
                <BrainCircuit className="h-4 w-4 text-violet-300" />
                <h2 className="text-sm font-semibold text-mist-50">2 · Engine & candidate parameters</h2>
              </div>
              <div className="mt-4 grid gap-2 sm:grid-cols-3">
                {ENGINES.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setEngine(item.id)}
                    className={cn(
                      "rounded-xl border px-3 py-2.5 text-left transition",
                      engine === item.id ? "border-violet-400/40 bg-violet-400/[0.09]" : "border-white/6 bg-white/[0.02] hover:border-white/14",
                    )}
                    aria-pressed={engine === item.id}
                  >
                    <span className="block text-[12px] font-semibold text-mist-100">{item.label}</span>
                    <span className="mt-0.5 block font-mono text-[9px] uppercase tracking-wider text-mist-500">{item.id}</span>
                  </button>
                ))}
              </div>
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[11px] leading-relaxed text-mist-400">
                <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-bronze-300" />
                <span><span className="font-semibold text-mist-200">Expected schema for {humanize(engine)}:</span> {selectedSchema}</span>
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
              <p className="mt-3 text-[10.5px] leading-relaxed text-mist-500">
                Thresholds stay at 80 MALICIOUS / 65-55 SUSPICIOUS for decisioning; reported metrics are out-of-fold when
                grouping is available. Saved candidates are refit on all rows only after out-of-fold scoring.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={running || preview || !datasetPath}
                  onClick={() => void startTraining()}
                >
                  {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {running ? "Training candidate…" : "Train candidate model"}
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
                title="No training job in this session"
                description="Choose a dataset and train a candidate. The streaming console will show schema validation, hashing, split construction, fold progress and artefact writing. Active models are never modified."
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
                        {result.validation_status && <ValidationBadge status={result.validation_status} />}
                        {result.label_counts && Object.entries(result.label_counts).map(([key, value]) => (
                          <Pill key={key} tone={key === "1" ? "coral" : "mint"}>{key === "1" ? "malicious" : "benign"} {formatNumber(value)}</Pill>
                        ))}
                      </div>
                      <h3 className="mt-2 break-all font-mono text-[15px] font-semibold text-mist-50">{result.candidate_id}</h3>
                      <div className="mt-1 font-mono text-[10px] text-mist-500">
                        {formatNumber(result.rows)} rows · trained {formatDateTime(result.created_at || activeJob.finishedAt ? new Date(activeJob.finishedAt || Date.now()).toISOString() : null)}
                      </div>
                    </div>
                    <Link to="/scans" className="btn !py-1.5 !text-[11px]">
                      Candidate registry <ArrowRight className="h-3 w-3" />
                    </Link>
                  </div>
                </div>

                {metrics && (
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

                {metrics?.confusion_matrix && (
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
                  {typeof metrics?.roc_auc === "number" && <KeyValue label="ROC AUC" mono>{formatPercent(metrics.roc_auc)}</KeyValue>}
                  {typeof metrics?.pr_auc === "number" && <KeyValue label="PR AUC" mono>{formatPercent(metrics.pr_auc)}</KeyValue>}
                </div>

                <div className="border-t border-white/6 p-4">
                  <div className="mb-3 flex flex-wrap items-center gap-2">
                    <SplitBadge role="candidate" />
                    <Pill tone="amber" icon={<Gauge className="h-3 w-3" />}>Active model registry unchanged</Pill>
                    <Pill tone="slate">Verify on Test Bench before any promotion</Pill>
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
                  <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Schema validation rejects datasets without a usable label set or required feature columns before training starts.</li>
                  <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Dataset content is hashed (SHA-256) and recorded in the candidate manifest and audit chain.</li>
                  <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Duplicate host/capture groups are split together; if no group column exists a leakage warning is printed.</li>
                  <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Candidate artefacts write to new versioned paths; an active model is never overwritten silently.</li>
                  <li className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0 text-mint-400" /> Cancelling the job terminates the sidecar; partial candidate files are not registered.</li>
                </ul>
                <div className="mt-3 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-500">
                  <FileJson className="mr-1.5 inline h-3 w-3 text-pulse-300" />
                  Dataset source: {datasetLabel}. Engine: {humanize(engine)}.
                </div>
              </Panel>
            </Reveal>
          )}
        </div>
      </div>
    </div>
  );
}
