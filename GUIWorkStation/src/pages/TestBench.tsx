import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CircleSlash,
  Download,
  Eye,
  FileCode2,
  FileJson,
  FlaskConical,
  FolderOpen,
  Gauge,
  Loader2,
  Play,
  ShieldCheck,
  ShieldQuestion,
  TerminalSquare,
  TriangleAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap, findModelByEngine } from "@/lib/queries";
import { useJobStore } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import {
  EngineBadge,
  LabelBadge,
  Pill,
  ValidationBadge,
  VerdictBadge,
} from "@/components/ui/Badge";
import { RiskMeter, ScoreDial } from "@/components/ui/Meter";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { buildReportHtml } from "@/lib/report";
import {
  captureUnscoredDetail,
  isCaptureScored,
  summarizeCaptures,
  unscoredCaptureNotice,
} from "@/lib/testOutput";
import {
  formatDateTime,
  formatNumber,
  formatPercent,
  humanize,
} from "@/lib/format";
import { cn } from "@/lib/cn";
import type { TestCaptureResult, TestResult } from "@/types";

const ENGINES = [
  { id: "eventlog", label: "Event Log", blurb: "Event Log model (derived v2 features + corroboration policy)" },
  { id: "memory", label: "Memory", blurb: "Memory dump / process evidence model" },
  { id: "cmdline", label: "Command Line", blurb: "Command-line behavioural model" },
] as const;

type BenchMode = "single" | "batch";
type BatchSource = "cases" | "dataset";

function validationWarning(status: string | null | undefined, note?: string | null): string | null {
  if (status === "validated_oof") return null;
  if (status === "holdout_independent") return null;
  const base =
    status === "failed_test"
      ? "The active model failed its held-out validation. Scores are displayed as recorded but must not be treated as reliable."
      : "The active model is not out-of-fold validated. Treat probabilities as uncalibrated and inspect the evidence before relying on the verdict.";
  return note ? `${base} ${note}` : base;
}

export function TestBench() {
  const queryClient = useQueryClient();
  const { data: bootstrap } = useBootstrap();
  const cases = useMemo(() => bootstrap?.cases || [], [bootstrap]);
  const datasets = bootstrap?.datasets || [];
  const models = bootstrap?.models || [];
  const preview = Boolean(bootstrap?.preview || !api.isTauri());

  const [mode, setMode] = useState<BenchMode>("single");
  const [engine, setEngine] = useState<string>("eventlog");
  const [singleCaseId, setSingleCaseId] = useState<string>("");
  const [batchSource, setBatchSource] = useState<BatchSource>("cases");
  const [batchDatasetId, setBatchDatasetId] = useState<string>("");
  const [customDatasetPath, setCustomDatasetPath] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [savedJobId, setSavedJobId] = useState<string | null>(null);
  const savingRef = useRef<string | null>(null);

  const jobId = useJobStore((state) => state.activeJobId);
  const job = useJobStore((state) => (state.activeJobId ? state.jobs[state.activeJobId] : undefined));
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);

  const activeJob = job && (job.kind === "test_single" || job.kind === "test_batch") ? job : undefined;
  const running = activeJob?.status === "running";
  const result = activeJob?.status === "succeeded" ? (activeJob.result as TestResult | null) : null;
  const activeModel = findModelByEngine(models, engine) || null;

  const engineCases = useMemo(
    () => cases.filter((item) => item.features.some((feature) => feature.engine === engine)),
    [cases, engine],
  );

  const compatibleDatasets = useMemo(
    () => datasets.filter((item) => Boolean(item.path)),
    [datasets],
  );

  useEffect(() => {
    if (engineCases.length === 0) {
      setSingleCaseId("");
      return;
    }
    if (!engineCases.some((item) => String(item.id) === singleCaseId)) {
      setSingleCaseId(String(engineCases[0].id));
    }
  }, [engineCases, singleCaseId]);

  useEffect(() => {
    if (compatibleDatasets.length === 0) {
      setBatchDatasetId("");
      return;
    }
    if (!compatibleDatasets.some((item) => String(item.id) === batchDatasetId)) {
      setBatchDatasetId(String(compatibleDatasets[0].id));
    }
  }, [compatibleDatasets, batchDatasetId]);

  // A completed test run never mutates the workspace, but invalidating refreshes
  // derived views and keeps the job-dock badge in sync with the sidebar.
  useEffect(() => {
    if (!activeJob || activeJob.status !== "succeeded" || !result || savedJobId === activeJob.jobId) return;
    if (savingRef.current === activeJob.jobId) return;
    savingRef.current = activeJob.jobId;
    setSavedJobId(activeJob.jobId);
    void queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
  }, [activeJob, result, savedJobId, queryClient]);

  const selectedCase = engineCases.find((item) => String(item.id) === singleCaseId) || null;
  const selectedDataset = compatibleDatasets.find((item) => String(item.id) === batchDatasetId) || null;
  const batchPath = customDatasetPath.trim() || selectedDataset?.path || "";
  const canRun =
    !running &&
    !preview &&
    (mode === "single" ? Boolean(selectedCase) : batchSource === "cases" ? engineCases.length > 0 : Boolean(batchPath));

  const pickDataset = async () => {
    const selected = await api.chooseFile("Select a dataset for batch testing (CSV or CSV.GZ)", [
      { name: "Tabular dataset", extensions: ["csv", "gz"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) setCustomDatasetPath(selected);
  };

  const runTest = async () => {
    setError(null);
    setSavedJobId(null);
    if (mode === "single") {
      if (!selectedCase) {
        setError("Select a capture with a stored feature set for this engine.");
        return;
      }
      await startJob("test_single", `Test single capture — ${humanize(engine)}`, {
        engine,
        case_id: selectedCase.id,
      });
      return;
    }
    if (batchSource === "cases") {
      await startJob("test_batch", `Test registered captures — ${humanize(engine)}`, {
        engine,
        scope: "cases",
        case_ids: engineCases.map((item) => item.id),
      });
      return;
    }
    if (!batchPath) {
      setError("Choose or enter a dataset file for the batch run.");
      return;
    }
    await startJob("test_batch", `Test dataset — ${humanize(engine)}`, {
      engine,
      scope: "dataset",
      dataset_path: batchPath,
    });
  };

  const exportJson = async () => {
    if (!result) return;
    await api.exportReport(
      `test-${result.engine}-${result.mode || mode}-${Date.now()}.json`,
      JSON.stringify(result, null, 2),
      "application/json",
    );
  };

  const exportHtml = async () => {
    if (!result) return;
    const summaryRows: Array<[string, unknown]> = [
      ["Engine", humanize(result.engine)],
      ["Mode", humanize(result.mode)],
      ["Model", result.model?.version || result.model?.path || "no active model"],
      ["Model validation", result.model?.validation_status || "not recorded"],
      ["Captures", result.captures?.length ?? 0],
    ];
    if (result.summary) {
      summaryRows.push(
        ["Labelled captures", result.summary.labelled ?? "—"],
        ["Correct verdicts", result.summary.correct ?? "—"],
        ["Accuracy", typeof result.summary.accuracy === "number" ? formatPercent(result.summary.accuracy) : "—"],
      );
    }
    const sections = [
      { heading: "Run summary", rows: summaryRows },
      ...((result.warnings || []).length
        ? [{ heading: "Validation warnings", body: (result.warnings || []).join(" ") }]
        : []),
      ...((result.captures || []).length
        ? [
            {
              heading: "Per-capture findings",
              rows: (result.captures || []).flatMap((capture, index) => [
                [`${index + 1}. ${capture.capture}`, `${capture.engine} · ${capture.verdict || "UNSCORED"} · risk ${capture.risk ?? "—"} · probability ${capture.probability ?? "—"}${capture.label !== null && capture.label !== undefined ? ` · ground truth ${capture.label === 1 ? "malicious" : "benign"}` : " · unlabelled"}`] as [string, unknown],
              ]),
            },
          ]
        : []),
      { heading: "Full result JSON", json: result },
    ];
    const html = buildReportHtml({
      title: "Test Bench Report",
      subtitle: `${humanize(result.engine)} · ${humanize(result.mode || mode)}`,
      generatedAt: formatDateTime(result.generated_at || new Date().toISOString()),
      accent: "pulse",
      sections,
    });
    await api.exportReport(`test-${result.engine}-${Date.now()}.html`, html, "text/html");
  };

  const modelWarning = activeModel
    ? validationWarning(activeModel.validation_status, activeModel.validation_note)
    : null;

  const summary = result?.summary;
  const captures = result?.captures || [];
  const resultWarnings = result?.warnings || [];
  const hasConsidered = captures.filter((capture) => capture.verdict).length;
  const captureSummary = summarizeCaptures(captures);
  const unscoredNotice = unscoredCaptureNotice(captures);

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Validation"
        title="Test Bench"
        description="Score a single stored capture or a batch of captures/dataset rows with the active model. Every result reports its probability, risk score, verdict, flags and evidence — plus honest warnings when the model has not been out-of-fold validated."
        actions={
          <>
            <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>capture scoring</Pill>
            <Pill tone="slate">thresholds 80 / 65 / 55</Pill>
          </>
        }
      />

      {preview && (
        <Panel className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          <span>
            Browser preview is a static snapshot and cannot run the Python engine sidecar. In the desktop app, Test Bench
            scores captures locally with the active model and never modifies evidence or the registry.
          </span>
        </Panel>
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.86fr)_minmax(0,1.14fr)]">
        {/* Configuration */}
        <Reveal>
          <Panel className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FlaskConical className="h-4 w-4 text-pulse-300" />
                <h2 className="text-sm font-semibold text-mist-50">Test configuration</h2>
              </div>
              <div className="inline-flex rounded-xl border border-white/7 bg-ink-950/50 p-1">
                {(["single", "batch"] as const).map((value) => (
                  <button
                    key={value}
                    type="button"
                    onClick={() => setMode(value)}
                    aria-pressed={mode === value}
                    className={cn(
                      "rounded-lg px-3 py-1.5 text-[11px] font-semibold transition",
                      mode === value ? "bg-pulse-400/14 text-pulse-100" : "text-mist-400 hover:text-mist-100",
                    )}
                  >
                    {value === "single" ? "Single capture" : "Batch run"}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4">
              <div className="label">Engine & active model</div>
              <div className="grid gap-2 sm:grid-cols-3">
                {ENGINES.map((item) => {
                  const model = findModelByEngine(models, item.id);
                  const selected = engine === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setEngine(item.id)}
                      aria-pressed={selected}
                      className={cn(
                        "rounded-xl border px-3 py-2.5 text-left transition",
                        selected
                          ? "border-pulse-400/40 bg-pulse-400/[0.075]"
                          : "border-white/6 bg-white/[0.02] hover:border-white/15",
                      )}
                    >
                      <span className="block text-[12px] font-semibold text-mist-100">{item.label}</span>
                      <span className="mt-0.5 block font-mono text-[9px] uppercase tracking-wider text-mist-500">
                        {model ? `active model #${model.id}` : "no active model"}
                      </span>
                    </button>
                  );
                })}
              </div>
              <p className="mt-2 text-[10.5px] leading-relaxed text-mist-500">
                {ENGINES.find((item) => item.id === engine)?.blurb}
              </p>
            </div>

            {/* Active model card */}
            <div className="mt-4 rounded-2xl border border-white/6 bg-white/[0.018] p-3.5">
              {activeModel ? (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <EngineBadge engine={activeModel.engine} />
                    <span className="font-mono text-[11px] text-mist-100">
                      #{activeModel.id} · {activeModel.version || "unversioned"}
                    </span>
                    <ValidationBadge status={activeModel.validation_status} />
                    <span
                      className={cn(
                        "ml-auto inline-flex items-center gap-1.5 font-mono text-[10px]",
                        activeModel.artifact_exists ? "text-mint-300" : "text-coral-300",
                      )}
                    >
                      <span className={cn("h-1.5 w-1.5 rounded-full", activeModel.artifact_exists ? "bg-mint-400" : "bg-coral-400")} />
                      {activeModel.artifact_exists ? "artifact present" : "artifact missing"}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-mist-500">
                    <span>{activeModel.dataset_name || "dataset not recorded"}</span>
                    {typeof activeModel.metrics?.accuracy === "number" && (
                      <span>recorded accuracy {formatPercent(activeModel.metrics.accuracy)}</span>
                    )}
                    {activeModel.trained_at && <span>trained {formatDateTime(activeModel.trained_at)}</span>}
                  </div>
                  {modelWarning && (
                    <div className="mt-2.5 flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] px-3 py-2 text-[10.5px] leading-relaxed text-amber-200">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>{modelWarning}</span>
                    </div>
                  )}
                  <Link
                    to={`/models?model=${activeModel.id}`}
                    className="mt-2.5 inline-flex items-center gap-1 text-[10.5px] font-semibold text-pulse-300 hover:text-pulse-200"
                  >
                    Inspect in Model Vault <ArrowRight className="h-3 w-3" />
                  </Link>
                </>
              ) : (
                <div className="flex items-start gap-2 text-[11px] leading-relaxed text-amber-200">
                  <ShieldQuestion className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>
                    No active model is registered for {humanize(engine)}. The sidecar will refuse to score rather than
                    fabricate a verdict. Restore or promote a model before testing.
                  </span>
                </div>
              )}
            </div>

            {mode === "single" ? (
              <div className="mt-4">
                <label className="label" htmlFor="test-single-case">Capture / dossier with {humanize(engine)} features</label>
                <select
                  id="test-single-case"
                  value={singleCaseId}
                  onChange={(event) => setSingleCaseId(event.target.value)}
                  className="input"
                  disabled={engineCases.length === 0}
                >
                  {engineCases.length === 0 && <option value="">No stored captures for this engine</option>}
                  {engineCases.map((item) => (
                    <option key={item.id} value={String(item.id)}>
                      #{item.id} · {item.name} · {item.verdict || "unscored"}
                    </option>
                  ))}
                </select>
                {selectedCase ? (
                  <div className="mt-3 rounded-xl border border-white/6 bg-ink-950/45 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12px] font-semibold text-mist-100">{selectedCase.name}</span>
                      <VerdictBadge verdict={selectedCase.verdict} />
                      <LabelBadge label={selectedCase.label} />
                    </div>
                    <div className="mt-2 grid gap-2 sm:grid-cols-2">
                      <KeyValue label="Source" mono>{selectedCase.source || "—"}</KeyValue>
                      <KeyValue label="Features stored" mono>
                        {selectedCase.features.filter((item) => item.engine === engine).length} feature set(s)
                      </KeyValue>
                    </div>
                  </div>
                ) : (
                  <p className="mt-2 text-[11px] text-mist-500">
                    No capture in the integrated database carries a {humanize(engine)} feature payload yet.
                  </p>
                )}
              </div>
            ) : (
              <div className="mt-4 space-y-3">
                <div>
                  <div className="label">Batch source</div>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setBatchSource("cases")}
                      className={cn(
                        "rounded-xl border px-3 py-2 text-left text-[11.5px] font-semibold transition",
                        batchSource === "cases"
                          ? "border-pulse-400/35 bg-pulse-400/[0.07] text-mist-50"
                          : "border-white/6 bg-white/[0.02] text-mist-400 hover:border-white/14",
                      )}
                      aria-pressed={batchSource === "cases"}
                    >
                      Registered captures
                      <span className="mt-0.5 block font-mono text-[9.5px] font-normal text-mist-500">
                        {engineCases.length} with {humanize(engine)} features
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setBatchSource("dataset")}
                      className={cn(
                        "rounded-xl border px-3 py-2 text-left text-[11.5px] font-semibold transition",
                        batchSource === "dataset"
                          ? "border-pulse-400/35 bg-pulse-400/[0.07] text-mist-50"
                          : "border-white/6 bg-white/[0.02] text-mist-400 hover:border-white/14",
                      )}
                      aria-pressed={batchSource === "dataset"}
                    >
                      Dataset file
                      <span className="mt-0.5 block font-mono text-[9.5px] font-normal text-mist-500">
                        labelled rows from CSV / CSV.GZ
                      </span>
                    </button>
                  </div>
                </div>

                {batchSource === "cases" ? (
                  <div className="rounded-xl border border-white/6 bg-ink-950/45 p-3">
                    <div className="text-[11px] leading-relaxed text-mist-300">
                      Every registered capture carrying a {humanize(engine)} feature set will be scored. Captures with an
                      analyst ground-truth label contribute to accuracy; unlabelled captures are reported without a
                      correctness claim.
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {engineCases.slice(0, 8).map((item) => (
                        <span key={item.id} className="chip border-white/6 font-mono text-[9.5px] text-mist-400">
                          #{item.id} {item.name.length > 26 ? `${item.name.slice(0, 26)}…` : item.name}
                        </span>
                      ))}
                      {engineCases.length > 8 && (
                        <span className="chip border-white/6 font-mono text-[9.5px] text-mist-500">
                          +{engineCases.length - 8} more
                        </span>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div>
                      <label className="label" htmlFor="test-batch-dataset">Registered dataset</label>
                      <select
                        id="test-batch-dataset"
                        value={batchDatasetId}
                        onChange={(event) => {
                          setBatchDatasetId(event.target.value);
                          setCustomDatasetPath("");
                        }}
                        className="input"
                        disabled={compatibleDatasets.length === 0}
                      >
                        {compatibleDatasets.length === 0 && <option value="">No registered dataset paths</option>}
                        {compatibleDatasets.map((item) => (
                          <option key={item.id} value={String(item.id)}>
                            #{item.id} · {item.name} · {formatNumber(item.rows ?? 0)} rows
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="label" htmlFor="test-batch-path">Or custom dataset path</label>
                      <div className="flex gap-2">
                        <input
                          id="test-batch-path"
                          value={customDatasetPath}
                          onChange={(event) => setCustomDatasetPath(event.target.value)}
                          placeholder="C:\path\to\dataset.csv.gz"
                          className="input font-mono !text-[11px]"
                        />
                        <button type="button" className="btn shrink-0" onClick={() => void pickDataset()}>
                          <FolderOpen className="h-3.5 w-3.5" /> Browse
                        </button>
                      </div>
                      <p className="mt-1.5 text-[10px] text-mist-500">
                        A custom path overrides the registered dataset above. {batchPath ? `Selected: ${batchPath}` : ""}
                      </p>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
              <button type="button" className="btn btn-primary" disabled={!canRun} onClick={() => void runTest()}>
                {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {running ? "Scoring…" : mode === "single" ? "Run single-capture test" : "Run batch test"}
              </button>
              {error && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-coral-300">
                  <TriangleAlert className="h-3.5 w-3.5" /> {error}
                </span>
              )}
              {!preview && !activeModel && (
                <span className="text-[11px] text-amber-300">No active model for this engine — scoring is blocked.</span>
              )}
              <span className="ml-auto inline-flex items-center gap-1.5 font-mono text-[10px] text-mist-500">
                <ShieldCheck className="h-3.5 w-3.5 text-mint-400" /> no registry writes · no uploads
              </span>
            </div>
          </Panel>
        </Reveal>

        {/* Session console / empty state */}
        <div className="min-w-0 space-y-5">
          {!activeJob && (
            <Reveal delay={0.04}>
              <EmptyState
                className="min-h-[420px]"
                icon={<FlaskConical className="h-6 w-6" />}
                title="No test run in this session"
                description="Configure a single capture or batch run on the left. The streaming console will show model loading, per-row scoring progress and any validation warnings. Results are written to the report panel only — this bench never modifies the model registry."
              />
            </Reveal>
          )}

          {activeJob && (
            <Reveal delay={0.04}>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="eyebrow flex items-center gap-2">
                    <TerminalSquare className="h-3.5 w-3.5 text-pulse-300" /> Scoring console
                  </div>
                  {activeJob.status !== "running" && (
                    <button
                      type="button"
                      className="btn btn-ghost !py-1 !text-[11px]"
                      onClick={() => clearJob(activeJob.jobId)}
                    >
                      Dismiss console
                    </button>
                  )}
                </div>
                <JobConsole job={activeJob} maxHeight={280} />
                {activeJob.status === "failed" && (
                  <div className="flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200">
                    <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    {activeJob.error || "The test job failed before producing a result."}
                  </div>
                )}
              </div>
            </Reveal>
          )}

          {result && (
            <Reveal delay={0.06}>
              <Panel className="p-4">
                <div className="eyebrow mb-2 flex items-center gap-2">
                  <Gauge className="h-3.5 w-3.5 text-pulse-300" /> What the bench checks
                </div>
                <div className="grid gap-x-5 gap-y-1.5 text-[10.5px] leading-relaxed text-mist-400 sm:grid-cols-2">
                  <span>• Active model artifact exists and loads locally</span>
                  <span>• Required feature payload is present, never zero-filled silently</span>
                  <span>• Verdict uses recorded 80 / 65 / 55 thresholds + policy</span>
                  <span>• Ground-truth accuracy only when a label is recorded</span>
                </div>
              </Panel>
            </Reveal>
          )}
        </div>
      </div>

      {/* Results */}
      {result && (
        <div className="space-y-5">
          <Reveal delay={0.02}>
            <Panel className="relative overflow-hidden p-5 sm:p-6">
              <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_90%_0%,rgba(78,210,228,0.14),transparent_55%)]" />
              <div className="relative flex flex-wrap items-start justify-between gap-5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Pill tone="pulse" icon={<FileJson className="h-3 w-3" />}>
                      {humanize(result.mode || mode)} test
                    </Pill>
                    <EngineBadge engine={result.engine} />
                    {result.model?.validation_status && <ValidationBadge status={result.model.validation_status} />}
                    <span className="font-mono text-[10px] text-mist-500">
                      {formatDateTime(result.generated_at)} · {captures.length} capture{captures.length === 1 ? "" : "s"}
                    </span>
                  </div>
                  <h2 className="display mt-2 text-xl font-semibold text-mist-50">
                    {result.engine ? `${humanize(result.engine)} scoring result` : "Scoring result"}
                  </h2>
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10.5px] text-mist-500">
                    <span>model {result.model?.version || result.model?.path || "—"}</span>
                    {result.model?.id !== null && result.model?.id !== undefined && <span>id #{result.model.id}</span>}
                    <span>validation {result.model?.validation_status || "not recorded"}</span>
                    {hasConsidered > 0 && <span>{hasConsidered} verdict(s) recorded</span>}
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportJson()}>
                      <Download className="h-3.5 w-3.5" /> Export JSON
                    </button>
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportHtml()}>
                      <FileCode2 className="h-3.5 w-3.5" /> Export HTML report
                    </button>
                  </div>
                </div>
                {summary && typeof summary.accuracy === "number" && (
                  <div className="flex flex-col items-center gap-1">
                    <ScoreDial value={Math.round(summary.accuracy * 1000) / 10} label="labelled accuracy" size={144} />
                    <span className="font-mono text-[10px] text-mist-500">
                      {summary.correct ?? 0}/{summary.labelled ?? 0} correct
                    </span>
                  </div>
                )}
              </div>

              {(resultWarnings.length > 0 || result.model?.validation_note) && (
                <div className="relative mt-4 flex items-start gap-2.5 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] p-3.5">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                  <div className="min-w-0">
                    <div className="text-[11.5px] font-semibold text-amber-200">Model validation warnings</div>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] leading-relaxed text-mist-300">
                      {resultWarnings.map((warning, index) => (
                        <li key={index}>{warning}</li>
                      ))}
                      {resultWarnings.length === 0 && result.model?.validation_note && (
                        <li>{result.model.validation_note}</li>
                      )}
                    </ul>
                  </div>
                </div>
              )}

              {unscoredNotice && (
                <div className="relative mt-4 flex items-start gap-2.5 rounded-xl border border-amber-400/20 bg-amber-400/[0.045] p-3.5">
                  <CircleSlash className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                  <div className="min-w-0">
                    <div className="text-[11.5px] font-semibold text-amber-200">
                      Not scored: {captureSummary.unscored} capture{captureSummary.unscored === 1 ? "" : "s"} without a verdict
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-mist-300">{unscoredNotice}</p>
                    {captureSummary.unscoredNames.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {captureSummary.unscoredNames.slice(0, 8).map((name, index) => (
                          <span key={`${name}-${index}`} className="chip max-w-full border-amber-400/20 bg-amber-400/[0.055] text-[9.5px] text-amber-200">
                            {name}
                          </span>
                        ))}
                        {captureSummary.unscoredNames.length > 8 && (
                          <span className="chip border-white/6 text-[9.5px] text-mist-400">
                            +{captureSummary.unscoredNames.length - 8} more
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </Panel>
          </Reveal>

          {summary && (
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <Reveal delay={0.03}>
                <StatCard
                  label="Captures scored"
                  value={formatNumber(captures.length > 0 ? captureSummary.scored : (summary.captures ?? 0))}
                  hint={`${formatNumber(captureSummary.unscored)} not scored · ${formatNumber(summary.labelled ?? captureSummary.labelled)} have a ground-truth label`}
                  icon={<FlaskConical className="h-4 w-4" />}
                  tone="pulse"
                />
              </Reveal>
              <Reveal delay={0.05}>
                <StatCard
                  label="Labelled accuracy"
                  value={typeof summary.accuracy === "number" ? formatPercent(summary.accuracy) : "—"}
                  hint={summary.labelled ? `${summary.correct ?? 0} of ${summary.labelled} verdicts matched ground truth` : "No labelled captures in this run"}
                  icon={<CheckCircle2 className="h-4 w-4" />}
                  tone="mint"
                />
              </Reveal>
              <Reveal delay={0.07}>
                <StatCard
                  label="Malicious verdicts"
                  value={formatNumber(summary.verdict_counts?.MALICIOUS || 0)}
                  hint={`Suspicious ${formatNumber(summary.verdict_counts?.SUSPICIOUS || 0)} · Benign ${formatNumber(summary.verdict_counts?.BENIGN || 0)} · Unscored ${formatNumber(captureSummary.unscored)}`}
                  icon={<ShieldQuestion className="h-4 w-4" />}
                  tone="coral"
                />
              </Reveal>
              <Reveal delay={0.09}>
                <StatCard
                  label="Confusion matrix"
                  value={
                    summary.confusion_matrix
                      ? `${summary.confusion_matrix.tp ?? 0} TP · ${summary.confusion_matrix.fp ?? 0} FP`
                      : "—"
                  }
                  hint={
                    summary.confusion_matrix
                      ? `FN ${summary.confusion_matrix.fn ?? 0} · TN ${summary.confusion_matrix.tn ?? 0}`
                      : "Labelled results required"
                  }
                  icon={<Gauge className="h-4 w-4" />}
                  tone="violet"
                />
              </Reveal>
            </div>
          )}

          <div className="space-y-3.5">
            <div className="flex items-center justify-between px-1">
              <div className="eyebrow">Per-capture findings ({captures.length})</div>
              <span className="font-mono text-[10px] text-mist-500">probability · risk · flags · evidence</span>
            </div>
            {captures.length === 0 ? (
              <EmptyState
                icon={<CircleSlash className="h-6 w-6" />}
                title="No captures were scored"
                description="The engine returned no per-capture rows. Check the console for why the run was refused."
              />
            ) : (
              captures.map((capture, index) => (
                <CaptureResultCard key={`${capture.capture}-${index}`} capture={capture} index={index} />
              ))
            )}
          </div>

          <Reveal delay={0.08}>
            <Panel className="p-4">
              <JsonViewer label="Complete test result payload" value={result} maxHeight={340} defaultOpen={false} />
            </Panel>
          </Reveal>
        </div>
      )}
    </div>
  );
}

function CaptureResultCard({ capture, index }: { capture: TestCaptureResult; index: number }) {
  const [open, setOpen] = useState(index === 0);
  const flags = capture.flags || [];
  const evidence = capture.evidence || null;
  const reasons = capture.reasons;
  const warningList = capture.warnings || [];
  const scored = isCaptureScored(capture);
  const hasVerdict = Boolean(capture.verdict);
  const probabilityPct =
    typeof capture.probability === "number" ? `${(capture.probability * 100).toFixed(2)}%` : "not scored";
  const hasLabel = capture.label === 0 || capture.label === 1;
  const correct =
    hasLabel && capture.verdict
      ? (capture.label === 1 && capture.verdict === "MALICIOUS") || (capture.label === 0 && capture.verdict === "BENIGN")
      : null;

  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-wrap items-start justify-between gap-4 p-4 sm:p-5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[10px] text-mist-500">#{index + 1}</span>
            <h3 className="break-words text-[13.5px] font-semibold text-mist-50">{capture.capture}</h3>
            {hasVerdict ? (
              <VerdictBadge verdict={capture.verdict} />
            ) : (
              <Pill tone="amber" icon={<CircleSlash className="h-3 w-3" />}>Not scored</Pill>
            )}
            {!scored && <Pill tone="slate">null risk</Pill>}
            {capture.threat_level && <Pill tone="slate">{capture.threat_level}</Pill>}
            {capture.case_id !== null && capture.case_id !== undefined && (
              <Link
                to={`/cases/${capture.case_id}`}
                className="text-[10.5px] font-semibold text-pulse-300 hover:text-pulse-200"
              >
                case #{capture.case_id}
              </Link>
            )}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            {hasLabel ? <LabelBadge label={capture.label} /> : <Pill tone="amber">unlabelled</Pill>}
            {correct === true && (
              <Pill tone="mint" icon={<CheckCircle2 className="h-3 w-3" />}>
                matched ground truth
              </Pill>
            )}
            {correct === false && (
              <Pill tone="coral" icon={<AlertTriangle className="h-3 w-3" />}>
                disagreed with ground truth
              </Pill>
            )}
            {capture.policy_adjustment && (
              <Pill tone="amber" icon={<AlertTriangle className="h-3 w-3" />}>
                policy adjusted
              </Pill>
            )}
          </div>
          <div className="mt-3 grid gap-3 sm:grid-cols-3">
            <KeyValue label="Probability (malicious)" mono>{probabilityPct}</KeyValue>
            <KeyValue label="Risk score" mono>
              {typeof capture.risk === "number" ? capture.risk.toFixed(2) : "not scored"}
            </KeyValue>
            <KeyValue label="Source" mono>{capture.source || "—"}</KeyValue>
          </div>
          {typeof capture.risk === "number" && (
            <div className="mt-3 max-w-md">
              <RiskMeter value={capture.risk} size="md" />
            </div>
          )}
        </div>
        <div className="flex h-20 w-20 shrink-0 items-center justify-center rounded-2xl border border-white/7 bg-ink-950/45">
          <ScoreDial value={typeof capture.risk === "number" ? capture.risk : null} label="risk" size={82} />
        </div>
      </div>

      {!scored && (
        <div className="mx-4 mb-3 flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] px-3 py-2.5 text-[11px] leading-relaxed text-amber-100 sm:mx-5">
          <CircleSlash className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
          <div>
            <div className="font-semibold text-amber-200">
              {hasVerdict ? "Risk score not recorded" : "Capture not scored — verdict and risk are null"}
            </div>
            <div className="mt-0.5">{captureUnscoredDetail(capture)}</div>
            <div className="mt-1 text-amber-200/80">
              This capture is not classified as benign; missing evidence or scoring input was left explicitly unscored.
            </div>
          </div>
        </div>
      )}

      {capture.policy_adjustment && (
        <div className="mx-4 mb-3 flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] px-3 py-2.5 text-[11px] leading-relaxed text-amber-200 sm:mx-5">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{capture.policy_adjustment}</span>
        </div>
      )}

      {((capture.corroboration_reasons || []).length > 0 || warningList.length > 0) && (
        <div className="mx-4 mb-3 grid gap-2 sm:mx-5 lg:grid-cols-2">
          {(capture.corroboration_reasons || []).length > 0 && (
            <div className="rounded-xl border border-mint-400/15 bg-mint-400/[0.035] px-3 py-2.5">
              <div className="eyebrow mb-1.5 flex items-center gap-1.5 text-mint-300">
                <CheckCircle2 className="h-3 w-3" /> Corroboration artefacts
              </div>
              <ul className="space-y-1 text-[11px] leading-relaxed text-mist-300">
                {(capture.corroboration_reasons || []).map((reason, i) => (
                  <li key={i}>• {reason}</li>
                ))}
              </ul>
            </div>
          )}
          {warningList.length > 0 && (
            <div className="rounded-xl border border-amber-400/15 bg-amber-400/[0.04] px-3 py-2.5">
              <div className="eyebrow mb-1.5 flex items-center gap-1.5 text-amber-300">
                <AlertTriangle className="h-3 w-3" /> Capture warnings
              </div>
              <ul className="space-y-1 text-[11px] leading-relaxed text-mist-300">
                {warningList.map((warning, i) => (
                  <li key={i}>• {warning}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {flags.length > 0 && (
        <div className="border-t border-white/5 px-4 py-3 sm:px-5">
          <div className="eyebrow mb-2">Flags ({flags.length})</div>
          <div className="flex flex-wrap gap-1.5">
            {flags.map((flag, i) => {
              if (typeof flag === "string") {
                return (
                  <span key={i} className="chip border-amber-400/20 bg-amber-400/[0.055] text-amber-200">
                    {flag}
                  </span>
                );
              }
              const label = String(flag.label || flag.reason || flag.flag || "flag");
              const reason = flag.reason && flag.reason !== label ? String(flag.reason) : "";
              const severity = flag.severity ? String(flag.severity) : "";
              return (
                <span
                  key={i}
                  className="chip max-w-full border-amber-400/20 bg-amber-400/[0.055] text-amber-200"
                  title={reason || label}
                >
                  {severity ? `${severity}: ` : ""}
                  {label}
                  {reason && !label.includes(reason) ? ` — ${reason}` : ""}
                </span>
              );
            })}
          </div>
        </div>
      )}

      <div className="border-t border-white/5 px-4 py-2.5 sm:px-5">
        <button
          type="button"
          className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200"
          onClick={() => setOpen((value) => !value)}
          aria-expanded={open}
        >
          {open ? "Hide evidence & raw reasons" : "Show evidence & raw reasons"}
        </button>
        {open && (
          <div className="mt-3 grid gap-3 lg:grid-cols-2">
            <JsonViewer label="Evidence" value={evidence || { note: "No evidence block returned for this capture." }} maxHeight={280} />
            <JsonViewer label="Reasons / engine detail" value={reasons ?? {}} maxHeight={280} defaultOpen={false} />
          </div>
        )}
      </div>
    </Panel>
  );
}
