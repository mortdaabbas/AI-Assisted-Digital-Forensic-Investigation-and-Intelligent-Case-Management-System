import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ArrowRight,
  Boxes,
  BrainCircuit,
  CalendarClock,
  CheckCircle2,
  Copy,
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  FolderOpen,
  Hash,
  Layers3,
  Loader2,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import { EngineBadge, Pill, StatusBadge, ValidationBadge } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { formatDateTime, formatNumber, humanize, relativeTime } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { Dataset } from "@/types";

function labelCount(dataset: Dataset, key: string): number {
  const direct = dataset.label_counts?.[key];
  if (typeof direct === "number") return direct;
  const summary = dataset.summary?.[key];
  return typeof summary === "number" ? summary : 0;
}

function labelTotal(dataset: Dataset): number {
  const labelled = Object.entries(dataset.label_counts || {})
    .filter(([key, value]) => (key === "0" || key === "1") && typeof value === "number")
    .reduce((sum, [, value]) => sum + Number(value), 0);
  return labelled || labelCount(dataset, "0") + labelCount(dataset, "1");
}

export function Datasets() {
  const { data, isLoading } = useBootstrap();
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const [copied, setCopied] = useState<string | null>(null);

  const datasets = data?.datasets || [];
  const models = data?.models || [];
  const runs = data?.runs || [];
  const candidates = data?.candidates || [];

  const selectedId = useMemo(() => {
    const requested = Number(searchParams.get("dataset"));
    if (Number.isFinite(requested) && datasets.some((item) => item.id === requested)) return requested;
    return datasets[0]?.id ?? null;
  }, [datasets, searchParams]);

  const selected = datasets.find((item) => item.id === selectedId) || null;

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return datasets;
    return datasets.filter((item) =>
      [item.name, item.path, item.status, item.id, JSON.stringify(item.summary || {})]
        .filter((value) => value !== null && value !== undefined)
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [datasets, search]);

  const selectDataset = (id: number) => {
    const next = new URLSearchParams(searchParams);
    next.set("dataset", String(id));
    setSearchParams(next, { replace: true });
  };

  const copyValue = async (key: string, value: string | null | undefined) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied((current) => (current === key ? null : current)), 1400);
    } catch {
      /* clipboard can be blocked in hardened webviews */
    }
  };

  const exportDataset = async (dataset: Dataset) => {
    const linkedModels = models.filter((model) => model.dataset_id === dataset.id);
    const payload = {
      exported_at: new Date().toISOString(),
      dataset,
      linked_models: linkedModels.map((model) => ({
        id: model.id,
        engine: model.engine,
        version: model.version,
        validation_status: model.validation_status,
        active: model.active,
      })),
      linked_runs: runs.filter((run) => run.dataset_id === dataset.id).map((run) => run.id),
    };
    await api.exportReport(
      `${dataset.name.replace(/[^a-zA-Z0-9._-]+/g, "-")}-provenance.json`,
      JSON.stringify(payload, null, 2),
      "application/json",
    );
  };

  if (isLoading) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center gap-2 text-sm text-mist-400">
        <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Loading datasets…
      </div>
    );
  }

  const totalRows = datasets.reduce((sum, item) => sum + (item.rows || 0), 0);
  const totalLinkedModels = models.filter((model) => model.dataset_id !== null && model.dataset_id !== undefined).length;
  const latest = [...datasets].sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))[0];
  const linkedModels = selected ? models.filter((model) => model.dataset_id === selected.id) : [];
  const linkedRuns = selected ? runs.filter((run) => run.dataset_id === selected.id) : [];
  const linkedCandidates = selected
    ? candidates.filter((item) => item.dataset_sha256 && selected.summary && item.dataset_sha256 === selected.summary.sha256)
    : [];
  const selectedLabelled = selected ? labelTotal(selected) : 0;

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Datasets & provenance"
        title="Training data registry"
        description="Every dataset registered in the integrated database with its source path, row count, label distribution, content hash and downstream models. Datasets are immutable inputs: staged versions add new records and never rewrite existing files."
        actions={
          <>
            <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>provenance tracked</Pill>
            <Pill tone="slate">{datasets.length} registered</Pill>
          </>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal>
          <StatCard
            label="Registered datasets"
            value={formatNumber(datasets.length)}
            hint="Seed, exported and analyst-staged versions"
            icon={<Database className="h-4 w-4" />}
            tone="pulse"
          />
        </Reveal>
        <Reveal delay={0.03}>
          <StatCard
            label="Recorded rows"
            value={formatNumber(totalRows)}
            hint="Sum of rows across dataset records"
            icon={<FileSpreadsheet className="h-4 w-4" />}
            tone="mint"
          />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard
            label="Models linked"
            value={formatNumber(totalLinkedModels)}
            hint={`${models.length} model records in the vault`}
            icon={<BrainCircuit className="h-4 w-4" />}
            tone="violet"
          />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard
            label="Latest dataset"
            value={latest ? relativeTime(latest.created_at) : "—"}
            hint={latest ? latest.name : "No registered datasets"}
            icon={<CalendarClock className="h-4 w-4" />}
            tone="bronze"
          />
        </Reveal>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(300px,0.74fr)_minmax(0,1.26fr)]">
        <Reveal delay={0.04}>
          <Panel className="flex max-h-[780px] flex-col overflow-hidden">
            <div className="space-y-3 border-b border-white/6 p-4">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-mist-500" />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search datasets, paths, hashes…"
                  className="input !py-2 !pl-9 !text-xs"
                  aria-label="Search datasets"
                />
                {search && (
                  <button
                    type="button"
                    onClick={() => setSearch("")}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 text-mist-500 hover:text-mist-200"
                    aria-label="Clear dataset search"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
              <div className="flex items-center justify-between text-[10.5px] text-mist-500">
                <span>Showing {filtered.length} of {datasets.length} dataset records</span>
                <Link to="/training" className="font-semibold text-pulse-300 hover:text-pulse-200">Train candidate</Link>
              </div>
            </div>

            <div className="scroll-slim flex-1 divide-y divide-white/[0.045] overflow-y-auto">
              {filtered.map((dataset) => {
                const isSelected = selected?.id === dataset.id;
                const malicious = labelCount(dataset, "1");
                const benign = labelCount(dataset, "0");
                return (
                  <button
                    key={dataset.id}
                    type="button"
                    onClick={() => selectDataset(dataset.id)}
                    className={cn(
                      "block w-full px-4 py-3.5 text-left transition",
                      isSelected ? "bg-pulse-400/[0.075]" : "hover:bg-white/[0.025]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-[12.5px] font-semibold text-mist-100">{dataset.name}</span>
                      <span className="shrink-0 font-mono text-[10px] text-mist-500">#{dataset.id}</span>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      <StatusBadge status={dataset.status} />
                      <span className="chip border-white/6 font-mono text-[9.5px] text-mist-400">{formatNumber(dataset.rows)} rows</span>
                      {(malicious > 0 || benign > 0) && (
                        <span className="font-mono text-[9.5px] text-mist-500">
                          <span className="text-coral-300">{formatNumber(malicious)} mal</span> ·{" "}
                          <span className="text-mint-300">{formatNumber(benign)} ben</span>
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[9.5px] text-mist-500">{dataset.path || "path not recorded"}</div>
                  </button>
                );
              })}
              {filtered.length === 0 && (
                <div className="px-4 py-12 text-center text-xs text-mist-500">
                  {datasets.length === 0 ? "No datasets are registered in the integrated database." : "No datasets match this search."}
                </div>
              )}
            </div>
          </Panel>
        </Reveal>

        <div className="min-w-0 space-y-5">
          {!selected ? (
            <EmptyState
              icon={<Boxes className="h-6 w-6" />}
              title="No dataset selected"
              description="Register or stage a dataset from Training Studio / Scan History in the desktop app to inspect its provenance here."
              action={
                <Link to="/training" className="btn btn-primary !py-1.5 !text-[11px]">
                  Open Training Studio <ArrowRight className="h-3 w-3" />
                </Link>
              }
            />
          ) : (
            <>
              <Reveal delay={0.05}>
                <Panel className="relative overflow-hidden p-5 sm:p-6">
                  <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_92%_0%,rgba(95,227,176,0.1),transparent_55%)]" />
                  <div className="relative">
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Pill tone="pulse" icon={<Database className="h-3 w-3" />}>dataset #{selected.id}</Pill>
                          <StatusBadge status={selected.status} />
                          <span className="font-mono text-[10px] text-mist-500">registered {formatDateTime(selected.created_at)}</span>
                        </div>
                        <h2 className="display mt-2 break-words text-xl font-semibold text-mist-50">{selected.name}</h2>
                        <div className="mt-2 flex items-start gap-2">
                          <FolderOpen className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mist-500" />
                          <span className="break-all font-mono text-[10.5px] leading-relaxed text-mist-400">
                            {selected.path || "Path was not recorded in the database."}
                          </span>
                        </div>
                      </div>
                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                        <div className="rounded-xl border border-white/6 bg-ink-950/45 px-3.5 py-2.5 text-center">
                          <div className="font-mono text-lg font-semibold text-mist-50">{formatNumber(selected.rows)}</div>
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">rows</div>
                        </div>
                        <div className="rounded-xl border border-white/6 bg-ink-950/45 px-3.5 py-2.5 text-center">
                          <div className="font-mono text-lg font-semibold text-coral-300">{formatNumber(labelCount(selected, "1"))}</div>
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">malicious</div>
                        </div>
                        <div className="rounded-xl border border-white/6 bg-ink-950/45 px-3.5 py-2.5 text-center">
                          <div className="font-mono text-lg font-semibold text-mint-300">{formatNumber(labelCount(selected, "0"))}</div>
                          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">benign</div>
                        </div>
                      </div>
                    </div>

                    <div className="mt-4 grid gap-4 border-t border-white/6 pt-4 sm:grid-cols-2">
                      <KeyValue label="Labelled rows in record" mono>
                        {formatNumber(selectedLabelled)}
                        {typeof selected.rows === "number" && selected.rows > 0 && selectedLabelled > 0 ? (
                          <span className="ml-2 font-sans text-[10.5px] text-mist-500">
                            ({((selectedLabelled / selected.rows) * 100).toFixed(1)}% of rows)
                          </span>
                        ) : null}
                      </KeyValue>
                      <KeyValue label="Linked models" mono>{formatNumber(linkedModels.length)}</KeyValue>
                      <KeyValue label="Linked scoring runs" mono>{formatNumber(linkedRuns.length)}</KeyValue>
                      <KeyValue label="Linked candidates" mono>{formatNumber(linkedCandidates.length)}</KeyValue>
                    </div>

                    <div className="mt-4 flex flex-wrap gap-2">
                      <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportDataset(selected)}>
                        <Download className="h-3.5 w-3.5" /> Export provenance JSON
                      </button>
                      <Link to="/training" className="btn btn-ghost !py-1.5 !text-[11px]">
                        <Sparkles className="h-3.5 w-3.5" /> Use in Training Studio
                      </Link>
                    </div>
                  </div>
                </Panel>
              </Reveal>

              <Reveal delay={0.07}>
                <Panel className="p-5">
                  <div className="eyebrow mb-3">Recorded provenance summary</div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    {Object.entries(selected.summary || {}).map(([key, value]) => {
                      const isHash = /sha256|hash|digest/i.test(key) && typeof value === "string";
                      const isObject = typeof value === "object" && value !== null;
                      if (isObject) return null;
                      return (
                        <div key={key} className="min-w-0 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{humanize(key)}</span>
                            {isHash && (
                              <button
                                type="button"
                                onClick={() => void copyValue(`${selected.id}-${key}`, String(value))}
                                className="inline-flex items-center gap-1 text-[9.5px] text-mist-400 hover:text-pulse-200"
                              >
                                {copied === `${selected.id}-${key}` ? <CheckCircle2 className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />}
                                {copied === `${selected.id}-${key}` ? "Copied" : "Copy"}
                              </button>
                            )}
                          </div>
                          <div className={cn("mt-1 break-all text-[11.5px] text-mist-200", isHash ? "font-mono text-[10.5px]" : "")}>
                            {typeof value === "number" ? formatNumber(value) : String(value ?? "—")}
                          </div>
                        </div>
                      );
                    })}
                    {Object.keys(selected.summary || {}).length === 0 && (
                      <p className="text-xs text-mist-500">No provenance summary fields are recorded for this dataset.</p>
                    )}
                  </div>
                  {Object.entries(selected.summary || {}).some(([, value]) => typeof value === "object" && value !== null) && (
                    <div className="mt-3">
                      <div className="label">Nested provenance metadata</div>
                      <JsonViewer
                        label="Nested summary fields"
                        value={Object.fromEntries(
                          Object.entries(selected.summary || {}).filter(([, value]) => typeof value === "object" && value !== null),
                        )}
                        maxHeight={220}
                      />
                    </div>
                  )}
                </Panel>
              </Reveal>

              <Reveal delay={0.09}>
                <Panel className="p-5">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <BrainCircuit className="h-4 w-4 text-violet-300" />
                      <h3 className="text-sm font-semibold text-mist-50">Models trained on this dataset ({linkedModels.length})</h3>
                    </div>
                    <Link to="/models" className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200">Open Model Vault</Link>
                  </div>
                  {linkedModels.length === 0 ? (
                    <p className="rounded-xl border border-dashed border-white/8 px-4 py-6 text-center text-[11px] text-mist-500">
                      No model records reference this dataset.
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {linkedModels.map((model) => (
                        <Link
                          key={model.id}
                          to={`/models?model=${model.id}`}
                          className="flex flex-wrap items-center gap-2 rounded-xl border border-white/6 bg-white/[0.02] px-3.5 py-3 transition hover:border-pulse-400/25"
                        >
                          <EngineBadge engine={model.engine} />
                          <span className="font-mono text-[11px] text-mist-100">#{model.id} · {model.version || "unversioned"}</span>
                          <ValidationBadge status={model.validation_status} />
                          {model.active && !model.retired_at ? <Pill tone="mint" dot>active</Pill> : <Pill tone="slate">retired</Pill>}
                          <span className="ml-auto font-mono text-[10px] text-mist-500">
                            {model.trained_at ? formatDateTime(model.trained_at) : "date not recorded"}
                          </span>
                        </Link>
                      ))}
                    </div>
                  )}
                </Panel>
              </Reveal>

              {linkedCandidates.length > 0 && (
                <Reveal delay={0.1}>
                  <Panel className="p-5">
                    <div className="mb-3 flex items-center gap-2">
                      <FileJson className="h-4 w-4 text-bronze-300" />
                      <h3 className="text-sm font-semibold text-mist-50">Candidates trained from the same content hash ({linkedCandidates.length})</h3>
                    </div>
                    <div className="space-y-2.5">
                      {linkedCandidates.map((candidate) => (
                        <div key={candidate.candidate_id} className="rounded-xl border border-white/6 bg-white/[0.02] px-3.5 py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <EngineBadge engine={candidate.engine} />
                            <span className="break-all font-mono text-[10.5px] text-mist-200">{candidate.candidate_id}</span>
                            <StatusBadge status={candidate.status} />
                            {candidate.validation_status && <ValidationBadge status={candidate.validation_status} />}
                          </div>
                          <div className="mt-1.5 font-mono text-[10px] text-mist-500">
                            {candidate.name || "unnamed candidate"} · {formatDateTime(candidate.created_at)}
                          </div>
                          {candidate.warnings && candidate.warnings.length > 0 && (
                            <ul className="mt-2 list-disc space-y-1 pl-4 text-[10.5px] leading-relaxed text-amber-200/90">
                              {candidate.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
                            </ul>
                          )}
                        </div>
                      ))}
                    </div>
                  </Panel>
                </Reveal>
              )}

              <Reveal delay={0.11}>
                <Panel className="p-5">
                  <div className="mb-3 flex items-center gap-2">
                    <Layers3 className="h-4 w-4 text-pulse-300" />
                    <h3 className="text-sm font-semibold text-mist-50">Downstream scoring runs ({linkedRuns.length})</h3>
                  </div>
                  {linkedRuns.length === 0 ? (
                    <p className="text-[11px] text-mist-500">No scoring runs in the database reference this dataset.</p>
                  ) : (
                    <div className="grid gap-2 sm:grid-cols-2">
                      {linkedRuns.slice(0, 12).map((run) => (
                        <Link
                          key={run.id}
                          to={run.case_id ? `/cases/${run.case_id}` : "/cases"}
                          className="flex items-center gap-2 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[11px] transition hover:border-pulse-400/25"
                        >
                          <Hash className="h-3 w-3 text-mist-500" />
                          <span className="font-mono text-mist-300">run #{run.id}</span>
                          <EngineBadge engine={run.engine} />
                          <span className="ml-auto font-mono text-[10px] text-mist-500">{run.verdict || "unscored"}</span>
                        </Link>
                      ))}
                    </div>
                  )}
                </Panel>
              </Reveal>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
