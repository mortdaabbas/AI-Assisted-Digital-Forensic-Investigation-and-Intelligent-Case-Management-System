import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertTriangle,
  Boxes,
  BrainCircuit,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  Fingerprint,
  GitCommitHorizontal,
  Layers3,
  Loader2,
  Lock,
  Search,
  ShieldCheck,
  ShieldQuestion,
  X,
  XCircle,
} from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { api } from "@/lib/api";
import {
  EmptyState,
  KeyValue,
  Panel,
  Reveal,
  SectionHeader,
  StatCard,
} from "@/components/ui/Card";
import {
  EngineBadge,
  Pill,
  StatusBadge,
  ValidationBadge,
} from "@/components/ui/Badge";
import { ScoreDial } from "@/components/ui/Meter";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { ValidationScopeNotice, ValidationWarningsNotice } from "@/components/ui/Notices";
import {
  engineLabel,
  formatDateTime,
  formatNumber,
  formatPercent,
  humanize,
  truncateMiddle,
} from "@/lib/format";
import { cn } from "@/lib/cn";
import {
  activeVariantEngines,
  hashStatus,
  isActiveModel,
  modelVaultStats,
  needsAttention,
  validationKind,
} from "@/lib/modelVault";
import type { Model } from "@/types";

type VaultFilter = "all" | "active" | "retired" | "attention";

const ENGINE_CARDS = [
  {
    engine: "eventlog",
    title: "Event Log",
    description: "Host and window event log features scored as malicious vs benign.",
    scope: "binary verdict engine",
  },
  {
    engine: "memory",
    title: "Memory",
    description: "Volatility memory plugin features (Fast / Full profiles) scored as malicious vs benign.",
    scope: "binary verdict engine",
  },
  {
    engine: "cmdline",
    title: "Command Line",
    description: "Command-line behavioural features scored as malicious vs benign.",
    scope: "binary verdict engine",
  },
  {
    engine: "trace",
    title: "Behavior Trace — Malware Family Classifier",
    description:
      "Offline WinMET/MALVADA trace-behavior-v1 features scored into ranked malware-family probabilities. Not wired into Machine Test, Test Bench or the 80/65 decision thresholds.",
    scope: "malware-family classification only",
  },
] as const;

const ENGINE_ORDER = ["eventlog", "memory", "cmdline", "trace"];

function normalizeEngine(engine: string | null | undefined): string {
  return (engine || "").trim().toLowerCase();
}

function isMulticlassModel(model: Model): boolean {
  return (
    normalizeEngine(model.engine) === "trace" ||
    Boolean(model.metrics?.per_family) ||
    typeof model.metrics?.class_count === "number" ||
    model.manifest?.family_only === true
  );
}

function metricValue(value: unknown): string {
  return typeof value === "number" ? formatPercent(value) : "—";
}

export function ModelVault() {
  const { data, isLoading } = useBootstrap();
  const [searchParams, setSearchParams] = useSearchParams();
  const [filter, setFilter] = useState<VaultFilter>("all");
  const [engineFilter, setEngineFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [copied, setCopied] = useState(false);

  const models = useMemo(() => data?.models || [], [data]);
  const candidates = useMemo(() => data?.candidates || [], [data]);
  const registry = useMemo(() => data?.registry || [], [data]);

  const selectedId = useMemo(() => {
    const requested = Number(searchParams.get("model"));
    if (Number.isFinite(requested) && models.some((item) => item.id === requested)) return requested;
    const firstActive = models.find((item) => isActiveModel(item));
    return firstActive?.id ?? models[0]?.id ?? null;
  }, [models, searchParams]);

  const selected = models.find((item) => item.id === selectedId) || null;
  const engineOptions = useMemo(() => {
    const seen = new Set<string>(ENGINE_ORDER);
    for (const model of models) {
      const key = normalizeEngine(model.engine);
      if (key) seen.add(key);
    }
    return [...seen].sort((left, right) => {
      const leftIndex = ENGINE_ORDER.indexOf(left);
      const rightIndex = ENGINE_ORDER.indexOf(right);
      if (leftIndex !== -1 && rightIndex !== -1) return leftIndex - rightIndex;
      if (leftIndex !== -1) return -1;
      if (rightIndex !== -1) return 1;
      return left.localeCompare(right);
    });
  }, [models]);

  const engineCards = useMemo(
    () =>
      ENGINE_CARDS.map((card) => {
        const matching = models.filter((model) => normalizeEngine(model.engine) === card.engine);
        return {
          ...card,
          total: matching.length,
          active: matching.filter((model) => isActiveModel(model)),
        };
      }),
    [models],
  );

  const stats = useMemo(() => modelVaultStats(models), [models]);
  const variantEngines = useMemo(() => activeVariantEngines(models), [models]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return models.filter((model) => {
      if (filter === "active" && !isActiveModel(model)) return false;
      if (filter === "retired" && isActiveModel(model)) return false;
      if (filter === "attention" && !needsAttention(model, models)) return false;
      if (engineFilter !== "all" && normalizeEngine(model.engine) !== engineFilter) return false;
      if (needle) {
        const haystack = [
          model.engine,
          engineLabel(model.engine),
          model.version,
          model.validation_status,
          model.validation_note,
          model.dataset_name,
          model.provenance_source,
          model.path,
          model.sha256,
          model.id,
        ]
          .filter((value) => value !== null && value !== undefined)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [models, filter, engineFilter, search]);

  const selectModel = (id: number) => {
    const next = new URLSearchParams(searchParams);
    next.set("model", String(id));
    setSearchParams(next, { replace: true });
  };

  const copyHash = async (value: string | null) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* clipboard can be blocked */
    }
  };

  const exportManifest = async (model: Model) => {
    await api.exportReport(
      `${model.engine}-model-${model.id}-manifest.json`,
      JSON.stringify(
        model.manifest || {
          model_id: model.id,
          engine: model.engine,
          version: model.version,
          path: model.path,
          sha256: model.sha256,
          metrics: model.metrics,
          note: "No manifest file was linked when this database snapshot was generated.",
        },
        null,
        2,
      ),
      "application/json",
    );
  };

  if (isLoading) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center gap-2 text-sm text-mist-400">
        <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Loading model vault…
      </div>
    );
  }

  const activeCount = stats.active;
  const activeModel = selected && isActiveModel(selected) ? selected : null;

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Model Vault"
        title="Model registry & provenance"
        description="Every model artifact in the integrated database with its registered hash, actual hash verification, metrics, split strategy and manifest. Promotion is always an explicit analyst action and is never automatic."
        actions={
          <>
            <Pill tone="mint" icon={<Lock className="h-3 w-3" />}>immutable registry view</Pill>
            <Pill tone="slate">{registry.length} registry slot{registry.length === 1 ? "" : "s"}</Pill>
          </>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal>
          <StatCard
            label="Active model slots"
            value={formatNumber(activeCount)}
            hint={`${activeCount} active slot${activeCount === 1 ? "" : "s"} across ${stats.activeEngines} engine${stats.activeEngines === 1 ? "" : "s"} · ${stats.total} total on record · ${stats.retired} retired historical`}
            icon={<ShieldCheck className="h-4 w-4" />}
            tone="pulse"
          />
        </Reveal>
        <Reveal delay={0.03}>
          <StatCard
            label="Validated active slots"
            value={formatNumber(stats.activeValidated)}
            hint={`Active slots: ${stats.activeUnvalidated} unvalidated · ${stats.activeFailed} failed test${stats.activeNotRecorded ? ` · ${stats.activeNotRecorded} not recorded` : ""} · ${stats.retired} retired excluded`}
            icon={<BrainCircuit className="h-4 w-4" />}
            tone="mint"
          />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard
            label="Active hash / artifact issues"
            value={formatNumber(stats.hashIssues)}
            hint={
              stats.hashIssues > 0
                ? "Investigate failed active artifact verification before scoring"
                : `All ${stats.active} active artifacts match registered hashes${stats.supersededRetired > 0 ? ` · ${stats.supersededRetired} retired artifact${stats.supersededRetired === 1 ? "" : "s"} superseded by an active model` : ""}`
            }
            icon={stats.hashIssues > 0 ? <AlertTriangle className="h-4 w-4" /> : <Fingerprint className="h-4 w-4" />}
            tone={stats.hashIssues > 0 ? "coral" : "bronze"}
          />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard
            label="Candidate models"
            value={formatNumber(candidates.length)}
            hint="Trained candidates stay separate until explicitly reviewed"
            icon={<Boxes className="h-4 w-4" />}
            tone="violet"
          />
        </Reveal>
      </div>

      {variantEngines.length > 0 && (
        <p className="rounded-xl border border-white/6 bg-white/[0.018] px-3.5 py-2.5 text-[11px] leading-relaxed text-mist-400">
          Active slots include multiple schema variants for{" "}
          {variantEngines.map((item) => `${engineLabel(item.engine)} (${item.count} active slots)`).join(", ")}. Each active
          slot is listed, hash-checked and validated independently; the slot count is not a count of distinct engines.
        </p>
      )}

      <Reveal delay={0.03}>
        <Panel className="p-4" data-testid="engine-classification">
          <div className="flex flex-wrap items-end justify-between gap-2">
            <div>
              <div className="eyebrow">Engine classification</div>
              <p className="mt-1 max-w-3xl text-[11px] leading-relaxed text-mist-400">
                Four engine slots: three binary malicious/benign verdict engines and the family-only Behavior Trace
                classifier. Behavior Trace is always listed here, even when no trace model is registered or active.
              </p>
            </div>
            <Pill tone="slate">
              {engineCards.filter((card) => card.active.length > 0).length} of {engineCards.length} engines active
            </Pill>
          </div>
          <div className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {engineCards.map((card) => {
              const isTraceCard = card.engine === "trace";
              return (
                <div
                  key={card.engine}
                  data-testid={`engine-card-${card.engine}`}
                  className={cn(
                    "flex flex-col rounded-2xl border p-3.5",
                    isTraceCard
                      ? "border-mint-400/22 bg-mint-400/[0.045]"
                      : "border-white/6 bg-white/[0.02]",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <EngineBadge engine={card.engine} />
                    {card.active.length > 0 ? (
                      <Pill tone="mint" dot>
                        {card.active.length} active
                      </Pill>
                    ) : (
                      <Pill tone={isTraceCard ? "amber" : "slate"}>
                        {isTraceCard ? "no active model" : "not active"}
                      </Pill>
                    )}
                  </div>
                  <h3 className="mt-2.5 text-[12.5px] font-semibold leading-snug text-mist-50">{card.title}</h3>
                  <p className="mt-1 flex-1 text-[10.5px] leading-relaxed text-mist-400">{card.description}</p>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <Pill tone={isTraceCard ? "mint" : "slate"}>{card.scope}</Pill>
                    {card.total > 0 && (
                      <Pill tone="slate">
                        {card.total} on record
                      </Pill>
                    )}
                  </div>
                  {card.active.length > 0 ? (
                    <div className="mt-2 truncate font-mono text-[9.5px] text-mist-500">
                      Active: {card.active.map((model) => `#${model.id} ${model.version || "unversioned"}`).join(" · ")}
                    </div>
                  ) : (
                    <div className="mt-2 text-[10px] leading-relaxed text-mist-500">
                      {isTraceCard
                        ? "Extraction and saved history stay usable in Trace Lab; family scoring turns on only after a trace candidate is explicitly promoted."
                        : "No active model is registered for this engine."}
                    </div>
                  )}
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    {isTraceCard ? (
                      <Link to="/trace-lab" className="btn !py-1.5 !text-[11px]" data-testid="open-trace-lab-link">
                        <Fingerprint className="h-3.5 w-3.5" /> Open Trace Lab
                      </Link>
                    ) : (
                      <Link to="/test-bench" className="btn !py-1.5 !text-[11px]">
                        <BrainCircuit className="h-3.5 w-3.5" /> Test Bench
                      </Link>
                    )}
                    {card.total > 0 && (
                      <button
                        type="button"
                        className="btn btn-ghost !py-1.5 !text-[11px]"
                        onClick={() => setEngineFilter(card.engine)}
                      >
                        Show models
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      </Reveal>

      <div className="grid gap-5 xl:grid-cols-[minmax(300px,0.72fr)_minmax(0,1.28fr)]">
        {/* Model list */}
        <Reveal delay={0.04}>
          <Panel className="flex max-h-[760px] flex-col overflow-hidden">
            <div className="space-y-3 border-b border-white/6 p-4">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-mist-500" />
                <input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search models, versions, families, datasets…"
                  className="input !py-2 !pl-9 !text-xs"
                  aria-label="Search models"
                />
                {search && (
                  <button
                    type="button"
                    onClick={() => setSearch("")}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 text-mist-500 hover:text-mist-200"
                    aria-label="Clear search"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(["all", "active", "retired", "attention"] as const).map((value) => (
                  <button
                    key={value}
                    type="button"
                    onClick={() => setFilter(value)}
                    className={cn(
                      "rounded-lg border px-2.5 py-1 text-[10.5px] font-semibold transition",
                      filter === value
                        ? "border-pulse-400/30 bg-pulse-400/10 text-pulse-100"
                        : "border-white/6 bg-white/[0.02] text-mist-400 hover:text-mist-100",
                    )}
                  >
                    {value === "all" ? "All" : value === "active" ? "Active" : value === "retired" ? "Retired" : `Attention${stats.attention ? ` (${stats.attention})` : ""}`}
                  </button>
                ))}
              </div>
              <select
                value={engineFilter}
                onChange={(event) => setEngineFilter(event.target.value)}
                className="input !py-2 !text-xs"
                aria-label="Filter by engine"
              >
                <option value="all">All engines</option>
                {engineOptions.map((engine) => (
                  <option key={engine} value={engine}>{engineLabel(engine)}</option>
                ))}
              </select>
              <div className="text-[10.5px] text-mist-500">
                Showing {filtered.length} of {models.length} models
              </div>
            </div>

            <div className="scroll-slim flex-1 divide-y divide-white/[0.045] overflow-y-auto">
              {filtered.map((model) => {
                const status = hashStatus(model, models);
                const active = isActiveModel(model);
                const isSelected = selected?.id === model.id;
                return (
                  <button
                    key={model.id}
                    type="button"
                    onClick={() => selectModel(model.id)}
                    className={cn(
                      "block w-full px-4 py-3 text-left transition",
                      isSelected ? "bg-pulse-400/[0.075]" : "hover:bg-white/[0.025]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <EngineBadge engine={model.engine} />
                        <span className="truncate font-mono text-[10.5px] text-mist-200">
                          #{model.id} · {model.version || "unversioned"}
                        </span>
                      </div>
                      {active ? (
                        <Pill tone="mint" dot>active</Pill>
                      ) : (
                        <Pill tone="slate">retired</Pill>
                      )}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <ValidationBadge status={model.validation_status} />
                      <Pill
                        tone={status.tone}
                        icon={
                          status.state === "verified" ? (
                            <CheckCircle2 className="h-3 w-3" />
                          ) : status.tone === "coral" ? (
                            <XCircle className="h-3 w-3" />
                          ) : (
                            <ShieldQuestion className="h-3 w-3" />
                          )
                        }
                      >
                        {status.label}
                      </Pill>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[9.5px] text-mist-500">
                      <span>{model.dataset_name || "no dataset"}</span>
                      {typeof model.metrics?.accuracy === "number" && <span>acc {formatPercent(model.metrics.accuracy)}</span>}
                      {normalizeEngine(model.engine) === "trace" && typeof model.metrics?.class_count === "number" && (
                        <span>{formatNumber(model.metrics.class_count)} families</span>
                      )}
                      {model.trained_at && <span>{formatDateTime(model.trained_at)}</span>}
                    </div>
                  </button>
                );
              })}
              {filtered.length === 0 && (
                <div className="px-4 py-10 text-center text-xs text-mist-500">
                  No models match these filters.
                </div>
              )}
            </div>
          </Panel>
        </Reveal>

        {/* Detail */}
        <div className="min-w-0 space-y-5">
          {!selected ? (
            <EmptyState
              icon={<ShieldCheck className="h-6 w-6" />}
              title="No models in the vault"
              description="The integrated database has no model records. Sync a project workspace with trained models to inspect their provenance, or train a candidate in Training Studio."
            />
          ) : (
            <>
              <Reveal delay={0.05}>
                <ModelHeader
                  model={selected}
                  models={models}
                  active={Boolean(activeModel)}
                  copied={copied}
                  onCopy={copyHash}
                  onExport={() => void exportManifest(selected)}
                />
              </Reveal>

              <Reveal delay={0.07}>
                <RecordedMetrics model={selected} />
              </Reveal>

              <Reveal delay={0.09}>
                <Panel className="p-5">
                  <div className="eyebrow mb-3">Provenance & linkage</div>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <KeyValue label="Engine">{engineLabel(selected.engine)}</KeyValue>
                    <KeyValue label="Version" mono>{selected.version || "—"}</KeyValue>
                    <KeyValue label="Dataset">
                      {selected.dataset_id ? (
                        <Link to="/datasets" className="text-pulse-300 hover:text-pulse-200">
                          {selected.dataset_name || `Dataset #${selected.dataset_id}`}
                        </Link>
                      ) : (
                        selected.dataset_name || "not linked"
                      )}
                    </KeyValue>
                    <KeyValue label="Dataset SHA-256" mono>{selected.dataset_sha256 || "not recorded"}</KeyValue>
                    <KeyValue label="Training rows" mono>{selected.train_rows !== null ? formatNumber(selected.train_rows) : "—"}</KeyValue>
                    <KeyValue label="Test rows" mono>{selected.test_rows !== null ? formatNumber(selected.test_rows) : "—"}</KeyValue>
                    <KeyValue label="Feature schema" mono>{selected.feature_schema_version || "—"}</KeyValue>
                    <KeyValue label="Source commit" mono>
                      <span className="inline-flex items-center gap-1.5">
                        <GitCommitHorizontal className="h-3.5 w-3.5 text-mist-500" />
                        {selected.code_commit ? truncateMiddle(selected.code_commit, 12, 8) : "not recorded"}
                      </span>
                    </KeyValue>
                    <KeyValue label="Trained at" mono>{formatDateTime(selected.trained_at)}</KeyValue>
                    <KeyValue label="Activated at" mono>{formatDateTime(selected.registry?.activated_at)}</KeyValue>
                    <KeyValue label="Provenance source">{humanize(selected.provenance_source)}</KeyValue>
                    <KeyValue label="Retired at" mono>{formatDateTime(selected.retired_at)}</KeyValue>
                    {isMulticlassModel(selected) && (
                      <KeyValue label="Output scope">family-only · no benign/malicious verdict or risk score</KeyValue>
                    )}
                  </div>
                  {selected.provenance_note && (
                    <p className="mt-3 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[11px] leading-relaxed text-mist-400">
                      {selected.provenance_note}
                    </p>
                  )}
                  {selected.registry && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-mist-400">
                      <Pill tone="pulse">registry role: {selected.registry.role}</Pill>
                      <span className="font-mono text-[10px] text-mist-500">engine {selected.registry.engine}</span>
                    </div>
                  )}
                </Panel>
              </Reveal>

              <Reveal delay={0.11}>
                <div className="grid gap-4 lg:grid-cols-2">
                  <Panel className="p-4">
                    <div className="eyebrow mb-2 flex items-center gap-2"><FileJson className="h-3.5 w-3.5 text-pulse-300" /> Split record</div>
                    <JsonViewer label="Split strategy" value={selected.split || {}} maxHeight={260} />
                  </Panel>
                  <Panel className="p-4">
                    <div className="eyebrow mb-2 flex items-center gap-2"><Layers3 className="h-3.5 w-3.5 text-bronze-300" /> Trained parameters</div>
                    <JsonViewer label="Params" value={selected.params || {}} maxHeight={260} />
                  </Panel>
                </div>
              </Reveal>

              <Reveal delay={0.13}>
                <Panel className="p-4">
                  <JsonViewer
                    label={selected.manifest ? "Provenance manifest" : "Manifest unavailable"}
                    value={
                      selected.manifest || {
                        note: "No manifest file is linked for this model in the database snapshot.",
                        model_id: selected.id,
                        engine: selected.engine,
                        path: selected.path,
                        sha256: selected.sha256,
                      }
                    }
                    maxHeight={360}
                    defaultOpen={false}
                  />
                </Panel>
              </Reveal>
            </>
          )}
        </div>
      </div>

      {/* Candidate models */}
      <Reveal delay={0.12}>
        <Panel className="p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="eyebrow">Candidate registry · never auto-promoted</div>
              <h2 className="display mt-1 text-lg font-semibold text-mist-50">Candidate models ({candidates.length})</h2>
              <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-mist-400">
                Candidates produced by Training Studio are written to separate paths and listed here for review. They are not
                active models and cannot affect Test Bench or Machine Test until an analyst explicitly promotes them through
                the registry workflow. Behavior Trace candidates are family-only and are scored from Trace Lab once promoted.
              </p>
            </div>
            <Link to="/training" className="btn !py-1.5 !text-[11px]">
              <BrainCircuit className="h-3.5 w-3.5" /> Open Training Studio
            </Link>
          </div>
          {candidates.length === 0 ? (
            <div className="mt-4 rounded-xl border border-dashed border-white/8 px-4 py-8 text-center text-xs text-mist-500">
              No candidate models have been trained in this workspace.
            </div>
          ) : (
            <div className="mt-4 grid gap-3 md:grid-cols-2">
              {candidates.map((candidate) => {
                const traceCandidate =
                  normalizeEngine(candidate.engine) === "trace" ||
                  Boolean(candidate.manifest?.family_only);
                return (
                  <div key={candidate.candidate_id} className="rounded-2xl border border-white/6 bg-white/[0.02] p-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <EngineBadge engine={candidate.engine} />
                      <span className="break-all font-mono text-[10.5px] text-mist-200">{candidate.candidate_id}</span>
                      <StatusBadge status={candidate.status} />
                      {candidate.validation_status && <ValidationBadge status={candidate.validation_status} />}
                      {traceCandidate && <Pill tone="mint">family-only</Pill>}
                    </div>
                    <div className="mt-2 grid gap-2 sm:grid-cols-2">
                      <KeyValue label="Dataset SHA-256" mono>{candidate.dataset_sha256 || "—"}</KeyValue>
                      <KeyValue label="Created" mono>{formatDateTime(candidate.created_at)}</KeyValue>
                      <KeyValue label="Model path" mono>{candidate.model_path || "—"}</KeyValue>
                      <KeyValue label="Manifest" mono>{candidate.manifest_path || "—"}</KeyValue>
                    </div>
                    {candidate.metrics && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {typeof candidate.metrics.accuracy === "number" && <Pill tone="pulse">acc {formatPercent(candidate.metrics.accuracy)}</Pill>}
                        {typeof candidate.metrics.macro_f1 === "number" && <Pill tone="violet">macro F1 {formatPercent(candidate.metrics.macro_f1)}</Pill>}
                        {traceCandidate ? (
                          <>
                            {typeof candidate.metrics.weighted_f1 === "number" && (
                              <Pill tone="slate">weighted F1 {formatPercent(candidate.metrics.weighted_f1)}</Pill>
                            )}
                            {typeof candidate.metrics.top3_accuracy === "number" && (
                              <Pill tone="mint">top-3 {formatPercent(candidate.metrics.top3_accuracy)}</Pill>
                            )}
                            {typeof candidate.metrics.class_count === "number" && (
                              <Pill tone="bronze">{formatNumber(candidate.metrics.class_count)} families</Pill>
                            )}
                          </>
                        ) : (
                          typeof candidate.metrics.recall_malicious === "number" && (
                            <Pill tone="amber">recall {formatPercent(candidate.metrics.recall_malicious)}</Pill>
                          )
                        )}
                      </div>
                    )}
                    {(candidate.warnings || []).length > 0 && (
                      <ul className="mt-2 list-disc space-y-1 pl-4 text-[10.5px] leading-relaxed text-amber-200/90">
                        {(candidate.warnings || []).map((warning, index) => <li key={index}>{warning}</li>)}
                      </ul>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      </Reveal>
    </div>
  );
}

function RecordedMetrics({ model }: { model: Model }) {
  const metrics = model.metrics || {};
  const multiclass = isMulticlassModel(model);
  const perFamilyEntries = multiclass && metrics.per_family ? Object.entries(metrics.per_family) : [];
  const offDiagonal = metrics.confusion_top_offdiag || [];
  const validationNote = model.validation_note ? (
    <>
      {validationKind(model.validation_status) === "validated" ? (
        <ValidationScopeNotice note={model.validation_note} compact className="mt-4" />
      ) : (
        <ValidationWarningsNotice
          warnings={[model.validation_note]}
          title={
            ["failed", "unvalidated"].includes(validationKind(model.validation_status))
              ? "Validation warning"
              : "Validation note"
          }
          compact
          className="mt-4"
        />
      )}
    </>
  ) : null;

  return (
    <Panel className="p-5">
      <div className="eyebrow mb-3">
        {multiclass ? "Recorded validation metrics · family-only multiclass" : "Recorded validation metrics"}
      </div>
      {multiclass ? (
        <>
          <div className="mb-3 flex items-start gap-2 rounded-xl border border-mint-400/18 bg-mint-400/[0.04] px-3 py-2.5 text-[11px] leading-relaxed text-mist-300">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-300" />
            <span>
              <span className="font-semibold text-mist-100">Family-only classifier:</span> outputs rank malware-family
              probabilities among the classes seen in training. No benign/malicious verdict, threat level or risk score is
              defined for Behavior Trace, and it is not wired into Machine Test or Test Bench decisioning.
            </span>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["Accuracy", metrics.accuracy],
              ["Macro F1", metrics.macro_f1],
              ["Weighted F1", metrics.weighted_f1],
              ["Top-3 accuracy", metrics.top3_accuracy],
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-xl border border-white/6 bg-white/[0.02] px-3.5 py-3">
                <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{label}</div>
                <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metricValue(value)}</div>
              </div>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            <Pill tone="mint">
              {formatNumber(metrics.class_count ?? perFamilyEntries.length)} families
            </Pill>
            {typeof metrics.test_rows === "number" && (
              <Pill tone="slate">{formatNumber(metrics.test_rows)} test rows</Pill>
            )}
            {typeof metrics.confusion_offdiag_total === "number" && (
              <Pill tone="slate">{formatNumber(metrics.confusion_offdiag_total)} off-diagonal errors</Pill>
            )}
            <Pill tone="mint">family-only · no verdict or risk score</Pill>
          </div>
          {perFamilyEntries.length > 0 && (
            <div className="mt-4">
              <div className="eyebrow mb-2">Per-family metrics (as recorded)</div>
              <div className="scroll-slim max-h-[340px] overflow-auto rounded-xl border border-white/6">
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
                          <td className="max-w-[190px] truncate px-3 py-1.5 font-semibold text-mist-100" title={family}>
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
            </div>
          )}
          <div className="mt-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="eyebrow">Off-diagonal confusions (as recorded)</div>
              <span className="font-mono text-[10px] text-mist-500">
                {formatNumber(metrics.confusion_offdiag_total ?? 0)} misclassified samples
              </span>
            </div>
            {offDiagonal.length === 0 ? (
              <div className="rounded-xl border border-dashed border-white/8 px-3 py-3 text-[11px] text-mist-500">
                No off-diagonal family confusions are recorded for this model.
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
                Showing the top 12 of {formatNumber(offDiagonal.length)} recorded family-pair confusions; the full manifest is
                available below and in the exported manifest.
              </p>
            )}
          </div>
        </>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["Accuracy", metrics.accuracy],
              ["Macro F1", metrics.macro_f1],
              ["Malicious recall", metrics.recall_malicious],
              ["Malicious precision", metrics.precision_malicious],
              ["ROC AUC", metrics.roc_auc],
              ["PR AUC", metrics.pr_auc],
              ["Weighted F1", metrics.weighted_f1],
              ["Benign F1", metrics.f1_benign],
            ].map(([label, value]) => (
              <div key={String(label)} className="rounded-xl border border-white/6 bg-white/[0.02] px-3.5 py-3">
                <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{label}</div>
                <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metricValue(value)}</div>
              </div>
            ))}
          </div>
          {metrics.confusion_matrix && (
            <div className="mt-4">
              <div className="eyebrow mb-2">Confusion matrix (as recorded)</div>
              <div className="grid max-w-md grid-cols-3 gap-1.5 font-mono text-[11px]">
                <span />
                <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred benign</span>
                <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred malicious</span>
                <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual benign</span>
                <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">
                  {formatNumber(metrics.confusion_matrix.tn ?? 0)} <span className="text-[9px] text-mist-500">TN</span>
                </span>
                <span className="rounded-lg border border-white/6 bg-amber-400/[0.06] px-2 py-1.5 text-center text-amber-200">
                  {formatNumber(metrics.confusion_matrix.fp ?? 0)} <span className="text-[9px] text-mist-500">FP</span>
                </span>
                <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual malicious</span>
                <span className="rounded-lg border border-white/6 bg-coral-500/[0.07] px-2 py-1.5 text-center text-coral-200">
                  {formatNumber(metrics.confusion_matrix.fn ?? 0)} <span className="text-[9px] text-mist-500">FN</span>
                </span>
                <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">
                  {formatNumber(metrics.confusion_matrix.tp ?? 0)} <span className="text-[9px] text-mist-500">TP</span>
                </span>
              </div>
            </div>
          )}
        </>
      )}
      {validationNote}
    </Panel>
  );
}

function ModelHeader({
  model,
  models,
  active,
  copied,
  onCopy,
  onExport,
}: {
  model: Model;
  models: Model[];
  active: boolean;
  copied: boolean;
  onCopy: (value: string | null) => void;
  onExport: () => void;
}) {
  const status = hashStatus(model, models);
  const actual = model.artifact_sha256_actual;
  const historical = !isActiveModel(model);
  const traceModel = normalizeEngine(model.engine) === "trace";
  return (
    <Panel className="relative overflow-hidden p-5 sm:p-6">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_90%_0%,rgba(207,165,94,0.12),rgba(78,210,228,0.05)_45%,transparent_60%)]" />
      <div className="relative">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <EngineBadge engine={model.engine} />
              {active ? <Pill tone="mint" dot>ACTIVE IN REGISTRY</Pill> : <Pill tone="slate">retired · not active</Pill>}
              <ValidationBadge status={model.validation_status} />
              <Pill tone={status.tone}>
                {status.label}
              </Pill>
              {traceModel && <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>family-only · no verdict</Pill>}
            </div>
            <h1 className="display mt-2 break-words text-2xl font-semibold text-mist-50">
              {engineLabel(model.engine)} <span className="text-bronze-200">{model.version || `model #${model.id}`}</span>
            </h1>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-mist-500">
              <span>model #{model.id}</span>
              <span>·</span>
              <span>{model.path || "no artifact path"}</span>
            </div>
            <div className="mt-3 flex items-start gap-2 rounded-xl border border-white/6 bg-ink-950/45 px-3 py-2.5 text-[11px] leading-relaxed text-mist-300">
              {status.state === "verified" ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-mint-400" />
              ) : status.tone === "coral" ? (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-coral-400" />
              ) : (
                <ShieldQuestion className="mt-0.5 h-4 w-4 shrink-0 text-mist-400" />
              )}
              <span>
                <span className="font-semibold text-mist-100">{status.label}:</span> {status.detail}
              </span>
            </div>
          </div>
          {typeof model.metrics?.accuracy === "number" && (
            <div className="flex flex-col items-center">
              <ScoreDial
                value={Math.round(model.metrics.accuracy * 1000) / 10}
                label={traceModel ? "family acc." : "recorded acc."}
                size={126}
              />
            </div>
          )}
        </div>

        <div className="mt-4 grid gap-3 border-t border-white/6 pt-4 lg:grid-cols-2">
          <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">
                {historical ? "Registered SHA-256 (historical record)" : "Registered SHA-256"}
              </span>
              <button type="button" className="btn btn-ghost !px-2 !py-1 !text-[10px]" onClick={() => onCopy(model.sha256)}>
                {copied ? <CheckCircle2 className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />} {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <div className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-mist-200">{model.sha256 || "not recorded"}</div>
          </div>
          <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">Computed SHA-256 on disk</span>
              <Pill tone={status.tone}>
                {status.state === "verified"
                  ? "matches"
                  : status.state === "superseded"
                    ? "path reused by active model"
                    : status.tone === "coral"
                      ? "differs / missing"
                      : "unavailable"}
              </Pill>
            </div>
            <div className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-mist-200">
              {actual || (model.artifact_exists ? "hash not computed" : "artifact not found")}
            </div>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button type="button" className="btn !py-1.5 !text-[11px]" onClick={onExport}>
            <Download className="h-3.5 w-3.5" /> Export manifest
          </button>
          {active && (
            traceModel ? (
              <Link to="/trace-lab" className="btn !py-1.5 !text-[11px]">
                <Fingerprint className="h-3.5 w-3.5" /> Open Trace Lab
              </Link>
            ) : (
              <Link to="/test-bench" className="btn !py-1.5 !text-[11px]">
                <BrainCircuit className="h-3.5 w-3.5" /> Test in Test Bench
              </Link>
            )
          )}
          <span className="ml-auto inline-flex items-center gap-1.5 font-mono text-[10px] text-mist-500">
            <Lock className="h-3.5 w-3.5 text-mint-400" /> registry is never modified from this screen
          </span>
        </div>
      </div>
    </Panel>
  );
}
