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

  const models = data?.models || [];
  const candidates = data?.candidates || [];
  const registry = data?.registry || [];

  const selectedId = useMemo(() => {
    const requested = Number(searchParams.get("model"));
    if (Number.isFinite(requested) && models.some((item) => item.id === requested)) return requested;
    const firstActive = models.find((item) => isActiveModel(item));
    return firstActive?.id ?? models[0]?.id ?? null;
  }, [models, searchParams]);

  const selected = models.find((item) => item.id === selectedId) || null;
  const engines = useMemo(() => Array.from(new Set(models.map((item) => item.engine))).sort(), [models]);

  const stats = useMemo(() => modelVaultStats(models), [models]);
  const variantEngines = useMemo(() => activeVariantEngines(models), [models]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return models.filter((model) => {
      if (filter === "active" && !isActiveModel(model)) return false;
      if (filter === "retired" && isActiveModel(model)) return false;
      if (filter === "attention" && !needsAttention(model, models)) return false;
      if (engineFilter !== "all" && model.engine !== engineFilter) return false;
      if (needle) {
        const haystack = [
          model.engine,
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
          {variantEngines.map((item) => `${humanize(item.engine)} (${item.count} active slots)`).join(", ")}. Each active
          slot is listed, hash-checked and validated independently; the slot count is not a count of distinct engines.
        </p>
      )}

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
                  placeholder="Search models, versions, datasets…"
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
                {engines.map((engine) => (
                  <option key={engine} value={engine}>{humanize(engine)}</option>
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
              description="The integrated database has no model records. Sync a project workspace with trained models to inspect their provenance."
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
                <Panel className="p-5">
                  <div className="eyebrow mb-3">Recorded validation metrics</div>
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    {[
                      ["Accuracy", selected.metrics?.accuracy],
                      ["Macro F1", selected.metrics?.macro_f1],
                      ["Malicious recall", selected.metrics?.recall_malicious],
                      ["Malicious precision", selected.metrics?.precision_malicious],
                      ["ROC AUC", selected.metrics?.roc_auc],
                      ["PR AUC", selected.metrics?.pr_auc],
                      ["Weighted F1", selected.metrics?.weighted_f1],
                      ["Benign F1", selected.metrics?.f1_benign],
                    ].map(([label, value]) => (
                      <div key={String(label)} className="rounded-xl border border-white/6 bg-white/[0.02] px-3.5 py-3">
                        <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">{label}</div>
                        <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{metricValue(value)}</div>
                      </div>
                    ))}
                  </div>
                  {selected.metrics?.confusion_matrix && (
                    <div className="mt-4">
                      <div className="eyebrow mb-2">Confusion matrix (as recorded)</div>
                      <div className="grid max-w-md grid-cols-3 gap-1.5 font-mono text-[11px]">
                        <span />
                        <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred benign</span>
                        <span className="px-2 py-1 text-center text-[9px] uppercase tracking-wider text-mist-500">pred malicious</span>
                        <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual benign</span>
                        <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">
                          {formatNumber(selected.metrics.confusion_matrix.tn ?? 0)} <span className="text-[9px] text-mist-500">TN</span>
                        </span>
                        <span className="rounded-lg border border-white/6 bg-amber-400/[0.06] px-2 py-1.5 text-center text-amber-200">
                          {formatNumber(selected.metrics.confusion_matrix.fp ?? 0)} <span className="text-[9px] text-mist-500">FP</span>
                        </span>
                        <span className="px-2 py-1 text-right text-[9px] uppercase tracking-wider text-mist-500">actual malicious</span>
                        <span className="rounded-lg border border-white/6 bg-coral-500/[0.07] px-2 py-1.5 text-center text-coral-200">
                          {formatNumber(selected.metrics.confusion_matrix.fn ?? 0)} <span className="text-[9px] text-mist-500">FN</span>
                        </span>
                        <span className="rounded-lg border border-white/6 bg-mint-400/[0.06] px-2 py-1.5 text-center text-mint-200">
                          {formatNumber(selected.metrics.confusion_matrix.tp ?? 0)} <span className="text-[9px] text-mist-500">TP</span>
                        </span>
                      </div>
                    </div>
                  )}
                  {selected.validation_note && (
                    <>
                      {validationKind(selected.validation_status) === "validated" ? (
                        <ValidationScopeNotice note={selected.validation_note} compact className="mt-4" />
                      ) : (
                        <ValidationWarningsNotice
                          warnings={[selected.validation_note]}
                          title={
                            ["failed", "unvalidated"].includes(validationKind(selected.validation_status))
                              ? "Validation warning"
                              : "Validation note"
                          }
                          compact
                          className="mt-4"
                        />
                      )}
                    </>
                  )}
                </Panel>
              </Reveal>

              <Reveal delay={0.09}>
                <Panel className="p-5">
                  <div className="eyebrow mb-3">Provenance & linkage</div>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <KeyValue label="Engine">{humanize(selected.engine)}</KeyValue>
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
                the registry workflow.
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
              {candidates.map((candidate) => (
                <div key={candidate.candidate_id} className="rounded-2xl border border-white/6 bg-white/[0.02] p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <EngineBadge engine={candidate.engine} />
                    <span className="break-all font-mono text-[10.5px] text-mist-200">{candidate.candidate_id}</span>
                    <StatusBadge status={candidate.status} />
                    {candidate.validation_status && <ValidationBadge status={candidate.validation_status} />}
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
                      {typeof candidate.metrics.recall_malicious === "number" && <Pill tone="amber">recall {formatPercent(candidate.metrics.recall_malicious)}</Pill>}
                    </div>
                  )}
                  {(candidate.warnings || []).length > 0 && (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-[10.5px] leading-relaxed text-amber-200/90">
                      {(candidate.warnings || []).map((warning, index) => <li key={index}>{warning}</li>)}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}
        </Panel>
      </Reveal>
    </div>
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
            </div>
            <h1 className="display mt-2 break-words text-2xl font-semibold text-mist-50">
              {humanize(model.engine)} <span className="text-bronze-200">{model.version || `model #${model.id}`}</span>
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
              <ScoreDial value={Math.round(model.metrics.accuracy * 1000) / 10} label="recorded acc." size={126} />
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
            <Link to="/test-bench" className="btn !py-1.5 !text-[11px]">
              <BrainCircuit className="h-3.5 w-3.5" /> Test in Test Bench
            </Link>
          )}
          <span className="ml-auto inline-flex items-center gap-1.5 font-mono text-[10px] text-mist-500">
            <Lock className="h-3.5 w-3.5 text-mint-400" /> registry is never modified from this screen
          </span>
        </div>
      </div>
    </Panel>
  );
}
