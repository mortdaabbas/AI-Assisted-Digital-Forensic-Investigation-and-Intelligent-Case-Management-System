import { Suspense, lazy, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  BrainCircuit,
  Database,
  FileSearch,
  Fingerprint,
  Flame,
  Gauge,
  Layers3,
  Loader2,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
} from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import { EngineBadge, LabelBadge, Pill, SplitBadge, ValidationBadge, VerdictBadge } from "@/components/ui/Badge";
import { RiskMeter } from "@/components/ui/Meter";
import { PolicyNotice } from "@/components/ui/Notices";
import { formatDateTime, formatNumber, humanize, relativeTime } from "@/lib/format";
import { graphLinkDescription, graphLinkLabel, runPolicyExplanation } from "@/lib/graph";
import { cn } from "@/lib/cn";
import type { GraphNode } from "@/types";

const Constellation = lazy(() => import("@/components/dashboard/Constellation"));

const VERDICT_DOT: Record<string, string> = {
  MALICIOUS: "bg-coral-400",
  SUSPICIOUS: "bg-amber-400",
  BENIGN: "bg-mint-400",
};

export function Dashboard() {
  const { data, isLoading, error, refetch } = useBootstrap();
  const navigate = useNavigate();
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const totalDatasetRows = useMemo(
    () => (data?.datasets || []).reduce((sum, item) => sum + (item.rows || 0), 0),
    [data],
  );
  const recentCases = useMemo(
    () => [...(data?.cases || [])].sort((a, b) => b.id - a.id).slice(0, 4),
    [data],
  );
  const alerts = useMemo(
    () => [...(data?.alerts || [])].sort((a, b) => (b.risk || 0) - (a.risk || 0)).slice(0, 5),
    [data],
  );
  const recentTimeline = useMemo(
    () =>
      [...(data?.timeline || [])]
        .sort((a, b) => String(b.start || b.timestamp || "").localeCompare(String(a.start || a.timestamp || "")))
        .slice(0, 6),
    [data],
  );
  const activeModels = useMemo(() => (data?.models || []).filter((model) => model.active), [data]);
  const activeEngineCount = useMemo(
    () => new Set(activeModels.map((model) => (model.engine || "unknown").toLowerCase())).size,
    [activeModels],
  );
  const selectedNode: GraphNode | undefined = useMemo(
    () => data?.graph.nodes.find((node) => node.id === selectedNodeId),
    [data, selectedNodeId],
  );
  const graphNodeById = useMemo(
    () => new Map((data?.graph.nodes || []).map((node) => [node.id, node])),
    [data],
  );
  const selectedNodeLinks = useMemo(
    () =>
      selectedNodeId
        ? (data?.graph.links || []).filter(
            (link) => link.source === selectedNodeId || link.target === selectedNodeId,
          )
        : [],
    [data, selectedNodeId],
  );
  const policyExplanation = useMemo(
    () => (selectedNode?.kind === "run" ? runPolicyExplanation(selectedNode) : null),
    [selectedNode],
  );

  if (isLoading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center gap-3 text-sm text-mist-400">
        <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Loading integrated case database…
      </div>
    );
  }

  if (error || !data) {
    return (
      <Panel className="p-8 text-center">
        <TriangleAlert className="mx-auto h-8 w-8 text-coral-400" />
        <div className="mt-3 text-sm font-semibold text-mist-100">Could not load the workstation database</div>
        <p className="mt-1 text-xs text-mist-400">{error instanceof Error ? error.message : "Unknown bootstrap error."}</p>
        <button type="button" className="btn mt-4" onClick={() => void refetch()}>Retry</button>
      </Panel>
    );
  }

  const { stats, health, sync, graph } = data;
  const verdictCounts = data.cases.reduce(
    (acc, item) => {
      const key = item.verdict || "UNSCORED";
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    },
    {} as Record<string, number>,
  );

  const openSelectedNode = () => {
    if (!selectedNode) return;
    const id = selectedNode.id.split(":")[1];
    if (selectedNode.kind === "case") navigate(`/cases/${id}`);
    else if (selectedNode.kind === "model") navigate(`/models?model=${id}`);
    else if (selectedNode.kind === "dataset") navigate("/datasets");
    else if (selectedNode.kind === "run") {
      const run = data.runs.find((item) => item.id === Number(id));
      if (run?.case_id) navigate(`/cases/${run.case_id}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Hero */}
      <Reveal>
        <Panel className="relative overflow-hidden p-5 sm:p-7">
          <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_85%_0%,rgba(78,210,228,0.16),transparent_50%),radial-gradient(ellipse_at_10%_100%,rgba(207,165,94,0.12),transparent_45%)]" />
          <div className="bg-grid-fine pointer-events-none absolute inset-0 opacity-40 [mask-image:linear-gradient(90deg,black,transparent_70%)]" />
          <div className="relative flex flex-wrap items-end justify-between gap-5">
            <div className="max-w-2xl">
              <div className="mb-2 inline-flex items-center gap-2">
                <Pill
                  tone={sync.state === "error" ? "coral" : sync.state === "syncing" ? "amber" : "mint"}
                  dot
                >
                  {data.preview ? "Preview snapshot" : sync.state === "syncing" ? "Syncing" : "Synced"}
                </Pill>
                <span className="font-mono text-[10px] text-mist-500">
                  {sync.last_synced_at ? `Synced ${relativeTime(sync.last_synced_at)}` : "Awaiting first sync"}
                </span>
              </div>
              <h1 className="display text-2xl font-semibold leading-tight text-mist-50 sm:text-3xl">
                Evidence <span className="text-gradient-pulse">constellation</span> &amp; case intelligence
              </h1>
              <p className="mt-2.5 max-w-xl text-sm leading-relaxed text-mist-400">
                {stats.cases} dossiers linked across {stats.runs} scoring runs, {stats.active_models} active model slots and{" "}
                {stats.datasets} datasets. {stats.alerts} analyst alerts recorded; every hash and provenance field is
                inspectable.
              </p>
              <div className="mt-4 flex flex-wrap gap-2">
                <Link to="/machine-test" className="btn btn-primary">
                  <Radar className="h-3.5 w-3.5" /> Run Machine Test
                </Link>
                <Link to="/training" className="btn">
                  <BrainCircuit className="h-3.5 w-3.5" /> Train a candidate
                </Link>
                <Link to="/test-bench" className="btn btn-ghost">
                  Test Bench <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </div>
            <div className="flex items-center gap-3 rounded-2xl border border-white/7 bg-ink-950/45 px-4 py-3">
              <div className={cn("flex h-10 w-10 items-center justify-center rounded-xl border", health.audit_ok ? "border-mint-400/25 bg-mint-400/10 text-mint-300" : "border-amber-400/25 bg-amber-400/10 text-amber-300")}>
                {health.audit_ok ? <ShieldCheck className="h-5 w-5" /> : <ShieldAlert className="h-5 w-5" />}
              </div>
              <div>
                <div className="text-[11px] font-semibold text-mist-100">
                  {health.audit_ok ? "Provenance audit clean" : `${health.audit.length} provenance issue${health.audit.length === 1 ? "" : "s"}`}
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-mist-500">
                  integrity {health.integrity} · schema v{health.schema_version}
                </div>
              </div>
            </div>
          </div>
        </Panel>
      </Reveal>

      {/* Stats */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal delay={0.03}>
          <StatCard
            label="Cases & captures"
            value={formatNumber(stats.cases)}
            hint={`${verdictCounts.MALICIOUS || 0} malicious · ${verdictCounts.SUSPICIOUS || 0} suspicious · ${verdictCounts.BENIGN || 0} benign`}
            icon={<FileSearch className="h-4 w-4" />}
            tone="pulse"
            onClick={() => navigate("/cases")}
          />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard
            label="Active model slots"
            value={formatNumber(stats.active_models)}
            hint={`${stats.models} total artifacts · ${stats.registry} registry slots${activeEngineCount ? ` · ${activeEngineCount} active engine${activeEngineCount === 1 ? "" : "s"}` : ""}`}
            icon={<ShieldCheck className="h-4 w-4" />}
            tone="bronze"
            onClick={() => navigate("/models")}
          />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard
            label="Training rows available"
            value={formatNumber(totalDatasetRows)}
            hint={`${stats.datasets} registered datasets · ${stats.documents} documents`}
            icon={<Database className="h-4 w-4" />}
            tone="violet"
            onClick={() => navigate("/datasets")}
          />
        </Reveal>
        <Reveal delay={0.12}>
          <StatCard
            label="Indexed artefacts"
            value={formatNumber(stats.artifacts)}
            hint={`${formatNumber(stats.features)} feature rows · ${formatNumber(stats.alerts)} alerts`}
            icon={<Layers3 className="h-4 w-4" />}
            tone="mint"
            onClick={() => navigate("/evidence")}
          />
        </Reveal>
      </div>

      {/* Constellation + side column */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.62fr)_minmax(320px,0.88fr)]">
        <Reveal delay={0.1} className="min-w-0">
          <Panel className="flex h-full min-h-[540px] flex-col overflow-hidden">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/6 px-5 py-4">
              <div>
                <div className="eyebrow">Live knowledge graph</div>
                <h2 className="display mt-1 text-lg font-semibold text-mist-50">3D Evidence Constellation</h2>
                <p className="mt-1 text-xs text-mist-400">
                  Drag to orbit · scroll to zoom · click a node to inspect its linkage.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[10px] text-mist-400">
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-coral-400" /> Malicious</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-amber-400" /> Suspicious</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-mint-400" /> Benign</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rotate-45 bg-bronze-300" /> Model</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rotate-45 bg-bronze-300/40" /> Retired model</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 bg-pulse-400" /> Run</span>
              </div>
            </div>

            <div className="relative min-h-[420px] flex-1">
              <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_50%_45%,rgba(19,42,69,0.5),transparent_65%)]" />
              <Suspense
                fallback={
                  <div className="flex h-full items-center justify-center gap-2 text-xs text-mist-400">
                    <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Initialising constellation…
                  </div>
                }
              >
                <Constellation
                  nodes={graph.nodes}
                  links={graph.links}
                  selectedId={selectedNodeId}
                  onSelect={setSelectedNodeId}
                />
              </Suspense>

              {selectedNode && (
                <div className="absolute bottom-4 left-4 right-4 z-10 mx-auto max-h-[calc(100%-2rem)] max-w-md overflow-y-auto rounded-2xl border border-pulse-400/20 bg-ink-950/90 p-3.5 shadow-2xl backdrop-blur-xl sm:left-4 sm:right-auto sm:w-[330px]">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="eyebrow text-[9px]">
                        {selectedNode.kind}
                        {selectedNode.kind === "model"
                          ? selectedNode.retired
                            ? " · retired"
                            : " · active"
                          : ""}
                      </div>
                      <div className="mt-1 truncate text-sm font-semibold text-mist-50">
                        {selectedNode.kind === "model" && selectedNode.model_id
                          ? `#${selectedNode.model_id} · `
                          : ""}
                        {selectedNode.label}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-ghost !px-2 !py-1 !text-[10px]"
                      onClick={() => setSelectedNodeId(null)}
                    >
                      Clear
                    </button>
                  </div>
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    {selectedNode.verdict && <VerdictBadge verdict={selectedNode.verdict} />}
                    {selectedNode.engine && <EngineBadge engine={selectedNode.engine} />}
                    {selectedNode.kind === "model" && <ValidationBadge status={selectedNode.validation} />}
                    {selectedNode.kind === "model" && selectedNode.retired && <Pill tone="slate">retired</Pill>}
                    {selectedNode.kind === "case" && <SplitBadge role={selectedNode.split_role} />}
                    {selectedNode.kind === "case" && <LabelBadge label={selectedNode.label_value} />}
                    {selectedNode.kind === "dataset" && (
                      <Pill tone="mint">{formatNumber(selectedNode.rows)} rows · {selectedNode.status}</Pill>
                    )}
                    {typeof selectedNode.risk === "number" && (
                      <span className="font-mono text-[10px] text-mist-400">risk {selectedNode.risk.toFixed(1)}</span>
                    )}
                    {typeof selectedNode.probability === "number" && (
                      <span className="font-mono text-[10px] text-mist-500">p {selectedNode.probability.toFixed(4)}</span>
                    )}
                  </div>
                  {selectedNode.kind === "run" && selectedNode.created_at && (
                    <div className="mt-2 font-mono text-[9.5px] text-mist-500">
                      captured {formatDateTime(selectedNode.created_at)}
                      {selectedNode.evaluation_kind ? ` · ${humanize(selectedNode.evaluation_kind)}` : ""}
                    </div>
                  )}
                  {selectedNode.kind === "model" && (
                    <div className="mt-2 space-y-1 font-mono text-[9.5px] text-mist-500">
                      {selectedNode.created_at && <div>registered {formatDateTime(selectedNode.created_at)}</div>}
                      {selectedNode.retired_at && <div>retired {formatDateTime(selectedNode.retired_at)}</div>}
                      {selectedNode.sha256 && (
                        <div className="truncate" title={selectedNode.sha256}>
                          sha256 {selectedNode.sha256.slice(0, 16)}…
                        </div>
                      )}
                    </div>
                  )}
                  {policyExplanation && (
                    <PolicyNotice adjustment={policyExplanation} compact className="mt-2.5" />
                  )}
                  {selectedNode.provenance_warning && (
                    <div className="mt-2.5 rounded-xl border border-amber-400/20 bg-amber-400/[0.055] px-3 py-2 text-[10.5px] leading-relaxed text-amber-100">
                      <div className="font-semibold text-amber-200">Historical provenance note</div>
                      <div className="mt-0.5">{selectedNode.provenance_warning}</div>
                    </div>
                  )}
                  {selectedNodeLinks.length > 0 && (
                    <div className="mt-2.5 space-y-1.5">
                      <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-mist-500">Links ({selectedNodeLinks.length})</div>
                      {selectedNodeLinks.slice(0, 5).map((link, index) => {
                        const otherId = link.source === selectedNode.id ? link.target : link.source;
                        const other = graphNodeById.get(otherId);
                        const description = graphLinkDescription(link);
                        return (
                          <button
                            key={`${link.source}-${link.target}-${link.kind}-${index}`}
                            type="button"
                            onClick={() => setSelectedNodeId(otherId)}
                            title={description || undefined}
                            className="block w-full rounded-lg border border-white/6 bg-white/[0.025] px-2.5 py-1.5 text-left transition hover:border-pulse-400/20 hover:bg-white/[0.045]"
                          >
                            <div className="font-mono text-[9.5px] text-pulse-200">{graphLinkLabel(link.kind)}</div>
                            <div className="truncate text-[10.5px] text-mist-300">{other?.label || otherId}</div>
                          </button>
                        );
                      })}
                      {selectedNodeLinks.length > 5 && (
                        <div className="text-[9.5px] text-mist-500">+{selectedNodeLinks.length - 5} more links in this graph</div>
                      )}
                    </div>
                  )}
                  {(selectedNode.kind === "case" || selectedNode.kind === "model" || selectedNode.kind === "dataset" || selectedNode.kind === "run") && (
                    <button type="button" onClick={openSelectedNode} className="btn btn-primary mt-3 !w-full !py-2 !text-xs">
                      Open {selectedNode.kind === "run" ? "parent case" : selectedNode.kind} <ArrowUpRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/6 px-5 py-2.5 font-mono text-[10px] text-mist-500">
              <span>{graph.nodes.length} nodes · {graph.links.length} links</span>
              <span>case → run → model → dataset · historical attribution &amp; retired models marked</span>
            </div>
          </Panel>
        </Reveal>

        <div className="flex min-w-0 flex-col gap-5">
          <Reveal delay={0.14}>
            <Panel className="p-4 sm:p-5">
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <div className="eyebrow">Signal feed</div>
                  <h3 className="display mt-0.5 text-base font-semibold text-mist-50">Highest-risk alerts</h3>
                </div>
                <Link to="/cases" className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200">
                  All cases
                </Link>
              </div>
              {alerts.length === 0 ? (
                <p className="rounded-xl border border-dashed border-white/8 px-3 py-6 text-center text-xs text-mist-500">
                  No alerts recorded yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {alerts.map((alert) => (
                    <Link
                      key={alert.id}
                      to={alert.case_id ? `/cases/${alert.case_id}` : "/cases"}
                      className="group flex items-start gap-3 rounded-xl border border-white/5 bg-white/[0.02] px-3 py-2.5 transition hover:border-pulse-400/20 hover:bg-white/[0.04]"
                    >
                      <span className="mt-1 flex h-6 w-6 shrink-0 items-center justify-center rounded-lg border border-coral-400/20 bg-coral-500/10 text-coral-300">
                        <Flame className="h-3 w-3" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="line-clamp-2 text-[11.5px] leading-snug text-mist-200 group-hover:text-mist-50">
                          {alert.message || alert.rule || "Alert"}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-mist-500">
                          <span>{alert.case_name || "Case"}</span>
                          {alert.engine && <span>· {alert.engine}</span>}
                          {typeof alert.risk === "number" && <span className="font-mono">· risk {alert.risk.toFixed(1)}</span>}
                        </div>
                      </div>
                      <span className="shrink-0 rounded-md border border-white/8 bg-white/[0.03] px-1.5 py-0.5 font-mono text-[9px] uppercase text-mist-400">
                        {alert.severity || "info"}
                      </span>
                    </Link>
                  ))}
                </div>
              )}
            </Panel>
          </Reveal>

          <Reveal delay={0.18}>
            <Panel className="flex-1 p-4 sm:p-5">
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <div className="eyebrow">Active registry</div>
                  <h3 className="display mt-0.5 text-base font-semibold text-mist-50">Deployed engines</h3>
                </div>
                <Link to="/models" className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200">
                  Model Vault
                </Link>
              </div>
              <div className="space-y-2.5">
                {activeModels.map((model) => (
                  <Link
                    key={model.id}
                    to={`/models?model=${model.id}`}
                    className="block rounded-xl border border-white/5 bg-white/[0.02] p-3 transition hover:border-bronze-300/25 hover:bg-white/[0.035]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <EngineBadge engine={model.engine} />
                        <span className="truncate font-mono text-[11px] text-mist-200">#{model.id} {model.version || "model"}</span>
                      </div>
                      <ValidationBadge status={model.validation_status} />
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-2 text-[10px] text-mist-500">
                      <span className="truncate">
                        {typeof model.metrics?.accuracy === "number"
                          ? `accuracy ${(model.metrics.accuracy * 100).toFixed(1)}%`
                          : "no holdout metrics recorded"}
                      </span>
                      <span className="inline-flex shrink-0 items-center gap-1 font-mono">
                        <span className={cn("h-1.5 w-1.5 rounded-full", model.artifact_exists ? "bg-mint-400" : "bg-coral-400")} />
                        {model.artifact_exists ? "artifact verified" : "artifact missing"}
                      </span>
                    </div>
                  </Link>
                ))}
                {activeModels.length === 0 && (
                  <p className="rounded-xl border border-dashed border-white/8 px-3 py-6 text-center text-xs text-mist-500">
                    No active models in the registry.
                  </p>
                )}
              </div>
            </Panel>
          </Reveal>
        </div>
      </div>

      {/* Recent cases + timeline */}
      <div className="grid gap-5 xl:grid-cols-2">
        <Reveal delay={0.12}>
          <Panel className="p-5">
            <SectionHeader
              eyebrow="Dossiers"
              title="Recent cases & captures"
              actions={
                <Link to="/cases" className="btn !py-1.5 !text-[11px]">
                  View all <ArrowRight className="h-3 w-3" />
                </Link>
              }
            />
            <div className="mt-4 space-y-2.5">
              {recentCases.map((item) => (
                <Link
                  key={item.id}
                  to={`/cases/${item.id}`}
                  className="group flex flex-wrap items-center gap-3 rounded-xl border border-white/5 bg-white/[0.018] px-3.5 py-3 transition hover:border-pulse-400/25 hover:bg-white/[0.035]"
                >
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/8 bg-ink-800/70 text-mist-300">
                    <Fingerprint className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-[13px] font-semibold text-mist-100 group-hover:text-mist-50">{item.name}</span>
                      <LabelBadge label={item.label} />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      {item.runs.slice(0, 3).map((run) => (
                        <span key={run.id} className="inline-flex items-center gap-1 rounded-md border border-white/6 bg-white/[0.025] px-1.5 py-0.5 font-mono text-[9.5px] text-mist-400">
                          <span className={cn("h-1.5 w-1.5 rounded-full", VERDICT_DOT[run.verdict || ""] || "bg-mist-500")} />
                          {run.engine} · {run.verdict || "unscored"}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <VerdictBadge verdict={item.verdict} />
                    <ArrowUpRight className="h-3.5 w-3.5 text-mist-600 transition group-hover:text-pulse-300" />
                  </div>
                </Link>
              ))}
              {recentCases.length === 0 && (
                <p className="rounded-xl border border-dashed border-white/8 px-3 py-6 text-center text-xs text-mist-500">
                  No cases in the integrated database.
                </p>
              )}
            </div>
          </Panel>
        </Reveal>

        <Reveal delay={0.16}>
          <Panel className="p-5">
            <SectionHeader
              eyebrow="Chronology"
              title="Latest timeline activity"
              actions={
                <Link to="/timeline" className="btn !py-1.5 !text-[11px]">
                  Timeline <ArrowRight className="h-3 w-3" />
                </Link>
              }
            />
            <div className="relative mt-4 space-y-3 pl-4">
              <span className="absolute bottom-2 left-[5px] top-2 w-px bg-gradient-to-b from-pulse-400/40 via-white/10 to-transparent" />
              {recentTimeline.map((event) => (
                <div key={event.id} className="relative">
                  <span
                    className={cn(
                      "absolute -left-4 top-1.5 h-2.5 w-2.5 rounded-full border-2 border-ink-900",
                      event.kind === "capture" ? "bg-bronze-300" : VERDICT_DOT[event.verdict || ""] || "bg-mist-500",
                    )}
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {event.case_name ? (
                          event.case_id ? (
                            <Link to={`/cases/${event.case_id}`} className="text-[12px] font-semibold text-mist-100 hover:text-pulse-200">
                              {event.case_name}
                            </Link>
                          ) : (
                            <span className="text-[12px] font-semibold text-mist-100">{event.case_name}</span>
                          )
                        ) : (
                          <span className="text-[12px] font-semibold text-mist-100">Capture</span>
                        )}
                        {event.kind === "capture" ? (
                          <Pill tone="bronze">capture window</Pill>
                        ) : (
                          <Pill tone={event.engine === "eventlog" ? "pulse" : event.engine === "memory" ? "violet" : "bronze"}>
                            {event.engine} run
                          </Pill>
                        )}
                        {event.verdict && <VerdictBadge verdict={event.verdict} />}
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-mist-500">
                        {event.start || event.timestamp || "time unknown"}
                        {event.end ? ` → ${event.end}` : ""}
                      </div>
                    </div>
                    {typeof event.risk === "number" && (
                      <div className="w-28">
                        <RiskMeter value={event.risk} size="sm" />
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {recentTimeline.length === 0 && (
                <p className="text-xs text-mist-500">No timeline activity recorded.</p>
              )}
            </div>
          </Panel>
        </Reveal>
      </div>

      <Reveal delay={0.2}>
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-white/6 bg-ink-900/40 px-4 py-3 text-[11px] text-mist-500">
          <span className="inline-flex items-center gap-2">
            <Sparkles className="h-3.5 w-3.5 text-bronze-300" />
            Decision thresholds preserved: <span className="font-mono text-mist-300">80 MALICIOUS</span> ·{" "}
            <span className="font-mono text-mist-300">65 / 55 SUSPICIOUS</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <Gauge className="h-3.5 w-3.5 text-pulse-300" />
            {data.workspace.mode === "preview" ? "Browser preview snapshot" : `Workspace · ${data.workspace.path}`}
          </span>
        </div>
      </Reveal>
    </div>
  );
}

export { Activity };
