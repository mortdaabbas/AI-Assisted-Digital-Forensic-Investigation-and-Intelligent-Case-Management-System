import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  Boxes,
  BrainCircuit,
  Clock3,
  Cpu,
  FileJson,
  FileSearch,
  Fingerprint,
  Layers3,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { Panel, Reveal, SectionHeader, EmptyState, KeyValue } from "@/components/ui/Card";
import {
  EngineBadge,
  EvaluationBadge,
  LabelBadge,
  Pill,
  SplitBadge,
  StatusBadge,
  ValidationBadge,
  VerdictBadge,
} from "@/components/ui/Badge";
import { RiskMeter, ScoreDial } from "@/components/ui/Meter";
import { JsonNumberGrid, JsonViewer } from "@/components/ui/JsonViewer";
import { formatBytes, formatDateTime, formatRisk, humanize, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { Feature, Run } from "@/types";

type DetailTab = "runs" | "features" | "alerts" | "evidence";

const TABS: Array<{ id: DetailTab; label: string }> = [
  { id: "runs", label: "Scoring runs" },
  { id: "features", label: "Feature sets" },
  { id: "alerts", label: "Alerts" },
  { id: "evidence", label: "Artefacts" },
];

function RunCard({ run, modelHref }: { run: Run; modelHref?: string | null }) {
  const reasons = Array.isArray(run.reasons) ? run.reasons : [];
  const [open, setOpen] = useState(false);
  const thresholdEntries = Object.entries(run.thresholds || {});
  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-wrap items-start justify-between gap-4 p-4 sm:p-5">
        <div className="flex min-w-0 items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/8 bg-ink-800/70 text-pulse-300">
            <Cpu className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <EngineBadge engine={run.engine} />
              <VerdictBadge verdict={run.verdict} />
              {run.evaluation_kind && <EvaluationBadge kind={run.evaluation_kind} />}
              {run.validation_status && <ValidationBadge status={run.validation_status} />}
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-mist-500">
              <span>run #{run.id}</span>
              {run.model_id !== null && run.model_id !== undefined ? (
                modelHref ? (
                  <Link to={modelHref} className="text-pulse-300 hover:text-pulse-200">model #{run.model_id}</Link>
                ) : (
                  <span>model #{run.model_id}</span>
                )
              ) : (
                <span>no model linked</span>
              )}
              <span>{formatDateTime(run.created_at)}</span>
              {run.model_version && <span>{run.model_version}</span>}
            </div>
            {run.reasons !== null && run.reasons !== undefined && !Array.isArray(run.reasons) && (
              <div className="mt-2 text-xs leading-relaxed text-mist-300">
                {typeof run.reasons === "string" ? run.reasons : JSON.stringify(run.reasons)}
              </div>
            )}
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="text-right">
            <div className="font-mono text-2xl font-semibold text-mist-50">{formatRisk(run.risk)}</div>
            <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-mist-500">Risk score</div>
          </div>
        </div>
      </div>

      <div className="grid gap-3 border-t border-white/5 px-4 py-3 sm:grid-cols-2 sm:px-5 lg:grid-cols-4">
        <KeyValue label="Probability" mono>
          {run.probability !== null && run.probability !== undefined ? `${(run.probability * 100).toFixed(2)}%` : "not recorded"}
        </KeyValue>
        <KeyValue label="Score source" mono>{run.score_source || "—"}</KeyValue>
        <KeyValue label="Feature version" mono>{run.feature_version || "—"}</KeyValue>
        <KeyValue label="Holdout check" mono>
          {run.holdout_kind || run.holdout_risk !== null ? (
            <span>
              {run.holdout_verdict || "—"} {run.holdout_risk !== null ? `· ${formatRisk(run.holdout_risk)}` : ""}
              {run.holdout_kind ? ` · ${run.holdout_kind}` : ""}
            </span>
          ) : (
            "—"
          )}
        </KeyValue>
      </div>

      <div className="border-t border-white/5 px-4 py-3 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <RiskMeter value={run.risk} size="sm" className="w-full max-w-md" />
          <div className="flex flex-wrap gap-1.5">
            {thresholdEntries.map(([key, value]) => (
              <span key={key} className="chip border-white/6 font-mono text-[9.5px] text-mist-400">
                {humanize(key)} {typeof value === "number" ? value.toFixed(0) : String(value)}
              </span>
            ))}
          </div>
        </div>
        {run.policy_adjustment && (
          <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-400/[0.06] px-3 py-2 text-[11px] leading-relaxed text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{run.policy_adjustment}</span>
          </div>
        )}
      </div>

      {reasons.length > 0 && (
        <div className="border-t border-white/5 px-4 py-3 sm:px-5">
          <div className="eyebrow mb-2">Recorded reasons ({reasons.length})</div>
          <div className="space-y-1.5">
            {reasons.slice(0, open ? reasons.length : 6).map((reason, index) => {
              const item = reason as Record<string, unknown>;
              return (
                <div key={index} className="flex flex-wrap items-center gap-2 rounded-lg border border-white/5 bg-white/[0.018] px-2.5 py-1.5 text-[11px]">
                  {item.process ? (
                    <>
                      <span className="font-mono text-mist-100">{String(item.process)}</span>
                      {item.pid !== undefined && <span className="font-mono text-mist-500">PID {String(item.pid)}</span>}
                      {item.verdict ? <VerdictBadge verdict={String(item.verdict)} /> : null}
                      {typeof item.score === "number" && <span className="ml-auto font-mono text-mist-300">score {item.score.toFixed(1)}</span>}
                    </>
                  ) : (
                    <span className="break-words text-mist-300">{typeof reason === "string" ? reason : JSON.stringify(reason)}</span>
                  )}
                </div>
              );
            })}
          </div>
          {reasons.length > 6 && (
            <button type="button" onClick={() => setOpen((value) => !value)} className="btn btn-ghost mt-2 !py-1 !text-[11px]">
              {open ? "Collapse reasons" : `Show all ${reasons.length} reasons`}
            </button>
          )}
        </div>
      )}

      <div className="border-t border-white/5 px-4 py-2.5 sm:px-5">
        <button type="button" onClick={() => setOpen((value) => !value)} className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200">
          {open ? "Hide run payload" : "Inspect config & raw payload"}
        </button>
        {open && (
          <div className="mt-3 grid gap-3 lg:grid-cols-2">
            <JsonViewer label="Run config" value={run.config || {}} maxHeight={260} />
            <JsonViewer label="Run reasons" value={run.reasons || {}} maxHeight={260} />
          </div>
        )}
      </div>
    </Panel>
  );
}

function FeatureCard({ feature }: { feature: Feature }) {
  const payload = feature.payload || {};
  const features = (payload.features as Record<string, unknown> | undefined) || {};
  const signals = (payload.signals as Record<string, unknown> | undefined) || {};
  const extraKeys = Object.keys(payload).filter(
    (key) => !["features", "signals", "feature_order", "raw_features"].includes(key),
  );
  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/5 p-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <EngineBadge engine={feature.engine} />
            <StatusBadge status={feature.feature_status || "unclassified"} />
            {feature.schema_version && <Pill tone="slate">{feature.schema_version}</Pill>}
            {feature.completeness !== null && feature.completeness !== undefined && (
              <Pill tone="pulse">{Math.round(feature.completeness * 100)}% complete</Pill>
            )}
          </div>
          <div className="mt-1.5 font-mono text-[10.5px] text-mist-500">
            feature #{feature.id} · case #{feature.case_id} · {formatDateTime(feature.created_at)}
          </div>
        </div>
        {feature.payload?.feature_coverage ? (
          <span className="chip border-pulse-400/20 text-pulse-200">coverage {String(feature.payload.feature_coverage)}</span>
        ) : null}
      </div>
      <div className="space-y-4 p-4">
        {Object.keys(signals).length > 0 && (
          <div>
            <div className="eyebrow mb-2">High-signal event counts</div>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(signals).map(([key, value]) => (
                <span
                  key={key}
                  className={cn(
                    "chip font-mono",
                    Number(value) > 0 ? "border-amber-400/25 bg-amber-400/[0.07] text-amber-200" : "border-white/6 text-mist-500",
                  )}
                >
                  {key} · {String(value)}
                </span>
              ))}
            </div>
          </div>
        )}
        {Object.keys(features).length > 0 && (
          <div>
            <div className="eyebrow mb-2">Feature vector ({Object.keys(features).length} values)</div>
            <JsonNumberGrid data={features} columns={2} />
          </div>
        )}
        {extraKeys.length > 0 && (
          <JsonViewer
            label="Stored payload"
            value={payload}
            maxHeight={280}
            defaultOpen={Object.keys(features).length === 0}
          />
        )}
        {Boolean(feature.missing) && (
          <div className="rounded-xl border border-amber-400/15 bg-amber-400/[0.04] px-3 py-2 text-[11px] text-amber-200">
            <span className="font-semibold">Missing / unavailable:</span>{" "}
            {Array.isArray(feature.missing) ? (feature.missing as unknown[]).join(", ") : JSON.stringify(feature.missing)}
          </div>
        )}
      </div>
    </Panel>
  );
}

export function CaseDetail() {
  const { caseId } = useParams();
  const id = Number(caseId);
  const { data, isLoading } = useBootstrap();
  const [tab, setTab] = useState<DetailTab>("runs");

  const item = useMemo(() => data?.cases.find((entry) => entry.id === id), [data, id]);
  const caseAlerts = useMemo(() => (data?.alerts || []).filter((alert) => alert.case_id === id), [data, id]);
  const caseArtifacts = useMemo(() => (data?.artifacts || []).filter((artifact) => artifact.case_id === id), [data, id]);
  const maxRisk = useMemo(
    () => (item ? item.runs.reduce((max, run) => Math.max(max, run.risk || 0), 0) : 0),
    [item],
  );

  if (isLoading) return <div className="p-8 text-center text-sm text-mist-400">Loading case dossier…</div>;

  if (!item) {
    return (
      <EmptyState
        icon={<FileSearch className="h-6 w-6" />}
        title="Case not found"
        description={`No dossier with id #${caseId} exists in the integrated case database. It may have been removed during a sync.`}
        action={
          <Link to="/cases" className="btn">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to cases
          </Link>
        }
      />
    );
  }

  const host = String(item.metadata?.hostname || item.metadata?.host || "—");
  const metadataEntries = Object.entries(item.metadata || {});
  const counts: Record<DetailTab, number> = {
    runs: item.runs.length,
    features: item.features.length,
    alerts: caseAlerts.length,
    evidence: caseArtifacts.length,
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link to="/cases" className="btn btn-ghost !px-2.5 !py-1.5 !text-xs">
          <ArrowLeft className="h-3.5 w-3.5" /> All cases
        </Link>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-mist-500">
          <span>case #{item.id}</span>
          <span>·</span>
          <span>{humanize(item.kind)}</span>
          <span>·</span>
          <span>created {formatDateTime(item.created_at)}</span>
        </div>
      </div>

      <Reveal>
        <Panel className="relative overflow-hidden p-5 sm:p-6">
          <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_90%_0%,rgba(78,210,228,0.13),transparent_55%)]" />
          <div className="relative flex flex-wrap items-start justify-between gap-6">
            <div className="min-w-0 flex-1">
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <Pill tone="slate" icon={<Fingerprint className="h-3 w-3" />}>
                  {item.kind === "capture" ? "Capture dossier" : "Case dossier"}
                </Pill>
                <VerdictBadge verdict={item.verdict} size="lg" />
                <LabelBadge label={item.label} />
                <SplitBadge role={item.split_role} />
              </div>
              <h1 className="display break-words text-2xl font-semibold text-mist-50 sm:text-3xl">{item.name}</h1>
              <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue label="Host / source">{host}</KeyValue>
                <KeyValue label="OS version">{item.os_version || "not recorded"}</KeyValue>
                <KeyValue label="Evidence root" mono>{item.source || "—"}</KeyValue>
                <KeyValue label="Capture window">
                  {String(item.metadata?.window_start || item.metadata?.window_end || "—")}
                  {item.metadata?.window_end ? ` → ${String(item.metadata.window_end)}` : ""}
                </KeyValue>
              </div>
              {item.notes && (
                <div className="mt-4 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5 text-xs leading-relaxed text-mist-300">
                  {item.notes}
                </div>
              )}
            </div>
            <div className="flex flex-col items-center gap-2">
              <ScoreDial value={item.runs.length ? maxRisk : null} label="max risk" size={150} />
              <div className="flex flex-wrap justify-center gap-1.5">
                {item.runs.length === 0 && <Pill tone="slate">No scoring runs</Pill>}
                {Array.from(new Set(item.runs.map((run) => run.engine))).map((engine) => (
                  <EngineBadge key={engine} engine={engine} />
                ))}
              </div>
            </div>
          </div>
        </Panel>
      </Reveal>

      <div className="flex flex-wrap items-center gap-2">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setTab(entry.id)}
            className={cn(
              "inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition",
              tab === entry.id
                ? "border-pulse-400/30 bg-pulse-400/10 text-pulse-100"
                : "border-white/7 bg-white/[0.02] text-mist-400 hover:border-white/14 hover:text-mist-100",
            )}
            aria-pressed={tab === entry.id}
          >
            {entry.label}
            <span className="rounded-md bg-white/[0.06] px-1.5 py-0.5 font-mono text-[10px] text-mist-300">{counts[entry.id]}</span>
          </button>
        ))}
      </div>

      {tab === "runs" && (
        <div className="space-y-4">
          {item.runs.length === 0 ? (
            <EmptyState icon={<Cpu className="h-6 w-6" />} title="No scoring runs" description="No engine has scored this dossier yet. Use Test Bench or the project pipeline to produce a run." />
          ) : (
            item.runs.map((run) => (
              <RunCard key={run.id} run={run} modelHref={run.model_id ? `/models?model=${run.model_id}` : null} />
            ))
          )}
        </div>
      )}

      {tab === "features" && (
        <div className="space-y-4">
          {item.features.length === 0 ? (
            <EmptyState icon={<Layers3 className="h-6 w-6" />} title="No feature sets stored" description="This dossier has no engine feature payloads in the integrated database." />
          ) : (
            item.features.map((feature) => <FeatureCard key={feature.id} feature={feature} />)
          )}
        </div>
      )}

      {tab === "alerts" && (
        <div className="space-y-4">
          {caseAlerts.length === 0 ? (
            <EmptyState icon={<ShieldAlert className="h-6 w-6" />} title="No analyst alerts" description="No alert rule fired for this dossier." />
          ) : (
            caseAlerts.map((alert) => (
              <Panel key={alert.id} className="p-4 sm:p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-coral-400/20 bg-coral-500/10 text-coral-300">
                      <ShieldAlert className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Pill tone={alert.severity === "HIGH" || alert.severity === "CRITICAL" ? "coral" : "amber"}>
                          {alert.severity || "info"}
                        </Pill>
                        {alert.engine && <EngineBadge engine={alert.engine} />}
                        {alert.verdict && <VerdictBadge verdict={alert.verdict} />}
                      </div>
                      <div className="mt-1.5 text-sm font-medium text-mist-100">{alert.message || "Alert"}</div>
                      <div className="mt-1 font-mono text-[10.5px] text-mist-500">
                        rule {alert.rule || "—"} · run #{alert.run_id ?? "—"} · {formatDateTime(alert.created_at)}
                      </div>
                    </div>
                  </div>
                  {typeof alert.risk === "number" && (
                    <div className="w-36">
                      <RiskMeter value={alert.risk} size="sm" />
                    </div>
                  )}
                </div>
                <div className="mt-3">
                  <JsonViewer label="Alert evidence" value={alert.evidence || {}} maxHeight={200} defaultOpen={false} />
                </div>
              </Panel>
            ))
          )}
        </div>
      )}

      {tab === "evidence" && (
        <div className="space-y-4">
          <SectionHeader
            eyebrow="Evidence locker"
            title="Indexed artefacts for this dossier"
            description={`${caseArtifacts.length} artefacts indexed · ${formatBytes(caseArtifacts.reduce((sum, artifact) => sum + (artifact.size_bytes || 0), 0))} total. Hashes are recorded at ingest time.`}
          />
          {caseArtifacts.length === 0 ? (
            <EmptyState icon={<Boxes className="h-6 w-6" />} title="No artefacts indexed" description="No evidence files are linked to this dossier." />
          ) : (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {caseArtifacts.map((artifact) => (
                <Panel key={artifact.id} className="p-3.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <FileJson className="h-4 w-4 shrink-0 text-pulse-300" />
                      <span className="truncate font-mono text-[11.5px] text-mist-100">{artifact.name}</span>
                    </div>
                    <Pill tone="slate">{artifact.ext || artifact.type || "file"}</Pill>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10px] text-mist-500">
                    <span>{humanize(artifact.family)}</span>
                    <span>·</span>
                    <span className="font-mono">{formatBytes(artifact.size_bytes)}</span>
                    <span>·</span>
                    <span>{artifact.created_at?.slice(0, 10)}</span>
                  </div>
                  <div className="mt-2 rounded-lg border border-white/5 bg-ink-950/50 px-2 py-1.5 font-mono text-[10px] text-mist-400" title={artifact.sha256 || ""}>
                    sha256 {truncateMiddle(artifact.sha256 || "not recorded", 16, 10)}
                  </div>
                  {Boolean(artifact.metadata?.note) && (
                    <div className="mt-2 text-[10.5px] leading-relaxed text-mist-500">{String(artifact.metadata.note)}</div>
                  )}
                </Panel>
              ))}
            </div>
          )}
          {metadataEntries.length > 0 && (
            <Panel className="p-4">
              <div className="eyebrow mb-3 flex items-center gap-2"><Sparkles className="h-3.5 w-3.5 text-bronze-300" /> Dossier metadata</div>
              <JsonViewer label="Case metadata" value={item.metadata} maxHeight={280} />
            </Panel>
          )}
        </div>
      )}

      {tab === "runs" && item.runs.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-white/6 bg-ink-900/40 px-4 py-3 text-[11px] text-mist-500">
          <span className="inline-flex items-center gap-2">
            <BrainCircuit className="h-3.5 w-3.5 text-violet-300" />
            Verdict thresholds preserved: 80 MALICIOUS · 65/55 SUSPICIOUS
          </span>
          <span className="inline-flex items-center gap-2 font-mono">
            <Clock3 className="h-3.5 w-3.5 text-pulse-300" /> {item.features.length} feature sets · {caseAlerts.length} alerts · {caseArtifacts.length} artefacts
          </span>
        </div>
      )}
    </div>
  );
}
