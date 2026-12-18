import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Copy,
  Database,
  Download,
  FileCheck2,
  FileWarning,
  Fingerprint,
  GitCommitHorizontal,
  HeartPulse,
  History,
  Link2,
  ListChecks,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
  XCircle,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { EmptyState, Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import { Pill, StatusDot } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { buildReportHtml } from "@/lib/report";
import { formatDateTime, formatNumber, humanize, relativeTime, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { AuditIssue, AuditLogEntry } from "@/types";

const STAT_TABLES: Array<{ key: string; table: string; label: string }> = [
  { key: "cases", table: "cases", label: "Cases" },
  { key: "runs", table: "runs", label: "Runs" },
  { key: "models", table: "models", label: "Models" },
  { key: "datasets", table: "datasets", label: "Datasets" },
  { key: "documents", table: "documents", label: "Documents" },
  { key: "features", table: "features", label: "Features" },
  { key: "alerts", table: "alerts", label: "Alerts" },
  { key: "artifacts", table: "artifacts", label: "Artifacts" },
  { key: "feature_values", table: "feature_values", label: "Feature values" },
  { key: "scans", table: "ws_scans", label: "Scans" },
  { key: "candidates", table: "ws_candidates", label: "Candidates" },
];

function issueTitle(issue: AuditIssue): string {
  return humanize(String(issue.kind || "audit issue"));
}

function issueContext(issue: AuditIssue): string[] {
  const parts: string[] = [];
  if (issue.case_id !== undefined && issue.case_id !== null) parts.push(`case #${issue.case_id}`);
  if (issue.run_id !== undefined && issue.run_id !== null) parts.push(`run #${issue.run_id}`);
  if (issue.model_id !== undefined && issue.model_id !== null) parts.push(`model #${issue.model_id}`);
  return parts;
}

export function AuditHealth() {
  const { data, isLoading, isFetching, refetch } = useBootstrap();
  const [logSearch, setLogSearch] = useState("");
  const [kindFilter, setKindFilter] = useState("all");
  const [selectedEntryId, setSelectedEntryId] = useState<number | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const chainQuery = useQuery({
    queryKey: ["audit-chain", data?.health?.seed_sha256, data?.audit_log?.length],
    queryFn: () => api.verifyAuditChain(),
    enabled: Boolean(data),
    staleTime: 30_000,
    retry: 1,
  });

  const stats = data?.stats;
  const health = data?.health;
  const auditLog = useMemo(
    () => [...(data?.audit_log || [])].sort((a, b) => b.id - a.id),
    [data],
  );
  const auditIssues = health?.audit || [];
  const preview = Boolean(data?.preview || !api.isTauri());

  const kindCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const entry of auditLog) counts.set(entry.kind, (counts.get(entry.kind) || 0) + 1);
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [auditLog]);

  const filteredLog = useMemo(() => {
    const needle = logSearch.trim().toLowerCase();
    return auditLog.filter((entry) => {
      if (kindFilter !== "all" && entry.kind !== kindFilter) return false;
      if (!needle) return true;
      return [entry.kind, entry.subject, entry.ts, entry.id, JSON.stringify(entry.detail || {})]
        .filter((value) => value !== null && value !== undefined)
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [auditLog, logSearch, kindFilter]);

  const selectedEntry: AuditLogEntry | null =
    filteredLog.find((entry) => entry.id === selectedEntryId) || filteredLog[0] || null;

  const statChecks = useMemo(() => {
    if (!data || !stats) return [];
    return STAT_TABLES.map((item) => {
      const expected = Number(stats[item.key as keyof typeof stats] ?? 0);
      const table = data.tables.find((entry) => entry.name === item.table);
      const recorded = table ? table.row_count : null;
      return {
        ...item,
        expected,
        recorded,
        ok: recorded === expected,
        available: Boolean(table),
      };
    });
  }, [data, stats]);

  const countMismatches = statChecks.filter((item) => item.available && !item.ok).length;
  const chain = chainQuery.data;
  const chainOk = chain ? chain.ok : null;
  const issueCount = auditIssues.length;
  const integrityOk = health?.integrity === "ok";
  const fkOk = (health?.foreign_key_issues ?? 0) === 0;
  const healthy = integrityOk && fkOk && issueCount === 0 && countMismatches === 0 && chainOk !== false;

  const copyText = async (key: string, value: string | null | undefined) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied((current) => (current === key ? null : current)), 1400);
    } catch {
      /* clipboard can be blocked */
    }
  };

  const exportJson = async () => {
    if (!data) return;
    await api.exportReport(
      `workstation-health-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(
        {
          exported_at: new Date().toISOString(),
          app: data.app,
          workspace: data.workspace,
          sync: data.sync,
          health: data.health,
          stats: data.stats,
          audit_chain: chain || null,
          stat_checks: statChecks,
          audit_log: auditLog,
        },
        null,
        2,
      ),
      "application/json",
    );
  };

  const exportHtml = async () => {
    if (!data || !health || !stats) return;
    const html = buildReportHtml({
      title: "Workstation Health & Audit Report",
      subtitle: `${data.workspace.name} · ${data.workspace.mode} workspace`,
      generatedAt: formatDateTime(new Date().toISOString()),
      accent: healthy ? "mint" : health.audit_ok && integrityOk ? "amber" : "coral",
      sections: [
        {
          heading: "Health summary",
          rows: [
            ["Overall status", healthy ? "Healthy" : "Needs attention"],
            ["SQLite integrity", String(health.integrity)],
            ["Foreign key issues", String(health.foreign_key_issues)],
            ["Schema version", String(health.schema_version)],
            ["Provenance audit issues", String(issueCount)],
            ["Stat count mismatches", String(countMismatches)],
            ["Audit chain", chain ? `${chain.ok ? "OK" : "BROKEN"} — ${chain.detail}` : "not checked"],
            ["Seed SHA-256", String(health.seed_sha256)],
            ["Source commit", String(data.sync.source_commit || "not recorded")],
          ],
        },
        {
          heading: "Workspace statistics",
          rows: Object.entries(stats).map(([key, value]) => [humanize(key), formatNumber(value)]),
        },
        {
          heading: "Provenance audit issues",
          json: auditIssues,
        },
        {
          heading: "Audit trail",
          json: auditLog,
        },
      ],
    });
    await api.exportReport(`workstation-health-${new Date().toISOString().slice(0, 10)}.html`, html, "text/html");
  };

  if (isLoading || !data || !health || !stats) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center gap-2 text-sm text-mist-400">
        <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Checking workstation health…
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="System · Integrity, provenance & audit"
        title="Audit & Health"
        description="Live integrity checks over the integrated SQLite database, provenance rules over scoring outputs, seed hash verification and the append-only hash-chained audit trail. Anything broken is shown explicitly — never auto-repaired silently."
        actions={
          <>
            <Pill tone={healthy ? "mint" : "amber"} icon={healthy ? <ShieldCheck className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}>
              {healthy ? "all checks pass" : "attention required"}
            </Pill>
            <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => { void refetch(); void chainQuery.refetch(); }}>
              <RefreshCw className={cn("h-3.5 w-3.5", (isFetching || chainQuery.isFetching) && "animate-spin")} /> Re-run checks
            </button>
          </>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal>
          <StatCard
            label="SQLite integrity"
            value={integrityOk ? "OK" : "FAILED"}
            hint={`Schema version ${health.schema_version} · foreign-key issues ${health.foreign_key_issues}`}
            icon={integrityOk && fkOk ? <HeartPulse className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
            tone={integrityOk && fkOk ? "mint" : "coral"}
          />
        </Reveal>
        <Reveal delay={0.03}>
          <StatCard
            label="Provenance audit"
            value={issueCount === 0 ? "0 issues" : `${issueCount} issue${issueCount === 1 ? "" : "s"}`}
            hint={issueCount === 0 ? "Runs and models satisfy recorded provenance rules" : "Inspect the findings listed below"}
            icon={issueCount === 0 ? <FileCheck2 className="h-4 w-4" /> : <FileWarning className="h-4 w-4" />}
            tone={issueCount === 0 ? "pulse" : "coral"}
          />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard
            label="Count reconciliation"
            value={countMismatches === 0 ? "Matched" : `${countMismatches} mismatch`}
            hint={`${statChecks.filter((item) => item.available).length} summary statistics checked against tables`}
            icon={<ListChecks className="h-4 w-4" />}
            tone={countMismatches === 0 ? "bronze" : "coral"}
          />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard
            label="Audit chain"
            value={chainQuery.isLoading ? "Checking…" : chain ? (chain.ok ? "Intact" : "Broken") : "Unverified"}
            hint={chain ? `${formatNumber(chain.entries)} entries · ${chain.verified_hashes ? "hashes recomputed" : "link continuity"}` : chainQuery.error instanceof Error ? chainQuery.error.message : "No verification result"}
            icon={chainOk === false ? <XCircle className="h-4 w-4" /> : <Link2 className="h-4 w-4" />}
            tone={chainOk === false ? "coral" : chainOk ? "mint" : "slate"}
          />
        </Reveal>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        {/* Left: checks */}
        <div className="space-y-5">
          <Reveal delay={0.04}>
            <Panel className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ListChecks className="h-4 w-4 text-pulse-300" />
                  <h2 className="text-sm font-semibold text-mist-50">Integrity & reconciliation checks</h2>
                </div>
                <span className="font-mono text-[10px] text-mist-500">{data.workspace.mode} workspace</span>
              </div>
              <div className="mt-4 space-y-2">
                {[
                  { label: "PRAGMA integrity_check", detail: `Result: ${health.integrity}`, ok: integrityOk, icon: Database },
                  { label: "PRAGMA foreign_key_check", detail: `${health.foreign_key_issues} violation${health.foreign_key_issues === 1 ? "" : "s"}`, ok: fkOk, icon: Link2 },
                  { label: "Provenance rules", detail: issueCount === 0 ? "No violated run/model provenance rules" : `${issueCount} finding${issueCount === 1 ? "" : "s"} to review`, ok: issueCount === 0, icon: ShieldCheck },
                  {
                    label: "Summary statistics",
                    detail: countMismatches === 0 ? "All available table counts match workspace statistics" : `${countMismatches} statistic${countMismatches === 1 ? "" : "s"} differ from table row counts`,
                    ok: countMismatches === 0,
                    icon: Activity,
                  },
                ].map((check) => {
                  const Icon = check.icon;
                  return (
                    <div key={check.label} className="flex items-start gap-3 rounded-xl border border-white/6 bg-white/[0.018] px-3.5 py-3">
                      <span className={cn("mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border", check.ok ? "border-mint-400/20 bg-mint-400/[0.07] text-mint-300" : "border-coral-400/20 bg-coral-500/[0.07] text-coral-300")}>
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[12px] font-semibold text-mist-100">{check.label}</span>
                          <span className={cn("inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider", check.ok ? "text-mint-300" : "text-coral-300")}>
                            {check.ok ? <CheckCircle2 className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
                            {check.ok ? "pass" : "attention"}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] leading-relaxed text-mist-400">{check.detail}</div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {chain && (
                <div className={cn("mt-4 flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-[11px] leading-relaxed", chain.ok ? "border-mint-400/15 bg-mint-400/[0.04] text-mist-300" : "border-coral-400/25 bg-coral-500/[0.07] text-coral-200")}>
                  {chain.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-mint-400" /> : <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-coral-400" />}
                  <div>
                    <div className={cn("font-semibold", chain.ok ? "text-mint-200" : "text-coral-200")}>
                      Append-only audit chain {chain.ok ? "intact" : "failed verification"}
                      {chain.broken_at !== null && chain.broken_at !== undefined ? ` at entry #${chain.broken_at}` : ""}
                    </div>
                    <div className="mt-0.5">{chain.detail}</div>
                    {chainQuery.isError && (
                      <div className="mt-1 text-amber-200">
                        Verification command failed: {chainQuery.error instanceof Error ? chainQuery.error.message : String(chainQuery.error)}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <div className="mt-4 border-t border-white/6 pt-4">
                <div className="eyebrow mb-2.5">Seed & data lineage</div>
                <div className="grid gap-2.5 sm:grid-cols-2">
                  <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 px-3 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Seed DB SHA-256</span>
                      <button type="button" className="inline-flex items-center gap-1 text-[9.5px] text-mist-400 hover:text-pulse-200" onClick={() => void copyText("seed", health.seed_sha256)}>
                        {copied === "seed" ? <CheckCircle2 className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />}
                        {copied === "seed" ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <div className="mt-1 break-all font-mono text-[10px] leading-relaxed text-mist-300">{health.seed_sha256 || "not recorded"}</div>
                  </div>
                  <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 px-3 py-2.5">
                    <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Source commit</div>
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-[10px] text-mist-300">
                      <GitCommitHorizontal className="h-3.5 w-3.5 text-mist-500" />
                      {data.sync.source_commit ? truncateMiddle(data.sync.source_commit, 14, 10) : "not recorded"}
                    </div>
                    <div className="mt-1 text-[10px] text-mist-500">Last synced {relativeTime(data.sync.last_synced_at)}</div>
                  </div>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportJson()}>
                  <Download className="h-3.5 w-3.5" /> Export health JSON
                </button>
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportHtml()}>
                  <FileCheck2 className="h-3.5 w-3.5" /> Export HTML report
                </button>
              </div>
            </Panel>
          </Reveal>

          <Reveal delay={0.07}>
            <Panel className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className={cn("h-4 w-4", issueCount === 0 ? "text-mint-400" : "text-amber-300")} />
                  <h2 className="text-sm font-semibold text-mist-50">Provenance findings ({issueCount})</h2>
                </div>
                <Pill tone={issueCount === 0 ? "mint" : "amber"}>{issueCount === 0 ? "none" : "review"}</Pill>
              </div>
              {issueCount === 0 ? (
                <div className="mt-3 flex items-start gap-2.5 rounded-xl border border-mint-400/15 bg-mint-400/[0.035] px-3.5 py-3 text-[11px] leading-relaxed text-mist-300">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-400" />
                  <span>
                    The project provenance audit checked model links, dataset references, ground-truth labels and split
                    metadata on every recorded run and found no violations.
                  </span>
                </div>
              ) : (
                <div className="mt-3 space-y-2">
                  {auditIssues.map((issue, index) => {
                    const context = issueContext(issue);
                    return (
                      <div key={`${issue.kind}-${index}`} className="rounded-xl border border-amber-400/20 bg-amber-400/[0.04] p-3.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <AlertTriangle className="h-3.5 w-3.5 text-amber-300" />
                          <span className="text-[12px] font-semibold text-amber-100">{issueTitle(issue)}</span>
                          {context.map((part) => (
                            <span key={part} className="chip border-amber-400/15 font-mono text-[9.5px] text-amber-200">{part}</span>
                          ))}
                        </div>
                        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-300">{String(issue.detail || "No detail recorded.")}</p>
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </Reveal>

          <Reveal delay={0.09}>
            <Panel className="p-5">
              <div className="mb-3 flex items-center gap-2">
                <ListChecks className="h-4 w-4 text-bronze-300" />
                <h2 className="text-sm font-semibold text-mist-50">Statistic reconciliation</h2>
              </div>
              <div className="grid gap-1.5 sm:grid-cols-2">
                {statChecks.map((check) => (
                  <div key={check.key} className="flex items-center gap-2 rounded-lg border border-white/5 bg-white/[0.018] px-2.5 py-1.5 text-[10.5px]">
                    {!check.available ? (
                      <CircleSlash className="h-3 w-3 shrink-0 text-mist-600" />
                    ) : check.ok ? (
                      <CheckCircle2 className="h-3 w-3 shrink-0 text-mint-400" />
                    ) : (
                      <XCircle className="h-3 w-3 shrink-0 text-coral-400" />
                    )}
                    <span className="min-w-0 flex-1 truncate text-mist-300">{check.label}</span>
                    <span className="font-mono text-mist-500">
                      {check.available ? (check.ok ? formatNumber(check.expected) : `${formatNumber(check.expected)} ≠ ${formatNumber(check.recorded ?? 0)}`) : "table n/a"}
                    </span>
                  </div>
                ))}
              </div>
            </Panel>
          </Reveal>
        </div>

        {/* Right: audit trail */}
        <div className="min-w-0 space-y-5">
          <Reveal delay={0.05}>
            <Panel className="flex flex-col overflow-hidden">
              <div className="border-b border-white/6 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-pulse-300" />
                    <h2 className="text-sm font-semibold text-mist-50">Hash-chained audit trail ({auditLog.length})</h2>
                  </div>
                  {preview && <Pill tone="bronze">preview snapshot</Pill>}
                </div>
                <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                  Append-only record of syncs, analyst labels, staged datasets, training jobs, workspace changes and update
                  checks. Each entry stores the previous entry hash and its own SHA-256 over the canonical entry content.
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <div className="relative min-w-[180px] flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-mist-500" />
                    <input
                      value={logSearch}
                      onChange={(event) => setLogSearch(event.target.value)}
                      placeholder="Search kind, subject, detail…"
                      className="input !py-2 !pl-8 !pr-8 !text-[11.5px]"
                      aria-label="Search audit trail"
                    />
                    {logSearch && (
                      <button type="button" onClick={() => setLogSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-mist-500 hover:text-mist-200" aria-label="Clear audit search">
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                  <select
                    value={kindFilter}
                    onChange={(event) => setKindFilter(event.target.value)}
                    className="input !w-auto !py-2 !text-[11.5px]"
                    aria-label="Filter audit kind"
                  >
                    <option value="all">All kinds ({auditLog.length})</option>
                    {kindCounts.map(([kind, count]) => (
                      <option key={kind} value={kind}>{humanize(kind)} ({count})</option>
                    ))}
                  </select>
                </div>
              </div>

              {filteredLog.length === 0 ? (
                <EmptyState
                  className="m-4 border-white/8"
                  icon={<History className="h-6 w-6" />}
                  title={auditLog.length === 0 ? "No audit entries recorded yet" : "No entries match these filters"}
                  description={
                    auditLog.length === 0
                      ? preview
                        ? "This browser preview uses the clean seed database, which starts with an empty audit chain. In the desktop app, sync, labels, training and settings changes append entries to the hash-chained log."
                        : "Actions such as syncing the project, recording an analyst label, staging a dataset or training a candidate will append entries here."
                      : "Clear the search or choose another audit kind to see recorded events."
                  }
                />
              ) : (
                <div className="grid min-h-[360px] lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
                  <div className="scroll-slim max-h-[520px] divide-y divide-white/[0.045] overflow-y-auto border-b border-white/6 lg:border-b-0 lg:border-r">
                    {filteredLog.map((entry) => {
                      const active = selectedEntry?.id === entry.id;
                      return (
                        <button
                          key={entry.id}
                          type="button"
                          onClick={() => setSelectedEntryId(entry.id)}
                          className={cn("block w-full px-4 py-3 text-left transition", active ? "bg-pulse-400/[0.075]" : "hover:bg-white/[0.025]")}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex min-w-0 items-center gap-2">
                              <span className="font-mono text-[10px] text-mist-500">#{entry.id}</span>
                              <span className="truncate text-[12px] font-semibold text-mist-100">{humanize(entry.kind)}</span>
                            </span>
                            <StatusDot tone="pulse" />
                          </div>
                          <div className="mt-1 truncate font-mono text-[10px] text-mist-400">{entry.subject || "—"}</div>
                          <div className="mt-1 font-mono text-[9.5px] text-mist-500">{formatDateTime(entry.ts)}</div>
                        </button>
                      );
                    })}
                  </div>
                  <div className="min-w-0 p-4">
                    {selectedEntry ? (
                      <>
                        <div className="flex flex-wrap items-center gap-2">
                          <Pill tone="pulse">#{selectedEntry.id}</Pill>
                          <span className="text-[13px] font-semibold text-mist-50">{humanize(selectedEntry.kind)}</span>
                          <span className="font-mono text-[10px] text-mist-500">{formatDateTime(selectedEntry.ts)}</span>
                        </div>
                        <div className="mt-2 break-all font-mono text-[10.5px] text-mist-300">{selectedEntry.subject || "No subject recorded"}</div>
                        <div className="mt-4 grid gap-2.5">
                          <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 px-3 py-2.5">
                            <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Previous entry hash</div>
                            <div className="mt-1 break-all font-mono text-[10px] text-mist-300">{selectedEntry.prev_hash || "genesis (none)"}</div>
                          </div>
                          <div className="min-w-0 rounded-xl border border-white/6 bg-ink-950/45 px-3 py-2.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">Entry hash</span>
                              <button type="button" className="inline-flex items-center gap-1 text-[9.5px] text-mist-400 hover:text-pulse-200" onClick={() => void copyText("entry", selectedEntry.entry_hash)}>
                                {copied === "entry" ? <CheckCircle2 className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />}
                                {copied === "entry" ? "Copied" : "Copy"}
                              </button>
                            </div>
                            <div className="mt-1 break-all font-mono text-[10px] text-pulse-200/90">{selectedEntry.entry_hash || "not recorded"}</div>
                          </div>
                        </div>
                        <div className="mt-3">
                          <JsonViewer label="Entry detail" value={selectedEntry.detail || {}} maxHeight={220} />
                        </div>
                      </>
                    ) : (
                      <div className="flex h-full min-h-[220px] items-center justify-center text-[11px] text-mist-500">
                        Select an audit entry to inspect its chain links and detail.
                      </div>
                    )}
                  </div>
                </div>
              )}
            </Panel>
          </Reveal>

          <Reveal delay={0.08}>
            <Panel className="p-5">
              <div className="mb-3 flex items-center gap-2">
                <Fingerprint className="h-4 w-4 text-bronze-300" />
                <h2 className="text-sm font-semibold text-mist-50">What the audit trail records</h2>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {[
                  ["Sync & seed", "Data-pack imports, source commits and workspace switches"],
                  ["Human labels", "Analyst ground truth with name, note and timestamp"],
                  ["Dataset staging", "New versioned dataset rows, hashes and manifests"],
                  ["Training", "Candidate jobs, dataset hashes, metrics and output paths"],
                  ["Settings & updates", "Preference changes and explicit update confirmations"],
                ].map(([title, body]) => (
                  <div key={title} className="rounded-xl border border-white/6 bg-white/[0.018] px-3.5 py-2.5">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-mist-100">
                      <Sparkles className="h-3 w-3 text-bronze-300" /> {title}
                    </div>
                    <div className="mt-1 text-[10.5px] leading-relaxed text-mist-500">{body}</div>
                  </div>
                ))}
              </div>
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-white/6 bg-white/[0.015] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-500">
                <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-400" />
                Audit entries are append-only. Verification never rewrites a broken chain; any failure is surfaced for
                investigation.
              </div>
            </Panel>
          </Reveal>
        </div>
      </div>
    </div>
  );
}
