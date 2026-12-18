import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, Boxes, FileSearch, Filter, Fingerprint, Layers3, Search, X } from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { Panel, Reveal, SectionHeader, EmptyState } from "@/components/ui/Card";
import { EngineBadge, LabelBadge, Pill, SplitBadge, VerdictBadge, VerdictBadge as VerdictChip } from "@/components/ui/Badge";
import { RiskMeter } from "@/components/ui/Meter";
import { formatDate, formatNumber, humanize } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { CaseRecord } from "@/types";

type SortKey = "recent" | "name" | "risk";

function caseRisk(item: CaseRecord): number {
  return item.runs.reduce((max, run) => Math.max(max, run.risk || 0), 0);
}

function splitGroup(item: CaseRecord): string {
  const role = (item.split_role || "").toLowerCase();
  if (!role) return "unassigned";
  if (role.includes("independent")) return "independent";
  if (role.includes("holdout")) return "holdout";
  if (role === "train") return "train";
  return "other";
}

export function Cases() {
  const { data } = useBootstrap();
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("all");
  const [split, setSplit] = useState("all");
  const [label, setLabel] = useState("all");
  const [sort, setSort] = useState<SortKey>("recent");

  const cases = data?.cases || [];
  const artifactCount = useMemo(() => {
    const map = new Map<number, number>();
    for (const artifact of data?.artifacts || []) {
      map.set(artifact.case_id, (map.get(artifact.case_id) || 0) + 1);
    }
    return map;
  }, [data]);

  const splitOptions = useMemo(() => {
    const values = new Set<string>();
    for (const item of cases) {
      if (item.split_role) values.add(item.split_role);
    }
    return [...values].sort();
  }, [cases]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const list = cases.filter((item) => {
      if (needle) {
        const haystack = [
          item.name,
          item.source,
          item.kind,
          item.os_version,
          item.notes,
          JSON.stringify(item.metadata || {}),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      if (verdict === "unscored" && item.verdict) return false;
      if (verdict !== "all" && verdict !== "unscored" && item.verdict !== verdict) return false;
      if (split !== "all" && splitGroup(item) !== split) return false;
      if (label === "malicious" && item.label !== 1) return false;
      if (label === "benign" && item.label !== 0) return false;
      if (label === "unlabelled" && item.label !== null && item.label !== undefined) return false;
      return true;
    });
    const sorted = [...list];
    if (sort === "name") sorted.sort((a, b) => a.name.localeCompare(b.name));
    else if (sort === "risk") sorted.sort((a, b) => caseRisk(b) - caseRisk(a));
    else sorted.sort((a, b) => b.id - a.id);
    return sorted;
  }, [cases, search, verdict, split, label, sort]);

  const hasFilters = Boolean(search || verdict !== "all" || split !== "all" || label !== "all");
  const clearFilters = () => {
    setSearch("");
    setVerdict("all");
    setSplit("all");
    setLabel("all");
  };

  const malicious = cases.filter((item) => item.verdict === "MALICIOUS").length;
  const suspicious = cases.filter((item) => item.verdict === "SUSPICIOUS").length;
  const benign = cases.filter((item) => item.verdict === "BENIGN").length;

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Investigate · Case database"
        title="Cases & capture dossiers"
        description={`${formatNumber(cases.length)} dossiers synced from the integrated database. ${malicious} malicious · ${suspicious} suspicious · ${benign} benign. Select a dossier to inspect its runs, features, alerts and linked evidence.`}
      />

      <Reveal>
        <Panel className="p-4">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-mist-500" />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search case name, host, source, notes, metadata…"
                className="input !pl-9"
                aria-label="Search cases"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-mist-500 hover:text-mist-200"
                  aria-label="Clear search"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5 text-[11px] text-mist-500">
                <Filter className="h-3.5 w-3.5" /> Filters
              </div>
              <select value={verdict} onChange={(event) => setVerdict(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Filter by verdict">
                <option value="all">All verdicts</option>
                <option value="MALICIOUS">Malicious</option>
                <option value="SUSPICIOUS">Suspicious</option>
                <option value="BENIGN">Benign</option>
                <option value="unscored">Unscored</option>
              </select>
              <select value={split} onChange={(event) => setSplit(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Filter by split role">
                <option value="all">All split roles</option>
                <option value="train">Train</option>
                <option value="holdout">Holdout</option>
                <option value="independent">Independent holdout</option>
                <option value="unassigned">Unassigned</option>
                <option value="other">Other</option>
              </select>
              <select value={label} onChange={(event) => setLabel(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Filter by label">
                <option value="all">All labels</option>
                <option value="malicious">Ground truth · malicious</option>
                <option value="benign">Ground truth · benign</option>
                <option value="unlabelled">Unlabelled</option>
              </select>
              <select value={sort} onChange={(event) => setSort(event.target.value as SortKey)} className="input !w-auto !py-2 !text-xs" aria-label="Sort cases">
                <option value="recent">Newest first</option>
                <option value="risk">Highest risk</option>
                <option value="name">Name A–Z</option>
              </select>
              {hasFilters && (
                <button type="button" onClick={clearFilters} className="btn btn-ghost !py-2 !text-xs">
                  Clear
                </button>
              )}
            </div>
          </div>
          {splitOptions.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-white/5 pt-3">
              <span className="mr-1 font-mono text-[10px] uppercase tracking-wider text-mist-500">Split roles</span>
              {splitOptions.map((role) => (
                <button
                  key={role}
                  type="button"
                  onClick={() => setSplit(split === role ? "all" : role)}
                  className={cn("transition", split === role ? "opacity-100" : "opacity-75 hover:opacity-100")}
                >
                  <SplitBadge role={role} />
                </button>
              ))}
            </div>
          )}
        </Panel>
      </Reveal>

      <div className="flex items-center justify-between px-1 text-[11px] text-mist-500">
        <span>Showing {filtered.length} of {cases.length} dossiers</span>
        <span className="font-mono">{sort === "recent" ? "newest first" : sort === "risk" ? "highest risk first" : "name A–Z"}</span>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<FileSearch className="h-6 w-6" />}
          title={cases.length === 0 ? "No cases synced yet" : "No dossiers match these filters"}
          description={
            cases.length === 0
              ? "Sync a project workspace containing data/cases.db to populate the case database."
              : "Adjust the search text or clear one of the filters to see more dossiers."
          }
          action={
            hasFilters ? (
              <button type="button" className="btn" onClick={clearFilters}>Clear filters</button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid gap-4 xl:grid-cols-2">
          {filtered.map((item, index) => {
            const host = String(item.metadata?.hostname || item.metadata?.host || item.os_version || "—");
            const risk = caseRisk(item);
            return (
              <Reveal key={item.id} delay={Math.min(index * 0.02, 0.2)}>
                <Link
                  to={`/cases/${item.id}`}
                  className="panel panel-hover group flex h-full flex-col p-4 sm:p-5"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-start gap-3">
                      <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/8 bg-gradient-to-br from-ink-700 to-ink-900 text-pulse-300">
                        <Fingerprint className="h-4.5 w-4.5" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="truncate text-[15px] font-semibold text-mist-50 group-hover:text-pulse-100">{item.name}</h3>
                          <Pill tone="slate">{humanize(item.kind)}</Pill>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-mist-500">
                          <span>#{item.id}</span>
                          <span>host {host}</span>
                          <span>created {formatDate(item.created_at)}</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1.5">
                      <VerdictBadge verdict={item.verdict} />
                      <ArrowUpRight className="h-4 w-4 text-mist-600 transition group-hover:text-pulse-300" />
                    </div>
                  </div>

                  <div className="mt-3.5 flex flex-wrap items-center gap-1.5">
                    <LabelBadge label={item.label} />
                    <SplitBadge role={item.split_role} />
                    {item.source && (
                      <span className="chip max-w-[260px] truncate border-white/6 text-mist-500" title={item.source}>
                        {item.source}
                      </span>
                    )}
                  </div>

                  <div className="mt-4 space-y-2.5 border-t border-white/5 pt-3.5">
                    {item.runs.length === 0 && (
                      <div className="text-xs text-mist-500">No scoring runs recorded for this dossier.</div>
                    )}
                    {item.runs.map((run) => (
                      <div key={run.id} className="flex flex-wrap items-center gap-2">
                        <EngineBadge engine={run.engine} />
                        <VerdictChip verdict={run.verdict} />
                        <div className="ml-auto flex min-w-[150px] flex-1 items-center justify-end sm:min-w-[180px]">
                          <RiskMeter value={run.risk} size="sm" className="w-full max-w-[220px]" />
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-3 text-[10.5px] text-mist-500">
                    <div className="flex items-center gap-3">
                      <span className="inline-flex items-center gap-1.5">
                        <Layers3 className="h-3.5 w-3.5 text-pulse-300" /> {item.features.length} feature sets
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <Boxes className="h-3.5 w-3.5 text-bronze-300" /> {artifactCount.get(item.id) || 0} artefacts
                      </span>
                    </div>
                    <span className="font-mono">max risk {risk.toFixed(1)}</span>
                  </div>
                </Link>
              </Reveal>
            );
          })}
        </div>
      )}
    </div>
  );
}
