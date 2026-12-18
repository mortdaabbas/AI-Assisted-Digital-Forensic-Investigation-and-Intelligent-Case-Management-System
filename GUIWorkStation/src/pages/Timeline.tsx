import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, CalendarClock, Filter, History, Search, X } from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { EmptyState, Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { EngineBadge, LabelBadge, Pill, SplitBadge, VerdictBadge } from "@/components/ui/Badge";
import { RiskMeter } from "@/components/ui/Meter";
import { formatDateTime, humanize } from "@/lib/format";
import { cn } from "@/lib/cn";

type SortOrder = "desc" | "asc";

export function Timeline() {
  const { data } = useBootstrap();
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState("all");
  const [engine, setEngine] = useState("all");
  const [verdict, setVerdict] = useState("all");
  const [order, setOrder] = useState<SortOrder>("desc");

  const events = data?.timeline || [];
  const engines = useMemo(
    () => Array.from(new Set(events.map((event) => event.engine).filter(Boolean))).sort() as string[],
    [events],
  );

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const list = events.filter((event) => {
      if (kind !== "all" && event.kind !== kind) return false;
      if (engine !== "all" && event.engine !== engine) return false;
      if (verdict !== "all" && event.verdict !== verdict) return false;
      if (needle) {
        const haystack = [event.case_name, event.engine, event.kind, event.verdict, event.timestamp, event.start, event.end, event.run_id]
          .filter((value) => value !== null && value !== undefined)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
    const time = (event: (typeof events)[number]) => {
      const raw = String(event.timestamp || event.start || event.end || "");
      const parsed = Date.parse(raw.includes("T") || raw.endsWith("Z") ? raw : `${raw.replace(" ", "T")}Z`);
      return Number.isNaN(parsed) ? 0 : parsed;
    };
    return list.sort((a, b) => (order === "desc" ? time(b) - time(a) : time(a) - time(b)));
  }, [events, search, kind, engine, verdict, order]);

  const runCount = events.filter((event) => event.kind === "run").length;
  const captureCount = events.filter((event) => event.kind === "capture").length;
  const hasFilters = Boolean(search || kind !== "all" || engine !== "all" || verdict !== "all");

  const clear = () => {
    setSearch("");
    setKind("all");
    setEngine("all");
    setVerdict("all");
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Investigate · Chronology"
        title="Investigation timeline"
        description={`${events.length} recorded events across ${runCount} scoring runs and ${captureCount} capture windows. Timestamps are shown as recorded by the integrated database.`}
        actions={
          <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => setOrder((value) => (value === "desc" ? "asc" : "desc"))}>
            <CalendarClock className="h-3.5 w-3.5" /> {order === "desc" ? "Newest first" : "Oldest first"}
          </button>
        }
      />

      <Reveal>
        <Panel className="p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-mist-500" />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                className="input !pl-9"
                placeholder="Search case, engine, run id, timestamp…"
                aria-label="Search timeline"
              />
              {search && (
                <button type="button" onClick={() => setSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-mist-500 hover:text-mist-200" aria-label="Clear search">
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 text-[11px] text-mist-500"><Filter className="h-3.5 w-3.5" /> Filters</span>
              <select value={kind} onChange={(event) => setKind(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Event kind">
                <option value="all">All event kinds</option>
                <option value="run">Scoring runs</option>
                <option value="capture">Capture windows</option>
              </select>
              <select value={engine} onChange={(event) => setEngine(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Engine">
                <option value="all">All engines</option>
                {engines.map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
              <select value={verdict} onChange={(event) => setVerdict(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Verdict">
                <option value="all">All verdicts</option>
                <option value="MALICIOUS">Malicious</option>
                <option value="SUSPICIOUS">Suspicious</option>
                <option value="BENIGN">Benign</option>
              </select>
              {hasFilters && <button type="button" className="btn btn-ghost !py-2 !text-xs" onClick={clear}>Clear</button>}
            </div>
          </div>
        </Panel>
      </Reveal>

      <div className="flex items-center justify-between px-1 text-[11px] text-mist-500">
        <span>Showing {filtered.length} of {events.length} events</span>
        <span className="font-mono">{order === "desc" ? "newest → oldest" : "oldest → newest"}</span>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<History className="h-6 w-6" />}
          title={events.length === 0 ? "No timeline events recorded" : "No events match these filters"}
          description={events.length === 0 ? "Run the scoring pipeline or sync a workspace with runs and capture windows." : "Adjust the search text or clear a filter to widen the chronology."}
          action={hasFilters ? <button type="button" className="btn" onClick={clear}>Clear filters</button> : undefined}
        />
      ) : (
        <div className="relative space-y-3 pl-5 sm:pl-7">
          <span className="absolute bottom-4 left-[7px] top-2 w-px bg-gradient-to-b from-pulse-400/45 via-white/10 to-transparent sm:left-[11px]" />
          {filtered.map((event, index) => {
            const isRun = event.kind === "run";
            const dot = event.verdict === "MALICIOUS" ? "bg-coral-400" : event.verdict === "SUSPICIOUS" ? "bg-amber-400" : event.verdict === "BENIGN" ? "bg-mint-400" : "bg-mist-500";
            return (
              <Reveal key={event.id} delay={Math.min(index * 0.015, 0.18)}>
                <div className="relative">
                  <span className={cn("absolute -left-5 top-4 h-3 w-3 rounded-full border-2 border-ink-950 sm:-left-7", isRun ? dot : "bg-bronze-300")} />
                  <Panel className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          {event.case_id ? (
                            <Link to={`/cases/${event.case_id}`} className="text-sm font-semibold text-mist-50 hover:text-pulse-200">
                              {event.case_name || `Case #${event.case_id}`}
                            </Link>
                          ) : (
                            <span className="text-sm font-semibold text-mist-100">{event.case_name || humanize(event.kind)}</span>
                          )}
                          {isRun ? (
                            <Pill tone="pulse">scoring run #{event.run_id ?? "—"}</Pill>
                          ) : (
                            <Pill tone="bronze">{humanize(event.kind)} window</Pill>
                          )}
                          {event.engine && <EngineBadge engine={event.engine} />}
                          {event.verdict && <VerdictBadge verdict={event.verdict} />}
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-mist-500">
                          <span>{formatDateTime(event.timestamp || event.start || null)}</span>
                          {event.end && <span>→ {formatDateTime(event.end)}</span>}
                          {event.case_id && <span>case #{event.case_id}</span>}
                          {!isRun && event.label !== undefined && event.label !== null && (
                            <span className="inline-flex items-center"><LabelBadge label={event.label} /></span>
                          )}
                          {!isRun && event.split_role && <SplitBadge role={event.split_role} />}
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        {typeof event.risk === "number" && <RiskMeter value={event.risk} size="sm" className="w-32" />}
                        {event.case_id && (
                          <Link to={`/cases/${event.case_id}`} className="icon-btn !h-8 !w-8" aria-label="Open case dossier">
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </Link>
                        )}
                      </div>
                    </div>
                  </Panel>
                </div>
              </Reveal>
            );
          })}
        </div>
      )}
    </div>
  );
}
