import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  Download,
  Eye,
  FileJson,
  FolderOpen,
  History,
  ListFilter,
  Loader2,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  TerminalSquare,
  TriangleAlert,
  Upload,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { useJobStore, type JobState } from "@/store/jobs";
import { JobConsole } from "@/components/jobs/JobConsole";
import { Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { Pill } from "@/components/ui/Badge";
import { cn } from "@/lib/cn";
import { formatDateTime, formatNumber, truncateMiddle } from "@/lib/format";
import type {
  IocFacets,
  IocFeedFilters,
  IocImportResult,
  IocIndicator,
  IocMatchRecord,
  IocQueryResult,
  IocScanFilters,
  IocScanResult,
  IocStoreStatus,
} from "@/types";

const IOC_PAGE_SIZE = 25;

const IMPORT_FORMATS: Array<{ value: string; label: string }> = [
  { value: "auto", label: "auto-detect from file name" },
  { value: "malwarebazaar_sha256", label: "MalwareBazaar SHA-256 dump (.txt / .zip)" },
  { value: "malwarebazaar_recent", label: "MalwareBazaar recent (.csv)" },
  { value: "generic_csv", label: "Generic CSV" },
  { value: "generic_json", label: "Generic JSON" },
];

const INDICATOR_SORTS: Array<{ value: string; label: string }> = [
  { value: "hash", label: "Hash (A→Z)" },
  { value: "hash_desc", label: "Hash (Z→A)" },
  { value: "confidence_desc", label: "Confidence (high→low)" },
  { value: "confidence", label: "Confidence (low→high)" },
  { value: "family", label: "Family (A→Z)" },
  { value: "family_desc", label: "Family (Z→A)" },
  { value: "file_type", label: "File type (A→Z)" },
  { value: "file_type_desc", label: "File type (Z→A)" },
  { value: "last_seen_desc", label: "Last seen (newest)" },
  { value: "last_seen", label: "Last seen (oldest)" },
  { value: "first_seen_desc", label: "First seen (newest)" },
  { value: "first_seen", label: "First seen (oldest)" },
  { value: "source_feed", label: "Source feed (A→Z)" },
  { value: "updated_at_desc", label: "Updated (newest)" },
];

const MATCH_SORTS: Array<{ value: string; label: string }> = [
  { value: "newest", label: "Newest first" },
  { value: "oldest", label: "Oldest first" },
  { value: "hash", label: "Hash (A→Z)" },
  { value: "hash_desc", label: "Hash (Z→A)" },
  { value: "family", label: "Family (A→Z)" },
  { value: "family_desc", label: "Family (Z→A)" },
  { value: "confidence_desc", label: "Confidence (high→low)" },
  { value: "confidence", label: "Confidence (low→high)" },
  { value: "case_name", label: "Case name (A→Z)" },
  { value: "case_name_desc", label: "Case name (Z→A)" },
];

const EMPTY_FACETS: IocFacets = { families: [], tags: [], file_types: [], source_feeds: [] };

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  return String(error);
}

function splitList(value: string): string[] {
  return value
    .split(/[,\n;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function splitPatterns(value: string): string[] {
  return value
    .split(/[,\n]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function fileName(path: string): string {
  const parts = path.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] || path;
}

type ParsedInt = { ok: true; value: number | null } | { ok: false; error: string };

function parseOptionalInt(raw: string, label: string, min: number, max?: number): ParsedInt {
  const text = raw.trim();
  if (!text) return { ok: true, value: null };
  if (!/^\d+$/.test(text)) return { ok: false, error: `${label} must be a whole number.` };
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < min || (max !== undefined && value > max)) {
    return {
      ok: false,
      error:
        max !== undefined
          ? `${label} must be between ${min} and ${max}.`
          : `${label} must be at least ${min}.`,
    };
  }
  return { ok: true, value };
}

function formatFilters(filters: IocFeedFilters | Record<string, unknown> | null | undefined): string {
  if (!filters) return "none";
  const entries = Object.entries(filters as Record<string, unknown>).filter(
    ([, value]) =>
      value !== null &&
      value !== undefined &&
      !(Array.isArray(value) && value.length === 0) &&
      !(typeof value === "string" && value.trim() === ""),
  );
  if (entries.length === 0) return "none";
  return entries
    .map(([key, value]) => `${key}=${Array.isArray(value) ? value.join("|") : String(value)}`)
    .join(" · ");
}

function formatMatchFilters(filters: IocScanFilters): string {
  const parts: string[] = [];
  if (filters.families.length > 0) parts.push(`families=${filters.families.join("|")}`);
  if (filters.tags.length > 0) parts.push(`tags=${filters.tags.join("|")}`);
  if (filters.file_types.length > 0) parts.push(`file_types=${filters.file_types.join("|")}`);
  if (filters.min_confidence !== null && filters.min_confidence !== undefined) {
    parts.push(`min_confidence=${filters.min_confidence}`);
  }
  if (filters.source_feed.length > 0) parts.push(`source_feed=${filters.source_feed.join("|")}`);
  return parts.join("; ") || "(none)";
}

async function exportScanJson(result: IocScanResult) {
  await api.exportReport(
    "ioc-match-report.json",
    JSON.stringify(result, null, 2),
    "application/json",
  );
}

async function exportScanMarkdown(result: IocScanResult) {
  await api.exportReport("ioc-match-report.md", result.report_markdown || "", "text/markdown");
}

export function IocLab() {
  const { data: bootstrap } = useBootstrap();
  const queryClient = useQueryClient();
  const preview = Boolean(bootstrap?.preview || !api.isTauri());

  const [importJobId, setImportJobId] = useState<string | null>(null);
  const [scanJobId, setScanJobId] = useState<string | null>(null);
  const importJob = useJobStore((state) => (importJobId ? state.jobs[importJobId] : undefined));
  const scanJob = useJobStore((state) => (scanJobId ? state.jobs[scanJobId] : undefined));

  const statusQuery = useQuery<IocStoreStatus>({
    queryKey: ["ioc-status"],
    queryFn: () => api.iocStatus(),
    retry: false,
  });

  // Import and scan change store counts, feeds, facets and match history, so
  // refresh the read-only browser queries once the job succeeds.
  useEffect(() => {
    if (importJob?.status !== "succeeded" && scanJob?.status !== "succeeded") return;
    void queryClient.invalidateQueries({ queryKey: ["ioc-status"] });
    void queryClient.invalidateQueries({ queryKey: ["ioc-query"] });
  }, [importJob?.jobId, importJob?.status, scanJob?.jobId, scanJob?.status, queryClient]);

  const refreshAll = () => {
    void statusQuery.refetch();
    void queryClient.invalidateQueries({ queryKey: ["ioc-query"] });
  };

  const status = statusQuery.data;
  const facets = status?.facets ?? EMPTY_FACETS;
  const storeExists = Boolean(status?.exists);

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Local IOC matching"
        title="IOC Lab"
        description="Offline workspace over a user-local SQLite IOC store. Import SHA-256 feeds from disk, scan evidence for file and content hashes, and browse indicators and match history. No network calls, no IOC data in the repository, installer or seed database, no writes to cases.db, and no effect on Machine Test, Test Bench or Trace Lab results."
        actions={
          <>
            <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>
              local-only · offline
            </Pill>
            <Pill tone="slate">ioc-store-v2 · ioc-query-v1</Pill>
          </>
        }
      />

      {preview && (
        <Panel
          data-testid="ioc-preview-notice"
          className="flex items-start gap-3 border-bronze-300/20 bg-bronze-400/[0.05] p-4 text-xs leading-relaxed text-bronze-100"
        >
          <Eye className="mt-0.5 h-4 w-4 shrink-0 text-bronze-300" />
          <span>
            Browser preview shows an empty, read-only IOC Lab. The local IOC store, feed imports,
            evidence scans and queries run only inside the desktop app through the local Python
            sidecar. No indicator data is bundled with the browser preview and nothing is fetched
            over the network.
          </span>
        </Panel>
      )}

      <StoreStatusPanel
        preview={preview}
        status={status}
        loading={statusQuery.isLoading}
        refreshing={statusQuery.isFetching}
        error={statusQuery.isError ? errorMessage(statusQuery.error) : null}
        onRefresh={refreshAll}
      />

      <div className="grid gap-5 xl:grid-cols-2">
        <ImportPanel preview={preview} jobId={importJobId} onJobStarted={setImportJobId} />
        <ScanPanel
          preview={preview}
          storeExists={storeExists}
          jobId={scanJobId}
          onJobStarted={setScanJobId}
        />
      </div>

      <IndicatorsPanel preview={preview} facets={facets} storeExists={storeExists} />
      <MatchesPanel preview={preview} facets={facets} storeExists={storeExists} />
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Small shared pieces                                                        */
/* -------------------------------------------------------------------------- */

function ErrorBox({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <div
      data-testid={testId}
      role="alert"
      className="flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[11px] leading-relaxed text-coral-200"
    >
      <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span className="min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function Field({
  id,
  label,
  hint,
  children,
  className,
}: {
  id: string;
  label: string;
  hint?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <label className="label" htmlFor={id}>
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-[10px] leading-relaxed text-mist-500">{hint}</p>}
    </div>
  );
}

function FacetSelect({
  id,
  label,
  value,
  options,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  options: string[];
  disabled?: boolean;
  onChange: (value: string) => void;
}) {
  const missing = value && !options.includes(value);
  return (
    <Field id={id} label={label}>
      <select
        id={id}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
        className="input !py-2 !text-xs"
      >
        <option value="">All</option>
        {missing && <option value={value}>{value}</option>}
        {options.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </Field>
  );
}

function CountTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2">
      <div className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-mist-500">
        {label}
      </div>
      <div className="mt-1 font-mono text-lg font-semibold text-mist-50">{formatNumber(value)}</div>
    </div>
  );
}

function Pager({
  total,
  count,
  offset,
  limit,
  onOffset,
}: {
  total: number;
  count: number;
  offset: number;
  limit: number;
  onOffset: (offset: number) => void;
}) {
  const from = count === 0 ? 0 : offset + 1;
  const to = count === 0 ? 0 : offset + count;
  return (
    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-3 text-[10.5px] text-mist-500">
      <span className="font-mono">
        {formatNumber(from)}–{formatNumber(to)} of {formatNumber(total)}
      </span>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          className="btn btn-ghost !px-2 !py-1 !text-[10.5px]"
          disabled={offset <= 0}
          onClick={() => onOffset(Math.max(0, offset - limit))}
        >
          <ChevronLeft className="h-3 w-3" /> Previous
        </button>
        <button
          type="button"
          className="btn btn-ghost !px-2 !py-1 !text-[10.5px]"
          disabled={offset + limit >= total || count === 0}
          onClick={() => onOffset(offset + limit)}
        >
          Next <ChevronRight className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
}

function JobBlock({
  job,
  label,
  onDismiss,
  testId,
}: {
  job: JobState;
  label: string;
  onDismiss: () => void;
  testId?: string;
}) {
  return (
    <div className="mt-4 space-y-2" data-testid={testId}>
      <div className="flex items-center justify-between gap-2">
        <div className="eyebrow flex items-center gap-2">
          <TerminalSquare className="h-3.5 w-3.5 text-pulse-300" />
          {label}
        </div>
        {job.status !== "running" && (
          <button type="button" className="btn btn-ghost !py-1 !text-[10px]" onClick={onDismiss}>
            Dismiss
          </button>
        )}
      </div>
      <JobConsole job={job} maxHeight={200} />
      {job.status === "failed" && <ErrorBox>{job.error || "The IOC job failed."}</ErrorBox>}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Store status                                                               */
/* -------------------------------------------------------------------------- */

function StoreStatusPanel({
  preview,
  status,
  loading,
  refreshing,
  error,
  onRefresh,
}: {
  preview: boolean;
  status: IocStoreStatus | undefined;
  loading: boolean;
  refreshing: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  return (
    <Panel className="p-5" data-testid="ioc-store-status">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Database className="h-4 w-4 text-pulse-300" />
          <h2 className="text-sm font-semibold text-mist-50">Local IOC store</h2>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>
            local-only · 0 network calls
          </Pill>
          <Pill tone="slate">read-only queries</Pill>
          {status && <Pill tone="slate">{status.schema_version}</Pill>}
          <button
            type="button"
            className="btn btn-ghost !py-1.5 !text-[11px]"
            data-testid="ioc-status-refresh"
            disabled={preview || refreshing}
            title={
              preview
                ? "The local IOC store is available in the desktop app"
                : "Refresh the local IOC store status and browser queries"
            }
            onClick={onRefresh}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} /> Refresh
          </button>
        </div>
      </div>
      <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
        User-local SQLite file. It is never committed, never bundled into the seed database or Sync
        Data Packs, and never writes to the integrated <span className="font-mono">cases.db</span>.
      </p>

      {error && (
        <div className="mt-3">
          <ErrorBox testId="ioc-store-error">Could not read the local IOC store: {error}</ErrorBox>
        </div>
      )}

      {loading && !status && (
        <div className="mt-3 flex items-center gap-2 text-xs text-mist-400">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Reading local IOC store…
        </div>
      )}

      {status && (
        <>
          <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2 text-[11px]">
            <span className="font-semibold text-mist-300">Store path</span>
            <span
              className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-mist-400"
              title={status.store_path}
            >
              {status.store_path}
            </span>
            <Pill tone={status.exists ? "mint" : "slate"} dot>
              {status.exists ? "exists" : "not created yet"}
            </Pill>
          </div>

          {!status.exists ? (
            <div
              data-testid="ioc-store-empty"
              className="mt-3 rounded-xl border border-dashed border-white/8 px-4 py-5 text-xs leading-relaxed text-mist-400"
            >
              <div className="font-semibold text-mist-200">No local IOC store yet</div>
              <p className="mt-1">
                Import a local SHA-256 feed to create the store at this path. Nothing is downloaded,
                and the integrated case database and model data are never modified.
              </p>
            </div>
          ) : (
            <>
              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
                <CountTile label="Indicators" value={status.counts.indicators} />
                <CountTile label="SHA-256" value={status.counts.sha256} />
                <CountTile label="Families" value={status.counts.families} />
                <CountTile label="Observations" value={status.counts.observations} />
                <CountTile label="Matches" value={status.counts.matches} />
              </div>

              <div className="mt-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="eyebrow text-[10px]">Imported feeds</div>
                  <span className="text-[10px] text-mist-500">
                    {status.feeds.length} feed{status.feeds.length === 1 ? "" : "s"}
                  </span>
                </div>
                {status.feeds.length === 0 ? (
                  <div className="mt-2 rounded-xl border border-dashed border-white/8 px-3 py-3 text-[11px] text-mist-500">
                    No feeds imported into this store yet.
                  </div>
                ) : (
                  <div className="scroll-slim mt-2 overflow-x-auto">
                    <table className="w-full min-w-[860px] text-left text-[11px]">
                      <thead>
                        <tr className="text-[9.5px] uppercase tracking-[0.12em] text-mist-500">
                          <th className="pb-1.5 pr-3 font-semibold">Feed</th>
                          <th className="pb-1.5 pr-3 font-semibold">Imported</th>
                          <th className="pb-1.5 pr-3 text-right font-semibold">Seen</th>
                          <th className="pb-1.5 pr-3 text-right font-semibold">Added</th>
                          <th className="pb-1.5 pr-3 text-right font-semibold">Updated</th>
                          <th className="pb-1.5 pr-3 text-right font-semibold">Skipped</th>
                          <th className="pb-1.5 pr-3 text-right font-semibold">Filtered</th>
                          <th className="pb-1.5 pr-3 font-semibold">Filters</th>
                          <th className="pb-1.5 font-semibold">Filter SHA-256</th>
                        </tr>
                      </thead>
                      <tbody>
                        {status.feeds.map((feed) => (
                          <tr key={feed.id} className="border-t border-white/[0.045] align-top">
                            <td className="py-2 pr-3">
                              <div className="font-semibold text-mist-100">
                                #{feed.id} {feed.source}
                              </div>
                              <div className="font-mono text-[9.5px] text-mist-500">
                                {feed.feed_format}
                              </div>
                            </td>
                            <td className="py-2 pr-3 text-mist-400">
                              {formatDateTime(feed.imported_at)}
                            </td>
                            <td className="py-2 pr-3 text-right font-mono text-mist-300">
                              {formatNumber(feed.rows_seen)}
                            </td>
                            <td className="py-2 pr-3 text-right font-mono text-mint-200">
                              {formatNumber(feed.rows_added)}
                            </td>
                            <td className="py-2 pr-3 text-right font-mono text-mist-300">
                              {formatNumber(feed.rows_updated)}
                            </td>
                            <td className="py-2 pr-3 text-right font-mono text-mist-400">
                              {formatNumber(feed.rows_skipped)}
                            </td>
                            <td className="py-2 pr-3 text-right font-mono text-bronze-200">
                              {formatNumber(feed.rows_filtered)}
                            </td>
                            <td className="max-w-[220px] break-words py-2 pr-3 font-mono text-[10px] text-mist-400">
                              {formatFilters(feed.filters)}
                            </td>
                            <td
                              className="py-2 font-mono text-[10px] text-mist-500"
                              title={feed.filter_sha256}
                            >
                              {truncateMiddle(feed.filter_sha256, 10, 8)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </>
      )}
    </Panel>
  );
}

/* -------------------------------------------------------------------------- */
/* Import feed                                                                */
/* -------------------------------------------------------------------------- */

function ImportPanel({
  preview,
  jobId,
  onJobStarted,
}: {
  preview: boolean;
  jobId: string | null;
  onJobStarted: (jobId: string | null) => void;
}) {
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);
  const job = useJobStore((state) => (jobId ? state.jobs[jobId] : undefined));
  const running = job?.status === "running";

  const [sourcePath, setSourcePath] = useState("");
  const [format, setFormat] = useState("auto");
  const [families, setFamilies] = useState("");
  const [tags, setTags] = useState("");
  const [fileTypes, setFileTypes] = useState("");
  const [minConfidence, setMinConfidence] = useState("");
  const [seenSince, setSeenSince] = useState("");
  const [seenUntil, setSeenUntil] = useState("");
  const [limit, setLimit] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const result: IocImportResult | null =
    job?.status === "succeeded" ? (job.result as IocImportResult | null) : null;

  const pickFeed = async () => {
    if (preview) return;
    const selected = await api.chooseFile("Select a local IOC feed", [
      { name: "IOC feeds", extensions: ["zip", "txt", "csv", "json", "gz"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) setSourcePath(selected);
  };

  const runImport = async () => {
    if (preview) return;
    const path = sourcePath.trim();
    if (!path) {
      setFormError("Choose a local feed file first.");
      return;
    }
    const confidence = parseOptionalInt(minConfidence, "Min confidence", 0, 100);
    if (!confidence.ok) {
      setFormError(confidence.error);
      return;
    }
    const rowLimit = parseOptionalInt(limit, "Row limit", 1);
    if (!rowLimit.ok) {
      setFormError(rowLimit.error);
      return;
    }
    const filters: IocFeedFilters = {};
    const familyList = splitList(families);
    if (familyList.length > 0) filters.families = familyList;
    const tagList = splitList(tags);
    if (tagList.length > 0) filters.tags = tagList;
    const fileTypeList = splitList(fileTypes);
    if (fileTypeList.length > 0) filters.file_types = fileTypeList;
    if (confidence.value !== null) filters.min_confidence = confidence.value;
    if (seenSince.trim()) filters.seen_since = seenSince.trim();
    if (seenUntil.trim()) filters.seen_until = seenUntil.trim();
    if (rowLimit.value !== null) filters.limit = rowLimit.value;

    setFormError(null);
    const payload: Record<string, unknown> = { source_path: path, format };
    if (Object.keys(filters).length > 0) payload.filters = filters;
    const started = await startJob("ioc_import", `IOC Lab - import ${fileName(path)}`, payload);
    onJobStarted(started ?? useJobStore.getState().activeJobId);
  };

  const disabled = preview || running || !sourcePath.trim();

  return (
    <Reveal>
      <Panel className="p-5" data-testid="ioc-import-panel">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Upload className="h-4 w-4 text-mint-300" />
            <h2 className="text-sm font-semibold text-mist-50">1 · Import local IOC feed</h2>
          </div>
          {running && (
            <Pill tone="pulse" dot>
              importing
            </Pill>
          )}
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
          Load a SHA-256 feed file from disk. Supported formats: MalwareBazaar SHA-256 dump
          (.txt / .zip), MalwareBazaar recent CSV, generic CSV and generic JSON. Nothing is
          downloaded from the network.
        </p>

        <div className="mt-4 space-y-3">
          <Field id="ioc-import-source" label="Feed file">
            <div className="flex gap-2">
              <input
                id="ioc-import-source"
                value={sourcePath}
                disabled={preview}
                onChange={(event) => setSourcePath(event.target.value)}
                placeholder="C:\IOC\sha256_full.txt.zip"
                className="input !py-2 font-mono !text-[11px]"
              />
              <button
                type="button"
                className="btn shrink-0 !py-2 !text-[11px]"
                disabled={preview}
                onClick={() => void pickFeed()}
              >
                <FileJson className="h-3.5 w-3.5" /> Choose file
              </button>
              {sourcePath && (
                <button
                  type="button"
                  className="icon-btn shrink-0"
                  disabled={preview}
                  onClick={() => setSourcePath("")}
                  aria-label="Clear feed path"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </Field>

          <Field id="ioc-import-format" label="Feed format">
            <select
              id="ioc-import-format"
              value={format}
              disabled={preview}
              onChange={(event) => setFormat(event.target.value)}
              className="input !py-2 !text-xs"
            >
              {IMPORT_FORMATS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </Field>

          <div className="rounded-xl border border-white/6 bg-white/[0.015] p-3">
            <div className="eyebrow text-[10px]">Import filters (optional)</div>
            <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
              Filter rows as they stream in: matching rows are added and the rest are counted in{" "}
              <span className="font-mono">rows_filtered</span>. MalwareBazaar SHA-256 dumps only
              support a row limit. Idempotent re-imports are keyed by feed file and filter set.
            </p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field id="ioc-import-families" label="Families (any-of)">
                <input
                  id="ioc-import-families"
                  value={families}
                  disabled={preview}
                  onChange={(event) => setFamilies(event.target.value)}
                  placeholder="AgentTesla, Qakbot"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-import-tags" label="Tags (any-of)">
                <input
                  id="ioc-import-tags"
                  value={tags}
                  disabled={preview}
                  onChange={(event) => setTags(event.target.value)}
                  placeholder="loader, banking"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-import-file-types" label="File types (any-of)">
                <input
                  id="ioc-import-file-types"
                  value={fileTypes}
                  disabled={preview}
                  onChange={(event) => setFileTypes(event.target.value)}
                  placeholder="exe, dll"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-import-min-confidence" label="Min confidence (0–100)">
                <input
                  id="ioc-import-min-confidence"
                  type="number"
                  min={0}
                  max={100}
                  step={1}
                  value={minConfidence}
                  disabled={preview}
                  onChange={(event) => setMinConfidence(event.target.value)}
                  placeholder="Any"
                  className="input !py-2 font-mono !text-xs"
                />
              </Field>
              <Field id="ioc-import-seen-since" label="Seen since (UTC)">
                <input
                  id="ioc-import-seen-since"
                  value={seenSince}
                  disabled={preview}
                  onChange={(event) => setSeenSince(event.target.value)}
                  placeholder="2027-01-01 or 2027-01-01T00:00:00Z"
                  className="input !py-2 font-mono !text-[11px]"
                />
              </Field>
              <Field id="ioc-import-seen-until" label="Seen until (UTC)">
                <input
                  id="ioc-import-seen-until"
                  value={seenUntil}
                  disabled={preview}
                  onChange={(event) => setSeenUntil(event.target.value)}
                  placeholder="2027-01-31"
                  className="input !py-2 font-mono !text-[11px]"
                />
              </Field>
              <Field id="ioc-import-limit" label="Row limit">
                <input
                  id="ioc-import-limit"
                  type="number"
                  min={1}
                  step={1}
                  value={limit}
                  disabled={preview}
                  onChange={(event) => setLimit(event.target.value)}
                  placeholder="All matching rows"
                  className="input !py-2 font-mono !text-xs"
                />
              </Field>
            </div>
          </div>

          {formError && <ErrorBox>{formError}</ErrorBox>}

          <div className="flex flex-wrap items-center gap-3 border-t border-white/5 pt-3">
            <button
              type="button"
              className="btn btn-primary"
              data-testid="ioc-import-run"
              disabled={disabled}
              title={preview ? "Feed imports run in the desktop app" : undefined}
              onClick={() => void runImport()}
            >
              {running ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              {running ? "Importing feed…" : "Import feed"}
            </button>
            <span
              className="min-w-0 flex-1 truncate font-mono text-[10px] text-mist-500"
              title={sourcePath}
            >
              {sourcePath || "No feed selected"}
            </span>
          </div>
        </div>

        {job && (
          <JobBlock
            job={job}
            label="Feed import console"
            testId="ioc-import-console"
            onDismiss={() => {
              clearJob(job.jobId);
              onJobStarted(null);
            }}
          />
        )}

        {result && <ImportResultPanel result={result} />}
      </Panel>
    </Reveal>
  );
}

function ImportResultPanel({ result }: { result: IocImportResult }) {
  const warnings = result.warnings || [];
  return (
    <div
      className="mt-4 rounded-xl border border-mint-400/18 bg-mint-400/[0.04] p-3.5"
      data-testid="ioc-import-result"
    >
      <div className="flex flex-wrap items-center gap-2">
        <CheckCircle2 className="h-3.5 w-3.5 text-mint-300" />
        <span className="text-xs font-semibold text-mist-100">
          Feed #{result.feed_id} · {result.source}
        </span>
        <Pill tone="slate">{result.format}</Pill>
        {result.already_imported && <Pill tone="amber">already imported · same filter set</Pill>}
        <span className="ml-auto font-mono text-[10px] text-mist-500">
          {formatDateTime(result.imported_at)}
        </span>
      </div>
      <div className="mt-2.5 flex flex-wrap gap-1.5">
        <Pill tone="slate">seen {formatNumber(result.rows_seen)}</Pill>
        <Pill tone="mint">added {formatNumber(result.rows_added)}</Pill>
        <Pill tone="pulse">updated {formatNumber(result.rows_updated)}</Pill>
        <Pill tone="slate">skipped {formatNumber(result.rows_skipped)}</Pill>
        <Pill tone={result.rows_filtered > 0 ? "bronze" : "slate"}>
          filtered {formatNumber(result.rows_filtered)}
        </Pill>
      </div>
      <div className="mt-2.5 grid gap-1 text-[10.5px] text-mist-400 sm:grid-cols-2">
        <div className="min-w-0">
          <span className="text-mist-500">Filters:</span>{" "}
          <span className="break-words font-mono">{formatFilters(result.filters)}</span>
        </div>
        <div className="min-w-0">
          <span className="text-mist-500">Filter digest:</span>{" "}
          <span className="font-mono" title={result.filter_sha256}>
            {truncateMiddle(result.filter_sha256, 12, 8)}
          </span>
        </div>
      </div>
      {warnings.length > 0 && (
        <div className="mt-2.5 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber-100">
          {warnings.map((warning, index) => (
            <div key={index}>{warning}</div>
          ))}
        </div>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Scan evidence                                                              */
/* -------------------------------------------------------------------------- */

function ScanPanel({
  preview,
  storeExists,
  jobId,
  onJobStarted,
}: {
  preview: boolean;
  storeExists: boolean;
  jobId: string | null;
  onJobStarted: (jobId: string | null) => void;
}) {
  const startJob = useJobStore((state) => state.startJob);
  const clearJob = useJobStore((state) => state.clearJob);
  const job = useJobStore((state) => (jobId ? state.jobs[jobId] : undefined));
  const running = job?.status === "running";

  const [evidencePath, setEvidencePath] = useState("");
  const [caseName, setCaseName] = useState("");
  const [hashArtifacts, setHashArtifacts] = useState(true);
  const [scanContent, setScanContent] = useState(true);
  const [maxFiles, setMaxFiles] = useState("");
  const [includePatterns, setIncludePatterns] = useState("");
  const [excludePatterns, setExcludePatterns] = useState("");
  const [families, setFamilies] = useState("");
  const [tags, setTags] = useState("");
  const [fileTypes, setFileTypes] = useState("");
  const [minConfidence, setMinConfidence] = useState("");
  const [sourceFeed, setSourceFeed] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const result: IocScanResult | null =
    job?.status === "succeeded" ? (job.result as IocScanResult | null) : null;

  const pickFile = async () => {
    if (preview) return;
    const selected = await api.chooseFile("Select an evidence file", [
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) setEvidencePath(selected);
  };

  const pickFolder = async () => {
    if (preview) return;
    const selected = await api.chooseFolder("Select an evidence folder");
    if (selected) setEvidencePath(selected);
  };

  const runScan = async () => {
    if (preview) return;
    const path = evidencePath.trim();
    if (!path) {
      setFormError("Choose an evidence file or folder first.");
      return;
    }
    const maxFilesParsed = parseOptionalInt(maxFiles, "Max files", 1);
    if (!maxFilesParsed.ok) {
      setFormError(maxFilesParsed.error);
      return;
    }
    const confidence = parseOptionalInt(minConfidence, "Min confidence", 0, 100);
    if (!confidence.ok) {
      setFormError(confidence.error);
      return;
    }

    const filters: Record<string, unknown> = {};
    const familyList = splitList(families);
    if (familyList.length > 0) filters.families = familyList;
    const tagList = splitList(tags);
    if (tagList.length > 0) filters.tags = tagList;
    const fileTypeList = splitList(fileTypes);
    if (fileTypeList.length > 0) filters.file_types = fileTypeList;
    if (confidence.value !== null) filters.min_confidence = confidence.value;
    const feedList = splitList(sourceFeed);
    if (feedList.length > 0) filters.source_feed = feedList;

    const payload: Record<string, unknown> = {
      path,
      hash_artifacts: hashArtifacts,
      scan_content: scanContent,
    };
    if (caseName.trim()) payload.case_name = caseName.trim();
    if (maxFilesParsed.value !== null) payload.max_files = maxFilesParsed.value;
    const includeList = splitPatterns(includePatterns);
    if (includeList.length > 0) payload.include_patterns = includeList;
    const excludeList = splitPatterns(excludePatterns);
    if (excludeList.length > 0) payload.exclude_patterns = excludeList;
    if (Object.keys(filters).length > 0) payload.filters = filters;

    setFormError(null);
    const started = await startJob(
      "ioc_scan",
      `IOC Lab - scan ${caseName.trim() || fileName(path)}`,
      payload,
    );
    onJobStarted(started ?? useJobStore.getState().activeJobId);
  };

  const disabled = preview || running || !evidencePath.trim() || !storeExists;
  const buttonTitle = preview
    ? "Evidence scanning runs in the desktop app"
    : !storeExists
      ? "Import a local feed before scanning evidence"
      : !evidencePath.trim()
        ? "Choose an evidence file or folder first"
        : "Scan evidence against the local IOC store";

  return (
    <Reveal delay={0.03}>
      <Panel className="p-5" data-testid="ioc-scan-panel">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Search className="h-4 w-4 text-bronze-300" />
            <h2 className="text-sm font-semibold text-mist-50">2 · Scan evidence</h2>
          </div>
          {running && (
            <Pill tone="pulse" dot>
              scanning
            </Pill>
          )}
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
          Hash evidence files and extract SHA-256 values from text content, then match them against
          the local IOC store. Include/exclude globs filter files before scanning; indicator match
          filters suppress matching findings and matches while observations are still recorded.
        </p>

        <div className="mt-4 space-y-3">
          <Field id="ioc-scan-path" label="Evidence path">
            <div className="flex flex-wrap gap-2">
              <input
                id="ioc-scan-path"
                value={evidencePath}
                disabled={preview}
                onChange={(event) => setEvidencePath(event.target.value)}
                placeholder="C:\evidence\case01 or C:\evidence\case01\sample.bin"
                className="input min-w-[180px] flex-1 !py-2 font-mono !text-[11px]"
              />
              <button
                type="button"
                className="btn shrink-0 !py-2 !text-[11px]"
                disabled={preview}
                onClick={() => void pickFile()}
              >
                <FileJson className="h-3.5 w-3.5" /> File
              </button>
              <button
                type="button"
                className="btn shrink-0 !py-2 !text-[11px]"
                disabled={preview}
                onClick={() => void pickFolder()}
              >
                <FolderOpen className="h-3.5 w-3.5" /> Folder
              </button>
              {evidencePath && (
                <button
                  type="button"
                  className="icon-btn shrink-0"
                  disabled={preview}
                  onClick={() => setEvidencePath("")}
                  aria-label="Clear evidence path"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </Field>

          <div className="grid gap-3 sm:grid-cols-2">
            <Field id="ioc-scan-case" label="Case name (optional)">
              <input
                id="ioc-scan-case"
                value={caseName}
                disabled={preview}
                onChange={(event) => setCaseName(event.target.value)}
                placeholder="Case01"
                className="input !py-2 !text-[11px]"
              />
            </Field>
            <Field id="ioc-scan-max-files" label="Max files (optional)">
              <input
                id="ioc-scan-max-files"
                type="number"
                min={1}
                step={1}
                value={maxFiles}
                disabled={preview}
                onChange={(event) => setMaxFiles(event.target.value)}
                placeholder="20000"
                className="input !py-2 font-mono !text-xs"
              />
            </Field>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
              <input
                type="checkbox"
                checked={hashArtifacts}
                disabled={preview}
                onChange={(event) => setHashArtifacts(event.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 accent-pulse-400"
              />
              <span>
                <span className="block text-[11.5px] font-semibold text-mist-100">
                  Hash evidence files
                </span>
                <span className="block text-[10px] leading-relaxed text-mist-500">
                  Record each file SHA-256 as a file_sha256 observation.
                </span>
              </span>
            </label>
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
              <input
                type="checkbox"
                checked={scanContent}
                disabled={preview}
                onChange={(event) => setScanContent(event.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 accent-pulse-400"
              />
              <span>
                <span className="block text-[11.5px] font-semibold text-mist-100">
                  Scan text content
                </span>
                <span className="block text-[10px] leading-relaxed text-mist-500">
                  Extract 64-hex SHA-256 values from file content (bounded scan cap).
                </span>
              </span>
            </label>
          </div>

          <div className="rounded-xl border border-white/6 bg-white/[0.015] p-3">
            <div className="eyebrow text-[10px]">File globs (optional)</div>
            <div className="mt-2 grid gap-3 sm:grid-cols-2">
              <Field id="ioc-scan-include" label="Include patterns">
                <input
                  id="ioc-scan-include"
                  value={includePatterns}
                  disabled={preview}
                  onChange={(event) => setIncludePatterns(event.target.value)}
                  placeholder="*.bin, nested/*"
                  className="input !py-2 font-mono !text-[11px]"
                />
              </Field>
              <Field
                id="ioc-scan-exclude"
                label="Exclude patterns"
                hint="Case-insensitive globs over the file name and relative path. Exclude always wins over include."
              >
                <input
                  id="ioc-scan-exclude"
                  value={excludePatterns}
                  disabled={preview}
                  onChange={(event) => setExcludePatterns(event.target.value)}
                  placeholder="*.tmp, cache/*"
                  className="input !py-2 font-mono !text-[11px]"
                />
              </Field>
            </div>
          </div>

          <div className="rounded-xl border border-white/6 bg-white/[0.015] p-3">
            <div className="eyebrow text-[10px]">Match filters (optional)</div>
            <p className="mt-1 text-[10px] leading-relaxed text-mist-500">
              Only indicators satisfying every populated filter produce findings and{" "}
              <span className="font-mono">ioc_matches</span> rows.
            </p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <Field id="ioc-scan-families" label="Families (any-of)">
                <input
                  id="ioc-scan-families"
                  value={families}
                  disabled={preview}
                  onChange={(event) => setFamilies(event.target.value)}
                  placeholder="AgentTesla, Qakbot"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-scan-tags" label="Tags (any-of)">
                <input
                  id="ioc-scan-tags"
                  value={tags}
                  disabled={preview}
                  onChange={(event) => setTags(event.target.value)}
                  placeholder="loader, banking"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-scan-file-types" label="File types (any-of)">
                <input
                  id="ioc-scan-file-types"
                  value={fileTypes}
                  disabled={preview}
                  onChange={(event) => setFileTypes(event.target.value)}
                  placeholder="exe, dll"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
              <Field id="ioc-scan-min-confidence" label="Min confidence (0–100)">
                <input
                  id="ioc-scan-min-confidence"
                  type="number"
                  min={0}
                  max={100}
                  step={1}
                  value={minConfidence}
                  disabled={preview}
                  onChange={(event) => setMinConfidence(event.target.value)}
                  placeholder="Any"
                  className="input !py-2 font-mono !text-xs"
                />
              </Field>
              <Field id="ioc-scan-source-feed" label="Source feeds (any-of)" className="sm:col-span-2">
                <input
                  id="ioc-scan-source-feed"
                  value={sourceFeed}
                  disabled={preview}
                  onChange={(event) => setSourceFeed(event.target.value)}
                  placeholder="local:watchlist"
                  className="input !py-2 !text-[11px]"
                />
              </Field>
            </div>
          </div>

          {formError && <ErrorBox>{formError}</ErrorBox>}

          <div className="flex flex-wrap items-center gap-3 border-t border-white/5 pt-3">
            <button
              type="button"
              className="btn btn-primary"
              data-testid="ioc-scan-run"
              disabled={disabled}
              title={buttonTitle}
              onClick={() => void runScan()}
            >
              {running ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              {running ? "Scanning evidence…" : "Scan evidence"}
            </button>
            <span
              className="min-w-0 flex-1 truncate font-mono text-[10px] text-mist-500"
              title={evidencePath}
            >
              {evidencePath || "No evidence selected"}
            </span>
          </div>
        </div>

        {job && (
          <JobBlock
            job={job}
            label="Evidence scan console"
            testId="ioc-scan-console"
            onDismiss={() => {
              clearJob(job.jobId);
              onJobStarted(null);
            }}
          />
        )}

        {result && <ScanResultPanel result={result} />}
      </Panel>
    </Reveal>
  );
}

function ScanResultPanel({ result }: { result: IocScanResult }) {
  const summary = result.summary;
  const filters = result.filters;
  const warnings = result.warnings || [];
  const findings = result.findings || [];
  const unmatched = result.unmatched_hashes || [];
  return (
    <div
      className="mt-4 rounded-xl border border-mint-400/18 bg-mint-400/[0.04] p-3.5"
      data-testid="ioc-scan-result"
    >
      <div className="flex flex-wrap items-center gap-2">
        <CheckCircle2 className="h-3.5 w-3.5 text-mint-300" />
        <span className="text-xs font-semibold text-mist-100">
          Scan {result.case_name ? `· ${result.case_name}` : "· (unassigned case)"}
        </span>
        <Pill tone="mint">matched {formatNumber(summary.matched_hashes)}</Pill>
        <Pill tone={summary.filtered_hashes > 0 ? "bronze" : "slate"}>
          filtered {formatNumber(summary.filtered_hashes)}
        </Pill>
        <span className="ml-auto font-mono text-[10px] text-mist-500">
          {formatDateTime(result.generated_at)}
        </span>
      </div>

      <div className="mt-2.5 flex flex-wrap gap-1.5">
        <Pill tone="slate">files scanned {formatNumber(summary.files_scanned)}</Pill>
        <Pill tone="slate">files hashed {formatNumber(summary.files_hashed)}</Pill>
        <Pill tone="slate">files filtered {formatNumber(summary.files_filtered)}</Pill>
        {summary.files_skipped > 0 && (
          <Pill tone="amber">files skipped {formatNumber(summary.files_skipped)}</Pill>
        )}
        <Pill tone="slate">hashes observed {formatNumber(summary.hashes_observed)}</Pill>
        <Pill tone="mint">matched observations {formatNumber(summary.matched_observations)}</Pill>
        <Pill tone="slate">filtered observations {formatNumber(summary.filtered_observations)}</Pill>
        <Pill tone="slate">unmatched hashes {formatNumber(summary.unmatched_hashes)}</Pill>
      </div>

      <div className="mt-2.5 grid gap-1 text-[10.5px] text-mist-400 sm:grid-cols-2">
        <div>
          <span className="text-mist-500">Include patterns:</span>{" "}
          <span className="font-mono">{filters.include_patterns.join(", ") || "(none)"}</span>
        </div>
        <div>
          <span className="text-mist-500">Exclude patterns:</span>{" "}
          <span className="font-mono">{filters.exclude_patterns.join(", ") || "(none)"}</span>
        </div>
        <div>
          <span className="text-mist-500">Content scan:</span> {filters.scan_content ? "on" : "off"}{" "}
          · <span className="text-mist-500">File hashing:</span>{" "}
          {filters.hash_artifacts ? "on" : "off"}
        </div>
        <div>
          <span className="text-mist-500">Match filters:</span>{" "}
          <span className="font-mono">{formatMatchFilters(filters)}</span>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          className="btn btn-ghost !py-1.5 !text-[11px]"
          data-testid="ioc-scan-export-json"
          onClick={() => void exportScanJson(result)}
        >
          <Download className="h-3.5 w-3.5" /> Export JSON
        </button>
        <button
          type="button"
          className="btn btn-ghost !py-1.5 !text-[11px]"
          data-testid="ioc-scan-export-markdown"
          onClick={() => void exportScanMarkdown(result)}
        >
          <Download className="h-3.5 w-3.5" /> Export Markdown
        </button>
      </div>

      {warnings.length > 0 && (
        <div className="mt-2.5 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber-100">
          {warnings.map((warning, index) => (
            <div key={index}>{warning}</div>
          ))}
        </div>
      )}

      {findings.length === 0 ? (
        <div className="mt-3 rounded-xl border border-dashed border-white/8 px-3 py-4 text-center text-[11px] text-mist-500">
          No SHA-256 indicators matched the local IOC store
          {summary.filtered_hashes > 0
            ? ` (${formatNumber(summary.filtered_hashes)} hash(es) suppressed by match filters)`
            : ""}
          .
        </div>
      ) : (
        <div className="mt-3 space-y-2.5">
          {findings.map((finding) => (
            <div
              key={finding.indicator.value}
              className="rounded-xl border border-white/8 bg-ink-950/40 p-3"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="break-all font-mono text-[11px] font-semibold text-mist-50">
                  {finding.indicator.value}
                </span>
                {finding.indicator.malware_family && (
                  <Pill tone="bronze">{finding.indicator.malware_family}</Pill>
                )}
                {finding.indicator.file_type && (
                  <Pill tone="slate">{finding.indicator.file_type}</Pill>
                )}
                {finding.indicator.confidence !== null &&
                  finding.indicator.confidence !== undefined && (
                    <Pill tone="pulse">confidence {finding.indicator.confidence}</Pill>
                  )}
              </div>
              {(finding.indicator.tags || []).length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {finding.indicator.tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded-md border border-white/8 bg-white/[0.03] px-1.5 py-0.5 text-[9.5px] text-mist-400"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}
              <div className="mt-2 space-y-1">
                {finding.observations.map((obs, index) => (
                  <div
                    key={`${obs.evidence_path}-${obs.evidence_kind}-${obs.line_number ?? "file"}-${index}`}
                    className="min-w-0 text-[10.5px] leading-relaxed text-mist-400"
                  >
                    <span className="break-all font-mono text-mist-300">{obs.evidence_path}</span>
                    {obs.line_number !== null && obs.line_number !== undefined && (
                      <span className="font-mono text-mist-500">:{obs.line_number}</span>
                    )}
                    <span className="ml-1.5 text-mist-500">· {obs.evidence_kind}</span>
                    {obs.context && (
                      <div
                        className="truncate font-mono text-[9.5px] text-mist-500"
                        title={obs.context}
                      >
                        {obs.context}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {unmatched.length > 0 && (
        <details className="mt-3 text-[10.5px] text-mist-400">
          <summary className="cursor-pointer select-none">
            Unmatched observed hashes ({unmatched.length})
          </summary>
          <div className="mt-1.5 space-y-0.5 font-mono text-[9.5px] text-mist-500">
            {unmatched.map((value) => (
              <div key={value} className="break-all">
                {value}
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* Indicator browser                                                          */
/* -------------------------------------------------------------------------- */

interface IndicatorDraft {
  hash_prefix: string;
  family: string;
  tag: string;
  file_type: string;
  source_feed: string;
  min_confidence: string;
  sort: string;
}

const EMPTY_INDICATOR_DRAFT: IndicatorDraft = {
  hash_prefix: "",
  family: "",
  tag: "",
  file_type: "",
  source_feed: "",
  min_confidence: "",
  sort: "hash",
};

function buildIndicatorQuery(
  state: IndicatorDraft,
): { ok: true; filters: Record<string, unknown>; sort: string } | { ok: false; error: string } {
  const filters: Record<string, unknown> = {};
  const hashPrefix = state.hash_prefix.trim().toLowerCase();
  if (hashPrefix) {
    if (!/^[0-9a-f]{1,64}$/.test(hashPrefix)) {
      return { ok: false, error: "Hash prefix must be 1–64 hexadecimal characters." };
    }
    filters.hash_prefix = hashPrefix;
  }
  if (state.family) filters.family = state.family;
  if (state.tag) filters.tag = state.tag;
  if (state.file_type) filters.file_type = state.file_type;
  if (state.source_feed) filters.source_feed = state.source_feed;
  const confidence = parseOptionalInt(state.min_confidence, "Min confidence", 0, 100);
  if (!confidence.ok) return { ok: false, error: confidence.error };
  if (confidence.value !== null) filters.min_confidence = confidence.value;
  return { ok: true, filters, sort: state.sort };
}

function IndicatorsPanel({
  preview,
  facets,
  storeExists,
}: {
  preview: boolean;
  facets: IocFacets;
  storeExists: boolean;
}) {
  const [draft, setDraft] = useState<IndicatorDraft>(EMPTY_INDICATOR_DRAFT);
  const [applied, setApplied] = useState<IndicatorDraft>(EMPTY_INDICATOR_DRAFT);
  const [offset, setOffset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);

  const built = useMemo(() => buildIndicatorQuery(applied), [applied]);
  const filters = built.ok ? built.filters : {};
  const sort = built.ok ? built.sort : applied.sort;

  const query = useQuery<IocQueryResult<IocIndicator>>({
    queryKey: ["ioc-query", "indicators", filters, sort, offset],
    queryFn: () =>
      api.iocQuery<IocIndicator>({
        target: "indicators",
        filters,
        sort,
        limit: IOC_PAGE_SIZE,
        offset,
      }),
    enabled: !preview,
    retry: false,
  });

  const updateDraft = (key: keyof IndicatorDraft, value: string) => {
    setDraft((previous) => ({ ...previous, [key]: value }));
  };

  const apply = () => {
    const check = buildIndicatorQuery(draft);
    if (!check.ok) {
      setFormError(check.error);
      return;
    }
    setFormError(null);
    // Re-applying the identical query with the same offset would not change the
    // query key, so refetch explicitly; any change fetches through the key.
    const sameQuery =
      check.sort === sort && JSON.stringify(check.filters) === JSON.stringify(filters);
    setOffset(0);
    setApplied({ ...draft });
    if (sameQuery && offset === 0) void query.refetch();
  };

  const data = query.data;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const count = data?.count ?? 0;

  return (
    <Reveal delay={0.05}>
      <Panel className="p-5" data-testid="ioc-indicators">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ListFilter className="h-4 w-4 text-pulse-300" />
            <h2 className="text-sm font-semibold text-mist-50">3 · Indicators</h2>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Pill tone="slate">read-only</Pill>
            {!preview && data && <Pill tone="pulse">{formatNumber(total)} matching</Pill>}
          </div>
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
          Browse imported SHA-256 indicators. Facet lists reflect the current local store; hash
          prefix and minimum confidence narrow further. Queries are read-only and never modify the
          store.
        </p>

        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field id="ioc-indicator-hash-prefix" label="Hash prefix">
            <input
              id="ioc-indicator-hash-prefix"
              value={draft.hash_prefix}
              disabled={preview}
              onChange={(event) => updateDraft("hash_prefix", event.target.value)}
              placeholder="1–64 hex characters"
              className="input !py-2 font-mono !text-[11px]"
            />
          </Field>
          <FacetSelect
            id="ioc-indicator-family"
            label="Family"
            value={draft.family}
            options={facets.families}
            disabled={preview}
            onChange={(value) => updateDraft("family", value)}
          />
          <FacetSelect
            id="ioc-indicator-tag"
            label="Tag"
            value={draft.tag}
            options={facets.tags}
            disabled={preview}
            onChange={(value) => updateDraft("tag", value)}
          />
          <FacetSelect
            id="ioc-indicator-file-type"
            label="File type"
            value={draft.file_type}
            options={facets.file_types}
            disabled={preview}
            onChange={(value) => updateDraft("file_type", value)}
          />
          <FacetSelect
            id="ioc-indicator-source-feed"
            label="Source feed"
            value={draft.source_feed}
            options={facets.source_feeds}
            disabled={preview}
            onChange={(value) => updateDraft("source_feed", value)}
          />
          <Field id="ioc-indicator-min-confidence" label="Min confidence (0–100)">
            <input
              id="ioc-indicator-min-confidence"
              type="number"
              min={0}
              max={100}
              step={1}
              value={draft.min_confidence}
              disabled={preview}
              onChange={(event) => updateDraft("min_confidence", event.target.value)}
              placeholder="Any"
              className="input !py-2 font-mono !text-xs"
            />
          </Field>
          <Field id="ioc-indicator-sort" label="Sort">
            <select
              id="ioc-indicator-sort"
              value={draft.sort}
              disabled={preview}
              onChange={(event) => updateDraft("sort", event.target.value)}
              className="input !py-2 !text-xs"
            >
              {INDICATOR_SORTS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="flex items-end">
            <button
              type="button"
              className="btn btn-primary !py-2 !text-[11px]"
              data-testid="ioc-indicators-apply"
              disabled={preview}
              title={preview ? "Indicator queries run in the desktop app" : "Apply filters to the indicator browser"}
              onClick={apply}
            >
              <Search className="h-3.5 w-3.5" /> Apply filters
            </button>
          </div>
        </div>

        {formError && (
          <div className="mt-3">
            <ErrorBox testId="ioc-indicators-error">{formError}</ErrorBox>
          </div>
        )}
        {query.isError && !formError && (
          <div className="mt-3">
            <ErrorBox testId="ioc-indicators-error">
              Could not query indicators: {errorMessage(query.error)}
            </ErrorBox>
          </div>
        )}

        <div className="mt-3">
          {preview ? (
            <div
              data-testid="ioc-indicators-preview"
              className="rounded-xl border border-dashed border-white/8 px-4 py-6 text-center text-[11px] leading-relaxed text-mist-500"
            >
              Indicator browsing is empty in the browser preview. The local IOC store is queried
              only in the desktop app.
            </div>
          ) : query.isLoading ? (
            <div className="flex items-center justify-center gap-2 rounded-xl border border-dashed border-white/8 px-4 py-6 text-[11px] text-mist-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin" /> Querying local indicators…
            </div>
          ) : items.length === 0 ? (
            <div
              data-testid="ioc-indicators-empty"
              className="rounded-xl border border-dashed border-white/8 px-4 py-6 text-center text-[11px] leading-relaxed text-mist-500"
            >
              {!storeExists
                ? "No local IOC store yet. Import a local feed first."
                : "No indicators match this query."}
            </div>
          ) : (
            <div className="scroll-slim overflow-x-auto">
              <table className="w-full min-w-[900px] text-left text-[11px]">
                <thead>
                  <tr className="text-[9.5px] uppercase tracking-[0.12em] text-mist-500">
                    <th className="pb-1.5 pr-3 font-semibold">SHA-256</th>
                    <th className="pb-1.5 pr-3 font-semibold">Family</th>
                    <th className="pb-1.5 pr-3 font-semibold">File type</th>
                    <th className="pb-1.5 pr-3 font-semibold">Tags</th>
                    <th className="pb-1.5 pr-3 text-right font-semibold">Confidence</th>
                    <th className="pb-1.5 pr-3 font-semibold">Last seen</th>
                    <th className="pb-1.5 font-semibold">Source feed</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      key={`${item.id ?? item.value}`}
                      className="border-t border-white/[0.045] align-top"
                    >
                      <td className="max-w-[340px] break-all py-2 pr-3 font-mono text-[10px] text-mist-200">
                        {item.value}
                      </td>
                      <td className="py-2 pr-3 text-mist-200">
                        {item.malware_family || item.signature || (
                          <span className="text-mist-500">—</span>
                        )}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[10.5px] text-mist-300">
                        {item.file_type || "—"}
                      </td>
                      <td className="py-2 pr-3">
                        {(item.tags || []).length === 0 ? (
                          <span className="text-mist-500">—</span>
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {item.tags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded-md border border-white/8 bg-white/[0.03] px-1.5 py-0.5 text-[9.5px] text-mist-400"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-mist-200">
                        {item.confidence !== null && item.confidence !== undefined
                          ? item.confidence
                          : "—"}
                      </td>
                      <td className="py-2 pr-3 text-[10.5px] text-mist-400">
                        {item.last_seen || item.first_seen || "—"}
                      </td>
                      <td className="py-2 font-mono text-[10px] text-mist-400">
                        {item.source_feed || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!preview && data && (
            <Pager
              total={total}
              count={count}
              offset={offset}
              limit={IOC_PAGE_SIZE}
              onOffset={setOffset}
            />
          )}
        </div>
      </Panel>
    </Reveal>
  );
}

/* -------------------------------------------------------------------------- */
/* Match history browser                                                      */
/* -------------------------------------------------------------------------- */

interface MatchDraft {
  case_name: string;
  hash_prefix: string;
  family: string;
  tag: string;
  file_type: string;
  min_confidence: string;
  evidence_kind: string;
  evidence_path: string;
  created_from: string;
  created_to: string;
  sort: string;
}

const EMPTY_MATCH_DRAFT: MatchDraft = {
  case_name: "",
  hash_prefix: "",
  family: "",
  tag: "",
  file_type: "",
  min_confidence: "",
  evidence_kind: "",
  evidence_path: "",
  created_from: "",
  created_to: "",
  sort: "newest",
};

function buildMatchQuery(
  state: MatchDraft,
): { ok: true; filters: Record<string, unknown>; sort: string } | { ok: false; error: string } {
  const filters: Record<string, unknown> = {};
  if (state.case_name.trim()) filters.case_name = state.case_name.trim();
  const hashPrefix = state.hash_prefix.trim().toLowerCase();
  if (hashPrefix) {
    if (!/^[0-9a-f]{1,64}$/.test(hashPrefix)) {
      return { ok: false, error: "Hash prefix must be 1–64 hexadecimal characters." };
    }
    filters.hash_prefix = hashPrefix;
  }
  if (state.family) filters.family = state.family;
  if (state.tag) filters.tag = state.tag;
  if (state.file_type) filters.file_type = state.file_type;
  const confidence = parseOptionalInt(state.min_confidence, "Min confidence", 0, 100);
  if (!confidence.ok) return { ok: false, error: confidence.error };
  if (confidence.value !== null) filters.min_confidence = confidence.value;
  if (state.evidence_kind) filters.evidence_kind = state.evidence_kind;
  if (state.evidence_path.trim()) filters.evidence_path = state.evidence_path.trim();
  if (state.created_from.trim()) filters.created_from = state.created_from.trim();
  if (state.created_to.trim()) filters.created_to = state.created_to.trim();
  return { ok: true, filters, sort: state.sort };
}

function MatchesPanel({
  preview,
  facets,
  storeExists,
}: {
  preview: boolean;
  facets: IocFacets;
  storeExists: boolean;
}) {
  const [draft, setDraft] = useState<MatchDraft>(EMPTY_MATCH_DRAFT);
  const [applied, setApplied] = useState<MatchDraft>(EMPTY_MATCH_DRAFT);
  const [offset, setOffset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);

  const built = useMemo(() => buildMatchQuery(applied), [applied]);
  const filters = built.ok ? built.filters : {};
  const sort = built.ok ? built.sort : applied.sort;

  const query = useQuery<IocQueryResult<IocMatchRecord>>({
    queryKey: ["ioc-query", "matches", filters, sort, offset],
    queryFn: () =>
      api.iocQuery<IocMatchRecord>({
        target: "matches",
        filters,
        sort,
        limit: IOC_PAGE_SIZE,
        offset,
      }),
    enabled: !preview,
    retry: false,
  });

  const updateDraft = (key: keyof MatchDraft, value: string) => {
    setDraft((previous) => ({ ...previous, [key]: value }));
  };

  const apply = () => {
    const check = buildMatchQuery(draft);
    if (!check.ok) {
      setFormError(check.error);
      return;
    }
    setFormError(null);
    // Re-applying the identical query with the same offset would not change the
    // query key, so refetch explicitly; any change fetches through the key.
    const sameQuery =
      check.sort === sort && JSON.stringify(check.filters) === JSON.stringify(filters);
    setOffset(0);
    setApplied({ ...draft });
    if (sameQuery && offset === 0) void query.refetch();
  };

  const data = query.data;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const count = data?.count ?? 0;

  return (
    <Reveal delay={0.07}>
      <Panel className="p-5" data-testid="ioc-matches">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-bronze-300" />
            <h2 className="text-sm font-semibold text-mist-50">4 · Match history</h2>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Pill tone="slate">read-only</Pill>
            {!preview && data && <Pill tone="pulse">{formatNumber(total)} matching</Pill>}
          </div>
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
          Browse matches recorded by evidence scans from the local{" "}
          <span className="font-mono">ioc_observations</span> and{" "}
          <span className="font-mono">ioc_matches</span> tables. Nothing here changes Machine Test,
          Test Bench or Trace Lab results.
        </p>

        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field id="ioc-match-case-name" label="Case name">
            <input
              id="ioc-match-case-name"
              value={draft.case_name}
              disabled={preview}
              onChange={(event) => updateDraft("case_name", event.target.value)}
              placeholder="Substring, case-insensitive"
              className="input !py-2 !text-[11px]"
            />
          </Field>
          <Field id="ioc-match-hash-prefix" label="Hash prefix">
            <input
              id="ioc-match-hash-prefix"
              value={draft.hash_prefix}
              disabled={preview}
              onChange={(event) => updateDraft("hash_prefix", event.target.value)}
              placeholder="1–64 hex characters"
              className="input !py-2 font-mono !text-[11px]"
            />
          </Field>
          <FacetSelect
            id="ioc-match-family"
            label="Family"
            value={draft.family}
            options={facets.families}
            disabled={preview}
            onChange={(value) => updateDraft("family", value)}
          />
          <FacetSelect
            id="ioc-match-tag"
            label="Tag"
            value={draft.tag}
            options={facets.tags}
            disabled={preview}
            onChange={(value) => updateDraft("tag", value)}
          />
          <FacetSelect
            id="ioc-match-file-type"
            label="File type"
            value={draft.file_type}
            options={facets.file_types}
            disabled={preview}
            onChange={(value) => updateDraft("file_type", value)}
          />
          <Field id="ioc-match-min-confidence" label="Min confidence (0–100)">
            <input
              id="ioc-match-min-confidence"
              type="number"
              min={0}
              max={100}
              step={1}
              value={draft.min_confidence}
              disabled={preview}
              onChange={(event) => updateDraft("min_confidence", event.target.value)}
              placeholder="Any"
              className="input !py-2 font-mono !text-xs"
            />
          </Field>
          <Field id="ioc-match-evidence-kind" label="Evidence kind">
            <select
              id="ioc-match-evidence-kind"
              value={draft.evidence_kind}
              disabled={preview}
              onChange={(event) => updateDraft("evidence_kind", event.target.value)}
              className="input !py-2 !text-xs"
            >
              <option value="">Any</option>
              <option value="file_sha256">file_sha256 (artifact hash)</option>
              <option value="content_sha256">content_sha256 (text content)</option>
            </select>
          </Field>
          <Field id="ioc-match-evidence-path" label="Evidence path">
            <input
              id="ioc-match-evidence-path"
              value={draft.evidence_path}
              disabled={preview}
              onChange={(event) => updateDraft("evidence_path", event.target.value)}
              placeholder="Substring, case-insensitive"
              className="input !py-2 font-mono !text-[11px]"
            />
          </Field>
          <Field id="ioc-match-created-from" label="Created from (UTC)">
            <input
              id="ioc-match-created-from"
              value={draft.created_from}
              disabled={preview}
              onChange={(event) => updateDraft("created_from", event.target.value)}
              placeholder="2027-01-01 or 2027-01-01T00:00:00Z"
              className="input !py-2 font-mono !text-[11px]"
            />
          </Field>
          <Field id="ioc-match-created-to" label="Created to (UTC)">
            <input
              id="ioc-match-created-to"
              value={draft.created_to}
              disabled={preview}
              onChange={(event) => updateDraft("created_to", event.target.value)}
              placeholder="2027-01-31"
              className="input !py-2 font-mono !text-[11px]"
            />
          </Field>
          <Field id="ioc-match-sort" label="Sort">
            <select
              id="ioc-match-sort"
              value={draft.sort}
              disabled={preview}
              onChange={(event) => updateDraft("sort", event.target.value)}
              className="input !py-2 !text-xs"
            >
              {MATCH_SORTS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="flex items-end">
            <button
              type="button"
              className="btn btn-primary !py-2 !text-[11px]"
              data-testid="ioc-matches-apply"
              disabled={preview}
              title={preview ? "Match history queries run in the desktop app" : "Apply filters to match history"}
              onClick={apply}
            >
              <Search className="h-3.5 w-3.5" /> Apply filters
            </button>
          </div>
        </div>

        {formError && (
          <div className="mt-3">
            <ErrorBox testId="ioc-matches-error">{formError}</ErrorBox>
          </div>
        )}
        {query.isError && !formError && (
          <div className="mt-3">
            <ErrorBox testId="ioc-matches-error">
              Could not query match history: {errorMessage(query.error)}
            </ErrorBox>
          </div>
        )}

        <div className="mt-3">
          {preview ? (
            <div
              data-testid="ioc-matches-preview"
              className="rounded-xl border border-dashed border-white/8 px-4 py-6 text-center text-[11px] leading-relaxed text-mist-500"
            >
              Match history is empty in the browser preview. The local IOC store is queried only in
              the desktop app.
            </div>
          ) : query.isLoading ? (
            <div className="flex items-center justify-center gap-2 rounded-xl border border-dashed border-white/8 px-4 py-6 text-[11px] text-mist-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin" /> Querying match history…
            </div>
          ) : items.length === 0 ? (
            <div
              data-testid="ioc-matches-empty"
              className="rounded-xl border border-dashed border-white/8 px-4 py-6 text-center text-[11px] leading-relaxed text-mist-500"
            >
              {!storeExists
                ? "No local IOC store yet. Import a local feed and scan evidence first."
                : "No matches recorded for this query."}
            </div>
          ) : (
            <div className="scroll-slim overflow-x-auto">
              <table className="w-full min-w-[980px] text-left text-[11px]">
                <thead>
                  <tr className="text-[9.5px] uppercase tracking-[0.12em] text-mist-500">
                    <th className="pb-1.5 pr-3 font-semibold">Matched</th>
                    <th className="pb-1.5 pr-3 font-semibold">Case</th>
                    <th className="pb-1.5 pr-3 font-semibold">SHA-256</th>
                    <th className="pb-1.5 pr-3 font-semibold">Family</th>
                    <th className="pb-1.5 pr-3 font-semibold">Evidence</th>
                    <th className="pb-1.5 pr-3 text-right font-semibold">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      key={`${item.id}-${item.observation_id}-${item.indicator_id}`}
                      className="border-t border-white/[0.045] align-top"
                    >
                      <td className="py-2 pr-3 text-[10.5px] text-mist-400">
                        {formatDateTime(item.created_at)}
                      </td>
                      <td className="py-2 pr-3 text-mist-200">{item.case_name || "—"}</td>
                      <td className="max-w-[260px] break-all py-2 pr-3 font-mono text-[10px] text-mist-200">
                        {item.match_value}
                      </td>
                      <td className="py-2 pr-3">
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="text-mist-200">{item.malware_family || "—"}</span>
                          {item.file_type && <Pill tone="slate">{item.file_type}</Pill>}
                        </div>
                        {(item.tags || []).length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {item.tags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded-md border border-white/8 bg-white/[0.03] px-1.5 py-0.5 text-[9.5px] text-mist-400"
                              >
                                {tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="max-w-[320px] py-2 pr-3 text-[10.5px] text-mist-400">
                        <div className="break-all font-mono text-mist-300">
                          {item.evidence_path}
                          {item.line_number !== null && item.line_number !== undefined && (
                            <span className="text-mist-500">:{item.line_number}</span>
                          )}
                        </div>
                        <div className="mt-0.5 text-mist-500">
                          {item.evidence_kind}
                          {item.artifact_name ? ` · ${item.artifact_name}` : ""}
                        </div>
                        {item.context && (
                          <div
                            className="mt-0.5 truncate font-mono text-[9.5px] text-mist-500"
                            title={item.context}
                          >
                            {item.context}
                          </div>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-mist-200">
                        {item.confidence !== null && item.confidence !== undefined
                          ? item.confidence
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!preview && data && (
            <Pager
              total={total}
              count={count}
              offset={offset}
              limit={IOC_PAGE_SIZE}
              onOffset={setOffset}
            />
          )}
        </div>
      </Panel>
    </Reveal>
  );
}
