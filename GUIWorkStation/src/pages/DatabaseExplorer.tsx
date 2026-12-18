import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import {
  ArrowLeft,
  ArrowRight,
  Braces,
  Check,
  ChevronDown,
  Columns3,
  Copy,
  Database,
  Download,
  Eye,
  FileJson,
  Filter,
  KeyRound,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
  Table2,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { useAppStore } from "@/store/app";
import { Panel, Reveal, SectionHeader } from "@/components/ui/Card";
import { Pill } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { TableColumn, TableData } from "@/types";

const PAGE_SIZES = [50, 100, 250] as const;

function toCsv(data: TableData): string {
  const escape = (value: unknown): string => {
    if (value === null || value === undefined) return "";
    const text = typeof value === "object" ? JSON.stringify(value) : String(value);
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  const lines = [data.columns.map((column) => escape(column.name)).join(",")];
  for (const row of data.rows) lines.push(row.map((cell) => escape(cell)).join(","));
  return lines.join("\r\n");
}

function summarizeValue(value: string | number | null): string {
  if (value === null || value === undefined) return "NULL";
  return String(value);
}

export function DatabaseExplorer() {
  const { data: bootstrap, refetch, isFetching: bootFetching } = useBootstrap();
  const dense = useAppStore((state) => state.settings.denseTables);
  const tables = useMemo(() => bootstrap?.tables || [], [bootstrap]);
  const [table, setTable] = useState("cases");
  const [tableFilter, setTableFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState<number>(100);
  const [page, setPage] = useState(0);
  const [selectedRow, setSelectedRow] = useState<Record<string, string | number | null> | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  // Pick a real table once metadata arrives.
  useEffect(() => {
    if (tables.length === 0) return;
    if (!tables.some((item) => item.name === table)) {
      setTable(tables.find((item) => item.name === "cases")?.name || tables[0].name);
    }
  }, [tables, table]);

  // Debounce free-text search so typing does not issue a query per keystroke.
  useEffect(() => {
    const handle = window.setTimeout(() => {
      setSearch(searchInput.trim());
      setPage(0);
    }, 260);
    return () => window.clearTimeout(handle);
  }, [searchInput]);

  const tableMeta = tables.find((item) => item.name === table);

  const tableQuery = useQuery<TableData>({
    queryKey: ["table-rows", table, limit, page, search],
    queryFn: () => api.getTableRows(table, limit, page * limit, search),
    enabled: Boolean(table),
    placeholderData: keepPreviousData,
    staleTime: 10_000,
    retry: 1,
  });

  const data = tableQuery.data;
  const columns: TableColumn[] = data?.columns || tableMeta?.columns || [];
  const rows = data?.rows || [];
  const total = data?.row_count ?? tableMeta?.row_count ?? 0;
  const pages = Math.max(1, Math.ceil(total / limit));
  const offset = page * limit;

  const visibleTables = useMemo(() => {
    const needle = tableFilter.trim().toLowerCase();
    if (!needle) return tables;
    return tables.filter((item) => item.name.toLowerCase().includes(needle));
  }, [tables, tableFilter]);

  const pickTable = (name: string) => {
    setTable(name);
    setPage(0);
    setSearchInput("");
    setSearch("");
    setSelectedRow(null);
    setExportError(null);
  };

  const inspectRow = (row: Array<string | number | null>) => {
    const record: Record<string, string | number | null> = {};
    columns.forEach((column, index) => {
      record[column.name] = row[index] ?? null;
    });
    setSelectedRow(record);
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied((current) => (current === key ? null : current)), 1400);
    } catch {
      /* clipboard can be blocked */
    }
  };

  const exportCsv = async () => {
    if (!data) return;
    setExportError(null);
    try {
      // Export the current page view with its exact headers, without claiming it is the full table.
      await api.exportReport(`${table}-page-${page + 1}.csv`, toCsv(data), "text/csv");
    } catch (error) {
      setExportError(error instanceof Error ? error.message : String(error));
    }
  };

  const exportJson = async () => {
    if (!data) return;
    setExportError(null);
    try {
      await api.exportReport(
        `${table}-page-${page + 1}.json`,
        JSON.stringify({ table, page: page + 1, limit, search, row_count: total, rows: data.rows, columns: data.columns }, null, 2),
        "application/json",
      );
    } catch (error) {
      setExportError(error instanceof Error ? error.message : String(error));
    }
  };

  const pkColumns = columns.filter((column) => column.pk).map((column) => column.name);
  const cellPad = dense ? "px-2.5 py-1.5" : "px-3 py-2.5";

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="System · Integrated read-only database"
        title="Database Explorer"
        description="Inspect every table in the workstation database through a typed, read-only query layer. Browse pages, search across columns, inspect row JSON and export the current view. No SQL console or write path is exposed to the renderer."
        actions={
          <>
            <Pill tone="mint" icon={<ShieldCheck className="h-3 w-3" />}>read-only</Pill>
            <button
              type="button"
              className="btn !py-1.5 !text-[11px]"
              onClick={() => {
                void refetch();
                void tableQuery.refetch();
              }}
            >
              <RefreshCw className={cn("h-3.5 w-3.5", (bootFetching || tableQuery.isFetching) && "animate-spin")} /> Refresh
            </button>
          </>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[minmax(240px,0.24fr)_minmax(0,0.76fr)]">
        {/* Table list */}
        <Reveal>
          <Panel className="flex max-h-[760px] flex-col overflow-hidden xl:sticky xl:top-[82px]">
            <div className="border-b border-white/6 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="eyebrow">Database tables</div>
                <span className="font-mono text-[10px] text-mist-500">{tables.length}</span>
              </div>
              <div className="relative mt-2.5">
                <Filter className="pointer-events-none absolute left-2.5 top-1/2 h-3 w-3 -translate-y-1/2 text-mist-500" />
                <input
                  value={tableFilter}
                  onChange={(event) => setTableFilter(event.target.value)}
                  placeholder="Filter table names…"
                  className="input !py-1.5 !pl-8 !text-[11px]"
                  aria-label="Filter table names"
                />
              </div>
            </div>
            <div className="scroll-slim flex-1 overflow-y-auto p-1.5">
              {visibleTables.map((item) => {
                const active = item.name === table;
                return (
                  <button
                    key={item.name}
                    type="button"
                    onClick={() => pickTable(item.name)}
                    className={cn(
                      "flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left transition",
                      active ? "bg-pulse-400/[0.1] text-mist-50" : "text-mist-300 hover:bg-white/[0.035] hover:text-mist-100",
                    )}
                    aria-current={active ? "true" : undefined}
                  >
                    <Table2 className={cn("h-3.5 w-3.5 shrink-0", active ? "text-pulse-300" : "text-mist-500")} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px]">{item.name}</span>
                    <span className="shrink-0 font-mono text-[9.5px] text-mist-500">{formatNumber(item.row_count)}</span>
                  </button>
                );
              })}
              {visibleTables.length === 0 && (
                <div className="px-3 py-8 text-center text-[11px] text-mist-500">No tables match.</div>
              )}
            </div>
            <div className="border-t border-white/6 px-3.5 py-2.5 font-mono text-[9.5px] leading-relaxed text-mist-500">
              {bootstrap?.workspace?.mode || "workspace"} · schema v{bootstrap?.health?.schema_version ?? "—"}
            </div>
          </Panel>
        </Reveal>

        {/* Table data */}
        <div className="min-w-0 space-y-4">
          <Reveal delay={0.04}>
            <Panel className="overflow-hidden">
              <div className="flex flex-wrap items-center gap-3 border-b border-white/6 p-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Database className="h-4 w-4 text-pulse-300" />
                    <h2 className="break-all font-mono text-[14px] font-semibold text-mist-50">{table}</h2>
                    {pkColumns.length > 0 && (
                      <span className="chip border-bronze-300/20 bg-bronze-400/[0.06] font-mono text-[9.5px] text-bronze-200">
                        <KeyRound className="h-2.5 w-2.5" /> {pkColumns.join(", ")}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-mist-500">
                    {formatNumber(total)} {search ? "matching rows" : "rows total"} · {columns.length} columns
                    {search ? ` · search “${search}”` : ""}
                  </div>
                </div>
                <div className="relative w-full sm:w-[240px]">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-mist-500" />
                  <input
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Search all columns…"
                    className="input !py-2 !pl-8 !pr-8 !text-[11.5px]"
                    aria-label={`Search ${table}`}
                  />
                  {searchInput && (
                    <button
                      type="button"
                      onClick={() => setSearchInput("")}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-mist-500 hover:text-mist-200"
                      aria-label="Clear search"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>

              {/* Paging + export toolbar */}
              <div className="flex flex-wrap items-center gap-2 border-b border-white/6 bg-white/[0.012] px-4 py-2.5">
                <div className="flex items-center gap-2 text-[10.5px] text-mist-500">
                  <span>Rows per page</span>
                  <div className="relative">
                    <select
                      value={limit}
                      onChange={(event) => {
                        setLimit(Number(event.target.value));
                        setPage(0);
                      }}
                      className="appearance-none rounded-lg border border-white/8 bg-ink-950/65 py-1 pl-2.5 pr-7 font-mono text-[10.5px] text-mist-200"
                      aria-label="Rows per page"
                    >
                      {PAGE_SIZES.map((size) => <option key={size} value={size}>{size}</option>)}
                    </select>
                    <ChevronDown className="pointer-events-none absolute right-2 top-1/2 h-3 w-3 -translate-y-1/2 text-mist-500" />
                  </div>
                </div>
                <div className="ml-auto flex flex-wrap items-center gap-1.5">
                  <button type="button" className="btn btn-ghost !px-2.5 !py-1.5 !text-[10.5px]" onClick={() => void exportCsv()} disabled={!data || rows.length === 0}>
                    <Download className="h-3 w-3" /> CSV
                  </button>
                  <button type="button" className="btn btn-ghost !px-2.5 !py-1.5 !text-[10.5px]" onClick={() => void exportJson()} disabled={!data || rows.length === 0}>
                    <FileJson className="h-3 w-3" /> JSON
                  </button>
                </div>
              </div>

              {exportError && (
                <div className="border-b border-coral-400/15 bg-coral-500/[0.06] px-4 py-2 text-[11px] text-coral-200">
                  Export failed: {exportError}
                </div>
              )}

              {/* Data grid */}
              <div className="scroll-slim relative max-h-[600px] overflow-auto">
                {tableQuery.isError ? (
                  <div className="px-4 py-12 text-center">
                    <p className="text-xs font-semibold text-coral-200">Could not read table {table}</p>
                    <p className="mt-1 text-[11px] text-mist-400">
                      {tableQuery.error instanceof Error ? tableQuery.error.message : String(tableQuery.error)}
                    </p>
                    <button type="button" className="btn mt-3 !py-1.5 !text-[11px]" onClick={() => void tableQuery.refetch()}>
                      <RefreshCw className="h-3 w-3" /> Retry
                    </button>
                  </div>
                ) : tableQuery.isLoading ? (
                  <div className="flex items-center justify-center gap-2 px-4 py-16 text-xs text-mist-400">
                    <Loader2 className="h-4 w-4 animate-spin text-pulse-300" /> Reading {table}…
                  </div>
                ) : rows.length === 0 ? (
                  <div className="px-4 py-14 text-center text-xs text-mist-500">
                    {search ? `No rows in ${table} match “${search}”.` : `Table ${table} has no rows.`}
                  </div>
                ) : (
                  <table className="w-full border-collapse text-left">
                    <thead className="sticky top-0 z-10 bg-ink-900/98 backdrop-blur">
                      <tr>
                        {columns.map((column) => (
                          <th
                            key={column.name}
                            scope="col"
                            className={cn(
                              "whitespace-nowrap border-b border-white/8 text-[9.5px] font-semibold uppercase tracking-[0.12em] text-mist-400",
                              cellPad,
                            )}
                          >
                            <span className="inline-flex items-center gap-1">
                              {column.pk && <KeyRound className="h-2.5 w-2.5 text-bronze-300" />}
                              {column.name}
                              <span className="font-normal normal-case tracking-normal text-mist-600">{column.type}</span>
                            </span>
                          </th>
                        ))}
                        <th className={cn("sticky right-0 border-b border-l border-white/8 bg-ink-900/98 text-[9.5px] uppercase tracking-[0.12em] text-mist-400", cellPad)}>
                          Inspect
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((row, rowIndex) => (
                        <tr key={`${offset}-${rowIndex}`} className="group border-b border-white/[0.035] transition hover:bg-pulse-400/[0.04]">
                          {columns.map((column, columnIndex) => {
                            const value = row[columnIndex] ?? null;
                            const text = summarizeValue(value);
                            const isNull = value === null || value === undefined;
                            return (
                              <td
                                key={column.name}
                                className={cn(
                                  "max-w-[300px] truncate border-white/[0.025] font-mono text-[10.5px] align-top",
                                  cellPad,
                                  isNull ? "text-mist-600 italic" : "text-mist-200",
                                )}
                                title={text.length > 180 ? `${text.slice(0, 180)}…` : text}
                              >
                                {isNull ? "NULL" : String(value)}
                              </td>
                            );
                          })}
                          <td className={cn("sticky right-0 border-l border-white/[0.035] bg-ink-900/95 text-center", cellPad)}>
                            <button
                              type="button"
                              onClick={() => inspectRow(row)}
                              className="inline-flex h-6 w-6 items-center justify-center rounded-md text-mist-400 transition hover:bg-pulse-400/10 hover:text-pulse-200"
                              aria-label={`Inspect row ${offset + rowIndex + 1} of ${table}`}
                            >
                              <Eye className="h-3.5 w-3.5" />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              {/* Pagination */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/6 bg-white/[0.012] px-4 py-2.5">
                <div className="font-mono text-[10px] text-mist-500">
                  {rows.length > 0
                    ? `Showing ${formatNumber(offset + 1)}–${formatNumber(offset + rows.length)} of ${formatNumber(total)}`
                    : "No rows to show"}
                  {tableQuery.isFetching && !tableQuery.isLoading && <span className="ml-2 text-pulse-300">updating…</span>}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    className="btn !px-2.5 !py-1.5 !text-[10.5px]"
                    onClick={() => setPage((value) => Math.max(0, value - 1))}
                    disabled={page <= 0 || tableQuery.isFetching}
                  >
                    <ArrowLeft className="h-3 w-3" /> Prev
                  </button>
                  <span className="font-mono text-[10.5px] text-mist-400">Page {Math.min(page + 1, pages)} / {pages}</span>
                  <button
                    type="button"
                    className="btn !px-2.5 !py-1.5 !text-[10.5px]"
                    onClick={() => setPage((value) => value + 1)}
                    disabled={page + 1 >= pages || tableQuery.isFetching}
                  >
                    Next <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            </Panel>
          </Reveal>

          <Reveal delay={0.06}>
            <div className="grid gap-4 lg:grid-cols-2">
              <Panel className="p-4">
                <div className="mb-2.5 flex items-center gap-2">
                  <Columns3 className="h-3.5 w-3.5 text-bronze-300" />
                  <h3 className="text-xs font-semibold text-mist-100">Column schema ({columns.length})</h3>
                </div>
                <div className="scroll-slim max-h-[220px] space-y-1 overflow-y-auto pr-1">
                  {columns.map((column) => (
                    <div key={column.name} className="flex items-center gap-2 rounded-lg border border-white/5 bg-white/[0.018] px-2.5 py-1.5 text-[10.5px]">
                      {column.pk ? <KeyRound className="h-3 w-3 shrink-0 text-bronze-300" /> : <span className="h-3 w-3 shrink-0" />}
                      <span className="min-w-0 flex-1 truncate font-mono text-mist-200">{column.name}</span>
                      <span className="font-mono text-[9.5px] uppercase text-mist-500">{column.type || "any"}</span>
                      {column.notnull && <span className="chip border-white/6 px-1.5 py-0 text-[8.5px] text-mist-400">NOT NULL</span>}
                      {column.pk && <span className="chip border-bronze-300/20 px-1.5 py-0 text-[8.5px] text-bronze-200">PK</span>}
                    </div>
                  ))}
                  {columns.length === 0 && <p className="text-[11px] text-mist-500">No column metadata available.</p>}
                </div>
              </Panel>

              <Panel className="p-4">
                <div className="mb-2.5 flex items-center gap-2">
                  <Braces className="h-3.5 w-3.5 text-pulse-300" />
                  <h3 className="text-xs font-semibold text-mist-100">Selected row</h3>
                </div>
                {selectedRow ? (
                  <>
                    <div className="mb-2 flex justify-end">
                      <button
                        type="button"
                        className="btn btn-ghost !px-2 !py-1 !text-[10px]"
                        onClick={() => void copyText("row", JSON.stringify(selectedRow, null, 2))}
                      >
                        {copied === "row" ? <Check className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />}
                        {copied === "row" ? "Copied" : "Copy row JSON"}
                      </button>
                    </div>
                    <JsonViewer label="Row object" value={selectedRow} maxHeight={180} />
                  </>
                ) : (
                  <div className="flex min-h-[156px] flex-col items-center justify-center rounded-xl border border-dashed border-white/8 px-4 text-center">
                    <Eye className="mb-2 h-5 w-5 text-mist-600" />
                    <p className="text-[11px] text-mist-500">Select the inspect button on any row to view its JSON representation.</p>
                  </div>
                )}
              </Panel>
            </div>
          </Reveal>
        </div>
      </div>
    </div>
  );
}
