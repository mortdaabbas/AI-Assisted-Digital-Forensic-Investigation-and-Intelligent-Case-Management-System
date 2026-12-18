import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Boxes,
  Check,
  CheckCircle2,
  Copy,
  Database,
  FileJson,
  FileText,
  HardDrive,
  Search,
  ShieldCheck,
  TriangleAlert,
  X,
} from "lucide-react";
import { useBootstrap } from "@/lib/queries";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import { EngineBadge, Pill, StatusBadge } from "@/components/ui/Badge";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { formatBytes, formatDateTime, formatNumber, humanize } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { ArtifactRecord, DocumentRecord } from "@/types";

type LockerTab = "artifacts" | "documents";

function CopyHash({ hash, label = "SHA-256" }: { hash: string | null | undefined; label?: string }) {
  const [copied, setCopied] = useState(false);
  if (!hash) return <span className="font-mono text-[10.5px] text-mist-500">not recorded</span>;
  return (
    <button
      type="button"
      className="group inline-flex max-w-full items-center gap-1.5 rounded-lg border border-white/6 bg-ink-950/50 px-2 py-1 font-mono text-[10px] text-mist-300 transition hover:border-pulse-400/25 hover:text-mist-100"
      title={`${label}: ${hash}`}
      onClick={async (event) => {
        event.stopPropagation();
        try {
          await navigator.clipboard.writeText(hash);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1300);
        } catch {
          /* clipboard unavailable */
        }
      }}
    >
      {copied ? <Check className="h-3 w-3 shrink-0 text-mint-400" /> : <Copy className="h-3 w-3 shrink-0 text-mist-500" />}
      <span className="truncate">{hash.slice(0, 16)}…{hash.slice(-8)}</span>
    </button>
  );
}

export function EvidenceLocker() {
  const { data } = useBootstrap();
  const [tab, setTab] = useState<LockerTab>("artifacts");
  const [search, setSearch] = useState("");
  const [family, setFamily] = useState("all");
  const [caseFilter, setCaseFilter] = useState("all");
  const [selectedArtifactId, setSelectedArtifactId] = useState<number | null>(null);
  const [selectedDocumentId, setSelectedDocumentId] = useState<number | null>(null);

  const artifacts = data?.artifacts || [];
  const documents = data?.documents || [];

  const families = useMemo(() => Array.from(new Set(artifacts.map((item) => item.family || "unclassified"))).sort(), [artifacts]);
  const caseOptions = useMemo(() => {
    const map = new Map<number, string>();
    for (const item of data?.cases || []) map.set(item.id, item.name);
    return Array.from(map.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [data]);

  const filteredArtifacts = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return artifacts.filter((item) => {
      if (family !== "all" && (item.family || "unclassified") !== family) return false;
      if (caseFilter !== "all" && String(item.case_id) !== caseFilter) return false;
      if (needle) {
        const haystack = [item.name, item.path, item.sha256, item.type, item.ext, item.case_name, JSON.stringify(item.metadata || {})]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [artifacts, search, family, caseFilter]);

  const filteredDocuments = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return documents.filter((item) => {
      if (needle) {
        const haystack = [item.name, item.path, item.kind, item.engine, item.sha256, JSON.stringify(item.metadata || {})]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }, [documents, search]);

  const selectedArtifact: ArtifactRecord | undefined = artifacts.find((item) => item.id === selectedArtifactId);
  const selectedDocument: DocumentRecord | undefined = documents.find((item) => item.id === selectedDocumentId);

  const totalBytes = artifacts.reduce((sum, item) => sum + (item.size_bytes || 0), 0);
  const hashed = artifacts.filter((item) => Boolean(item.sha256)).length;
  const existingDocuments = documents.filter((item) => item.exists).length;
  const documentBytes = documents.reduce((sum, item) => sum + (item.size_bytes || 0), 0);

  const activeList = tab === "artifacts" ? filteredArtifacts : filteredDocuments;
  const hasFilters = Boolean(search || (tab === "artifacts" && (family !== "all" || caseFilter !== "all")));

  const clearFilters = () => {
    setSearch("");
    setFamily("all");
    setCaseFilter("all");
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Investigate · Evidence Locker"
        title="Hash-tracked artefacts & documents"
        description="Every supported file and synced source document is indexed with size, origin and SHA-256. This locker is a read-only index — it never modifies or uploads evidence."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal>
          <StatCard label="Indexed artefacts" value={formatNumber(artifacts.length)} hint={`${formatBytes(totalBytes)} total · ${families.length} families`} icon={<Boxes className="h-4 w-4" />} tone="pulse" />
        </Reveal>
        <Reveal delay={0.03}>
          <StatCard label="Hash coverage" value={`${artifacts.length ? Math.round((hashed / artifacts.length) * 100) : 0}%`} hint={`${hashed} of ${artifacts.length} artefacts carry a SHA-256`} icon={<ShieldCheck className="h-4 w-4" />} tone="mint" />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard label="Synced documents" value={formatNumber(documents.length)} hint={`${formatBytes(documentBytes)} · ${existingDocuments} present on disk`} icon={<FileText className="h-4 w-4" />} tone="bronze" />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard label="Case dossiers linked" value={formatNumber(new Set(artifacts.map((item) => item.case_id)).size)} hint="Artefacts reference a case dossier" icon={<Database className="h-4 w-4" />} tone="violet" />
        </Reveal>
      </div>

      <Reveal>
        <Panel className="p-4">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
            <div className="inline-flex rounded-xl border border-white/7 bg-ink-950/50 p-1">
              <button
                type="button"
                onClick={() => setTab("artifacts")}
                className={cn("rounded-lg px-3 py-1.5 text-xs font-semibold transition", tab === "artifacts" ? "bg-pulse-400/12 text-pulse-100" : "text-mist-400 hover:text-mist-100")}
              >
                Artefacts ({artifacts.length})
              </button>
              <button
                type="button"
                onClick={() => setTab("documents")}
                className={cn("rounded-lg px-3 py-1.5 text-xs font-semibold transition", tab === "documents" ? "bg-pulse-400/12 text-pulse-100" : "text-mist-400 hover:text-mist-100")}
              >
                Documents ({documents.length})
              </button>
            </div>
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-mist-500" />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                className="input !pl-9"
                placeholder={tab === "artifacts" ? "Search name, path, hash, family…" : "Search document name, path, hash, kind…"}
                aria-label="Search evidence locker"
              />
              {search && (
                <button type="button" onClick={() => setSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-mist-500 hover:text-mist-200" aria-label="Clear search">
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            {tab === "artifacts" && (
              <div className="flex flex-wrap items-center gap-2">
                <select value={family} onChange={(event) => setFamily(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Filter by family">
                  <option value="all">All families</option>
                  {families.map((item) => (
                    <option key={item} value={item}>{humanize(item)}</option>
                  ))}
                </select>
                <select value={caseFilter} onChange={(event) => setCaseFilter(event.target.value)} className="input !w-auto !py-2 !text-xs" aria-label="Filter by case">
                  <option value="all">All cases</option>
                  {caseOptions.map(([id, name]) => (
                    <option key={id} value={String(id)}>{name}</option>
                  ))}
                </select>
                {hasFilters && <button type="button" onClick={clearFilters} className="btn btn-ghost !py-2 !text-xs">Clear</button>}
              </div>
            )}
          </div>
          <div className="mt-3 flex items-center justify-between border-t border-white/5 pt-3 text-[11px] text-mist-500">
            <span>Showing {activeList.length} of {tab === "artifacts" ? artifacts.length : documents.length} entries</span>
            {tab === "artifacts" && <span className="font-mono">{formatBytes(filteredArtifacts.reduce((sum, item) => sum + (item.size_bytes || 0), 0))} in view</span>}
          </div>
        </Panel>
      </Reveal>

      {tab === "artifacts" ? (
        filteredArtifacts.length === 0 ? (
          <EmptyState
            icon={<Boxes className="h-6 w-6" />}
            title={artifacts.length === 0 ? "No artefacts indexed" : "No artefacts match these filters"}
            description={artifacts.length === 0 ? "Sync a project workspace to index its evidence files." : "Clear or adjust the filters to see more artefacts."}
            action={hasFilters ? <button type="button" className="btn" onClick={clearFilters}>Clear filters</button> : undefined}
          />
        ) : (
          <Panel className="overflow-hidden">
            <div className="scroll-slim overflow-x-auto">
              <table className="w-full min-w-[860px] text-left text-xs">
                <thead className="border-b border-white/6 bg-white/[0.018] font-mono text-[10px] uppercase tracking-wider text-mist-500">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Artefact</th>
                    <th className="px-3 py-2.5 font-medium">Case</th>
                    <th className="px-3 py-2.5 font-medium">Family</th>
                    <th className="px-3 py-2.5 text-right font-medium">Size</th>
                    <th className="px-3 py-2.5 font-medium">SHA-256</th>
                    <th className="px-4 py-2.5 text-right font-medium">Indexed</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredArtifacts.map((artifact) => (
                    <tr
                      key={artifact.id}
                      onClick={() => setSelectedArtifactId(artifact.id)}
                      className="cursor-pointer border-b border-white/[0.04] transition hover:bg-pulse-400/[0.04]"
                    >
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <FileJson className="h-3.5 w-3.5 shrink-0 text-pulse-300" />
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[11px] text-mist-100">{artifact.name}</div>
                            <div className="truncate font-mono text-[9.5px] text-mist-600">{artifact.path}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        {artifact.case_id ? (
                          <Link to={`/cases/${artifact.case_id}`} onClick={(event) => event.stopPropagation()} className="text-[11px] text-pulse-300 hover:text-pulse-200">
                            {artifact.case_name || `#${artifact.case_id}`}
                          </Link>
                        ) : (
                          <span className="text-mist-500">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <Pill tone="slate">{humanize(artifact.family || "unclassified")}</Pill>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-[11px] text-mist-300">{formatBytes(artifact.size_bytes)}</td>
                      <td className="px-3 py-2.5">
                        <CopyHash hash={artifact.sha256} />
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-[10px] text-mist-500">{formatDateTime(artifact.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )
      ) : filteredDocuments.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-6 w-6" />}
          title={documents.length === 0 ? "No synced documents" : "No documents match this search"}
          description={documents.length === 0 ? "Documents are synced from data/results and model manifests." : "Adjust the search text to see more documents."}
        />
      ) : (
        <div className="grid gap-3.5 lg:grid-cols-2">
          {filteredDocuments.map((document) => (
            <button
              key={document.id}
              type="button"
              onClick={() => setSelectedDocumentId(document.id)}
              className="panel panel-hover p-4 text-left"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-2.5">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/8 bg-ink-800/70 text-bronze-200">
                    {document.kind === "dataset" ? <HardDrive className="h-4 w-4" /> : <FileText className="h-4 w-4" />}
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-mono text-[12px] font-medium text-mist-100">{document.name}</div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-mist-500">{document.path}</div>
                  </div>
                </div>
                {document.exists ? (
                  <Pill tone="mint" icon={<CheckCircle2 className="h-3 w-3" />}>present</Pill>
                ) : (
                  <Pill tone="amber" icon={<TriangleAlert className="h-3 w-3" />}>missing</Pill>
                )}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <Pill tone="slate">{document.kind}</Pill>
                {document.engine && <EngineBadge engine={document.engine} />}
                <Pill tone="slate">{formatBytes(document.size_bytes)}</Pill>
                <span className="font-mono text-[10px] text-mist-500">tail {document.path.split("/").pop()?.split(".").slice(-2).join(".") || "file"}</span>
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-white/5 pt-2.5">
                <CopyHash hash={document.sha256} />
                <span className="font-mono text-[9.5px] text-mist-500">synced {formatDateTime(document.imported_at)}</span>
              </div>
            </button>
          ))}
        </div>
      )}

      {/* Detail drawer */}
      {(selectedArtifact || selectedDocument) && (
        <div className="fixed inset-0 z-[75] flex justify-end" role="dialog" aria-modal="true" aria-label="Evidence detail">
          <button type="button" aria-label="Close detail" className="absolute inset-0 bg-ink-950/72 backdrop-blur-sm" onClick={() => { setSelectedArtifactId(null); setSelectedDocumentId(null); }} />
          <aside className="scroll-slim relative h-full w-full max-w-xl overflow-y-auto border-l border-white/10 bg-ink-900 p-5 shadow-2xl sm:p-6">
            <div className="mb-4 flex items-start justify-between gap-3">
              <div>
                <div className="eyebrow">Evidence detail</div>
                <h2 className="mt-1 break-words font-mono text-base font-semibold text-mist-50">
                  {selectedArtifact ? selectedArtifact.name : selectedDocument?.name}
                </h2>
              </div>
              <button type="button" className="icon-btn" onClick={() => { setSelectedArtifactId(null); setSelectedDocumentId(null); }} aria-label="Close detail">
                <X className="h-4 w-4" />
              </button>
            </div>

            {selectedArtifact && (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <KeyValue label="Case">{selectedArtifact.case_id ? `#${selectedArtifact.case_id} ${selectedArtifact.case_name || ""}` : "—"}</KeyValue>
                  <KeyValue label="Family">{humanize(selectedArtifact.family)}</KeyValue>
                  <KeyValue label="Type">{selectedArtifact.type || "—"}</KeyValue>
                  <KeyValue label="Extension">{selectedArtifact.ext || "—"}</KeyValue>
                  <KeyValue label="Size" mono>{formatBytes(selectedArtifact.size_bytes)}</KeyValue>
                  <KeyValue label="Modified" mono>{formatDateTime(selectedArtifact.modified_at)}</KeyValue>
                </div>
                <div>
                  <div className="label">Path</div>
                  <div className="break-all rounded-xl border border-white/6 bg-ink-950/60 px-3 py-2.5 font-mono text-[11px] text-mist-200">{selectedArtifact.path}</div>
                </div>
                <div>
                  <div className="label">SHA-256</div>
                  <div className="break-all rounded-xl border border-white/6 bg-ink-950/60 px-3 py-2.5 font-mono text-[11px] text-pulse-200">{selectedArtifact.sha256 || "not recorded"}</div>
                </div>
                <JsonViewer label="Artefact metadata" value={selectedArtifact.metadata || {}} maxHeight={280} />
              </div>
            )}

            {selectedDocument && (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <KeyValue label="Kind">{selectedDocument.kind}</KeyValue>
                  <KeyValue label="Engine">{selectedDocument.engine ? humanize(selectedDocument.engine) : "—"}</KeyValue>
                  <KeyValue label="Size" mono>{formatBytes(selectedDocument.size_bytes)}</KeyValue>
                  <KeyValue label="Present on disk"><StatusBadge status={selectedDocument.exists ? "present" : "missing"} /></KeyValue>
                  <KeyValue label="Modified" mono>{formatDateTime(selectedDocument.modified_at)}</KeyValue>
                  <KeyValue label="Synced" mono>{formatDateTime(selectedDocument.imported_at)}</KeyValue>
                </div>
                <div>
                  <div className="label">Path</div>
                  <div className="break-all rounded-xl border border-white/6 bg-ink-950/60 px-3 py-2.5 font-mono text-[11px] text-mist-200">{selectedDocument.path}</div>
                </div>
                <div>
                  <div className="label">SHA-256</div>
                  <div className="break-all rounded-xl border border-white/6 bg-ink-950/60 px-3 py-2.5 font-mono text-[11px] text-pulse-200">{selectedDocument.sha256 || "not recorded"}</div>
                </div>
                <JsonViewer label="Document metadata" value={selectedDocument.metadata || {}} maxHeight={220} />
                <JsonViewer label="Document payload" value={selectedDocument.payload ?? null} maxHeight={320} />
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
