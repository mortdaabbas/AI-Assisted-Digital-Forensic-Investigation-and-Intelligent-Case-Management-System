import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  DatabaseZap,
  FileCode2,
  FileJson,
  FolderLock,
  History,
  Loader2,
  Lock,
  Radar,
  ShieldCheck,
  Sparkles,
  Tag,
  TriangleAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { useBootstrap } from "@/lib/queries";
import { EmptyState, KeyValue, Panel, Reveal, SectionHeader, StatCard } from "@/components/ui/Card";
import { EngineBadge, LabelBadge, Pill, StatusBadge, ValidationBadge, VerdictBadge } from "@/components/ui/Badge";
import { ScoreDial } from "@/components/ui/Meter";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { buildReportHtml } from "@/lib/report";
import { formatDateTime, formatNumber, humanize, relativeTime } from "@/lib/format";
import { cn } from "@/lib/cn";
import type { ScanSession, StageResult } from "@/types";

const ANALYST_KEY = "forensic-analyst-name";

function loadAnalyst(): string {
  try {
    return localStorage.getItem(ANALYST_KEY) || "";
  } catch {
    return "";
  }
}

export function ScanHistory() {
  const queryClient = useQueryClient();
  const { data } = useBootstrap();
  const scans = useMemo(
    () => [...(data?.scans || [])].sort((a, b) => String(b.started_at || "").localeCompare(String(a.started_at || ""))),
    [data],
  );
  const candidates = data?.candidates || [];
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [analyst, setAnalyst] = useState(loadAnalyst);
  const [label, setLabel] = useState<1 | 0 | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [stageEngine, setStageEngine] = useState("eventlog");
  const [stageResult, setStageResult] = useState<StageResult | null>(null);
  const [stageError, setStageError] = useState<string | null>(null);

  const preview = Boolean(data?.preview || !api.isTauri());
  const selected = scans.find((item) => item.scan_id === selectedId) || scans[0] || null;

  useEffect(() => {
    if (selected) {
      setLabel(selected.label === 1 || selected.label === 0 ? (selected.label as 1 | 0) : null);
      setNote(selected.label_note || "");
      setMessage(null);
    }
  }, [selected?.scan_id, selected?.label, selected?.label_note]);

  useEffect(() => {
    try {
      if (analyst) localStorage.setItem(ANALYST_KEY, analyst);
    } catch {
      /* storage unavailable */
    }
  }, [analyst]);

  const labelledCount = scans.filter((item) => item.label === 1 || item.label === 0).length;
  const avgRisk = scans.filter((item) => typeof item.risk_score === "number");
  const meanRisk = avgRisk.length ? avgRisk.reduce((sum, item) => sum + (item.risk_score || 0), 0) / avgRisk.length : null;
  const enginesAvailable = useMemo(() => {
    const set = new Set<string>(["eventlog", "memory", "cmdline"]);
    for (const item of scans) if (item.verdict) set.add("eventlog");
    return Array.from(set);
  }, [scans]);

  const submitLabel = async () => {
    if (!selected) return;
    if (label !== 1 && label !== 0) {
      setMessage({ tone: "error", text: "Choose analyst ground truth: malicious or benign." });
      return;
    }
    if (!analyst.trim()) {
      setMessage({ tone: "error", text: "Enter the analyst name before recording a ground-truth label." });
      return;
    }
    setBusy("label");
    setMessage(null);
    try {
      await api.labelScan(selected.scan_id, label, note.trim(), analyst.trim());
      await queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
      setMessage({ tone: "ok", text: "Analyst label recorded. The engine's prediction was not used as a label." });
    } catch (error) {
      setMessage({ tone: "error", text: error instanceof Error ? error.message : String(error) });
    } finally {
      setBusy(null);
    }
  };

  const stage = async () => {
    setBusy("stage");
    setStageError(null);
    setStageResult(null);
    try {
      const result = await api.stageLabeledScans(stageEngine);
      setStageResult(result);
      await queryClient.invalidateQueries({ queryKey: ["bootstrap"] });
    } catch (error) {
      setStageError(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  };

  const exportReport = async (scan: ScanSession, kind: "json" | "html") => {
    if (kind === "json") {
      await api.exportReport(`${scan.scan_id}.json`, JSON.stringify(scan, null, 2), "application/json");
      return;
    }
    const html = buildReportHtml({
      title: "Machine Test Scan Report",
      subtitle: `Scan ${scan.scan_id} · analyst review copy`,
      generatedAt: formatDateTime(scan.finished_at || scan.started_at),
      accent: scan.verdict === "MALICIOUS" ? "coral" : scan.verdict === "SUSPICIOUS" ? "amber" : "mint",
      sections: [
        {
          heading: "Scan summary",
          rows: [
            ["Verdict", scan.verdict || "—"],
            ["Threat level", scan.threat_level || "—"],
            ["Risk score", typeof scan.risk_score === "number" ? scan.risk_score.toFixed(2) : "—"],
            ["Summary", scan.summary || "—"],
            ["Window (minutes)", scan.window_minutes ?? "—"],
            ["Channels", (scan.channels || []).join(", ") || "—"],
            ["Analyst label", scan.label === 1 ? "Malicious (analyst)" : scan.label === 0 ? "Benign (analyst)" : "Unlabelled"],
            ["Analyst note", scan.label_note || "—"],
            ["Labelled by", scan.labeled_by ? `${scan.labeled_by} · ${formatDateTime(scan.labeled_at)}` : "—"],
            ["Evidence directory", scan.evidence_dir || "—"],
          ],
        },
        { heading: "Report JSON", json: scan.report || {} },
      ],
    });
    await api.exportReport(`${scan.scan_id}.html`, html, "text/html");
  };

  if (scans.length === 0) {
    return (
      <div className="space-y-5">
        <SectionHeader
          eyebrow="Engine room · Scan History"
          title="Review, label and stage scans"
          description="Every live Machine Test lands here unlabelled. Analysts assign ground truth; labelled scans are staged into versioned datasets for candidate training. Predictions never become labels automatically."
        />
        <EmptyState
          icon={<History className="h-6 w-6" />}
          title="No machine scans recorded yet"
          description="Run a read-only Machine Test from the desktop app to produce your first scan. Completed scans are saved here automatically with their evidence artefacts and hashes."
          action={
            <Link to="/machine-test" className="btn btn-primary">
              <Radar className="h-3.5 w-3.5" /> Open Machine Test
            </Link>
          }
        />
        <Reveal>
          <Panel className="flex flex-wrap items-center justify-between gap-3 p-4 text-[11px] text-mist-400">
            <span className="inline-flex items-center gap-2"><Lock className="h-3.5 w-3.5 text-mint-400" /> Read-only acquisition · no host remediation</span>
            <span className="inline-flex items-center gap-2"><Sparkles className="h-3.5 w-3.5 text-bronze-300" /> Human-in-the-loop: analyst labels only</span>
            <span className="inline-flex items-center gap-2"><DatabaseZap className="h-3.5 w-3.5 text-pulse-300" /> Staged datasets are versioned, never overwritten</span>
          </Panel>
        </Reveal>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <SectionHeader
        eyebrow="Engine room · Scan History"
        title="Review, label and stage scans"
        description="Scans are stored unlabelled. Analyst ground truth is recorded explicitly, and labelled scans can be staged into versioned datasets for Training Studio. No prediction is ever auto-promoted to a label or an active model."
        actions={
          <Link to="/machine-test" className="btn btn-primary !py-1.5 !text-[11px]">
            <Radar className="h-3.5 w-3.5" /> New Machine Test
          </Link>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Reveal>
          <StatCard label="Scans recorded" value={formatNumber(scans.length)} hint={`${labelledCount} analyst-labelled · ${scans.length - labelledCount} awaiting review`} icon={<History className="h-4 w-4" />} tone="pulse" />
        </Reveal>
        <Reveal delay={0.03}>
          <StatCard label="Mean risk score" value={meanRisk !== null ? meanRisk.toFixed(1) : "—"} hint="Across scans with a recorded combined score" icon={<ShieldCheck className="h-4 w-4" />} tone="bronze" />
        </Reveal>
        <Reveal delay={0.06}>
          <StatCard label="Candidates" value={formatNumber(candidates.length)} hint="Trained candidates, never auto-promoted" icon={<BrainCircuit className="h-4 w-4" />} tone="violet" />
        </Reveal>
        <Reveal delay={0.09}>
          <StatCard label="Human-in-the-loop" value="Analyst only" hint="Labels require an explicit name and decision" icon={<Tag className="h-4 w-4" />} tone="mint" />
        </Reveal>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.78fr)_minmax(0,1.22fr)]">
        {/* Scan list */}
        <Reveal delay={0.04}>
          <Panel className="overflow-hidden">
            <div className="border-b border-white/6 px-4 py-3">
              <div className="eyebrow">Captured scans</div>
              <div className="mt-0.5 text-xs text-mist-400">{scans.length} scans · newest first</div>
            </div>
            <div className="scroll-slim max-h-[640px] divide-y divide-white/[0.045] overflow-y-auto">
              {scans.map((scan) => {
                const active = selected?.scan_id === scan.scan_id;
                return (
                  <button
                    key={scan.scan_id}
                    type="button"
                    onClick={() => setSelectedId(scan.scan_id)}
                    className={cn(
                      "block w-full px-4 py-3 text-left transition",
                      active ? "bg-pulse-400/[0.07]" : "hover:bg-white/[0.025]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-semibold text-mist-100">{scan.scan_id}</span>
                      {scan.verdict ? <VerdictBadge verdict={scan.verdict} /> : <StatusBadge status={scan.status} />}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[10px] text-mist-500">
                      <span>{formatDateTime(scan.started_at)}</span>
                      <span>·</span>
                      <span className="font-mono">{typeof scan.risk_score === "number" ? `risk ${scan.risk_score.toFixed(1)}` : "no score"}</span>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      {scan.label === 1 || scan.label === 0 ? (
                        <LabelBadge label={scan.label} />
                      ) : (
                        <Pill tone="amber">Awaiting analyst label</Pill>
                      )}
                      {scan.window_minutes ? <span className="chip border-white/6 font-mono text-[9.5px] text-mist-400">{scan.window_minutes}m window</span> : null}
                    </div>
                  </button>
                );
              })}
            </div>
          </Panel>
        </Reveal>

        {/* Detail */}
        <div className="min-w-0 space-y-5">
          {selected && (
            <>
              <Reveal delay={0.06}>
                <Panel className="relative overflow-hidden p-5">
                  <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_92%_0%,rgba(78,210,228,0.12),transparent_55%)]" />
                  <div className="relative flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Pill tone="pulse" icon={<FileJson className="h-3 w-3" />}>machine scan</Pill>
                        {selected.verdict ? <VerdictBadge verdict={selected.verdict} size="lg" /> : <StatusBadge status={selected.status} />}
                        {selected.label === 1 || selected.label === 0 ? <LabelBadge label={selected.label} /> : <Pill tone="amber">unlabelled</Pill>}
                      </div>
                      <h2 className="mt-2 break-all font-mono text-base font-semibold text-mist-50">{selected.scan_id}</h2>
                      <div className="mt-3 text-[12.5px] leading-relaxed text-mist-300">{selected.summary || "No summary was recorded for this scan."}</div>
                      <div className="mt-3 grid gap-3 sm:grid-cols-2">
                        <KeyValue label="Started" mono>{formatDateTime(selected.started_at)}</KeyValue>
                        <KeyValue label="Finished" mono>{formatDateTime(selected.finished_at)}</KeyValue>
                        <KeyValue label="Window" mono>{selected.window_minutes ? `${selected.window_minutes} minutes` : "—"}</KeyValue>
                        <KeyValue label="Threat level">{selected.threat_level || "—"}</KeyValue>
                        <KeyValue label="Label recorded by">{selected.labeled_by ? `${selected.labeled_by} · ${relativeTime(selected.labeled_at)}` : "not labelled"}</KeyValue>
                        <KeyValue label="Evidence folder" mono>{selected.evidence_dir || "—"}</KeyValue>
                      </div>
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {(selected.channels || []).map((channel) => (
                          <span key={channel} className="chip border-white/6 font-mono text-[9.5px] text-mist-400">{channel}</span>
                        ))}
                      </div>
                    </div>
                    <ScoreDial value={typeof selected.risk_score === "number" ? selected.risk_score : null} label="scan risk" size={132} />
                  </div>
                  <div className="relative mt-4 flex flex-wrap gap-2 border-t border-white/5 pt-4">
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportReport(selected, "json")}>
                      <FileJson className="h-3.5 w-3.5" /> Export JSON
                    </button>
                    <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => void exportReport(selected, "html")}>
                      <FileCode2 className="h-3.5 w-3.5" /> Export HTML
                    </button>
                  </div>
                </Panel>
              </Reveal>

              {Array.isArray(selected.artifacts) && selected.artifacts.length > 0 && (
                <Reveal delay={0.08}>
                  <Panel className="p-4">
                    <div className="eyebrow mb-3 flex items-center gap-2"><FolderLock className="h-3.5 w-3.5 text-bronze-300" /> Evidence written ({selected.artifacts.length})</div>
                    <div className="grid gap-2 md:grid-cols-2">
                      {selected.artifacts.map((artifact, index) => (
                        <div key={index} className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2">
                          <div className="truncate font-mono text-[10.5px] text-mist-100">{String(artifact.name || artifact.path || "artifact")}</div>
                          <div className="mt-0.5 break-all font-mono text-[9px] text-mist-500">{String(artifact.path || "")}</div>
                          <div className="mt-0.5 break-all font-mono text-[9px] text-pulse-300/80">sha256 {String(artifact.sha256 || "not recorded")}</div>
                        </div>
                      ))}
                    </div>
                  </Panel>
                </Reveal>
              )}

              {/* Analyst review */}
              <Reveal delay={0.1}>
                <Panel className="p-5">
                  <div className="flex items-center gap-2">
                    <Tag className="h-4 w-4 text-bronze-300" />
                    <h3 className="text-sm font-semibold text-mist-50">Analyst ground truth</h3>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
                    Labels are a human judgement based on the evidence, not the engine's prediction. The selected label is
                    stored with your name and timestamp in the append-only audit trail.
                  </p>
                  {preview ? (
                    <div className="mt-3 rounded-xl border border-bronze-300/20 bg-bronze-400/[0.05] px-3 py-2.5 text-[11px] text-bronze-100">
                      Browser preview is a static snapshot. Labelling and staging are enabled in the desktop app.
                    </div>
                  ) : (
                    <>
                      <div className="mt-4 grid gap-3 sm:grid-cols-2">
                        <div>
                          <label className="label" htmlFor="analyst-name">Analyst name</label>
                          <input id="analyst-name" value={analyst} onChange={(event) => setAnalyst(event.target.value)} className="input" placeholder="Your name (recorded with the label)" />
                        </div>
                        <div>
                          <div className="label">Ground-truth decision</div>
                          <div className="grid grid-cols-2 gap-2">
                            <button
                              type="button"
                              onClick={() => setLabel(1)}
                              className={cn(
                                "rounded-xl border px-3 py-2 text-xs font-semibold transition",
                                label === 1 ? "border-coral-400/45 bg-coral-500/15 text-coral-200" : "border-white/8 bg-white/[0.02] text-mist-400 hover:border-white/16",
                              )}
                              aria-pressed={label === 1}
                            >
                              Malicious
                            </button>
                            <button
                              type="button"
                              onClick={() => setLabel(0)}
                              className={cn(
                                "rounded-xl border px-3 py-2 text-xs font-semibold transition",
                                label === 0 ? "border-mint-400/45 bg-mint-400/12 text-mint-200" : "border-white/8 bg-white/[0.02] text-mist-400 hover:border-white/16",
                              )}
                              aria-pressed={label === 0}
                            >
                              Benign
                            </button>
                          </div>
                        </div>
                      </div>
                      <div className="mt-3">
                        <label className="label" htmlFor="label-note">Analyst note (optional)</label>
                        <textarea id="label-note" value={note} onChange={(event) => setNote(event.target.value)} rows={2} className="input resize-y" placeholder="What evidence supports this label?" />
                      </div>
                      <div className="mt-3 flex flex-wrap items-center gap-3">
                        <button type="button" className="btn btn-primary !py-2 !text-xs" disabled={busy === "label"} onClick={() => void submitLabel()}>
                          {busy === "label" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
                          Record analyst label
                        </button>
                        {selected.labeled_at && (
                          <span className="font-mono text-[10px] text-mist-500">
                            last labelled {formatDateTime(selected.labeled_at)}{selected.labeled_by ? ` by ${selected.labeled_by}` : ""}
                          </span>
                        )}
                      </div>
                      {message && (
                        <div className={cn("mt-3 flex items-start gap-2 rounded-xl border px-3 py-2 text-[11px]", message.tone === "ok" ? "border-mint-400/20 bg-mint-400/[0.06] text-mint-200" : "border-coral-400/20 bg-coral-500/[0.07] text-coral-200")}>
                          {message.tone === "ok" ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" /> : <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />}
                          {message.text}
                        </div>
                      )}
                    </>
                  )}
                </Panel>
              </Reveal>

              <Reveal delay={0.12}>
                <Panel className="p-4">
                  <JsonViewer label="Stored scan report JSON" value={selected.report || {}} maxHeight={320} defaultOpen={false} />
                </Panel>
              </Reveal>
            </>
          )}
        </div>
      </div>

      {/* Staging + candidates */}
      <div className="grid gap-5 xl:grid-cols-2">
        <Reveal delay={0.08}>
          <Panel className="h-full p-5">
            <div className="flex items-center gap-2">
              <DatabaseZap className="h-4 w-4 text-pulse-300" />
              <h2 className="text-sm font-semibold text-mist-50">Stage labelled scans into a versioned dataset</h2>
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
              Only scans with an explicit analyst label are included. Each staging run writes a new immutable dataset
              version with a manifest and SHA-256; existing datasets are never overwritten. Candidate training may then be
              triggered from Training Studio — models are never promoted automatically.
            </p>
            <div className="mt-4 flex flex-wrap items-end gap-3">
              <div className="min-w-[180px]">
                <label className="label" htmlFor="stage-engine">Feature adapter / engine</label>
                <select id="stage-engine" value={stageEngine} onChange={(event) => setStageEngine(event.target.value)} className="input !py-2 !text-xs">
                  {enginesAvailable.map((engine) => (
                    <option key={engine} value={engine}>{humanize(engine)}</option>
                  ))}
                </select>
              </div>
              <button type="button" className="btn btn-gold !py-2 !text-xs" disabled={preview || busy === "stage" || labelledCount === 0} onClick={() => void stage()}>
                {busy === "stage" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <DatabaseZap className="h-3.5 w-3.5" />}
                Stage labelled scans
              </button>
            </div>
            {labelledCount === 0 && (
              <p className="mt-2 text-[11px] text-amber-300">No analyst-labelled scans yet — label at least one scan before staging.</p>
            )}
            {preview && (
              <p className="mt-2 text-[11px] text-bronze-200">Staging requires the desktop app and its Rust data layer.</p>
            )}
            {stageError && (
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2 text-[11px] text-coral-200">
                <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {stageError}
              </div>
            )}
            {stageResult && (
              <div className="mt-3 rounded-xl border border-mint-400/20 bg-mint-400/[0.045] p-3 text-[11px] text-mint-100">
                <div className="flex items-center gap-1.5 font-semibold text-mint-200"><CheckCircle2 className="h-3.5 w-3.5" /> Staged v{stageResult.version} · {formatNumber(stageResult.rows)} rows</div>
                <div className="mt-2 grid gap-1.5 font-mono text-[10px] text-mist-300">
                  <span className="break-all">dataset {stageResult.dataset_path}</span>
                  <span className="break-all">manifest {stageResult.manifest_path}</span>
                  <span className="break-all">sha256 {stageResult.dataset_sha256}</span>
                </div>
                {stageResult.warnings && stageResult.warnings.length > 0 && (
                  <ul className="mt-2 list-disc space-y-1 pl-4 text-[10.5px] text-amber-200">
                    {stageResult.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
                  </ul>
                )}
                <Link to="/training" className="btn mt-3 !py-1.5 !text-[11px]">
                  Open Training Studio <ArrowRight className="h-3 w-3" />
                </Link>
              </div>
            )}
          </Panel>
        </Reveal>

        <Reveal delay={0.1}>
          <Panel className="h-full p-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <BrainCircuit className="h-4 w-4 text-violet-300" />
                <h2 className="text-sm font-semibold text-mist-50">Candidate models ({candidates.length})</h2>
              </div>
              <Link to="/training" className="text-[11px] font-semibold text-pulse-300 hover:text-pulse-200">Train candidate</Link>
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
              Candidates produced from labelled scans or datasets live here as unverified artefacts. They stay out of the
              active registry until a human explicitly reviews and promotes them.
            </p>
            {candidates.length === 0 ? (
              <div className="mt-4 rounded-xl border border-dashed border-white/8 px-4 py-7 text-center text-[11px] text-mist-500">
                No candidate models have been trained yet.
              </div>
            ) : (
              <div className="mt-4 space-y-2.5">
                {candidates.map((candidate) => (
                  <div key={candidate.candidate_id} className="rounded-xl border border-white/6 bg-white/[0.02] p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <EngineBadge engine={candidate.engine} />
                      <span className="font-mono text-[10.5px] text-mist-200">{candidate.candidate_id}</span>
                      <StatusBadge status={candidate.status} />
                      {candidate.validation_status && <ValidationBadge status={candidate.validation_status} />}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-mist-500">
                      <span>{formatDateTime(candidate.created_at)}</span>
                      {candidate.dataset_sha256 && <span>dataset {candidate.dataset_sha256.slice(0, 12)}…</span>}
                      {typeof candidate.metrics?.accuracy === "number" && <span>accuracy {formatNumber(Math.round((candidate.metrics.accuracy || 0) * 100))}%</span>}
                    </div>
                    {candidate.warnings && candidate.warnings.length > 0 && (
                      <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[10px] text-amber-200/90">
                        {candidate.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            )}
            <div className="mt-4 flex items-start gap-2 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2.5 text-[10.5px] leading-relaxed text-mist-500">
              <Clock3 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              Human-in-the-loop: auto-queued retraining, if enabled, only produces new candidates. It never labels scans, never
              overwrites active models, and never promotes a model without analyst action.
            </div>
          </Panel>
        </Reveal>
      </div>
    </div>
  );
}
