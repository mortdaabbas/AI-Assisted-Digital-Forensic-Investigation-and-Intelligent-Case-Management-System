import { Pill } from "@/components/ui/Badge";
import { formatNumber } from "@/lib/format";
import {
  memoryCoverageSummary,
  memoryPluginStatusRows,
  percentLabel,
  type MemoryPluginStatusView,
} from "@/lib/memoryPlugins";

function statusTone(status: string): "mint" | "coral" | "amber" | "slate" {
  const value = status.toLowerCase();
  if (value === "success" || value === "completed") return "mint";
  if (value === "failed") return "coral";
  if (value === "unavailable") return "amber";
  return "slate";
}

function netscanEntries(data: Record<string, unknown>): Array<[string, unknown]> {
  const raw = data.netscan_features;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
  return Object.entries(raw as Record<string, unknown>);
}

function PluginStatusRow({ row }: { row: MemoryPluginStatusView }) {
  return (
    <div className="rounded-lg border border-white/5 bg-ink-950/30 px-2.5 py-1.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-mono text-[10px] font-semibold text-mist-200">{row.name}</span>
        <Pill tone={statusTone(row.status)}>{row.status}</Pill>
        {!row.required && <span className="text-[9.5px] text-mist-500">optional</span>}
        {row.rows !== null && (
          <span className="font-mono text-[9.5px] text-mist-500">{formatNumber(row.rows)} rows</span>
        )}
        {row.elapsedSeconds !== null && (
          <span className="font-mono text-[9.5px] text-mist-500">{row.elapsedSeconds.toFixed(1)}s</span>
        )}
      </div>
      {row.label && row.label !== row.name && (
        <div className="mt-0.5 text-[10px] text-mist-500">{row.label}</div>
      )}
      {row.error && (
        <div className="mt-1 break-all text-[10px] leading-relaxed text-amber-200/90">{row.error}</div>
      )}
      {row.artifact && (
        <div className="mt-1 break-all font-mono text-[9px] text-mist-500">
          {row.artifact}
          {row.sha256 ? ` · sha256 ${row.sha256.slice(0, 16)}…` : ""}
        </div>
      )}
    </div>
  );
}

/**
 * Honest memory plugin coverage and per-plugin status for a Machine Test result.
 * Renders only evidence present in the report, including partial coverage when an
 * optional plugin was skipped or failed.
 */
export function MemoryResultDetails({ data }: { data: Record<string, unknown> | null | undefined }) {
  if (!data) return null;
  const coverage = memoryCoverageSummary(data.coverage);
  const plugins = memoryPluginStatusRows(data.plugin_statuses);
  const netscan = netscanEntries(data);
  const profile = String(coverage?.profile || data.memory_profile || "fast");
  if (!coverage && plugins.length === 0 && netscan.length === 0) return null;

  return (
    <div className="space-y-2">
      <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Pill tone="violet">profile {profile}</Pill>
          {coverage && (
            <>
              <span className="font-mono text-[10px] text-mist-400">
                required {coverage.completedRequiredPlugins.length}/{coverage.requiredPlugins.length}
              </span>
              <span className="font-mono text-[10px] text-mist-400">
                model vector {percentLabel(coverage.modelFeatureCompleteness)}
              </span>
              {coverage.optionalRequested.length > 0 && (
                <span className="font-mono text-[10px] text-mist-400">
                  optional {coverage.optionalCompleted.length}/{coverage.optionalRequested.length}
                </span>
              )}
            </>
          )}
        </div>
        {Boolean(data.volatility_version) && (
          <div className="mt-1 font-mono text-[9.5px] text-mist-500">
            Volatility {String(data.volatility_version)}
          </div>
        )}
        {coverage && coverage.optionalSkipped.length > 0 && (
          <p className="mt-1.5 text-[10px] leading-relaxed text-amber-200/90">
            Skipped optional diagnostics: {coverage.optionalSkipped.join(", ")}. Model features remain complete;
            requested deep-diagnostic coverage is incomplete.
          </p>
        )}
        {plugins.length > 0 && (
          <div className="mt-2 space-y-1.5">
            {plugins.map((row) => (
              <PluginStatusRow key={row.name} row={row} />
            ))}
          </div>
        )}
      </div>
      {netscan.length > 0 && (
        <details className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2">
          <summary className="cursor-pointer text-[10.5px] font-semibold text-mist-300">
            Informative netscan features (excluded from model inputs)
          </summary>
          <div className="mt-2 grid gap-1 sm:grid-cols-2">
            {netscan.map(([key, value]) => (
              <div key={key} className="flex items-center justify-between gap-2 font-mono text-[9.5px] text-mist-400">
                <span className="truncate">{key}</span>
                <span className="text-mist-200">
                  {typeof value === "number" ? formatNumber(value) : String(value)}
                </span>
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}
