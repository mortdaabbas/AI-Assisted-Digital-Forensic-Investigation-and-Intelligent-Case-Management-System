import {
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  Eye,
  FolderOpen,
  Loader2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { Panel } from "@/components/ui/Card";
import { Pill } from "@/components/ui/Badge";
import { cn } from "@/lib/cn";
import type { RequirementCheck } from "@/lib/requirements";
import { useElapsedSeconds } from "@/lib/useElapsedSeconds";
import type { RequirementItem, RequirementStatus } from "@/lib/preflight";

const STATUS_ICON: Record<RequirementStatus, typeof CheckCircle2> = {
  ready: CheckCircle2,
  checking: Loader2,
  missing: XCircle,
  warning: AlertTriangle,
  optional: CircleSlash,
};

const STATUS_CLASS: Record<RequirementStatus, string> = {
  ready: "text-mint-400",
  checking: "text-pulse-300",
  missing: "text-coral-300",
  warning: "text-amber-300",
  optional: "text-mist-500",
};

function RequirementRow({ item }: { item: RequirementItem }) {
  const Icon = STATUS_ICON[item.status];
  return (
    <li className="flex items-start gap-2.5 rounded-xl border border-white/6 bg-white/[0.018] px-3 py-2">
      <Icon className={cn("mt-0.5 h-3.5 w-3.5 shrink-0", STATUS_CLASS[item.status], item.status === "checking" && "animate-spin")} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          <span className="text-[11.5px] font-semibold text-mist-100">{item.label}</span>
          <span
            className={cn(
              "font-mono text-[8.5px] font-semibold uppercase tracking-[0.12em]",
              item.required ? "text-bronze-300/85" : "text-mist-600",
            )}
          >
            {item.required ? "Required" : "Optional"}
          </span>
        </div>
        <p className="mt-0.5 break-words text-[10px] leading-relaxed text-mist-500">{item.detail}</p>
      </div>
    </li>
  );
}

/**
 * Requirement summary + persisted Volatility path control. Used by the Welcome
 * gate (where blockers disable entry) and Settings (where it is informational).
 */
export function RequirementsPanel({ check, className }: { check: RequirementCheck; className?: string }) {
  const { result } = check;
  const elapsedSeconds = useElapsedSeconds(check.loading);
  const required = result.items.filter((item) => item.required);
  const optional = result.items.filter((item) => !item.required);
  const summaryTone = !result.desktop
    ? "bronze"
    : result.loading
      ? "pulse"
      : result.canEnter
        ? "mint"
        : "coral";

  return (
    <Panel className={cn("p-4 sm:p-5", className)}>
      <div className="flex flex-wrap items-start justify-between gap-2.5">
        <div className="min-w-0">
          <div className="eyebrow flex items-center gap-1.5">
            <ShieldCheck className="h-3 w-3" /> Pre-flight check
          </div>
          <h2 className="display mt-1 text-base font-semibold text-mist-50 sm:text-lg">Requirements before use</h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Pill tone={summaryTone} dot>
            {result.summary}
          </Pill>
          {check.desktop && (
            <button
              type="button"
              className="btn !py-1.5 !text-[11px]"
              onClick={() => void check.refresh()}
              disabled={check.refreshing}
            >
              <RefreshCw className={cn("h-3.5 w-3.5", check.refreshing && "animate-spin")} /> Recheck
            </button>
          )}
        </div>
      </div>

      {!check.desktop ? (
        <div className="mt-3 flex items-start gap-2.5 rounded-xl border border-bronze-300/20 bg-bronze-400/[0.05] px-3 py-2.5 text-[11px] leading-relaxed text-bronze-100">
          <Eye className="mt-0.5 h-3.5 w-3.5 shrink-0 text-bronze-300" />
          <span>
            Browser preview is a static seed snapshot. In the Windows EXE this gate requires an Administrator session
            and verifies the bundled Python sidecar, XGBoost, EVTX parser, database integrity, host safety guard and
            host tools before you enter.
          </span>
        </div>
      ) : (
        <>
          <p className="mt-1.5 text-[10.5px] leading-relaxed text-mist-500">
            The live sidecar probe must confirm the required checks before the workstation opens. Optional evidence
            tooling is reported honestly and is never simulated.
          </p>

          {check.loading && (
            <div
              data-testid="engine-start-progress"
              className="mt-3 rounded-xl border border-pulse-400/25 bg-pulse-400/[0.06] px-3 py-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-[12px] font-semibold text-pulse-100">
                  <Loader2 className="h-4 w-4 animate-spin text-pulse-300" />
                  Starting engine...
                </span>
                <span className="font-mono text-[10px] text-pulse-200/80">{elapsedSeconds}s elapsed</span>
              </div>
              <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/8">
                <div className="h-full w-1/2 animate-pulse rounded-full bg-gradient-to-r from-pulse-400/30 via-pulse-300 to-pulse-400/30" />
              </div>
              <p className="mt-2 text-[10px] leading-relaxed text-mist-400">
                Warming the bundled forensic engine and probing host tools. The one-folder sidecar starts without
                self-extraction; first launch can still take a few seconds while Python packages load.
              </p>
            </div>
          )}

          <div className="mt-3 space-y-1.5">
            {required.map((item) => (
              <RequirementRow key={item.id} item={item} />
            ))}
          </div>

          {optional.length > 0 && (
            <>
              <div className="mt-3 text-[9.5px] font-semibold uppercase tracking-[0.16em] text-mist-600">
                Optional evidence tooling
              </div>
              <div className="mt-1.5 space-y-1.5">
                {optional.map((item) => (
                  <RequirementRow key={item.id} item={item} />
                ))}
              </div>
            </>
          )}

          {!result.loading && result.blockers.length > 0 && (
            <div className="mt-3 flex items-start gap-2.5 rounded-xl border border-coral-400/20 bg-coral-500/[0.07] px-3 py-2.5 text-[10.5px] leading-relaxed text-coral-200">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                Entry is blocked until the required checks pass. Use Recheck after fixing the issue or reinstalling
                the desktop build.
              </span>
            </div>
          )}

          <div className="mt-3 rounded-xl border border-white/6 bg-white/[0.018] p-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11.5px] font-semibold text-mist-100">Volatility 3 executable (optional)</div>
                <p className="mt-0.5 text-[10px] leading-relaxed text-mist-500">
                  Locate your local <span className="font-mono">vol.exe</span> or{" "}
                  <span className="font-mono">vol.py</span> if it is not on PATH. The path is stored only in this
                  app&apos;s local settings and passed to the engine for capability probes and memory-image scoring.
                </p>
              </div>
              {check.capabilities?.volatility_available && <Pill tone="mint" dot>detected</Pill>}
            </div>
            <div className="mt-2.5 flex flex-wrap gap-2">
              <input
                value={check.volatilityDraft}
                onChange={(event) => check.setVolatilityDraft(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    event.stopPropagation();
                    check.applyVolatilityPath();
                  }
                }}
                aria-label="Volatility 3 executable path"
                placeholder="C:\Tools\volatility3\vol.exe"
                className="input min-w-[190px] flex-1 font-mono !text-[11px]"
              />
              <button
                type="button"
                className="btn shrink-0 !py-1.5 !text-[11px]"
                onClick={() => void check.pickVolatility()}
                title="Locate vol.exe or vol.py"
              >
                <FolderOpen className="h-3.5 w-3.5" /> Browse
              </button>
              <button
                type="button"
                className="btn shrink-0 !py-1.5 !text-[11px]"
                onClick={check.applyVolatilityPath}
                disabled={check.volatilityDraft.trim() === check.volatilityPath}
              >
                Use path
              </button>
              {(check.volatilityPath || check.volatilityDraft) && (
                <button
                  type="button"
                  className="btn btn-ghost shrink-0 !py-1.5 !text-[11px]"
                  onClick={check.clearVolatilityPath}
                >
                  Clear
                </button>
              )}
            </div>
            {check.capabilities?.tools?.volatility && (
              <div className="mt-2 break-all font-mono text-[10px] text-mist-500">
                Using: {check.capabilities.tools.volatility}
                {check.capabilities.volatility_version ? ` · ${check.capabilities.volatility_version}` : ""}
              </div>
            )}
            {check.volatilityPath && !check.loading && !check.capabilitiesError && !check.capabilities?.volatility_available && (
              <div className="mt-2 text-[10px] leading-relaxed text-amber-300">
                The configured path did not resolve to a working Volatility 3 executable. Check the path or choose
                vol.exe again; memory scoring reports it honestly until fixed.
              </div>
            )}
          </div>
        </>
      )}
    </Panel>
  );
}
