import { cn } from "@/lib/cn";
import { formatRisk } from "@/lib/format";

export function RiskMeter({ value, size = "md", className }: { value: number | null | undefined; size?: "sm" | "md" | "lg"; className?: string }) {
  const clamped = value === null || value === undefined ? null : Math.max(0, Math.min(100, value));
  const tone = clamped === null ? "bg-mist-500" : clamped >= 80 ? "bg-gradient-to-r from-coral-500 to-coral-400" : clamped >= 55 ? "bg-gradient-to-r from-amber-500 to-amber-300" : "bg-gradient-to-r from-mint-500 to-mint-300";
  const h = size === "lg" ? "h-2.5" : size === "sm" ? "h-1" : "h-1.5";
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div className={cn("relative flex-1 overflow-hidden rounded-full bg-fg/6", h)}>
        {clamped !== null && <div className={cn("h-full rounded-full transition-[width] duration-700", tone)} style={{ width: `${clamped}%` }} />}
        {/* Audited decision thresholds: 55 / 65 / 80 */}
        <span className="absolute inset-y-0 left-[55%] w-px bg-fg/25" />
        <span className="absolute inset-y-0 left-[65%] w-px bg-fg/25" />
        <span className="absolute inset-y-0 left-[80%] w-px bg-fg/35" />
      </div>
      <span className={cn("w-10 text-right font-mono text-mist-100", size === "sm" ? "text-[10px]" : "text-[11px]")}>{formatRisk(clamped)}</span>
    </div>
  );
}

export function ScoreDial({ value, label = "Risk", size = 148 }: { value: number | null | undefined; label?: string; size?: number }) {
  const clamped = value === null || value === undefined ? 0 : Math.max(0, Math.min(100, value));
  const color =
    value === null || value === undefined
      ? "var(--fw-mist-500)"
      : clamped >= 80
        ? "var(--fw-coral-400)"
        : clamped >= 55
          ? "var(--fw-amber-400)"
          : "var(--fw-mint-400)";
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg viewBox="0 0 140 140" width={size} height={size} className="-rotate-90">
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          strokeWidth="10"
          style={{ stroke: "color-mix(in srgb, var(--fw-fg) 7%, transparent)" }}
        />
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={value === null || value === undefined ? circumference : offset}
          style={{ stroke: color, transition: "stroke-dashoffset 900ms cubic-bezier(0.22,1,0.36,1)" }}
        />
        <circle
          cx="70"
          cy="70"
          r="44"
          fill="none"
          strokeWidth="1"
          strokeDasharray="2 5"
          style={{ stroke: "color-mix(in srgb, var(--fw-fg) 6%, transparent)" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="font-mono text-2xl font-semibold text-mist-50">{value === null || value === undefined ? "—" : clamped.toFixed(1)}</div>
        <div className="mt-0.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-mist-500">{label}</div>
      </div>
    </div>
  );
}

export function ProgressBar({ value, label, indeterminate = false }: { value?: number | null; label?: string; indeterminate?: boolean }) {
  const pct = typeof value === "number" ? Math.round(Math.max(0, Math.min(1, value)) * 100) : null;
  return (
    <div>
      {(label || pct !== null) && (
        <div className="mb-1.5 flex items-center justify-between text-[11px] text-mist-400">
          <span>{label}</span>
          <span className="font-mono">{pct === null ? "…" : `${pct}%`}</span>
        </div>
      )}
      <div className="h-1.5 overflow-hidden rounded-full bg-fg/6">
        {indeterminate || pct === null ? (
          <div className="shimmer h-full w-full rounded-full" />
        ) : (
          <div className="h-full rounded-full bg-gradient-to-r from-pulse-500 via-pulse-400 to-pulse-200 transition-[width] duration-500" style={{ width: `${pct}%` }} />
        )}
      </div>
    </div>
  );
}
