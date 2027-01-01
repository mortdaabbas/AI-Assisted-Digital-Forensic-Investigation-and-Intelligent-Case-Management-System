import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, CircleDashed, GitBranch, FlaskConical, Layers3, ShieldAlert, ShieldCheck, ShieldQuestion, Sparkles } from "lucide-react";
import { cn } from "@/lib/cn";
import { engineLabel, humanize } from "@/lib/format";
import type { Verdict } from "@/types";

type Tone = "coral" | "amber" | "mint" | "pulse" | "bronze" | "violet" | "slate";

const TONES: Record<Tone, string> = {
  coral: "border-coral-400/25 bg-coral-500/12 text-coral-300",
  amber: "border-amber-400/25 bg-amber-400/10 text-amber-300",
  mint: "border-mint-400/25 bg-mint-400/10 text-mint-300",
  pulse: "border-pulse-400/25 bg-pulse-400/10 text-pulse-200",
  bronze: "border-bronze-300/25 bg-bronze-400/10 text-bronze-200",
  violet: "border-violet-400/25 bg-violet-400/10 text-violet-300",
  slate: "border-white/10 bg-white/[0.04] text-mist-300",
};

const DOTS: Record<Tone, string> = {
  coral: "bg-coral-400",
  amber: "bg-amber-400",
  mint: "bg-mint-400",
  pulse: "bg-pulse-400",
  bronze: "bg-bronze-300",
  violet: "bg-violet-400",
  slate: "bg-mist-400",
};

export function Pill({
  tone = "slate",
  children,
  dot = false,
  icon,
  className,
}: {
  tone?: Tone;
  children: ReactNode;
  dot?: boolean;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold tracking-wide whitespace-nowrap", TONES[tone], className)}>
      {dot && <span className={cn("h-1.5 w-1.5 rounded-full", DOTS[tone])} />}
      {icon}
      {children}
    </span>
  );
}

export function verdictTone(verdict: Verdict): Tone {
  switch ((verdict || "").toUpperCase()) {
    case "MALICIOUS":
      return "coral";
    case "SUSPICIOUS":
      return "amber";
    case "BENIGN":
      return "mint";
    default:
      return "slate";
  }
}

export function VerdictBadge({ verdict, size = "md" }: { verdict: Verdict; size?: "sm" | "md" | "lg" }) {
  const tone = verdictTone(verdict);
  const Icon = verdict === "MALICIOUS" ? ShieldAlert : verdict === "SUSPICIOUS" ? ShieldQuestion : verdict === "BENIGN" ? ShieldCheck : CircleDashed;
  return (
    <Pill tone={tone} icon={<Icon className={size === "lg" ? "h-4 w-4" : "h-3 w-3"} />} className={size === "lg" ? "px-3.5 py-1.5 text-xs" : undefined}>
      {(verdict || "UNSCORED").toUpperCase()}
    </Pill>
  );
}

export function EngineBadge({ engine }: { engine: string | null | undefined }) {
  const key = (engine || "").toLowerCase();
  const tone: Tone =
    key === "eventlog" ? "pulse" : key === "memory" ? "violet" : key === "cmdline" ? "bronze" : key === "trace" ? "mint" : "slate";
  return (
    <Pill tone={tone} dot>
      {engineLabel(engine)}
    </Pill>
  );
}

export function ValidationBadge({ status }: { status: string | null | undefined }) {
  const raw = (status || "").trim();
  if (!raw) {
    return (
      <Pill tone="slate" icon={<CircleDashed className="h-3 w-3" />}>
        Validation not recorded
      </Pill>
    );
  }
  const value = raw.toLowerCase();
  if (value === "validated_oof") {
    return (
      <Pill tone="pulse" icon={<FlaskConical className="h-3 w-3" />}>
        OOF validated
      </Pill>
    );
  }
  if (value === "failed_test") {
    return (
      <Pill tone="coral" icon={<AlertTriangle className="h-3 w-3" />}>
        Failed test
      </Pill>
    );
  }
  if (value === "holdout_independent") {
    return (
      <Pill tone="mint" icon={<CheckCircle2 className="h-3 w-3" />}>
        Independent holdout
      </Pill>
    );
  }
  if (value === "unvalidated") {
    return (
      <Pill tone="slate" icon={<ShieldQuestion className="h-3 w-3" />}>
        Unvalidated
      </Pill>
    );
  }
  return (
    <Pill tone="slate" icon={<ShieldQuestion className="h-3 w-3" />}>
      {humanize(raw)}
    </Pill>
  );
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const value = (status || "unknown").toLowerCase();
  const tone: Tone = value === "present" || value === "active" || value === "synced" || value === "succeeded" ? "mint" : value === "missing" || value === "failed" || value === "error" ? "coral" : value === "candidate" || value === "running" ? "pulse" : value === "retired" ? "slate" : "amber";
  return (
    <Pill tone={tone} dot>
      {humanize(status || "unknown")}
    </Pill>
  );
}

export function SplitBadge({ role }: { role: string | null | undefined }) {
  if (!role) return null;
  const value = role.toLowerCase();
  if (value.includes("independent")) {
    return (
      <Pill tone="mint" icon={<CheckCircle2 className="h-3 w-3" />}>
        Independent holdout
      </Pill>
    );
  }
  if (value.includes("holdout")) {
    return (
      <Pill tone="amber" icon={<AlertTriangle className="h-3 w-3" />}>
        Holdout · same machine suspected
      </Pill>
    );
  }
  if (value === "train") {
    return (
      <Pill tone="bronze" icon={<Layers3 className="h-3 w-3" />}>
        Train · in-sample
      </Pill>
    );
  }
  return <Pill tone="slate">{humanize(role)}</Pill>;
}

export function EvaluationBadge({ kind }: { kind: string | null | undefined }) {
  if (!kind) return null;
  const value = kind.toLowerCase();
  if (value === "in_sample") {
    return (
      <Pill tone="amber" icon={<AlertTriangle className="h-3 w-3" />}>
        In-sample
      </Pill>
    );
  }
  if (value.includes("holdout")) {
    return (
      <Pill tone="pulse" icon={<GitBranch className="h-3 w-3" />}>
        Held-out capture
      </Pill>
    );
  }
  if (value === "unknown") {
    return (
      <Pill tone="slate" icon={<CircleDashed className="h-3 w-3" />}>
        Evaluation unknown
      </Pill>
    );
  }
  return <Pill tone="slate">{humanize(kind)}</Pill>;
}

export function LabelBadge({ label }: { label: number | null | undefined }) {
  if (label === null || label === undefined) return <Pill tone="slate">Unlabelled</Pill>;
  return label === 1 ? (
    <Pill tone="coral" icon={<Sparkles className="h-3 w-3" />}>
      Ground truth · malicious
    </Pill>
  ) : (
    <Pill tone="mint" icon={<CheckCircle2 className="h-3 w-3" />}>
      Ground truth · benign
    </Pill>
  );
}

export function StatusDot({ tone = "mint", pulse = false }: { tone?: Tone; pulse?: boolean }) {
  return (
    <span className="relative inline-flex h-2 w-2">
      {pulse && <span className={cn("absolute inline-flex h-full w-full rounded-full opacity-60", DOTS[tone])} style={{ animation: "ping-soft 1.8s cubic-bezier(0,0,0.2,1) infinite" }} />}
      <span className={cn("relative inline-flex h-2 w-2 rounded-full", DOTS[tone])} />
    </span>
  );
}

export const toneClass = (tone: Tone) => TONES[tone];
export const dotClass = (tone: Tone) => DOTS[tone];
export type { Tone };