import type { HTMLAttributes, ReactNode } from "react";
import { motion } from "motion/react";
import { cn } from "@/lib/cn";

export function Panel({
  children,
  className,
  ...rest
}: { children: ReactNode; className?: string } & HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("panel", className)} {...rest}>
      {children}
    </div>
  );
}

export function SectionHeader({
  eyebrow,
  title,
  description,
  actions,
  className,
}: {
  eyebrow?: string;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-end justify-between gap-4", className)}>
      <div className="min-w-0">
        {eyebrow && <div className="eyebrow mb-2">{eyebrow}</div>}
        <h2 className="display text-xl font-semibold text-mist-50 sm:text-2xl">{title}</h2>
        {description && <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-mist-400">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Reveal({
  children,
  delay = 0,
  className,
}: {
  children: ReactNode;
  delay?: number;
  className?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.36, delay: Math.min(delay, 0.35), ease: [0.22, 1, 0.36, 1] }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "pulse",
  onClick,
  className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: "pulse" | "bronze" | "coral" | "mint" | "violet" | "slate";
  onClick?: () => void;
  className?: string;
}) {
  const glow: Record<string, string> = {
    pulse: "from-pulse-400/16 text-pulse-300",
    bronze: "from-bronze-400/16 text-bronze-300",
    coral: "from-coral-400/16 text-coral-300",
    mint: "from-mint-400/16 text-mint-300",
    violet: "from-violet-400/16 text-violet-300",
    slate: "from-mist-300/10 text-mist-200",
  };
  const Wrapper = onClick ? "button" : "div";
  return (
    <Wrapper
      onClick={onClick}
      type={onClick ? "button" : undefined}
      className={cn(
        "panel panel-hover relative overflow-hidden p-4 text-left sm:p-5",
        onClick && "cursor-pointer",
        className,
      )}
    >
      <div className={cn("pointer-events-none absolute -right-10 -top-12 h-32 w-32 rounded-full bg-gradient-to-br to-transparent blur-2xl", glow[tone])} />
      <div className="relative flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">{label}</div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-mist-50 sm:text-[1.7rem]">{value}</div>
          {hint && <div className="mt-1.5 text-xs leading-relaxed text-mist-400">{hint}</div>}
        </div>
        {icon && <div className={cn("flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/8 bg-white/[0.035]", glow[tone])}>{icon}</div>}
      </div>
    </Wrapper>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.018] px-6 py-12 text-center", className)}>
      {icon && <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/8 bg-ink-800/80 text-mist-300">{icon}</div>}
      <div className="text-sm font-semibold text-mist-100">{title}</div>
      {description && <p className="mt-1.5 max-w-xl text-xs leading-relaxed text-mist-400">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function KeyValue({ label, children, mono = false, className }: { label: string; children: ReactNode; mono?: boolean; className?: string }) {
  return (
    <div className={cn("min-w-0", className)}>
      <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-mist-500">{label}</div>
      <div className={cn("mt-1 break-words text-[13px] text-mist-100", mono && "font-mono text-xs")}>{children ?? "—"}</div>
    </div>
  );
}
