import { AlertTriangle, ShieldCheck, ShieldQuestion } from "lucide-react";
import { cn } from "@/lib/cn";

/**
 * Neutral scope caveat for a validated model. This is deliberately not styled
 * as a warning: an OOF/holdout caveat explains what the validation does and
 * does not cover, it does not say the model failed validation.
 */
export function ValidationScopeNotice({
  note,
  compact = false,
  className,
}: {
  note: string;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex items-start rounded-xl border border-white/8 bg-white/[0.02] text-mist-300",
        compact ? "gap-2 px-3 py-2 text-[10.5px] leading-relaxed" : "gap-2.5 p-3.5 text-[11px] leading-relaxed",
        className,
      )}
    >
      <ShieldCheck className={cn("mt-0.5 shrink-0 text-pulse-300", compact ? "h-3.5 w-3.5" : "h-4 w-4")} />
      <div className="min-w-0">
        <div className={cn("font-semibold text-mist-100", compact ? "text-[10.5px]" : "text-[11.5px]")}>
          Validation scope
        </div>
        <p className={compact ? "mt-0.5" : "mt-1"}>{note}</p>
      </div>
    </div>
  );
}

/**
 * Honest model/source warnings (unvalidated, failed held-out validation,
 * missing model, load failure). Kept visually distinct from policy notices.
 */
export function ValidationWarningsNotice({
  warnings,
  title,
  compact = false,
  className,
}: {
  warnings: string[];
  title?: string;
  compact?: boolean;
  className?: string;
}) {
  if (warnings.length === 0) return null;
  const heading = title ?? (warnings.length === 1 ? "Model validation warning" : "Model validation warnings");
  const bodyClass = cn("leading-relaxed text-mist-300", compact ? "mt-1 text-[10.5px]" : "mt-1.5 text-[11px]");
  return (
    <div
      className={cn(
        "flex items-start rounded-xl border border-amber-400/20 bg-amber-400/[0.055] text-amber-100",
        compact ? "gap-2 px-3 py-2 text-[10.5px] leading-relaxed" : "gap-2.5 p-3.5",
        className,
      )}
    >
      <AlertTriangle className={cn("mt-0.5 shrink-0 text-amber-300", compact ? "h-3.5 w-3.5" : "h-4 w-4")} />
      <div className="min-w-0">
        <div className={cn("font-semibold text-amber-200", compact ? "text-[10.5px]" : "text-[11.5px]")}>
          {heading}
        </div>
        {warnings.length === 1 ? (
          <p className={bodyClass}>{warnings[0]}</p>
        ) : (
          <ul className={cn("list-disc space-y-1 pl-4", bodyClass)}>
            {warnings.map((warning, index) => (
              <li key={index}>{warning}</li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/**
 * Deterministic verdict-policy adjustment (for example Event Log corroboration
 * downgrade). This is expected policy behaviour, not a model error or warning.
 */
export function PolicyNotice({
  adjustment,
  title = "Policy notice · corroboration rule",
  compact = false,
  className,
}: {
  adjustment: string | null | undefined;
  title?: string;
  compact?: boolean;
  className?: string;
}) {
  const text = (adjustment || "").trim();
  if (!text) return null;
  return (
    <div
      className={cn(
        "flex items-start rounded-xl border border-pulse-400/20 bg-pulse-400/[0.045] text-mist-300",
        compact ? "gap-2 px-3 py-2 text-[10.5px] leading-relaxed" : "gap-2.5 p-3.5 text-[11px] leading-relaxed",
        className,
      )}
    >
      <ShieldQuestion className={cn("mt-0.5 shrink-0 text-pulse-300", compact ? "h-3.5 w-3.5" : "h-4 w-4")} />
      <div className="min-w-0">
        <div className={cn("font-semibold text-pulse-100", compact ? "text-[10.5px]" : "text-[11.5px]")}>
          {title}
        </div>
        <div className="mt-0.5">{text}</div>
        <div className="mt-1 text-[10px] leading-relaxed text-mist-500">
          Expected corroboration-policy behaviour, not a model load or scoring error. The risk score shown here is the
          model score; the policy adjusted the verdict.
        </div>
      </div>
    </div>
  );
}
