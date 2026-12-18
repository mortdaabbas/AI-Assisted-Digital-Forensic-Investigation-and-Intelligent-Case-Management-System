import { useMemo, useState } from "react";
import { Check, ChevronDown, Copy, Braces } from "lucide-react";
import { cn } from "@/lib/cn";
import { safeJson } from "@/lib/format";

export function JsonViewer({
  value,
  maxHeight = 360,
  className,
  label,
  defaultOpen = true,
}: {
  value: unknown;
  maxHeight?: number;
  className?: string;
  label?: string;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const [copied, setCopied] = useState(false);
  const text = useMemo(() => (typeof value === "string" ? value : safeJson(value)), [value]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* clipboard can be blocked in webview */
    }
  };

  return (
    <div className={cn("overflow-hidden rounded-xl border border-white/7 bg-ink-950/65", className)}>
      <div className="flex items-center justify-between gap-2 border-b border-white/6 bg-white/[0.02] px-3 py-2">
        <button type="button" onClick={() => setOpen((value) => !value)} className="flex items-center gap-2 text-left text-[11px] font-semibold text-mist-300 hover:text-mist-100">
          <Braces className="h-3.5 w-3.5 text-pulse-300" />
          {label || "JSON payload"}
          <ChevronDown className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-180")} />
        </button>
        <button type="button" onClick={copy} className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[10px] font-medium text-mist-400 hover:bg-white/5 hover:text-mist-100" aria-label="Copy JSON">
          {copied ? <Check className="h-3 w-3 text-mint-400" /> : <Copy className="h-3 w-3" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      {open && (
        <pre className="scroll-slim overflow-auto p-3 font-mono text-[11px] leading-relaxed text-mist-300" style={{ maxHeight }}>
          {text}
        </pre>
      )}
    </div>
  );
}

export function JsonNumberGrid({ data, columns = 3 }: { data: Record<string, unknown>; columns?: number }) {
  const entries = Object.entries(data).filter(([, value]) => typeof value === "number" || typeof value === "string");
  if (!entries.length) return <div className="text-xs text-mist-500">No feature values recorded.</div>;
  return (
    <div className="grid gap-1.5" style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}>
      {entries.map(([key, value]) => (
        <div key={key} className="flex items-center justify-between gap-2 rounded-lg border border-white/5 bg-white/[0.02] px-2.5 py-1.5">
          <span className="truncate font-mono text-[10.5px] text-mist-400">{key}</span>
          <span className="shrink-0 font-mono text-[11px] font-medium text-mist-100">
            {typeof value === "number" ? (Number.isInteger(value) ? value : value.toFixed(5)) : String(value)}
          </span>
        </div>
      ))}
    </div>
  );
}
