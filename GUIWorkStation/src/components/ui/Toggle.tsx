import { cn } from "@/lib/cn";

/** Accessible on/off switch used by preference rows and the theme picker. */
export function Toggle({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition",
        checked ? "border-pulse-400/40 bg-pulse-400/25" : "border-fg/10 bg-fg/[0.045]",
        disabled && "cursor-not-allowed opacity-45",
      )}
    >
      <span
        className={cn(
          "inline-block h-4 w-4 rounded-full shadow transition-transform",
          checked ? "translate-x-[22px] bg-pulse-200" : "translate-x-[3px] bg-mist-400",
        )}
      />
    </button>
  );
}
