import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import {
  Check,
  Copy,
  Monitor,
  Moon,
  Palette,
  RotateCcw,
  Sun,
} from "lucide-react";
import { Panel } from "@/components/ui/Card";
import { Toggle } from "@/components/ui/Toggle";
import {
  DEFAULT_THEME,
  THEME_FAMILY_VARIANTS,
  THEME_GALLERY,
  THEME_PRESETS,
  contrastRatio,
  customFromPalette,
  normalizeHex,
  normalizeThemeSettings,
  resolveTheme,
  type ThemeColors,
  type ThemeFamily,
  type ThemeMode,
  type ThemePreset,
  type ThemePresetId,
  type ThemeSettings,
} from "@/lib/theme";
import { useResolvedTheme, useSystemThemeMode } from "@/lib/useTheme";
import { useAppStore } from "@/store/app";
import { cn } from "@/lib/cn";

interface ColorFieldMeta {
  key: keyof ThemeColors;
  label: string;
  hint: string;
}

const COLOR_FIELDS: ColorFieldMeta[] = [
  { key: "background", label: "Background", hint: "Page and window base" },
  { key: "foreground", label: "Text", hint: "Primary text and headings" },
  { key: "accent", label: "Primary accent", hint: "Buttons, focus rings, active states" },
  { key: "secondary", label: "Secondary accent", hint: "Gold actions and highlights" },
  { key: "success", label: "Success", hint: "Verified and healthy states" },
  { key: "warning", label: "Warning", hint: "Caution and pending states" },
  { key: "danger", label: "Danger", hint: "Errors and destructive actions" },
  { key: "violet", label: "Violet", hint: "Tertiary highlights and gradients" },
];

const PREVIEW_SWATCHES: Array<keyof ThemeColors> = [
  "background",
  "foreground",
  "accent",
  "secondary",
  "success",
  "warning",
  "danger",
  "violet",
];

function selectedCheckClass(active: boolean) {
  return cn(
    "flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition",
    active
      ? "border-pulse-400 bg-pulse-400/25 text-pulse-200"
      : "border-fg/12 text-transparent",
  );
}

function PresetCard({
  preset,
  active,
  onSelect,
}: {
  preset: ThemePreset;
  active: boolean;
  onSelect: () => void;
}) {
  const colors = preset.colors;
  return (
    <button
      type="button"
      aria-pressed={active}
      aria-label={`${preset.name} (${preset.mode})`}
      onClick={onSelect}
      className={cn(
        "group rounded-xl border p-1.5 text-left transition",
        active
          ? "border-pulse-400/60 bg-pulse-400/[0.07] ring-1 ring-pulse-400/25"
          : "border-fg/8 bg-fg/[0.018] hover:border-fg/16 hover:bg-fg/[0.035]",
      )}
    >
      <span
        className="block overflow-hidden rounded-lg border"
        style={{ backgroundColor: colors.background, borderColor: `${colors.foreground}20` }}
      >
        <span className="flex items-center justify-between px-1.5 pt-1.5">
          <span
            className="block h-1 w-6 rounded-full"
            style={{ backgroundColor: colors.foreground, opacity: 0.85 }}
          />
          <span className="flex gap-0.5">
            <span className="block h-1 w-1 rounded-full" style={{ backgroundColor: colors.accent }} />
            <span className="block h-1 w-1 rounded-full" style={{ backgroundColor: colors.secondary }} />
          </span>
        </span>
        <span
          className="mx-1.5 my-1.5 block rounded-md p-1.5"
          style={{ backgroundColor: `color-mix(in srgb, ${colors.foreground} 8%, ${colors.background})` }}
        >
          <span
            className="block h-1 w-3/4 rounded-full"
            style={{ backgroundColor: colors.foreground, opacity: 0.75 }}
          />
          <span
            className="mt-1 block h-1 w-1/2 rounded-full"
            style={{ backgroundColor: colors.foreground, opacity: 0.35 }}
          />
          <span className="mt-1.5 flex items-center gap-1">
            <span className="block h-2 w-7 rounded-sm" style={{ backgroundColor: colors.accent }} />
            <span className="block h-2 w-4 rounded-sm" style={{ backgroundColor: colors.secondary }} />
            <span
              className="ml-auto block h-2 w-2 rounded-full"
              style={{ backgroundColor: colors.success }}
            />
          </span>
        </span>
        <span className="flex gap-0.5 px-1.5 pb-1.5">
          {[colors.accent, colors.secondary, colors.success, colors.warning, colors.danger, colors.violet].map(
            (color, index) => (
              <span
                key={index}
                className="block h-1 flex-1 rounded-full"
                style={{ backgroundColor: color }}
              />
            ),
          )}
        </span>
      </span>
      <span className="mt-2 flex items-center justify-between gap-1.5 px-0.5 pb-0.5">
        <span className="min-w-0">
          <span className="block truncate text-[11px] font-semibold text-mist-100">{preset.name}</span>
          <span className="block text-[8.5px] uppercase tracking-[0.14em] text-mist-500">
            {preset.mode === "dark" ? "Dark" : "Light"}
          </span>
        </span>
        <span className={selectedCheckClass(active)}>
          <Check className="h-2.5 w-2.5" />
        </span>
      </span>
    </button>
  );
}

function ColorField({
  field,
  value,
  onChange,
}: {
  field: ColorFieldMeta;
  value: string;
  onChange: (value: string) => void;
}) {
  const [draft, setDraft] = useState(value);

  useEffect(() => {
    setDraft(value);
  }, [value]);

  const validDraft = normalizeHex(draft);
  const applyDraft = () => {
    const normalized = normalizeHex(draft);
    if (!normalized) {
      setDraft(value);
      return;
    }
    if (normalized !== value) onChange(normalized);
    setDraft(normalized);
  };

  return (
    <div className="flex items-center gap-2.5 rounded-xl border border-fg/6 bg-fg/[0.018] px-2.5 py-2">
      <label
        className="relative block h-9 w-9 shrink-0 cursor-pointer overflow-hidden rounded-lg border border-fg/12"
        style={{ backgroundColor: value }}
        title={`${field.label} colour picker`}
      >
        <input
          type="color"
          aria-label={`${field.label} colour picker`}
          value={value}
          onChange={(event) => {
            const normalized = normalizeHex(event.target.value);
            if (normalized) onChange(normalized);
          }}
          className="absolute inset-0 h-full w-full cursor-pointer opacity-0"
        />
      </label>
      <div className="min-w-0 flex-1">
        <div className="text-[11px] font-semibold text-mist-100">{field.label}</div>
        <div className="truncate text-[9.5px] text-mist-500">{field.hint}</div>
      </div>
      <input
        type="text"
        aria-label={`${field.label} hex value`}
        aria-invalid={!validDraft}
        value={draft}
        spellCheck={false}
        autoComplete="off"
        maxLength={7}
        onChange={(event) => {
          const next = event.target.value;
          setDraft(next);
          if (/^#?[0-9a-fA-F]{6}$/.test(next.trim())) {
            const normalized = normalizeHex(next);
            if (normalized && normalized !== value) onChange(normalized);
          }
        }}
        onBlur={applyDraft}
        onKeyDown={(event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            applyDraft();
          }
        }}
        className={cn(
          "input !w-[82px] !shrink-0 !px-2 !py-1.5 text-center font-mono !text-[10.5px]",
          !validDraft && "!border-coral-400/60",
        )}
      />
    </div>
  );
}

function ThemePreview({ palette }: { palette: ReturnType<typeof useResolvedTheme> }) {
  const style = useMemo(
    () =>
      ({
        ...palette.vars,
        "--fw-on-accent": palette.onAccent,
        "--fw-on-secondary": palette.onSecondary,
      }) as unknown as CSSProperties,
    [palette],
  );
  const resolvedName =
    palette.resolvedPreset === "custom"
      ? "Custom palette"
      : THEME_PRESETS[palette.resolvedPreset].name;

  return (
    <div
      data-testid="theme-preview"
      aria-label={`Live preview: ${resolvedName} (${palette.mode})`}
      style={style}
      className="mt-3 overflow-hidden rounded-xl border border-fg/8"
    >
      <div style={{ backgroundColor: "var(--fw-ink-950)", color: "var(--fw-mist-100)" }} className="p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span
              className="block h-2.5 w-2.5 rounded-full"
              style={{
                backgroundColor: "var(--fw-pulse-400)",
                boxShadow: "0 0 10px color-mix(in srgb, var(--fw-pulse-400) 70%, transparent)",
              }}
            />
            <span className="text-[11px] font-semibold" style={{ color: "var(--fw-mist-50)" }}>
              Forensic Workstation
            </span>
          </div>
          <span
            className="rounded-full px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em]"
            style={{
              backgroundColor: "color-mix(in srgb, var(--fw-ink-700) 80%, transparent)",
              color: "var(--fw-mist-300)",
            }}
          >
            {resolvedName} · {palette.mode}
          </span>
        </div>
        <div className="mt-2.5 grid gap-2 sm:grid-cols-[1.15fr_1fr]">
          <div
            className="rounded-lg border p-2.5"
            style={{
              backgroundColor: "color-mix(in srgb, var(--fw-ink-850) 86%, transparent)",
              borderColor: "color-mix(in srgb, var(--fw-fg) 8%, transparent)",
            }}
          >
            <div
              className="text-[8.5px] font-semibold uppercase tracking-[0.16em]"
              style={{ color: "var(--fw-mist-500)" }}
            >
              Case dossier
            </div>
            <div className="mt-1 text-[12px] font-semibold" style={{ color: "var(--fw-mist-50)" }}>
              Suspicious PowerShell chain
            </div>
            <div className="mt-1 text-[9.5px] leading-relaxed" style={{ color: "var(--fw-mist-400)" }}>
              Calibrated threshold 65 · awaiting analyst review
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <span
                className="rounded-md px-2 py-0.5 text-[9px] font-bold"
                style={{
                  background: "linear-gradient(135deg, var(--fw-pulse-200), var(--fw-pulse-400))",
                  color: "var(--fw-on-accent)",
                }}
              >
                Open case
              </span>
              <span
                className="rounded-md px-2 py-0.5 text-[9px] font-bold"
                style={{
                  background: "linear-gradient(135deg, var(--fw-bronze-200), var(--fw-bronze-400))",
                  color: "var(--fw-on-secondary)",
                }}
              >
                Export report
              </span>
              <span
                className="rounded-md border px-2 py-0.5 text-[9px] font-semibold"
                style={{
                  borderColor: "color-mix(in srgb, var(--fw-fg) 12%, transparent)",
                  color: "var(--fw-mist-200)",
                }}
              >
                Audit
              </span>
            </div>
          </div>
          <div
            className="rounded-lg border p-2.5"
            style={{
              backgroundColor: "color-mix(in srgb, var(--fw-ink-900) 92%, transparent)",
              borderColor: "color-mix(in srgb, var(--fw-fg) 8%, transparent)",
            }}
          >
            <div
              className="text-[8.5px] font-semibold uppercase tracking-[0.16em]"
              style={{ color: "var(--fw-mist-500)" }}
            >
              Indicators
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1">
              {[
                ["Verified", "mint"],
                ["Pending", "amber"],
                ["Malicious", "coral"],
                ["Candidate", "violet"],
              ].map(([label, tone]) => (
                <span
                  key={label}
                  className="rounded-full px-1.5 py-0.5 text-[8.5px] font-semibold"
                  style={{
                    backgroundColor: `color-mix(in srgb, var(--fw-${tone}-400) 14%, transparent)`,
                    color: `var(--fw-${tone}-300)`,
                  }}
                >
                  {label}
                </span>
              ))}
            </div>
            <div className="mt-2.5 flex items-center gap-1.5">
              <div
                className="h-1.5 flex-1 overflow-hidden rounded-full"
                style={{ backgroundColor: "color-mix(in srgb, var(--fw-fg) 8%, transparent)" }}
              >
                <div
                  className="h-full w-2/3 rounded-full"
                  style={{ background: "linear-gradient(90deg, var(--fw-pulse-400), var(--fw-violet-400))" }}
                />
              </div>
              <span className="font-mono text-[9px]" style={{ color: "var(--fw-pulse-300)" }}>
                67%
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Appearance panel: preset gallery (five dark/light families), system matching,
 * a custom palette editor and a live preview rendered with the derived tokens.
 */
export function ThemeStudio({ highlighted = false }: { highlighted?: boolean }) {
  const theme = useAppStore((state) => state.settings.theme);
  const setSetting = useAppStore((state) => state.setSetting);
  const palette = useResolvedTheme();
  const systemMode = useSystemThemeMode();
  // Remember the last preset the user was viewing so "Start from current theme"
  // can seed the custom palette from it after switching to Custom.
  const lastPresetRef = useRef<{ preset: ThemePresetId; followSystem: boolean } | null>(
    theme.preset !== "custom" ? { preset: theme.preset, followSystem: theme.followSystem } : null,
  );
  useEffect(() => {
    if (theme.preset !== "custom") {
      lastPresetRef.current = { preset: theme.preset, followSystem: theme.followSystem };
    }
  }, [theme.preset, theme.followSystem]);

  const updateTheme = (patch: Partial<ThemeSettings>) => {
    setSetting("theme", { ...theme, ...patch });
  };

  const updateCustom = (key: keyof ThemeColors, value: string) => {
    updateTheme({ custom: { ...theme.custom, [key]: value } });
  };

  const selectPreset = (preset: ThemeSettings["preset"]) => {
    // An explicit preset pick always applies exactly that appearance; enabling
    // "Match system appearance" afterwards switches within the chosen family.
    if (preset !== "custom") {
      lastPresetRef.current = { preset, followSystem: false };
    }
    updateTheme({ preset, followSystem: false });
  };

  const selectedPreset = theme.preset === "custom" ? null : THEME_PRESETS[theme.preset];
  const isCustom = selectedPreset === null;
  const resolvedName =
    palette.resolvedPreset === "custom"
      ? "Custom palette"
      : THEME_PRESETS[palette.resolvedPreset].name;
  const followFamily: ThemeFamily | null = selectedPreset ? selectedPreset.family : null;
  const followPair = followFamily ? THEME_FAMILY_VARIANTS[followFamily] : null;
  const followDarkName = followPair ? THEME_PRESETS[followPair.dark].name : "";
  const followLightName = followPair ? THEME_PRESETS[followPair.light].name : "";
  const customPalette = resolveTheme({ ...theme, preset: "custom", followSystem: false }, systemMode);
  const contrast = contrastRatio(theme.custom.background, theme.custom.foreground);

  const startFromCurrentTheme = () => {
    const previous = lastPresetRef.current;
    const source = previous
      ? resolveTheme({ ...theme, preset: previous.preset, followSystem: previous.followSystem }, systemMode)
      : palette;
    const seeded = customFromPalette(source);
    updateTheme({ preset: "custom", followSystem: false, customMode: seeded.customMode, custom: seeded.custom });
  };

  const resetTheme = () => {
    setSetting("theme", normalizeThemeSettings(DEFAULT_THEME));
  };

  const setCustomMode = (mode: ThemeMode) => {
    updateTheme({ customMode: mode });
  };

  return (
    <Panel
      className={cn(
        "relative overflow-hidden p-5 transition-all duration-500",
        highlighted && "border-bronze-300/70 glow-bronze-ring",
      )}
    >
      <div className="pointer-events-none absolute inset-0 bg-aurora-violet" />
      <div className="relative">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Palette className="h-4 w-4 text-pulse-300" />
            <h2 className="text-sm font-semibold text-mist-50">Appearance</h2>
          </div>
          <span
            data-testid="theme-badge"
            className="rounded-md border border-fg/8 bg-fg/[0.025] px-2 py-1 font-mono text-[9.5px] uppercase tracking-[0.12em] text-mist-300"
          >
            {resolvedName} · {palette.mode}
          </span>
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-mist-400">
          Pick a preset family with matching dark and light appearances, or build your own palette. Changes apply
          instantly and stay on this device.
        </p>

        <div className="mt-4 grid gap-2.5 sm:grid-cols-2" role="group" aria-label="Theme presets">
          {THEME_GALLERY.map((family) => (
            <div
              key={family.family}
              role="group"
              aria-label={`${family.label} family`}
              className="rounded-xl border border-fg/6 bg-fg/[0.012] p-2"
            >
              <div className="mb-1.5 flex items-center justify-between gap-2 px-0.5">
                <span className="text-[9.5px] font-semibold uppercase tracking-[0.16em] text-mist-500">
                  {family.label}
                </span>
                {!isCustom && theme.followSystem && followFamily === family.family && (
                  <span className="rounded-full border border-pulse-400/25 bg-pulse-400/10 px-1.5 py-0.5 font-mono text-[8.5px] uppercase tracking-[0.1em] text-pulse-300">
                    System
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {family.presets.map((presetId) => {
                  const preset = THEME_PRESETS[presetId];
                  return (
                    <PresetCard
                      key={preset.id}
                      preset={preset}
                      active={palette.resolvedPreset === preset.id}
                      onSelect={() => selectPreset(preset.id)}
                    />
                  );
                })}
              </div>
            </div>
          ))}

          <button
            type="button"
            aria-pressed={isCustom}
            aria-label="Custom palette"
            onClick={() => selectPreset("custom")}
            className={cn(
              "flex items-center gap-3 rounded-xl border px-3 py-2.5 text-left transition sm:col-span-2",
              isCustom
                ? "border-pulse-400/60 bg-pulse-400/[0.07] ring-1 ring-pulse-400/25"
                : "border-fg/8 bg-fg/[0.018] hover:border-fg/16 hover:bg-fg/[0.035]",
            )}
          >
            <span className="flex shrink-0 items-center gap-1">
              {PREVIEW_SWATCHES.map((key) => (
                <span
                  key={key}
                  className="block h-6 w-2.5 rounded-full border border-fg/10"
                  style={{ backgroundColor: customPalette.colors[key] }}
                />
              ))}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-[11.5px] font-semibold text-mist-100">Custom palette</span>
              <span className="block truncate text-[10px] text-mist-500">
                Choose your own background, text and accent colours.
              </span>
            </span>
            <span className={selectedCheckClass(isCustom)}>
              <Check className="h-2.5 w-2.5" />
            </span>
          </button>
        </div>

        <div className="mt-3 flex items-start gap-3 rounded-xl border border-fg/6 bg-fg/[0.018] px-3.5 py-3">
          <span
            className={cn(
              "mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-fg/7 bg-fg/[0.03]",
              !isCustom && theme.followSystem ? "text-pulse-300" : "text-mist-500",
            )}
          >
            <Monitor className="h-3.5 w-3.5" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="text-[12px] font-semibold text-mist-100">Match system appearance</div>
            <div className="mt-0.5 text-[10.5px] leading-relaxed text-mist-500">
              {isCustom || !followPair
                ? "Custom palettes keep their own Dark or Light mode. Pick a preset family to follow Windows light and dark mode."
                : theme.followSystem
                  ? `Following Windows: ${followDarkName} in dark mode, ${followLightName} in light mode. Currently showing ${resolvedName} (${palette.mode}).`
                  : `Automatically switch between ${followDarkName} (dark) and ${followLightName} (light) with Windows.`}
            </div>
          </div>
          <Toggle
            checked={!isCustom && theme.followSystem}
            onChange={(value) => {
              if (isCustom) return;
              updateTheme({ followSystem: value });
            }}
            label="Match system appearance"
            disabled={isCustom}
          />
        </div>

        {isCustom && (
          <div className="mt-3 rounded-xl border border-fg/8 bg-ink-950/35 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11.5px] font-semibold text-mist-100">Custom palette</div>
                <div className="mt-0.5 text-[10px] leading-relaxed text-mist-500">
                  Pick seed colours; the workstation derives every shade and state automatically.
                </div>
              </div>
              <div
                role="group"
                aria-label="Custom palette mode"
                className="inline-flex shrink-0 overflow-hidden rounded-lg border border-fg/8 bg-fg/[0.02] p-0.5"
              >
                {(["dark", "light"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={theme.customMode === mode}
                    onClick={() => setCustomMode(mode)}
                    className={cn(
                      "inline-flex items-center gap-1 rounded-md px-2.5 py-1 font-mono text-[10px] transition",
                      theme.customMode === mode
                        ? "bg-pulse-400/15 text-pulse-200"
                        : "text-mist-400 hover:text-mist-200",
                    )}
                  >
                    {mode === "dark" ? <Moon className="h-3 w-3" /> : <Sun className="h-3 w-3" />}
                    {mode === "dark" ? "Dark" : "Light"}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {COLOR_FIELDS.map((field) => (
                <ColorField
                  key={field.key}
                  field={field}
                  value={theme.custom[field.key]}
                  onChange={(value) => updateCustom(field.key, value)}
                />
              ))}
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <div
                className={cn(
                  "font-mono text-[10px]",
                  contrast >= 4.5 ? "text-mist-500" : "text-amber-200",
                )}
              >
                Text contrast {contrast.toFixed(1)}:1{contrast >= 4.5 ? "" : " · low contrast"}
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  className="btn btn-ghost !py-1.5 !text-[10.5px]"
                  onClick={startFromCurrentTheme}
                  title="Copy the palette of the theme you were viewing into this custom palette"
                >
                  <Copy className="h-3 w-3" /> Start from current theme
                </button>
                <button
                  type="button"
                  className="btn btn-ghost !py-1.5 !text-[10.5px]"
                  onClick={resetTheme}
                  title="Restore the default Midnight theme"
                >
                  <RotateCcw className="h-3 w-3" /> Reset theme
                </button>
              </div>
            </div>
          </div>
        )}

        <ThemePreview palette={palette} />
      </div>
    </Panel>
  );
}
