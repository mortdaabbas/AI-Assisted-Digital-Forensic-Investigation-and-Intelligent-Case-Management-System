/**
 * Theme presets, custom palette derivation and runtime CSS variable
 * application. Every colour used by the workstation resolves through the
 * `--fw-*` custom properties written by `applyTheme`, so switching themes is
 * instant and works for both light and dark appearances.
 */

export type ThemeMode = "dark" | "light";

export const THEME_PRESET_IDS = [
  "midnight",
  "daylight",
  "abyss",
  "frost",
  "graphite",
  "porcelain",
  "ember",
  "sand",
  "orchid",
  "blossom",
] as const;

export type ThemePresetId = (typeof THEME_PRESET_IDS)[number];
export type ThemeSelection = ThemePresetId | "custom";
export type ThemeFamily = "midnight" | "abyss" | "graphite" | "ember" | "orchid";

export interface ThemeColors {
  /** Page background (ink-950). */
  background: string;
  /** Primary text colour (mist-100). */
  foreground: string;
  /** Primary accent (pulse-*): buttons, focus rings, active states. */
  accent: string;
  /** Secondary accent (bronze-*): gold actions and highlight gradients. */
  secondary: string;
  /** Success accent (mint-*). */
  success: string;
  /** Warning accent (amber-*). */
  warning: string;
  /** Danger accent (coral-*). */
  danger: string;
  /** Violet accent (violet-*). */
  violet: string;
}

export interface ThemeSettings {
  /** Selected preset, or `custom` to use the user's own colours. */
  preset: ThemeSelection;
  /** Follow the operating system light/dark preference for preset themes. */
  followSystem: boolean;
  /** Appearance mode used by the custom palette. */
  customMode: ThemeMode;
  custom: ThemeColors;
}

export interface ThemePreset {
  id: ThemePresetId;
  name: string;
  family: ThemeFamily;
  mode: ThemeMode;
  description: string;
  colors: ThemeColors;
  /**
   * Optional hand-tuned palette overrides keyed without the `--fw-` prefix
   * (for example `ink-900` or `pulse-400`). Used by Midnight to keep the
   * original workstation palette exact.
   */
  overrides?: Record<string, string>;
}

/** Exact palette of the original dark workstation theme. */
const MIDNIGHT_OVERRIDES: Record<string, string> = {
  "ink-900": "#070e18",
  "ink-850": "#0a1422",
  "ink-800": "#0d1a2b",
  "ink-700": "#13253b",
  "ink-600": "#1b3350",
  "ink-500": "#264566",
  "mist-50": "#f5f8fc",
  "mist-100": "#e7eef8",
  "mist-200": "#c9d7e9",
  "mist-300": "#9fb2cb",
  "mist-400": "#7489a5",
  "mist-500": "#546780",
  "mist-600": "#3c4c62",
  "bronze-100": "#fbf0d7",
  "bronze-200": "#f0d9a8",
  "bronze-300": "#e2c283",
  "bronze-400": "#cfa55e",
  "bronze-500": "#b3833e",
  "bronze-600": "#8a5f2a",
  "bronze-700": "#5f401c",
  "pulse-200": "#b5f2fa",
  "pulse-300": "#7ee4f1",
  "pulse-400": "#4ed2e4",
  "pulse-500": "#2bb4c9",
  "pulse-600": "#1a8b9f",
  "mint-300": "#8af0ca",
  "mint-400": "#5fe3b0",
  "mint-500": "#2fc38c",
  "amber-300": "#fbd58a",
  "amber-400": "#f5b955",
  "amber-500": "#db942c",
  "coral-300": "#ff9c9c",
  "coral-400": "#ff6b6b",
  "coral-500": "#e5484d",
  "coral-600": "#b92d38",
  "violet-300": "#c2b8ff",
  "violet-400": "#9b8cff",
  "violet-500": "#7665e6",
};

export const THEME_COLOR_KEYS: ReadonlyArray<keyof ThemeColors> = [
  "background",
  "foreground",
  "accent",
  "secondary",
  "success",
  "warning",
  "danger",
  "violet",
];

/** Colours offered by the Custom theme card before the user tweaks them. */
export const CUSTOM_THEME_COLORS: ThemeColors = {
  background: "#0a1019",
  foreground: "#e6edf7",
  accent: "#38bdf8",
  secondary: "#f0b45e",
  success: "#4ade80",
  warning: "#fbbf24",
  danger: "#fb7185",
  violet: "#a78bfa",
};

export const DEFAULT_THEME: ThemeSettings = {
  preset: "midnight",
  followSystem: false,
  customMode: "dark",
  custom: { ...CUSTOM_THEME_COLORS },
};

export const THEME_PRESETS: Record<ThemePresetId, ThemePreset> = {
  midnight: {
    id: "midnight",
    name: "Midnight",
    family: "midnight",
    mode: "dark",
    description: "The original deep-navy workstation with cyan and gold accents.",
    colors: {
      background: "#050910",
      foreground: "#e7eef8",
      accent: "#4ed2e4",
      secondary: "#cfa55e",
      success: "#5fe3b0",
      warning: "#f5b955",
      danger: "#ff6b6b",
      violet: "#9b8cff",
    },
    overrides: MIDNIGHT_OVERRIDES,
  },
  daylight: {
    id: "daylight",
    name: "Daylight",
    family: "midnight",
    mode: "light",
    description: "Bright blue-white surfaces with deep teal and bronze accents.",
    colors: {
      background: "#eef3fa",
      foreground: "#14233a",
      accent: "#22b8cf",
      secondary: "#c9944a",
      success: "#3fc493",
      warning: "#e0a23e",
      danger: "#e5565c",
      violet: "#7c6ce0",
    },
  },
  abyss: {
    id: "abyss",
    name: "Abyss",
    family: "abyss",
    mode: "dark",
    description: "Ink-blue depths with electric blue and sky highlights.",
    colors: {
      background: "#040814",
      foreground: "#e4ecfb",
      accent: "#5b9dff",
      secondary: "#38bdf8",
      success: "#34d399",
      warning: "#fbbf24",
      danger: "#fb7185",
      violet: "#818cf8",
    },
  },
  frost: {
    id: "frost",
    name: "Frost",
    family: "abyss",
    mode: "light",
    description: "Cool grey-blue light theme with blue and indigo accents.",
    colors: {
      background: "#eef2f7",
      foreground: "#101c2c",
      accent: "#3b82f6",
      secondary: "#6d6df0",
      success: "#2bb98e",
      warning: "#d98b1f",
      danger: "#e04852",
      violet: "#6d6df0",
    },
  },
  graphite: {
    id: "graphite",
    name: "Graphite",
    family: "graphite",
    mode: "dark",
    description: "Neutral charcoal surfaces with emerald and amber accents.",
    colors: {
      background: "#0b0d10",
      foreground: "#e8eaed",
      accent: "#34d399",
      secondary: "#e3a33b",
      success: "#34d399",
      warning: "#fbbf24",
      danger: "#f87171",
      violet: "#a78bfa",
    },
  },
  porcelain: {
    id: "porcelain",
    name: "Porcelain",
    family: "graphite",
    mode: "light",
    description: "Clean neutral light theme with emerald and warm ochre accents.",
    colors: {
      background: "#f4f5f7",
      foreground: "#171a1f",
      accent: "#2bb98c",
      secondary: "#c9913f",
      success: "#2bb98c",
      warning: "#d99a2b",
      danger: "#dd4b52",
      violet: "#7a6fd6",
    },
  },
  ember: {
    id: "ember",
    name: "Ember",
    family: "ember",
    mode: "dark",
    description: "Warm near-black surfaces with sunset orange and gold accents.",
    colors: {
      background: "#0d0806",
      foreground: "#f5e9df",
      accent: "#fb923c",
      secondary: "#facc15",
      success: "#4ade80",
      warning: "#fbbf24",
      danger: "#f87171",
      violet: "#c084fc",
    },
  },
  sand: {
    id: "sand",
    name: "Sand",
    family: "ember",
    mode: "light",
    description: "Warm cream surfaces with burnt-orange and ochre accents.",
    colors: {
      background: "#f6f1e8",
      foreground: "#2a2118",
      accent: "#d9772b",
      secondary: "#b98a3c",
      success: "#2f9d6e",
      warning: "#c98a1e",
      danger: "#d3524f",
      violet: "#8b6fc9",
    },
  },
  orchid: {
    id: "orchid",
    name: "Orchid",
    family: "orchid",
    mode: "dark",
    description: "Deep violet-black surfaces with orchid and rose highlights.",
    colors: {
      background: "#0a0714",
      foreground: "#efe9fb",
      accent: "#c084fc",
      secondary: "#f472b6",
      success: "#5eead4",
      warning: "#fbbf24",
      danger: "#fb7185",
      violet: "#a78bfa",
    },
  },
  blossom: {
    id: "blossom",
    name: "Blossom",
    family: "orchid",
    mode: "light",
    description: "Soft lavender-white surfaces with orchid and rose accents.",
    colors: {
      background: "#f8f1f8",
      foreground: "#2a1830",
      accent: "#b565d8",
      secondary: "#d9689e",
      success: "#2f9d7a",
      warning: "#c98a1e",
      danger: "#d64861",
      violet: "#8b6fd6",
    },
  },
};

/** Dark/light pairing used when "Match system appearance" is enabled. */
export const THEME_FAMILY_VARIANTS: Record<ThemeFamily, Record<ThemeMode, ThemePresetId>> = {
  midnight: { dark: "midnight", light: "daylight" },
  abyss: { dark: "abyss", light: "frost" },
  graphite: { dark: "graphite", light: "porcelain" },
  ember: { dark: "ember", light: "sand" },
  orchid: { dark: "orchid", light: "blossom" },
};

export const THEME_GALLERY: Array<{ family: ThemeFamily; label: string; presets: [ThemePresetId, ThemePresetId] }> = [
  { family: "midnight", label: "Midnight", presets: ["midnight", "daylight"] },
  { family: "abyss", label: "Abyss", presets: ["abyss", "frost"] },
  { family: "graphite", label: "Graphite", presets: ["graphite", "porcelain"] },
  { family: "ember", label: "Ember", presets: ["ember", "sand"] },
  { family: "orchid", label: "Orchid", presets: ["orchid", "blossom"] },
];

export interface ThemePalette {
  /** Requested selection (`custom` or a preset id). */
  selection: ThemeSelection;
  /** Preset that produced the palette (after resolving system mode). */
  resolvedPreset: ThemePresetId | "custom";
  mode: ThemeMode;
  colors: ThemeColors;
  /** CSS custom properties (`--fw-*`) applied to the document root. */
  vars: Record<string, string>;
  /** Text colour with the best contrast on accent-filled elements. */
  onAccent: string;
  /** Text colour with the best contrast on secondary-filled elements. */
  onSecondary: string;
}

interface Rgb {
  r: number;
  g: number;
  b: number;
}

export function normalizeHex(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let hex = value.trim().replace(/^#/, "");
  if (/^[0-9a-fA-F]{3}$/.test(hex)) {
    hex = hex
      .split("")
      .map((char) => char + char)
      .join("");
  }
  if (!/^[0-9a-fA-F]{6}$/.test(hex)) return null;
  return `#${hex.toLowerCase()}`;
}

function toRgb(hex: string): Rgb {
  const normalized = normalizeHex(hex) ?? "#000000";
  return {
    r: parseInt(normalized.slice(1, 3), 16),
    g: parseInt(normalized.slice(3, 5), 16),
    b: parseInt(normalized.slice(5, 7), 16),
  };
}

function toHex({ r, g, b }: Rgb): string {
  const channel = (value: number) =>
    Math.max(0, Math.min(255, Math.round(value)))
      .toString(16)
      .padStart(2, "0");
  return `#${channel(r)}${channel(g)}${channel(b)}`;
}

/** Mix two hex colours; `amount` is the share of `second` (0..1). */
export function mixHex(first: string, second: string, amount: number): string {
  const a = toRgb(first);
  const b = toRgb(second);
  const t = Math.max(0, Math.min(1, amount));
  return toHex({
    r: a.r + (b.r - a.r) * t,
    g: a.g + (b.g - a.g) * t,
    b: a.b + (b.b - a.b) * t,
  });
}

/** WCAG relative luminance (0 = black, 1 = white). */
export function relativeLuminance(hex: string): number {
  const { r, g, b } = toRgb(hex);
  const linear = (value: number) => {
    const c = value / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
}

export function contrastRatio(first: string, second: string): number {
  const l1 = relativeLuminance(first);
  const l2 = relativeLuminance(second);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/** Pick black-ish or white text, whichever contrasts better with `background`. */
export function readableOn(background: string): string {
  const dark = "#081018";
  const light = "#ffffff";
  return contrastRatio(light, background) >= contrastRatio(dark, background) ? light : dark;
}

const ACCENT_FAMILIES: Record<keyof Pick<ThemeColors, "accent" | "secondary" | "success" | "warning" | "danger" | "violet">, string> = {
  accent: "pulse",
  secondary: "bronze",
  success: "mint",
  warning: "amber",
  danger: "coral",
  violet: "violet",
};

const ACCENT_SHADES = [100, 200, 300, 400, 500, 600, 700] as const;

function accentRamp(base: string, mode: ThemeMode): Record<(typeof ACCENT_SHADES)[number], string> {
  const white = "#ffffff";
  const black = "#000000";
  if (mode === "dark") {
    return {
      100: mixHex(base, white, 0.82),
      200: mixHex(base, white, 0.58),
      300: mixHex(base, white, 0.32),
      400: base,
      500: mixHex(base, black, 0.2),
      600: mixHex(base, black, 0.36),
      700: mixHex(base, black, 0.5),
    };
  }
  return {
    100: mixHex(base, black, 0.72),
    200: mixHex(base, black, 0.58),
    300: mixHex(base, black, 0.44),
    400: mixHex(base, black, 0.3),
    500: mixHex(base, black, 0.4),
    600: mixHex(base, black, 0.52),
    700: mixHex(base, black, 0.64),
  };
}

/** Derive the full palette of `--fw-*` CSS variables from a few seed colours. */
export function derivePaletteVars(colors: ThemeColors, mode: ThemeMode): Record<string, string> {
  const vars: Record<string, string> = {};
  const background = normalizeHex(colors.background) ?? "#050910";
  const foreground = normalizeHex(colors.foreground) ?? "#e7eef8";
  const vars0 = mode === "dark" ? "#ffffff" : "#0b1424";

  vars["--fw-fg"] = vars0;

  const inkFactors: Array<[number, number]> = [
    [950, 0],
    [900, 0.028],
    [850, 0.05],
    [800, 0.085],
    [700, 0.13],
    [600, 0.19],
    [500, 0.26],
  ];
  for (const [shade, factor] of inkFactors) {
    vars[`--fw-ink-${shade}`] = factor === 0 ? background : mixHex(background, foreground, factor);
  }

  if (mode === "dark") {
    vars["--fw-mist-50"] = mixHex(foreground, "#ffffff", 0.45);
    vars["--fw-mist-100"] = foreground;
    vars["--fw-mist-200"] = mixHex(foreground, background, 0.16);
    vars["--fw-mist-300"] = mixHex(foreground, background, 0.34);
    vars["--fw-mist-400"] = mixHex(foreground, background, 0.5);
    vars["--fw-mist-500"] = mixHex(foreground, background, 0.63);
    vars["--fw-mist-600"] = mixHex(foreground, background, 0.74);
  } else {
    vars["--fw-mist-50"] = mixHex(foreground, "#000000", 0.32);
    vars["--fw-mist-100"] = foreground;
    vars["--fw-mist-200"] = mixHex(foreground, background, 0.14);
    vars["--fw-mist-300"] = mixHex(foreground, background, 0.3);
    vars["--fw-mist-400"] = mixHex(foreground, background, 0.44);
    vars["--fw-mist-500"] = mixHex(foreground, background, 0.56);
    vars["--fw-mist-600"] = mixHex(foreground, background, 0.68);
  }

  for (const key of Object.keys(ACCENT_FAMILIES) as Array<keyof typeof ACCENT_FAMILIES>) {
    const base = normalizeHex(colors[key]) ?? CUSTOM_THEME_COLORS[key];
    const family = ACCENT_FAMILIES[key];
    const ramp = accentRamp(base, mode);
    for (const shade of ACCENT_SHADES) {
      vars[`--fw-${family}-${shade}`] = ramp[shade];
    }
  }

  return vars;
}

export function systemThemeMode(): ThemeMode {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "dark";
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function resolveTheme(theme: ThemeSettings, systemMode: ThemeMode = systemThemeMode()): ThemePalette {
  const normalized = normalizeThemeSettings(theme);
  if (normalized.preset === "custom") {
    const mode = normalized.customMode;
    const vars = derivePaletteVars(normalized.custom, mode);
    return {
      selection: "custom",
      resolvedPreset: "custom",
      mode,
      colors: normalized.custom,
      vars,
      onAccent: readableOn(vars["--fw-pulse-400"]),
      onSecondary: readableOn(vars["--fw-bronze-400"]),
    };
  }

  const requested = THEME_PRESETS[normalized.preset];
  const resolvedId = normalized.followSystem ? THEME_FAMILY_VARIANTS[requested.family][systemMode] : requested.id;
  const preset = THEME_PRESETS[resolvedId];
  const vars = derivePaletteVars(preset.colors, preset.mode);
  if (preset.overrides) {
    for (const [key, value] of Object.entries(preset.overrides)) {
      vars[`--fw-${key}`] = value;
    }
  }
  return {
    selection: normalized.preset,
    resolvedPreset: preset.id,
    mode: preset.mode,
    colors: preset.colors,
    vars,
    onAccent: readableOn(vars["--fw-pulse-400"]),
    onSecondary: readableOn(vars["--fw-bronze-400"]),
  };
}

/** Validate persisted/unknown theme settings, falling back to defaults. */
export function normalizeThemeSettings(value: unknown): ThemeSettings {
  const input = (value && typeof value === "object" ? value : {}) as Partial<ThemeSettings>;
  const preset: ThemeSelection =
    input.preset === "custom" || (THEME_PRESET_IDS as readonly string[]).includes(String(input.preset))
      ? (input.preset as ThemeSelection)
      : DEFAULT_THEME.preset;
  const customInput = (input.custom && typeof input.custom === "object" ? input.custom : {}) as Partial<ThemeColors>;
  const custom = { ...CUSTOM_THEME_COLORS };
  for (const key of THEME_COLOR_KEYS) {
    custom[key] = normalizeHex(customInput[key]) ?? CUSTOM_THEME_COLORS[key];
  }
  return {
    preset,
    followSystem: typeof input.followSystem === "boolean" ? input.followSystem : DEFAULT_THEME.followSystem,
    customMode: input.customMode === "light" ? "light" : "dark",
    custom,
  };
}

/** Apply a theme to a root element; returns the resolved palette. */
export function applyTheme(
  theme: ThemeSettings,
  systemMode: ThemeMode = systemThemeMode(),
  root: HTMLElement | null = typeof document !== "undefined" ? document.documentElement : null,
): ThemePalette {
  const palette = resolveTheme(theme, systemMode);
  if (!root) return palette;
  for (const [name, value] of Object.entries(palette.vars)) {
    root.style.setProperty(name, value);
  }
  root.style.setProperty("--fw-on-accent", palette.onAccent);
  root.style.setProperty("--fw-on-secondary", palette.onSecondary);
  root.dataset.themePreset = palette.resolvedPreset;
  root.dataset.themeSelection = palette.selection;
  root.dataset.themeMode = palette.mode;
  root.style.colorScheme = palette.mode;
  const meta = typeof document !== "undefined" ? document.querySelector('meta[name="theme-color"]') : null;
  if (meta) meta.setAttribute("content", palette.colors.background);
  return palette;
}

/** Copy the resolved colours of a preset/theme into a custom palette. */
export function customFromPalette(palette: ThemePalette): Pick<ThemeSettings, "custom" | "customMode"> {
  return { custom: { ...palette.colors }, customMode: palette.mode };
}
