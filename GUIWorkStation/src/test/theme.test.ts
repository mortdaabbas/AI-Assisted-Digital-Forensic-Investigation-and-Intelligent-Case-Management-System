import { afterEach, describe, expect, it } from "vitest";
import {
  CUSTOM_THEME_COLORS,
  DEFAULT_THEME,
  THEME_FAMILY_VARIANTS,
  THEME_GALLERY,
  THEME_PRESET_IDS,
  THEME_PRESETS,
  applyTheme,
  contrastRatio,
  customFromPalette,
  derivePaletteVars,
  mixHex,
  normalizeHex,
  normalizeThemeSettings,
  readableOn,
  relativeLuminance,
  resolveTheme,
  type ThemeSettings,
} from "@/lib/theme";
import { useAppStore } from "@/store/app";

const STORAGE_KEY = "forensic-workstation-settings";

function restoreSettings() {
  const state = useAppStore.getState();
  state.setSetting("theme", normalizeThemeSettings(DEFAULT_THEME));
  state.setSetting("closeToTray", true);
}

afterEach(() => {
  restoreSettings();
  window.localStorage.clear();
  applyTheme(DEFAULT_THEME, "dark");
});

describe("theme colour utilities", () => {
  it("normalizes hex colours and rejects invalid input", () => {
    expect(normalizeHex("#ABC")).toBe("#aabbcc");
    expect(normalizeHex("4ED2E4")).toBe("#4ed2e4");
    expect(normalizeHex("  #ff6b6b  ")).toBe("#ff6b6b");
    expect(normalizeHex("")).toBeNull();
    expect(normalizeHex("#12")).toBeNull();
    expect(normalizeHex("#gggggg")).toBeNull();
    expect(normalizeHex(123)).toBeNull();
    expect(normalizeHex(null)).toBeNull();
  });

  it("mixes colours and clamps the ratio", () => {
    expect(mixHex("#000000", "#ffffff", 0)).toBe("#000000");
    expect(mixHex("#000000", "#ffffff", 1)).toBe("#ffffff");
    expect(mixHex("#000000", "#ffffff", 0.5)).toBe("#808080");
    expect(mixHex("#000000", "#ffffff", 4)).toBe("#ffffff");
    expect(mixHex("#000000", "#ffffff", -1)).toBe("#000000");
  });

  it("computes WCAG contrast and picks readable foregrounds", () => {
    expect(contrastRatio("#000000", "#ffffff")).toBeCloseTo(21, 5);
    expect(contrastRatio("#ffffff", "#000000")).toBeCloseTo(21, 5);
    expect(contrastRatio("#4ed2e4", "#4ed2e4")).toBeCloseTo(1, 5);
    expect(relativeLuminance("#000000")).toBe(0);
    expect(relativeLuminance("#ffffff")).toBeCloseTo(1, 5);
    expect(readableOn("#ffffff")).toBe("#081018");
    expect(readableOn("#000000")).toBe("#ffffff");
    expect(readableOn("#4ed2e4")).toBe("#081018");
  });
});

describe("theme presets and resolution", () => {
  it("exposes ten presets paired into five dark/light families", () => {
    expect(THEME_PRESET_IDS).toHaveLength(10);
    expect(THEME_GALLERY).toHaveLength(5);
    for (const family of THEME_GALLERY) {
      const [darkId, lightId] = family.presets;
      expect(THEME_PRESETS[darkId].mode).toBe("dark");
      expect(THEME_PRESETS[lightId].mode).toBe("light");
      expect(THEME_FAMILY_VARIANTS[family.family]).toEqual({ dark: darkId, light: lightId });
      expect(THEME_PRESETS[darkId].family).toBe(family.family);
      expect(THEME_PRESETS[lightId].family).toBe(family.family);
    }
  });

  it("derives every --fw-* token for every preset with readable body text", () => {
    for (const id of THEME_PRESET_IDS) {
      const palette = resolveTheme({ ...DEFAULT_THEME, preset: id }, "dark");
      expect(palette.resolvedPreset).toBe(id);
      expect(palette.mode).toBe(THEME_PRESETS[id].mode);
      expect(Object.keys(palette.vars)).toHaveLength(57);
      for (const value of Object.values(palette.vars)) {
        expect(value).toMatch(/^#[0-9a-f]{6}$/);
      }
      expect(contrastRatio(palette.colors.foreground, palette.colors.background)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(palette.onAccent, palette.vars["--fw-pulse-400"])).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(palette.onSecondary, palette.vars["--fw-bronze-400"])).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("keeps the original Midnight palette exact", () => {
    const palette = resolveTheme(DEFAULT_THEME, "light");
    // Midnight is the explicit default even when the OS prefers light.
    expect(palette.resolvedPreset).toBe("midnight");
    expect(palette.mode).toBe("dark");
    expect(palette.vars["--fw-ink-950"]).toBe("#050910");
    expect(palette.vars["--fw-ink-900"]).toBe("#070e18");
    expect(palette.vars["--fw-mist-100"]).toBe("#e7eef8");
    expect(palette.vars["--fw-mist-400"]).toBe("#7489a5");
    expect(palette.vars["--fw-pulse-400"]).toBe("#4ed2e4");
    expect(palette.vars["--fw-bronze-300"]).toBe("#e2c283");
    expect(palette.vars["--fw-mint-400"]).toBe("#5fe3b0");
    expect(palette.vars["--fw-amber-300"]).toBe("#fbd58a");
    expect(palette.vars["--fw-coral-400"]).toBe("#ff6b6b");
    expect(palette.vars["--fw-violet-300"]).toBe("#c2b8ff");
    expect(palette.vars["--fw-fg"]).toBe("#ffffff");
    expect(palette.onAccent).toBe("#081018");
  });

  it("switches within the selected family when matching system appearance", () => {
    for (const family of THEME_GALLERY) {
      const [darkId, lightId] = family.presets;
      const theme: ThemeSettings = { ...DEFAULT_THEME, preset: darkId, followSystem: true };
      expect(resolveTheme(theme, "dark").resolvedPreset).toBe(darkId);
      expect(resolveTheme(theme, "dark").mode).toBe("dark");
      const light = resolveTheme(theme, "light");
      expect(light.resolvedPreset).toBe(lightId);
      expect(light.mode).toBe("light");
      expect(light.selection).toBe(darkId);
    }
  });

  it("derives light presets with dark overlay foreground and ink base tokens", () => {
    const palette = resolveTheme({ ...DEFAULT_THEME, preset: "daylight" }, "dark");
    expect(palette.mode).toBe("light");
    expect(palette.vars["--fw-ink-950"]).toBe("#eef3fa");
    expect(palette.vars["--fw-mist-100"]).toBe("#14233a");
    expect(palette.vars["--fw-fg"]).toBe("#0b1424");
    const derived = derivePaletteVars(
      {
        background: "#f0f0f0",
        foreground: "#101010",
        accent: "#0066ff",
        secondary: "#aa6600",
        success: "#008855",
        warning: "#aa7700",
        danger: "#cc3344",
        violet: "#6644cc",
      },
      "light",
    );
    expect(Object.keys(derived)).toHaveLength(57);
    // Accent-100 is darkened in light mode so tinted labels keep contrast.
    const darkAccent100 = relativeLuminance(derived["--fw-pulse-100"]);
    expect(darkAccent100).toBeLessThan(relativeLuminance("#0066ff"));
  });

  it("resolves custom palettes in their own dark or light mode", () => {
    const custom = {
      background: "#101418",
      foreground: "#f2f5f8",
      accent: "#ff3366",
      secondary: "#ffaa00",
      success: "#00cc88",
      warning: "#ffcc00",
      danger: "#ff4444",
      violet: "#aa77ff",
    };
    const dark = resolveTheme({ ...DEFAULT_THEME, preset: "custom", customMode: "dark", custom }, "light");
    expect(dark.resolvedPreset).toBe("custom");
    expect(dark.mode).toBe("dark");
    expect(dark.vars["--fw-ink-950"]).toBe("#101418");
    expect(dark.vars["--fw-pulse-400"]).toBe("#ff3366");
    expect(dark.vars["--fw-fg"]).toBe("#ffffff");
    expect(dark.selection).toBe("custom");

    const light = resolveTheme({ ...DEFAULT_THEME, preset: "custom", customMode: "light", custom }, "dark");
    expect(light.mode).toBe("light");
    expect(light.vars["--fw-fg"]).toBe("#0b1424");
    expect(light.vars["--fw-bronze-400"]).not.toBe("#ffaa00");
    expect(contrastRatio(light.onSecondary, light.vars["--fw-bronze-400"])).toBeGreaterThanOrEqual(4.5);
  });

  it("validates persisted theme settings and falls back safely", () => {
    expect(normalizeThemeSettings(null)).toEqual(DEFAULT_THEME);
    expect(normalizeThemeSettings("broken")).toEqual(DEFAULT_THEME);

    const partial = normalizeThemeSettings({
      preset: "not-a-preset",
      followSystem: "yes",
      customMode: "weird",
      custom: { accent: "#F00", background: "nope", danger: "#123456" },
    });
    expect(partial.preset).toBe("midnight");
    expect(partial.followSystem).toBe(false);
    expect(partial.customMode).toBe("dark");
    expect(partial.custom.accent).toBe("#ff0000");
    expect(partial.custom.danger).toBe("#123456");
    expect(partial.custom.background).toBe(CUSTOM_THEME_COLORS.background);
    expect(partial.custom.violet).toBe(CUSTOM_THEME_COLORS.violet);

    const valid = normalizeThemeSettings({
      preset: "custom",
      followSystem: true,
      customMode: "light",
      custom: CUSTOM_THEME_COLORS,
    });
    expect(valid.preset).toBe("custom");
    expect(valid.followSystem).toBe(true);
    expect(valid.customMode).toBe("light");
    // Normalization returns a fresh copy of the nested palette.
    expect(valid.custom).not.toBe(CUSTOM_THEME_COLORS);
  });

  it("copies a resolved palette into a custom theme", () => {
    const palette = resolveTheme({ ...DEFAULT_THEME, preset: "frost" }, "dark");
    const copied = customFromPalette(palette);
    expect(copied.customMode).toBe("light");
    expect(copied.custom).toEqual(THEME_PRESETS.frost.colors);
    expect(copied.custom).not.toBe(THEME_PRESETS.frost.colors);
    expect(copied.custom).not.toBe(palette.colors);
  });
});

describe("theme application and persistence", () => {
  it("writes --fw-* custom properties and mode metadata to the document root", () => {
    const root = document.documentElement;
    const palette = applyTheme({ ...DEFAULT_THEME, preset: "daylight" }, "dark", root);
    expect(palette.resolvedPreset).toBe("daylight");
    // Light presets darken the accent ramp so tinted text stays readable on pale surfaces.
    expect(palette.vars["--fw-pulse-400"]).toBe("#188191");
    expect(root.style.getPropertyValue("--fw-pulse-400")).toBe("#188191");
    expect(root.style.getPropertyValue("--fw-on-accent")).toBe(palette.onAccent);
    expect(root.style.colorScheme).toBe("light");
    expect(root.dataset.themePreset).toBe("daylight");
    expect(root.dataset.themeSelection).toBe("daylight");
    expect(root.dataset.themeMode).toBe("light");

    applyTheme({ ...DEFAULT_THEME, preset: "midnight", followSystem: true }, "light", root);
    expect(root.dataset.themePreset).toBe("daylight");
    expect(root.dataset.themeSelection).toBe("midnight");
    expect(root.dataset.themeMode).toBe("light");
  });

  it("persists theme and close-to-tray preferences in local storage", () => {
    const store = useAppStore.getState();
    const theme: ThemeSettings = {
      ...DEFAULT_THEME,
      preset: "custom",
      customMode: "light",
      custom: { ...CUSTOM_THEME_COLORS, accent: "#ff3366" },
    };
    store.setSetting("theme", theme);
    store.setSetting("closeToTray", false);

    const stored = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}") as Partial<{
      theme: ThemeSettings;
      closeToTray: boolean;
    }>;
    expect(stored.theme).toEqual(theme);
    expect(stored.theme?.custom.accent).toBe("#ff3366");
    expect(stored.closeToTray).toBe(false);
    expect(useAppStore.getState().settings.closeToTray).toBe(false);

    store.setSetting("closeToTray", true);
    expect(useAppStore.getState().settings.closeToTray).toBe(true);
  });

  it("defaults close to tray to enabled", () => {
    expect(useAppStore.getState().settings.closeToTray).toBe(true);
  });
});
