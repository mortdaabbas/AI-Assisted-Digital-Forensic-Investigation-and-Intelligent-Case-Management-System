import { create } from "zustand";
import { DEFAULT_THEME, normalizeThemeSettings, type ThemeSettings } from "@/lib/theme";
import type { UpdateChannelPreference } from "@/types";

export interface AppSettings {
  reducedMotion: boolean;
  disable3d: boolean;
  ambientMotion: boolean;
  denseTables: boolean;
  consoleFollow: boolean;
  discordPresence: boolean;
  /** Hide to the system tray when the window is closed instead of exiting. */
  closeToTray: boolean;
  volatilityPath: string;
  updateChannel: UpdateChannelPreference;
  theme: ThemeSettings;
}

export type BooleanSettingKey = Exclude<keyof AppSettings, "volatilityPath" | "updateChannel" | "theme">;

const VALID_CHANNELS: readonly string[] = ["auto", "stable", "beta"];

const DEFAULTS: AppSettings = {
  reducedMotion: false,
  disable3d: false,
  ambientMotion: true,
  denseTables: false,
  consoleFollow: true,
  discordPresence: true,
  closeToTray: true,
  volatilityPath: "",
  updateChannel: "auto",
  theme: DEFAULT_THEME,
};

const STORAGE_KEY = "forensic-workstation-settings";

function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULTS, theme: normalizeThemeSettings(DEFAULTS.theme) };
    const stored = JSON.parse(raw) as Partial<AppSettings>;
    const merged: AppSettings = { ...DEFAULTS, ...stored };
    if (!VALID_CHANNELS.includes(merged.updateChannel)) merged.updateChannel = "auto";
    merged.theme = normalizeThemeSettings(stored.theme);
    if (typeof stored.closeToTray !== "boolean") merged.closeToTray = DEFAULTS.closeToTray;
    return merged;
  } catch {
    return { ...DEFAULTS, theme: normalizeThemeSettings(DEFAULTS.theme) };
  }
}

interface AppState {
  settings: AppSettings;
  paletteOpen: boolean;
  mobileNavOpen: boolean;
  splashSeen: boolean;
  setSetting: <K extends keyof AppSettings>(key: K, value: AppSettings[K]) => void;
  setPaletteOpen: (open: boolean) => void;
  setMobileNavOpen: (open: boolean) => void;
  setSplashSeen: (seen: boolean) => void;
}

export const useAppStore = create<AppState>((set, get) => ({
  settings: loadSettings(),
  paletteOpen: false,
  mobileNavOpen: false,
  splashSeen: false,
  setSetting: (key, value) => {
    const settings = { ...get().settings, [key]: value };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      /* storage can be unavailable in hardened webviews */
    }
    set({ settings });
  },
  setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
  setMobileNavOpen: (mobileNavOpen) => set({ mobileNavOpen }),
  setSplashSeen: (splashSeen) => set({ splashSeen }),
}));
