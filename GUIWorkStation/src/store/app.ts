import { create } from "zustand";
import type { UpdateChannelPreference } from "@/types";

export interface AppSettings {
  reducedMotion: boolean;
  disable3d: boolean;
  ambientMotion: boolean;
  denseTables: boolean;
  consoleFollow: boolean;
  discordPresence: boolean;
  volatilityPath: string;
  updateChannel: UpdateChannelPreference;
}

export type BooleanSettingKey = Exclude<keyof AppSettings, "volatilityPath" | "updateChannel">;

const VALID_CHANNELS: readonly string[] = ["auto", "stable", "beta"];

const DEFAULTS: AppSettings = {
  reducedMotion: false,
  disable3d: false,
  ambientMotion: true,
  denseTables: false,
  consoleFollow: true,
  discordPresence: true,
  volatilityPath: "",
  updateChannel: "auto",
};

const STORAGE_KEY = "forensic-workstation-settings";

function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULTS;
    const stored = JSON.parse(raw) as Partial<AppSettings>;
    const merged: AppSettings = { ...DEFAULTS, ...stored };
    if (!VALID_CHANNELS.includes(merged.updateChannel)) merged.updateChannel = "auto";
    return merged;
  } catch {
    return DEFAULTS;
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
