import { create } from "zustand";

export interface AppSettings {
  reducedMotion: boolean;
  disable3d: boolean;
  ambientMotion: boolean;
  denseTables: boolean;
  consoleFollow: boolean;
  volatilityPath: string;
}

export type BooleanSettingKey = Exclude<keyof AppSettings, "volatilityPath">;

const DEFAULTS: AppSettings = {
  reducedMotion: false,
  disable3d: false,
  ambientMotion: true,
  denseTables: false,
  consoleFollow: true,
  volatilityPath: "",
};

const STORAGE_KEY = "forensic-workstation-settings";

function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULTS;
    return { ...DEFAULTS, ...(JSON.parse(raw) as Partial<AppSettings>) };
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
