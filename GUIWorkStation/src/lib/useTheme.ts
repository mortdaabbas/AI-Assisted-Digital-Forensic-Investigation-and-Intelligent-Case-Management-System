import { useEffect, useMemo, useState } from "react";
import { resolveTheme, systemThemeMode, type ThemeMode, type ThemePalette } from "@/lib/theme";
import { useAppStore } from "@/store/app";

const LIGHT_QUERY = "(prefers-color-scheme: light)";

/** Live operating-system light/dark preference (defaults to dark when unavailable). */
export function useSystemThemeMode(): ThemeMode {
  const [mode, setMode] = useState<ThemeMode>(() => systemThemeMode());

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const query = window.matchMedia(LIGHT_QUERY);
    const update = () => setMode(query.matches ? "light" : "dark");
    update();
    if (typeof query.addEventListener === "function") {
      query.addEventListener("change", update);
      return () => query.removeEventListener("change", update);
    }
    // Legacy WebView fallback.
    query.addListener?.(update);
    return () => query.removeListener?.(update);
  }, []);

  return mode;
}

/** Resolved palette for the theme stored in app settings (tracks OS changes). */
export function useResolvedTheme(): ThemePalette {
  const theme = useAppStore((state) => state.settings.theme);
  const systemMode = useSystemThemeMode();
  return useMemo(() => resolveTheme(theme, systemMode), [theme, systemMode]);
}
