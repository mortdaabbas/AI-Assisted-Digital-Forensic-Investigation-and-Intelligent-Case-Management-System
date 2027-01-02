import { useLayoutEffect } from "react";
import { applyTheme } from "@/lib/theme";
import { useSystemThemeMode } from "@/lib/useTheme";
import { useAppStore } from "@/store/app";

/**
 * Keeps the `--fw-*` CSS custom properties on <html> in sync with the saved
 * appearance settings. Also reacts to operating-system light/dark switches
 * when the active preset is set to "Match system appearance".
 */
export function ThemeBridge() {
  const theme = useAppStore((state) => state.settings.theme);
  const systemMode = useSystemThemeMode();

  useLayoutEffect(() => {
    applyTheme(theme, systemMode);
  }, [theme, systemMode]);

  return null;
}
