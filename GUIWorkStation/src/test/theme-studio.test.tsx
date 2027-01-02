import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { ThemeStudio } from "@/components/ThemeStudio";
import {
  DEFAULT_THEME,
  THEME_PRESETS,
  THEME_PRESET_IDS,
  normalizeThemeSettings,
} from "@/lib/theme";
import { useAppStore } from "@/store/app";

function resetThemeStore() {
  window.localStorage.clear();
  const current = useAppStore.getState();
  useAppStore.setState({
    settings: {
      ...current.settings,
      theme: normalizeThemeSettings(DEFAULT_THEME),
      closeToTray: true,
    },
  });
}

beforeEach(() => {
  resetThemeStore();
});

describe("ThemeStudio", () => {
  it("renders all ten presets grouped in five dark/light families", () => {
    render(<ThemeStudio />);
    for (const id of THEME_PRESET_IDS) {
      const preset = THEME_PRESETS[id];
      expect(
        screen.getByRole("button", { name: `${preset.name} (${preset.mode})` }),
      ).toBeInTheDocument();
    }
    const groups = screen.getAllByRole("group");
    // Theme presets group, five family groups, and the custom mode group (hidden until custom is picked).
    expect(groups.filter((group) => group.getAttribute("aria-label")?.endsWith(" family"))).toHaveLength(5);
    expect(screen.getByRole("button", { name: "Custom palette" })).toHaveAttribute("aria-pressed", "false");

    const midnight = screen.getByRole("button", { name: "Midnight (dark)" });
    expect(midnight).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Daylight (light)" })).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Midnight (dark)");
    expect(screen.getByRole("switch", { name: "Match system appearance" })).toHaveAttribute("aria-checked", "false");
  });

  it("applies a preset immediately and keeps the selected card in sync", () => {
    render(<ThemeStudio />);
    fireEvent.click(screen.getByRole("button", { name: "Daylight (light)" }));

    const theme = useAppStore.getState().settings.theme;
    expect(theme.preset).toBe("daylight");
    expect(theme.followSystem).toBe(false);
    expect(screen.getByRole("button", { name: "Daylight (light)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Midnight (dark)" })).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Daylight (light)");
    expect(screen.getByTestId("theme-badge")).toHaveTextContent("Daylight · light");
  });

  it("toggles system appearance matching for the selected family", () => {
    render(<ThemeStudio />);
    const toggle = screen.getByRole("switch", { name: "Match system appearance" });
    fireEvent.click(toggle);

    expect(useAppStore.getState().settings.theme.followSystem).toBe(true);
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(screen.getByTestId("theme-badge")).toHaveTextContent("Midnight · dark");

    // The test environment reports a dark system preference; an explicit card
    // pick still pins that exact preset and leaves system matching.
    fireEvent.click(screen.getByRole("button", { name: "Daylight (light)" }));
    expect(useAppStore.getState().settings.theme.preset).toBe("daylight");
    expect(useAppStore.getState().settings.theme.followSystem).toBe(false);
    expect(toggle).toHaveAttribute("aria-checked", "false");
  });

  it("follows a light system preference within the selected family", () => {
    const original = window.matchMedia;
    window.matchMedia = vi.fn((query: string) => ({
      matches: query.includes("prefers-color-scheme: light"),
      media: query,
      onchange: null,
      addListener: () => undefined,
      removeListener: () => undefined,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      dispatchEvent: () => false,
    })) as unknown as typeof window.matchMedia;

    try {
      useAppStore.setState({
        settings: {
          ...useAppStore.getState().settings,
          theme: {
            ...normalizeThemeSettings(DEFAULT_THEME),
            preset: "midnight",
            followSystem: true,
          },
        },
      });
      render(<ThemeStudio />);
      expect(screen.getByRole("switch", { name: "Match system appearance" })).toHaveAttribute(
        "aria-checked",
        "true",
      );
      expect(screen.getByRole("button", { name: "Daylight (light)" })).toHaveAttribute("aria-pressed", "true");
      expect(screen.getByRole("button", { name: "Midnight (dark)" })).toHaveAttribute("aria-pressed", "false");
      expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Daylight (light)");
      expect(screen.getByTestId("theme-badge")).toHaveTextContent("Daylight · light");
    } finally {
      window.matchMedia = original;
    }
  });

  it("edits the custom palette with validated hex values and colour pickers", () => {
    render(<ThemeStudio />);
    fireEvent.click(screen.getByRole("button", { name: "Custom palette" }));

    expect(useAppStore.getState().settings.theme.preset).toBe("custom");
    expect(useAppStore.getState().settings.theme.followSystem).toBe(false);
    const systemToggle = screen.getByRole("switch", { name: "Match system appearance" });
    expect(systemToggle).toBeDisabled();
    expect(systemToggle).toHaveAttribute("aria-checked", "false");

    const accent = screen.getByLabelText("Primary accent hex value");
    fireEvent.change(accent, { target: { value: "#FF0000" } });
    expect(useAppStore.getState().settings.theme.custom.accent).toBe("#ff0000");
    expect(accent).toHaveValue("#ff0000");

    // Incomplete values are not applied and revert on blur.
    fireEvent.change(accent, { target: { value: "#12" } });
    expect(useAppStore.getState().settings.theme.custom.accent).toBe("#ff0000");
    expect(accent).toHaveAttribute("aria-invalid", "true");
    fireEvent.blur(accent);
    expect(accent).toHaveValue("#ff0000");
    expect(accent).toHaveAttribute("aria-invalid", "false");

    // Shorthand hex expands on blur.
    fireEvent.change(accent, { target: { value: "0f0" } });
    fireEvent.blur(accent);
    expect(useAppStore.getState().settings.theme.custom.accent).toBe("#00ff00");
    expect(accent).toHaveValue("#00ff00");

    const successPicker = screen.getByLabelText("Success colour picker");
    fireEvent.change(successPicker, { target: { value: "#123456" } });
    expect(useAppStore.getState().settings.theme.custom.success).toBe("#123456");

    fireEvent.click(screen.getByRole("button", { name: "Light" }));
    expect(useAppStore.getState().settings.theme.customMode).toBe("light");
    expect(screen.getByRole("button", { name: "Light" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Custom palette (light)");
    expect(screen.getByTestId("theme-badge")).toHaveTextContent("Custom palette · light");

    // Live contrast readout warns when text and background collapse.
    const background = screen.getByLabelText("Background hex value");
    fireEvent.change(background, { target: { value: "#e6edf7" } });
    expect(screen.getByText(/low contrast/)).toBeInTheDocument();
  });

  it("seeds custom colours from the preset that was on screen and can reset", () => {
    render(<ThemeStudio />);
    fireEvent.click(screen.getByRole("button", { name: "Daylight (light)" }));
    fireEvent.click(screen.getByRole("button", { name: "Custom palette" }));

    fireEvent.click(screen.getByRole("button", { name: "Start from current theme" }));
    let theme = useAppStore.getState().settings.theme;
    expect(theme.preset).toBe("custom");
    expect(theme.customMode).toBe("light");
    expect(theme.custom).toEqual(THEME_PRESETS.daylight.colors);
    expect(screen.getByLabelText("Background hex value")).toHaveValue(THEME_PRESETS.daylight.colors.background);
    expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Custom palette (light)");

    fireEvent.change(screen.getByLabelText("Primary accent hex value"), { target: { value: "#ff3366" } });
    expect(useAppStore.getState().settings.theme.custom.accent).toBe("#ff3366");

    fireEvent.click(screen.getByRole("button", { name: "Reset theme" }));
    theme = useAppStore.getState().settings.theme;
    expect(theme).toEqual(DEFAULT_THEME);
    expect(screen.queryByLabelText("Background hex value")).not.toBeInTheDocument();
    expect(screen.getByTestId("theme-preview")).toHaveAttribute("aria-label", "Live preview: Midnight (dark)");
    expect(screen.getByRole("button", { name: "Midnight (dark)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("switch", { name: "Match system appearance" })).toBeEnabled();
  });
});
