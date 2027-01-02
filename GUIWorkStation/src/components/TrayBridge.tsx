import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "@/lib/api";
import { useAppStore } from "@/store/app";

/**
 * Bridges the desktop tray with the renderer:
 * - mirrors the "close to tray" preference into the Rust runtime;
 * - navigates when the tray menu asks to open a destination (for example Settings).
 */
export function TrayBridge() {
  const navigate = useNavigate();
  const closeToTray = useAppStore((state) => state.settings.closeToTray);

  useEffect(() => {
    if (!api.isTauri()) return;
    void api.setCloseToTray(closeToTray).catch(() => undefined);
  }, [closeToTray]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void api
      .subscribeTrayEvents((target) => {
        if (target !== "settings") return;
        useAppStore.getState().setSplashSeen(true);
        navigate("/settings", { state: { focusAppearance: true } });
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {
        /* event bridge unavailable in browser preview */
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [navigate]);

  return null;
}
