import { useEffect } from "react";
import { useLocation } from "react-router-dom";
import { api } from "@/lib/api";
import { resolveDiscordActivity } from "@/lib/discord";
import { useAppStore } from "@/store/app";
import { useJobStore } from "@/store/jobs";

/**
 * Keeps the Rust Discord Rich Presence worker in sync with the local
 * preference, current route and active job. Only fixed activity tokens are
 * sent; no case, evidence, host or scan data crosses this bridge.
 */
export function DiscordPresenceBridge({ splashSeen }: { splashSeen: boolean }) {
  const location = useLocation();
  const enabled = useAppStore((state) => state.settings.discordPresence);
  const job = useJobStore((state) => (state.activeJobId ? state.jobs[state.activeJobId] : undefined));
  const activity = resolveDiscordActivity(location.pathname, !splashSeen, job);

  useEffect(() => {
    if (!api.isTauri()) return;
    void api.setDiscordEnabled(enabled).catch(() => undefined);
  }, [enabled]);

  useEffect(() => {
    if (!api.isTauri()) return;
    void api.setDiscordActivity(activity).catch(() => undefined);
  }, [activity]);

  return null;
}
