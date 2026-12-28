import { useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Menu,
  RefreshCw,
  Search,
  CloudDownload,
  CircleAlert,
  CheckCircle2,
  Sparkles,
  ChevronDown,
  History,
  X,
  Download,
} from "lucide-react";
import { useBootstrap, useCheckUpdates, useSyncNow } from "@/lib/queries";
import { api } from "@/lib/api";
import { useAppStore } from "@/store/app";
import { cn } from "@/lib/cn";
import { relativeTime } from "@/lib/format";
import { currentChangelog } from "@/lib/changelog";
import { StatusDot } from "@/components/ui/Badge";
import { UpdateInstallDialog } from "@/components/UpdateInstallDialog";
import type { SyncStatus, UpdateChannelPreference } from "@/types";

const TITLES: Array<{ test: (path: string) => boolean; title: string; eyebrow: string }> = [
  { test: (p) => p === "/", title: "Dashboard", eyebrow: "Command center · Investigation overview" },
  { test: (p) => p === "/cases", title: "Case Dossiers", eyebrow: "Investigate" },
  { test: (p) => p.startsWith("/cases/"), title: "Case Dossier", eyebrow: "Investigate" },
  { test: (p) => p === "/timeline", title: "Investigation Timeline", eyebrow: "Investigate" },
  { test: (p) => p === "/evidence", title: "Evidence Locker", eyebrow: "Investigate" },
  { test: (p) => p === "/machine-test", title: "Machine Test", eyebrow: "Engine room · Live capture" },
  { test: (p) => p === "/scans", title: "Scan History", eyebrow: "Engine room · Analyst review & staging" },
  { test: (p) => p === "/training", title: "Training Studio", eyebrow: "Engine room" },
  { test: (p) => p === "/test-bench", title: "Test Bench", eyebrow: "Engine room" },
  { test: (p) => p === "/models", title: "Model Vault", eyebrow: "Engine room" },
  { test: (p) => p === "/datasets", title: "Datasets & Provenance", eyebrow: "Engine room" },
  { test: (p) => p === "/database", title: "Database Explorer", eyebrow: "System" },
  { test: (p) => p === "/audit", title: "Audit & Health", eyebrow: "System" },
  { test: (p) => p === "/settings", title: "Settings", eyebrow: "System" },
];

interface TopBarUpdateDialog {
  requestedChannel: UpdateChannelPreference;
  effectiveChannel: "stable" | "beta";
  currentVersion: string;
  version: string | null;
  releaseNotes: string | null;
}

export function TopBar() {
  const location = useLocation();
  const navigate = useNavigate();
  const { data } = useBootstrap();
  const setPaletteOpen = useAppStore((state) => state.setPaletteOpen);
  const setMobileNavOpen = useAppStore((state) => state.setMobileNavOpen);
  const updateChannel = useAppStore((state) => state.settings.updateChannel);
  const syncNow = useSyncNow();
  const checkUpdates = useCheckUpdates();
  const route = TITLES.find((item) => item.test(location.pathname)) || TITLES[0];
  const sync = data?.sync;
  const syncing = syncNow.isPending || sync?.state === "syncing";
  const updateInfo = checkUpdates.data;
  const autoChecked = useRef(false);
  const manualCheck = useRef(false);
  const [changelogOpen, setChangelogOpen] = useState(false);
  const changelogRef = useRef<HTMLDivElement>(null);
  const [installDialog, setInstallDialog] = useState<TopBarUpdateDialog | null>(null);
  const [installMessage, setInstallMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const versionLabel = data?.app.display_version || "1.1.2beta";
  const versionFull = data?.app.version || "1.1.2-beta.1";
  const preview = Boolean(data?.preview || !api.isTauri());
  const autoUpdateChannel: "stable" | "beta" = (data?.app.version || "").includes("-") ? "beta" : "stable";
  const effectiveUpdateChannel: "stable" | "beta" =
    updateChannel === "auto" ? autoUpdateChannel : updateChannel;

  const openInstallDialogFor = (status: SyncStatus) => {
    if (preview || !status.update_available) return;
    setInstallMessage(null);
    setInstallDialog({
      requestedChannel: updateChannel,
      effectiveChannel: effectiveUpdateChannel,
      currentVersion: data?.app.version || "",
      version: status.latest_app_version ?? null,
      releaseNotes: status.release_notes ?? null,
    });
  };

  const openUpdateInstall = () => {
    if (updateInfo) openInstallDialogFor(updateInfo);
  };

  const openUpdateFlow = () => {
    setChangelogOpen(false);
    if (preview) {
      navigate("/settings");
      return;
    }
    if (updateInfo?.update_available) {
      openInstallDialogFor(updateInfo);
      return;
    }
    manualCheck.current = true;
    checkUpdates.mutate(updateChannel, {
      onSuccess: (result) => {
        if (result.update_available) openInstallDialogFor(result);
      },
    });
  };

  const closeUpdateDialog = (result: { stage: string; message: string; error: string | null }) => {
    setInstallDialog(null);
    if (result.stage === "completed") {
      setInstallMessage({
        tone: "ok",
        text:
          result.message ||
          "Signed update installed. The workstation will restart if it has not already relaunched.",
      });
    } else if (result.stage === "failed") {
      setInstallMessage({
        tone: "error",
        text: result.error || result.message || "The update did not complete. Nothing was installed.",
      });
    }
  };
  // The Log Changes dropdown always describes the build that is actually
  // installed. Notes for a newer release belong to the update banner and the
  // install dialog, never to this version badge.
  const latestRelease = currentChangelog(versionFull, versionLabel);

  useEffect(() => {
    // Check GitHub Releases automatically in the desktop app; installation always
    // requires explicit user confirmation in Settings. Automatic checks stay silent
    // on failure (offline, private repo, or no published release yet).
    if (!api.isTauri() || autoChecked.current) return;
    autoChecked.current = true;
    manualCheck.current = false;
    checkUpdates.mutate(updateChannel);
  }, [checkUpdates, updateChannel]);

  useEffect(() => {
    setChangelogOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!changelogOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (changelogRef.current && !changelogRef.current.contains(event.target as Node)) {
        setChangelogOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setChangelogOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [changelogOpen]);

  return (
    <header className="sticky top-0 z-20 border-b border-white/[0.06] bg-ink-950/72 backdrop-blur-xl">
      <div className="flex h-[66px] items-center gap-3 px-4 sm:px-6 lg:px-8">
        <button type="button" className="icon-btn lg:hidden" onClick={() => setMobileNavOpen(true)} aria-label="Open navigation">
          <Menu className="h-4 w-4" />
        </button>
        <div className="min-w-0 flex-1">
          <div className="eyebrow hidden text-[10px] sm:block">{route.eyebrow}</div>
          <div className="display truncate text-[17px] font-semibold text-mist-50">{route.title}</div>
        </div>

        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          className="group hidden h-9 min-w-[230px] items-center gap-2.5 rounded-xl border border-white/8 bg-ink-900/60 px-3 text-left text-xs text-mist-400 transition hover:border-pulse-400/30 hover:text-mist-200 md:flex xl:min-w-[300px]"
        >
          <Search className="h-3.5 w-3.5 text-mist-500 group-hover:text-pulse-300" />
          <span className="flex-1 truncate">Search cases, models, evidence…</span>
          <span className="kbd">Ctrl K</span>
        </button>

        <button type="button" className="icon-btn md:hidden" onClick={() => setPaletteOpen(true)} aria-label="Search">
          <Search className="h-4 w-4" />
        </button>

        <button
          type="button"
          onClick={() => syncNow.mutate()}
          disabled={syncing || data?.preview}
          title={data?.preview ? "Sync runs in the desktop app" : sync?.message}
          className={cn(
            "hidden h-9 items-center gap-2 rounded-xl border px-3 text-[11px] font-semibold transition sm:flex",
            syncing ? "border-amber-400/25 bg-amber-400/8 text-amber-300" : "border-mint-400/20 bg-mint-400/[0.06] text-mint-300 hover:border-mint-400/40",
          )}
        >
          {syncing ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <StatusDot tone={sync?.state === "error" ? "coral" : sync?.state === "preview" ? "bronze" : "mint"} />}
          <span>{syncing ? "Syncing" : data?.preview ? "Preview snapshot" : "Synced"}</span>
          {!syncing && sync?.last_synced_at && <span className="hidden font-normal text-mist-400 lg:inline">· {relativeTime(sync.last_synced_at)}</span>}
        </button>

        <button
          type="button"
          onClick={() => {
            manualCheck.current = true;
            checkUpdates.mutate(updateChannel);
          }}
          disabled={checkUpdates.isPending}
          className="hidden h-9 items-center gap-2 rounded-xl border border-bronze-300/18 bg-bronze-400/[0.06] px-3 text-[11px] font-semibold text-bronze-200 transition hover:border-bronze-300/40 xl:flex"
          title={`Check GitHub for a newer signed ${updateChannel === "auto" ? "matching" : updateChannel} workstation release`}
        >
          {checkUpdates.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : updateInfo?.update_available ? <Sparkles className="h-3.5 w-3.5" /> : <CloudDownload className="h-3.5 w-3.5" />}
          {checkUpdates.isPending ? "Checking…" : updateInfo?.update_available ? `Update ${updateInfo.latest_app_version}` : "Updates"}
        </button>

        <div ref={changelogRef} className="relative">
          <button
            type="button"
            onClick={() => setChangelogOpen((open) => !open)}
            aria-expanded={changelogOpen}
            aria-haspopup="dialog"
            aria-controls="topbar-changelog-popover"
            data-testid="changelog-toggle"
            title="Latest update and Log Changes"
            className={cn(
              "flex h-9 items-center gap-2 rounded-xl border px-2.5 transition",
              changelogOpen
                ? "border-bronze-300/40 bg-bronze-400/10 text-bronze-100"
                : "border-white/7 bg-white/[0.03] text-mist-300 hover:border-bronze-300/35 hover:text-bronze-100",
            )}
          >
            <span className="font-mono text-[10px] text-mist-500">v</span>
            <span className="font-mono text-[11px] font-semibold text-mist-200">{versionLabel}</span>
            <span className="h-3.5 w-px bg-white/10" />
            <History className="h-3.5 w-3.5 text-bronze-300" />
            <span className="hidden text-[11px] font-semibold sm:inline">Log Changes</span>
            <ChevronDown className={cn("h-3.5 w-3.5 transition-transform", changelogOpen && "rotate-180")} />
          </button>
          {changelogOpen && (
            <div
              id="topbar-changelog-popover"
              role="dialog"
              aria-label="Latest update Log Changes"
              data-testid="changelog-dropdown"
              className="absolute right-0 top-full z-50 mt-2 w-[min(430px,calc(100vw-2rem))] overflow-hidden rounded-2xl border border-bronze-300/20 bg-ink-900/98 shadow-2xl backdrop-blur-xl"
            >
              <div className="flex items-start justify-between gap-3 border-b border-white/8 px-4 py-3">
                <div className="min-w-0">
                  <div className="eyebrow text-[9.5px] text-bronze-300/90">Latest Update</div>
                  <div className="mt-1 flex flex-wrap items-center gap-2">
                    <span className="display text-[13px] font-semibold text-mist-50">Log Changes</span>
                    <span className="rounded-md border border-bronze-300/20 bg-bronze-400/10 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-bronze-200">
                      {versionLabel}
                    </span>
                    {latestRelease.date && (
                      <span className="font-mono text-[9.5px] text-mist-500">{latestRelease.date}</span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setChangelogOpen(false)}
                  aria-label="Close Log Changes"
                  className="icon-btn !h-7 !w-7 shrink-0"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="max-h-[min(60vh,360px)] overflow-y-auto px-4 py-3">
                <ul className="space-y-2.5">
                  {latestRelease.changes.map((change, index) => (
                    <li key={index} className="flex gap-2.5 text-[11px] leading-relaxed text-mist-300">
                      <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-bronze-300" aria-hidden="true" />
                      <span>{change}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-white/6 bg-white/[0.02] px-4 py-2 text-[10px] text-mist-500">
                <span className="truncate font-mono">Signed build {versionFull}</span>
                <button
                  type="button"
                  onClick={openUpdateFlow}
                  disabled={checkUpdates.isPending}
                  className="shrink-0 font-semibold text-bronze-200 transition hover:text-bronze-100 disabled:opacity-50"
                >
                  {checkUpdates.isPending
                    ? "Checking for updates…"
                    : updateInfo?.update_available
                      ? "Install update"
                      : "Check for updates"}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {checkUpdates.isError && manualCheck.current && (
        <div className="flex items-center gap-2 border-t border-coral-400/15 bg-coral-500/8 px-6 py-1.5 text-[11px] text-coral-300">
          <CircleAlert className="h-3 w-3" />{" "}
          {checkUpdates.error instanceof Error ? checkUpdates.error.message : String(checkUpdates.error)}
        </div>
      )}
      {checkUpdates.isSuccess && !checkUpdates.isPending && updateInfo && (
        <div className="flex flex-wrap items-center gap-2 border-t border-white/6 bg-white/[0.02] px-6 py-1.5 text-[11px] text-mist-300">
          {updateInfo.update_available ? <Sparkles className="h-3 w-3 shrink-0 text-bronze-300" /> : <CheckCircle2 className="h-3 w-3 shrink-0 text-mint-400" />}
          <span className="min-w-0 flex-1">{updateInfo.message}</span>
          {updateInfo.update_available && (
            <button
              type="button"
              onClick={openUpdateInstall}
              disabled={preview || installDialog !== null}
              title={preview ? "Updates can only be installed in the desktop app" : "Open the signed update install window"}
              className="btn btn-gold shrink-0 !px-2.5 !py-0.5 !text-[10px]"
            >
              <Download className="h-3 w-3" /> Install update
            </button>
          )}
        </div>
      )}
      {installMessage && (
        <div
          role="status"
          className={cn(
            "flex items-center gap-2 border-t px-6 py-1.5 text-[11px]",
            installMessage.tone === "ok"
              ? "border-mint-400/15 bg-mint-400/[0.05] text-mint-200"
              : "border-coral-400/15 bg-coral-500/8 text-coral-200",
          )}
        >
          {installMessage.tone === "ok" ? <CheckCircle2 className="h-3 w-3 shrink-0" /> : <CircleAlert className="h-3 w-3 shrink-0" />}
          <span className="min-w-0 flex-1">{installMessage.text}</span>
        </div>
      )}
      {installDialog && (
        <UpdateInstallDialog
          channel={installDialog.effectiveChannel}
          requestedChannel={installDialog.requestedChannel}
          currentVersion={installDialog.currentVersion}
          version={installDialog.version}
          releaseNotes={installDialog.releaseNotes}
          preview={preview}
          onClose={closeUpdateDialog}
        />
      )}
    </header>
  );
}
