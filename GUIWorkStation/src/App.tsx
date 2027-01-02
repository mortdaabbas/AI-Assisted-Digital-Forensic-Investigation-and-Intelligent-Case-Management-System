import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { HashRouter, Route, Routes, useLocation } from "react-router-dom";
import { MotionConfig } from "motion/react";
import { api } from "@/lib/api";
import { queryKeys, useBootstrap } from "@/lib/queries";
import { useAppStore } from "@/store/app";
import type { BootstrapData } from "@/types";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { DiscordPresenceBridge } from "@/components/DiscordPresenceBridge";
import { ThemeBridge } from "@/components/ThemeBridge";
import { TrayBridge } from "@/components/TrayBridge";
import { RuntimeGate } from "@/components/RuntimeGate";
import { TopBar } from "@/components/layout/TopBar";
import { Sidebar, MobileSidebar } from "@/components/layout/Sidebar";
import { CommandPalette } from "@/components/layout/CommandPalette";
import { JobDock } from "@/components/jobs/JobDock";
import { Welcome } from "@/pages/Welcome";
import { Dashboard } from "@/pages/Dashboard";
import { Cases } from "@/pages/Cases";
import { CaseDetail } from "@/pages/CaseDetail";
import { Timeline } from "@/pages/Timeline";
import { EvidenceLocker } from "@/pages/EvidenceLocker";
import { MachineTest } from "@/pages/MachineTest";
import { ScanHistory } from "@/pages/ScanHistory";
import { TrainingStudio } from "@/pages/TrainingStudio";
import { TestBench } from "@/pages/TestBench";
import { TraceLab } from "@/pages/TraceLab";
import { IocLab } from "@/pages/IocLab";
import { ModelVault } from "@/pages/ModelVault";
import { Datasets } from "@/pages/Datasets";
import { DatabaseExplorer } from "@/pages/DatabaseExplorer";
import { AuditHealth } from "@/pages/AuditHealth";
import { Settings } from "@/pages/Settings";
import { NotFound } from "@/pages/NotFound";

/** Applies preferences, subscribes to runtime events and renders the routed workstation shell. */
function WorkstationShell() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const settings = useAppStore((state) => state.settings);
  const setPaletteOpen = useAppStore((state) => state.setPaletteOpen);

  // Bootstrap once at the shell level so sidebar, top bar and palette share one cache entry.
  useBootstrap();

  // Reflect accessibility / display preferences on the document root for CSS and tests.
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.reducedMotion = String(settings.reducedMotion);
    root.dataset.ambientMotion = String(settings.ambientMotion);
    root.dataset.disable3d = String(settings.disable3d);
    root.dataset.denseTables = String(settings.denseTables);
  }, [settings.reducedMotion, settings.ambientMotion, settings.disable3d, settings.denseTables]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen(!useAppStore.getState().paletteOpen);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setPaletteOpen]);

  // Job completion invalidates derived bootstrap views (candidates, scans, audit, candidates counters).
  useEffect(() => {
    const onJobFinished = () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: ["audit-chain"] });
    };
    window.addEventListener("workstation:job-finished", onJobFinished);
    return () => window.removeEventListener("workstation:job-finished", onJobFinished);
  }, [queryClient]);

  // Desktop runtime emits sync:status for local syncs and verified data pack installs.
  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void api
      .subscribeSyncEvents((status) => {
        if (disposed) return;
        queryClient.setQueryData<BootstrapData>(queryKeys.bootstrap, (previous) =>
          previous ? { ...previous, sync: { ...previous.sync, ...status } } : previous,
        );
        if (status.state === "synced" || status.state === "error") {
          void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        }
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
  }, [queryClient]);

  useEffect(() => {
    // Settings scrolls itself to the Signed updates or Appearance card when
    // asked (Log Changes / tray menu); resetting to the top would fight that jump.
    const state = location.state as { focusUpdates?: boolean; focusAppearance?: boolean } | null;
    if (state?.focusUpdates || state?.focusAppearance) return;
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [location.pathname]);

  return (
    <div className="relative min-h-screen bg-ink-950 text-mist-100">
      <div className="pointer-events-none fixed inset-0 z-0">
        <div className="absolute inset-0 bg-aurora-app" />
        <div className="bg-grid-fine absolute inset-0 opacity-45 [mask-image:radial-gradient(ellipse_at_center,black_10%,transparent_85%)]" />
        <div className="bg-noise absolute inset-0 opacity-[0.025] mix-blend-overlay" />
      </div>

      <Sidebar />
      <MobileSidebar />
      <CommandPalette />

      <div className="relative z-10 min-h-screen lg:pl-[264px]">
        <TopBar />
        <main className="mx-auto w-full max-w-[1680px] px-4 pb-28 pt-5 sm:px-6 lg:px-8">
          <ErrorBoundary key={location.pathname}>
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/cases" element={<Cases />} />
              <Route path="/cases/:caseId" element={<CaseDetail />} />
              <Route path="/timeline" element={<Timeline />} />
              <Route path="/evidence" element={<EvidenceLocker />} />
              <Route path="/machine-test" element={<MachineTest />} />
              <Route path="/scans" element={<ScanHistory />} />
              <Route path="/training" element={<TrainingStudio />} />
              <Route path="/test-bench" element={<TestBench />} />
              <Route path="/trace-lab" element={<TraceLab />} />
              <Route path="/ioc-lab" element={<IocLab />} />
              <Route path="/models" element={<ModelVault />} />
              <Route path="/datasets" element={<Datasets />} />
              <Route path="/database" element={<DatabaseExplorer />} />
              <Route path="/audit" element={<AuditHealth />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<NotFound />} />
            </Routes>
          </ErrorBoundary>
        </main>
      </div>

      <JobDock />
    </div>
  );
}

export function App() {
  const splashSeen = useAppStore((state) => state.splashSeen);
  const setSplashSeen = useAppStore((state) => state.setSplashSeen);

  return (
    <MotionConfig reducedMotion="user">
      <ThemeBridge />
      <TrayBridge />
      <DiscordPresenceBridge splashSeen={splashSeen} />
      {!splashSeen ? (
        <Welcome onEnter={() => setSplashSeen(true)} />
      ) : (
        <WorkstationShell />
      )}
    </MotionConfig>
  );
}

export function AppRoot() {
  return (
    <HashRouter>
      <RuntimeGate>
        <App />
      </RuntimeGate>
    </HashRouter>
  );
}
