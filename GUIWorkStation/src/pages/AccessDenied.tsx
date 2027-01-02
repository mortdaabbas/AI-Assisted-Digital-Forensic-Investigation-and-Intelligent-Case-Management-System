import { useState } from "react";
import { DoorOpen, Loader2, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";

interface AccessDeniedProps {
  /** Runtime-status verification error, when the privilege check itself failed. */
  statusError?: string | null;
  /** True while a runtime-status recheck is in flight. */
  checking?: boolean;
  /** Re-run the runtime privilege check. */
  onRecheck?: () => void;
}

/**
 * Forced startup gate shown when the desktop process was not started as
 * Administrator. No engine job, host probe or workstation view is reachable
 * from this screen until the app is relaunched elevated.
 */
export function AccessDenied({ statusError, checking = false, onRecheck }: AccessDeniedProps) {
  const [restarting, setRestarting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const restart = async () => {
    setRestarting(true);
    setActionError(null);
    try {
      await api.restartAsAdministrator();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error));
      setRestarting(false);
    }
  };

  const exit = async () => {
    setActionError(null);
    try {
      await api.quitApp();
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error));
    }
  };

  return (
    <div
      data-testid="access-denied"
      className="relative flex min-h-screen flex-col overflow-hidden bg-ink-950 text-mist-100"
    >
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_50%_-10%,rgba(255,107,107,0.14),transparent_55%),radial-gradient(ellipse_at_85%_80%,rgba(207,165,94,0.09),transparent_50%)]" />
        <div className="bg-grid-fine absolute inset-0 opacity-50 [mask-image:radial-gradient(ellipse_at_center,black_15%,transparent_80%)]" />
        <div className="bg-noise absolute inset-0 opacity-[0.03] mix-blend-overlay" />
      </div>

      <header className="relative z-10 flex items-center justify-between gap-4 px-6 py-5 sm:px-10">
        <div className="flex min-w-0 items-center gap-3">
          <img src="/logo.svg" alt="" className="h-9 w-9 shrink-0" />
          <div className="min-w-0">
            <div className="display max-w-[620px] text-[10px] font-semibold uppercase leading-snug tracking-[0.12em] text-bronze-100 sm:text-[11px]">
              AI-Assisted Digital Forensic Investigation and Intelligent Case Management System
            </div>
            <div className="mt-0.5 text-[10px] font-medium uppercase tracking-[0.28em] text-mist-500">
              Forensic Workstation
            </div>
          </div>
        </div>
        <span className="chip border-bronze-300/20 bg-bronze-400/[0.07] text-bronze-200">v1.2.0beta.2</span>
      </header>

      <main className="relative z-10 mx-auto flex w-full max-w-2xl flex-1 flex-col justify-center px-6 py-10">
        <div className="panel border-coral-400/20 p-6 sm:p-8">
          <div className="flex items-start gap-4">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-coral-400/30 bg-coral-500/[0.1] text-coral-300">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div className="min-w-0">
              <div className="eyebrow text-coral-300">Startup privilege check failed</div>
              <h1 className="display mt-1 text-2xl font-semibold text-mist-50 sm:text-3xl">Access Denied</h1>
              <p className="mt-2 text-sm leading-relaxed text-mist-300">
                Administrator privileges are required. This workstation was not started as Administrator, so the
                engine, host inspection and event-log export are blocked.
              </p>
            </div>
          </div>

          <div className="mt-5 rounded-xl border border-white/6 bg-white/[0.02] px-4 py-3 text-[11px] leading-relaxed text-mist-400">
            <span className="font-semibold text-mist-200">Why is this required?</span> The workstation must run at
            the Administrator integrity level to read protected Windows evidence sources (for example the Security
            event log) and to execute the bundled engine inside the required privilege boundary. No evidence was
            collected, no host inspection ran and nothing was uploaded while access was denied.
          </div>

          {(statusError || actionError) && (
            <div
              role="alert"
              className="mt-4 rounded-xl border border-coral-400/25 bg-coral-500/[0.08] px-4 py-3 text-[11px] leading-relaxed text-coral-100"
            >
              {actionError ||
                `Could not verify Administrator privileges: ${statusError}. Restart as Administrator or exit.`}
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              className="btn btn-primary !px-5 !py-3 !text-sm"
              onClick={() => void restart()}
              disabled={restarting}
            >
              {restarting ? (
                <>
                  Opening UAC prompt... <Loader2 className="h-4 w-4 animate-spin" />
                </>
              ) : (
                <>
                  Restart as Administrator <ShieldCheck className="h-4 w-4" />
                </>
              )}
            </button>
            {onRecheck && (
              <button
                type="button"
                className="btn !py-3"
                onClick={onRecheck}
                disabled={checking || restarting}
              >
                <RefreshCw className={checking ? "h-4 w-4 animate-spin" : "h-4 w-4"} /> Recheck privileges
              </button>
            )}
            <button type="button" className="btn btn-ghost !py-3" onClick={() => void exit()} disabled={restarting}>
              <DoorOpen className="h-4 w-4" /> Exit
            </button>
          </div>

          <p className="mt-4 text-[10px] leading-relaxed text-mist-500">
            Windows will show a User Account Control (UAC) confirmation. If you cancel it, the app stays on this
            screen and nothing else runs.
          </p>
        </div>
      </main>

      <footer className="relative z-10 border-t border-white/6 px-6 py-4 text-[10.5px] text-mist-500 sm:px-10">
        <div className="mx-auto flex max-w-2xl flex-wrap items-center justify-between gap-2">
          <span>
            Created by Abdullah Fadil Korjy (lllFreemanlll) &amp; Mortada Abbas Fadil (mortdaabbas)
          </span>
          <span className="font-mono text-[10px]">
            AI-Assisted Digital Forensic Investigation and Intelligent Case Management System · 1.2.0beta.2
          </span>
        </div>
      </footer>
    </div>
  );
}
