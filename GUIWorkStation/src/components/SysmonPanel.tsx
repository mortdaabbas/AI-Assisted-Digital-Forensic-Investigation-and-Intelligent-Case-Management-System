import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { Panel } from "@/components/ui/Card";
import { Pill } from "@/components/ui/Badge";
import { cn } from "@/lib/cn";

const DEFAULT_EULA_URL = "https://learn.microsoft.com/sysinternals/license-terms";

export function SysmonPanel({
  preview,
  scanRunning,
  onInstalled,
}: {
  preview: boolean;
  scanRunning: boolean;
  onInstalled?: () => void;
}) {
  const queryClient = useQueryClient();
  const statusQuery = useQuery({
    queryKey: ["sysmon-status"],
    queryFn: () => api.sysmonStatus(),
    staleTime: 15_000,
  });
  const status = statusQuery.data;

  const [dialogOpen, setDialogOpen] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [installError, setInstallError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!dialogOpen || installing) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDialogOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dialogOpen, installing]);

  useEffect(() => {
    if (!dialogOpen) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [dialogOpen]);

  const openDialog = () => {
    setAccepted(false);
    setInstallError(null);
    setDialogOpen(true);
  };

  const closeDialog = () => {
    if (installing) return;
    setDialogOpen(false);
  };

  const confirmInstall = async () => {
    if (!accepted || installing) return;
    setInstalling(true);
    setInstallError(null);
    setSuccessMessage(null);
    try {
      const result = await api.installSysmon(true);
      queryClient.setQueryData(["sysmon-status"], result.status);
      setSuccessMessage(result.message || "Microsoft Sysmon was installed, verified and recorded in the audit log.");
      setDialogOpen(false);
      setAccepted(false);
      onInstalled?.();
    } catch (error) {
      setInstallError(error instanceof Error ? error.message : String(error));
      // An installer may have changed the host before a later verification
      // step failed; re-probe instead of assuming nothing happened.
      void statusQuery.refetch();
    } finally {
      setInstalling(false);
    }
  };

  const eulaUrl = status?.eula_url || DEFAULT_EULA_URL;
  const supported = Boolean(status?.supported);
  const installed = Boolean(status?.installed);
  const installDisabled = preview || scanRunning || !supported || installing;
  const installDisabledReason = preview
    ? "Optional Sysmon installation is available in the Windows desktop app."
    : scanRunning
      ? "Wait for the active Machine Test scan to finish before installing Sysmon."
      : !supported
        ? status?.note || "Sysmon installation is not available on this platform."
        : "";

  return (
    <Panel className="p-4 sm:p-5" data-testid="sysmon-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">Optional telemetry source</div>
          <h2 className="display mt-1 text-lg font-semibold text-mist-50">Microsoft Sysmon</h2>
          <p className="mt-1 max-w-3xl text-[11px] leading-relaxed text-mist-400">
            Sysmon supplies high-signal process, network, driver and persistence events to the
            <span className="font-mono"> Microsoft-Windows-Sysmon/Operational </span>
            channel. Machine Test scans never install or reconfigure Sysmon automatically.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {statusQuery.isFetching && !statusQuery.isLoading && (
            <RefreshCw className="h-3.5 w-3.5 animate-spin text-mist-500" aria-hidden="true" />
          )}
          <button
            type="button"
            className="btn !py-1.5 !text-[11px]"
            onClick={() => void statusQuery.refetch()}
            disabled={statusQuery.isFetching || installing}
          >
            <RefreshCw className={cn("h-3.5 w-3.5", statusQuery.isFetching && "animate-spin")} />
            Refresh Sysmon status
          </button>
        </div>
      </div>

      {statusQuery.isLoading ? (
        <div className="mt-4 flex items-center gap-2 text-xs text-mist-400">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Checking Sysmon service and event channel.
        </div>
      ) : statusQuery.isError ? (
        <div
          role="alert"
          className="mt-4 flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/8 px-3 py-2.5 text-xs leading-relaxed text-coral-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Could not check Sysmon status:{" "}
            {statusQuery.error instanceof Error ? statusQuery.error.message : String(statusQuery.error)}
          </span>
        </div>
      ) : status ? (
        <div className="mt-4">
          <div className="flex flex-wrap items-center gap-2">
            {installed ? (
              <Pill tone="mint" dot>
                Sysmon detected
              </Pill>
            ) : (
              <Pill tone="amber" dot>
                Sysmon not installed
              </Pill>
            )}
            {installed && (
              <Pill tone={status.service_running ? "mint" : "amber"}>
                service {status.service_state || "unknown"}
              </Pill>
            )}
            {installed && (
              <Pill tone={status.channel_available ? "mint" : "amber"}>
                channel {status.channel_available ? "available" : "unavailable"}
              </Pill>
            )}
          </div>

          {successMessage && (
            <div
              role="status"
              className="mt-3 flex items-start gap-2 rounded-xl border border-mint-400/20 bg-mint-400/[0.05] px-3 py-2.5 text-[11px] leading-relaxed text-mint-200"
            >
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{successMessage}</span>
            </div>
          )}

          {installed ? (
            <div className="mt-3 space-y-3">
              <p className="text-[11.5px] leading-relaxed text-mist-300">{status.note}</p>
              <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wide text-mist-500">Service</div>
                  <div className="mt-0.5 text-[11.5px] font-semibold text-mist-100">
                    {status.service_name || "not detected"} · {status.service_state || "unknown"}
                  </div>
                </div>
                <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wide text-mist-500">Driver</div>
                  <div className="mt-0.5 text-[11.5px] font-semibold text-mist-100">
                    {status.driver_installed
                      ? `${status.driver_name || "SysmonDrv"} · ${status.driver_state || "unknown"}`
                      : "not detected"}
                  </div>
                </div>
                <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wide text-mist-500">Event channel</div>
                  <div className="mt-0.5 text-[11.5px] font-semibold text-mist-100">
                    {status.channel_available ? "available" : "unavailable"}
                  </div>
                </div>
                <div className="rounded-xl border border-white/6 bg-white/[0.02] px-3 py-2.5">
                  <div className="text-[10px] uppercase tracking-wide text-mist-500">Binary</div>
                  <div className="mt-0.5 break-all font-mono text-[10px] text-mist-200">
                    {status.binary_path || "not found in SystemRoot"}
                  </div>
                </div>
              </div>
              {(!status.service_running || !status.channel_available) && (
                <div className="rounded-xl border border-amber-400/20 bg-amber-400/[0.04] px-3 py-2.5 text-[11px] leading-relaxed text-amber-200">
                  Sysmon is present but not fully healthy. This installer never overwrites or reconfigures an existing
                  Sysmon installation; scans will keep reporting the channel honestly if it cannot be read.
                </div>
              )}
            </div>
          ) : (
            <div className="mt-3 space-y-3">
              <p className="text-[11.5px] leading-relaxed text-mist-300">{status.note}</p>
              <div className="rounded-xl border border-white/6 bg-white/[0.018] p-3 text-[11px] leading-relaxed text-mist-400">
                Installing Sysmon is a separate, explicit host change. It adds a Windows service and kernel driver,
                writes the bundled conservative configuration, and appends audit entries. If you decline, nothing changes
                and scans continue to report the Sysmon channel as an unavailable source.
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="btn btn-primary !py-1.5 !text-[11px]"
                  onClick={openDialog}
                  disabled={installDisabled}
                  title={installDisabledReason || undefined}
                >
                  <Download className="h-3.5 w-3.5" /> Install Sysmon
                </button>
                {installDisabledReason && (
                  <span className="text-[10.5px] leading-relaxed text-mist-500">{installDisabledReason}</span>
                )}
              </div>
              <div className="break-all font-mono text-[10px] text-mist-500">
                Source: {status.download_url} · config sha256 {status.config_sha256 ? status.config_sha256.slice(0, 16) : "unavailable"}…
              </div>
            </div>
          )}
        </div>
      ) : null}

      {dialogOpen &&
        createPortal(
          <div
            className="fixed inset-0 z-[100] flex items-center justify-center bg-ink-950/80 p-4 backdrop-blur-sm"
            data-testid="sysmon-dialog-overlay"
          >
            <div
              role="dialog"
              aria-modal="true"
              aria-labelledby="sysmon-dialog-title"
              className="panel flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden p-5 sm:p-6"
            >
              <div className="flex shrink-0 items-start justify-between gap-4">
                <div>
                  <div className="eyebrow">Explicit confirmation required</div>
                  <h3 id="sysmon-dialog-title" className="display mt-1 text-lg font-semibold text-mist-50">
                    Install Microsoft Sysmon on this host?
                  </h3>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost !p-1.5"
                  onClick={closeDialog}
                  disabled={installing}
                  aria-label="Close Sysmon installation dialog"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-4 min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain pr-1 text-xs leading-relaxed text-mist-300">
                <p>
                  This is a separate, analyst-confirmed host change and is never triggered by running a Machine Test
                  scan. Sysmon stays resident across reboots and writes events to{" "}
                  <span className="font-mono text-mist-100">Microsoft-Windows-Sysmon/Operational</span>.
                </p>
                <ul className="space-y-2">
                  {[
                    "Download the official Microsoft Sysinternals Sysmon archive over HTTPS from download.sysinternals.com.",
                    "Extract only Sysmon64.exe and verify its Microsoft Authenticode signature before executing it.",
                    "Install Sysmon with the bundled conservative configuration (process creation, high-signal network and DNS, non-Microsoft drivers, remote thread creation, process access and persistence events; high-volume image-load, pipe, raw-disk, clipboard and deletion telemetry disabled).",
                    "Verify the service, driver and event channel, then record URLs, SHA-256 hashes, signature details and the outcome in the hash-chained audit log.",
                  ].map((step, index) => (
                    <li key={index} className="flex items-start gap-2">
                      <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-pulse-400/15 font-mono text-[9px] text-pulse-200">
                        {index + 1}
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
                <div className="rounded-xl border border-white/6 bg-white/[0.018] p-3 font-mono text-[10px] leading-relaxed text-mist-400">
                  <div className="break-all">download: {status?.download_url || "https://download.sysinternals.com/files/Sysmon.zip"}</div>
                  <div className="mt-1 break-all">config sha256: {status?.config_sha256 || "unavailable"}</div>
                </div>
                <p className="text-[11px] text-mist-400">
                  Existing Sysmon installations are never overwritten. Cancel to leave this host unchanged; scans will
                  report the channel as unavailable.
                </p>

                <div className="mt-4 rounded-xl border border-white/6 bg-white/[0.02] p-3.5">
                  <label className="flex cursor-pointer items-start gap-2.5 text-[11.5px] leading-relaxed text-mist-200">
                    <input
                      type="checkbox"
                      checked={accepted}
                      onChange={(event) => setAccepted(event.target.checked)}
                      disabled={installing}
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-pulse-400"
                    />
                    <span>
                      I have read and accept the Microsoft Sysinternals license terms and confirm installing Sysmon on this
                      host.
                    </span>
                  </label>
                  <button
                    type="button"
                    className="btn btn-ghost mt-2 !py-1 !text-[10.5px]"
                    onClick={() => void api.openExternal(eulaUrl)}
                    disabled={installing}
                  >
                    <ExternalLink className="h-3 w-3" /> Open Microsoft Sysinternals license terms
                  </button>
                </div>

                {installError && (
                  <div
                    role="alert"
                    className="mt-3 flex items-start gap-2 rounded-xl border border-coral-400/20 bg-coral-500/8 px-3 py-2.5 text-[11px] leading-relaxed text-coral-200"
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{installError}</span>
                  </div>
                )}
              </div>

              <div className="mt-5 flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-white/5 pt-4">
                <button type="button" className="btn !py-1.5 !text-[11px]" onClick={closeDialog} disabled={installing}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-primary !py-1.5 !text-[11px]"
                  onClick={() => void confirmInstall()}
                  disabled={!accepted || installing}
                >
                  {installing ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  )}
                  {installing ? "Installing Sysmon…" : "Confirm and install Sysmon"}
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}
    </Panel>
  );
}
