import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { api } from "@/lib/api";
import { AccessDenied } from "@/pages/AccessDenied";
import type { RuntimeStatus } from "@/types";

/**
 * Forced desktop startup gate. In the Tauri runtime the app must hold an
 * elevated (Administrator) token; a non-elevated launch only gets the Access
 * Denied screen with Restart as Administrator / Exit. Browser preview is
 * unaffected and renders its children directly.
 */
export function RuntimeGate({ children }: { children: ReactNode }) {
  const desktop = api.isTauri();
  const statusQuery = useQuery<RuntimeStatus>({
    queryKey: ["runtime-status"],
    queryFn: () => api.runtimeStatus(),
    enabled: desktop,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
  });

  if (!desktop) return <>{children}</>;

  if (statusQuery.isPending) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-ink-950 px-6 text-center text-mist-200">
        <Loader2 className="h-5 w-5 animate-spin text-pulse-300" />
        <div className="display text-sm font-semibold uppercase tracking-[0.18em] text-mist-200">
          Verifying Administrator privileges...
        </div>
        <p className="max-w-md text-xs leading-relaxed text-mist-500">
          This workstation requires an elevated Administrator session before any engine probe or host check starts.
        </p>
      </div>
    );
  }

  if (statusQuery.isError || !statusQuery.data?.elevated) {
    const statusError =
      statusQuery.error instanceof Error
        ? statusQuery.error.message
        : statusQuery.error
          ? String(statusQuery.error)
          : null;
    return (
      <AccessDenied
        statusError={statusQuery.isError ? statusError || "Unknown error" : null}
        checking={statusQuery.isFetching}
        onRecheck={() => void statusQuery.refetch()}
      />
    );
  }

  return <>{children}</>;
}
