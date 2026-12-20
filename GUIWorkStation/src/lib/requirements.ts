import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { evaluatePreflight } from "@/lib/preflight";
import { useBootstrap } from "@/lib/queries";
import { useAppStore } from "@/store/app";
import type { MachineCapabilities, RuntimeStatus } from "@/types";

function errorMessage(error: unknown): string | null {
  if (!error) return null;
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  if (typeof error === "string" && error.trim()) return error.trim();
  return String(error);
}

/**
 * Shared pre-flight requirement check used by the Welcome gate and Settings.
 * Capabilities come from the real Python sidecar probe; nothing is simulated.
 */
export function useRequirementCheck() {
  const desktop = api.isTauri();
  const volatilityPath = useAppStore((state) => state.settings.volatilityPath);
  const setSetting = useAppStore((state) => state.setSetting);
  const bootstrapQuery = useBootstrap();
  const runtimeQuery = useQuery<RuntimeStatus>({
    queryKey: ["runtime-status"],
    queryFn: () => api.runtimeStatus(),
    enabled: desktop,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const capabilitiesQuery = useQuery<MachineCapabilities>({
    queryKey: ["machine-capabilities", volatilityPath],
    queryFn: () => api.machineCapabilities(volatilityPath || undefined),
    enabled: desktop,
    staleTime: 30_000,
    retry: 1,
    refetchOnWindowFocus: false,
  });

  const [volatilityDraft, setVolatilityDraft] = useState(volatilityPath);
  useEffect(() => {
    setVolatilityDraft(volatilityPath);
  }, [volatilityPath]);

  const loading = desktop && (runtimeQuery.isPending || bootstrapQuery.isPending || capabilitiesQuery.isPending);
  const refreshing = desktop && (runtimeQuery.isFetching || bootstrapQuery.isFetching || capabilitiesQuery.isFetching);
  const bootstrapError = errorMessage(bootstrapQuery.error);
  const capabilitiesError = errorMessage(capabilitiesQuery.error);
  const runtimeError = errorMessage(runtimeQuery.error);

  const result = useMemo(
    () =>
      evaluatePreflight({
        desktop,
        loading,
        bootstrap: bootstrapQuery.data,
        capabilities: capabilitiesQuery.data,
        bootstrapError,
        capabilitiesError,
        volatilityPath,
        elevated: runtimeQuery.data?.elevated,
        runtimeError,
      }),
    [
      desktop,
      loading,
      bootstrapQuery.data,
      capabilitiesQuery.data,
      bootstrapError,
      capabilitiesError,
      volatilityPath,
      runtimeQuery.data?.elevated,
      runtimeError,
    ],
  );

  const refresh = async () => {
    if (!desktop) return;
    await Promise.allSettled([runtimeQuery.refetch(), bootstrapQuery.refetch(), capabilitiesQuery.refetch()]);
  };

  const applyVolatilityPath = () => {
    const next = volatilityDraft.trim();
    if (next === volatilityPath) {
      if (desktop) void capabilitiesQuery.refetch();
      return;
    }
    setSetting("volatilityPath", next);
  };

  const pickVolatility = async () => {
    if (!desktop) return;
    const selected = await api.chooseFile("Locate Volatility 3 executable (vol.exe or vol.py)", [
      { name: "Volatility executable", extensions: ["exe", "py", "bat", "cmd"] },
      { name: "All files", extensions: ["*"] },
    ]);
    if (selected) {
      setVolatilityDraft(selected);
      setSetting("volatilityPath", selected);
    }
  };

  const clearVolatilityPath = () => {
    setVolatilityDraft("");
    setSetting("volatilityPath", "");
  };

  return {
    desktop,
    result,
    capabilities: capabilitiesQuery.data,
    capabilitiesError,
    runtimeStatus: runtimeQuery.data,
    volatilityPath,
    volatilityDraft,
    setVolatilityDraft,
    applyVolatilityPath,
    pickVolatility,
    clearVolatilityPath,
    refresh,
    refreshing,
    loading,
  };
}

export type RequirementCheck = ReturnType<typeof useRequirementCheck>;
