import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type { BootstrapData, CaseRecord, Model, SyncStatus, UpdateChannelPreference } from "@/types";

export const queryKeys = {
  bootstrap: ["bootstrap"] as const,
};

export function useBootstrap() {
  return useQuery<BootstrapData>({
    queryKey: queryKeys.bootstrap,
    queryFn: () => api.bootstrap(),
    staleTime: 15_000,
    retry: 1,
  });
}

export function useSyncNow() {
  const queryClient = useQueryClient();
  return useMutation<SyncStatus, Error, void>({
    mutationFn: () => api.syncNow(),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    },
  });
}

export function useCheckUpdates() {
  return useMutation<SyncStatus, Error, UpdateChannelPreference | undefined>({
    mutationFn: (channel) => api.checkForUpdates(channel ?? "auto"),
  });
}

export function selectCase(data: BootstrapData | undefined, id: number | null): CaseRecord | undefined {
  if (!data || id === null) return undefined;
  return data.cases.find((item) => item.id === id);
}

export function selectModel(data: BootstrapData | undefined, id: number | null): Model | undefined {
  if (!data || id === null) return undefined;
  return data.models.find((item) => item.id === id);
}

export function activeModels(models: Model[]): Model[] {
  return models.filter((model) => model.active && !model.retired_at);
}

export function findModelByEngine(models: Model[], engine: string): Model | undefined {
  return models.find((model) => model.active && model.engine === engine);
}
