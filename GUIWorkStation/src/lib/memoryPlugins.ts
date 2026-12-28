import type {
  MachineCapabilities,
  MemoryPluginCatalogSummary,
  MemoryPluginInfo,
  MemoryPluginStatus,
} from "@/types";

export interface MemoryProfileOption {
  id: string;
  label: string;
  description: string;
  schema: string;
  featureCount: number;
  available: boolean | null;
  missingPlugins: string[];
  plugins: MemoryPluginInfo[];
}

export interface MemoryPluginStatusView {
  name: string;
  label: string;
  required: boolean;
  status: string;
  rows: number | null;
  elapsedSeconds: number | null;
  artifact: string | null;
  sha256: string | null;
  error: string | null;
}

export interface MemoryCoverageView {
  profile: string | null;
  requiredPlugins: string[];
  completedRequiredPlugins: string[];
  optionalRequested: string[];
  optionalCompleted: string[];
  optionalSkipped: string[];
  pluginCompleteness: number | null;
  modelFeatureCompleteness: number | null;
  catalogDiscoveredCount: number | null;
}

const FALLBACK_PROFILES: Array<Omit<MemoryProfileOption, "available" | "missingPlugins" | "plugins">> = [
  {
    id: "fast",
    label: "Fast (10-feature partial)",
    description:
      "windows.info, windows.pslist and windows.malfind. Produces the 10-feature partial vector for the default partial model.",
    schema: "memory-partial-v1",
    featureCount: 10,
  },
  {
    id: "full",
    label: "Full (49-feature model)",
    description:
      "windows.info plus all nine scoring plugins (pslist, malfind, dlllist, handles, ldrmodules, psxview, modules, svcscan, callbacks). Produces the full 49-feature vector; slower on large images.",
    schema: "memory-full-v1",
    featureCount: 49,
  },
];

function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
}

function asNumberOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function memoryCatalog(
  capabilities?: MachineCapabilities | null,
): MemoryPluginCatalogSummary | undefined {
  return capabilities?.memory_plugins;
}

export function memoryProfileOptions(
  summary?: MemoryPluginCatalogSummary | null,
): MemoryProfileOption[] {
  const profiles = summary?.profiles ?? {};
  return FALLBACK_PROFILES.map((base) => {
    const live = profiles[base.id];
    const plugins = Array.isArray(live?.plugins) ? live.plugins : [];
    return {
      ...base,
      label: live?.label || base.label,
      description: live?.description || base.description,
      schema: live?.schema || base.schema,
      featureCount: typeof live?.feature_count === "number" ? live.feature_count : base.featureCount,
      available: live ? Boolean(live.available) : null,
      missingPlugins: asStringList(live?.missing_plugins),
      plugins,
    };
  });
}

export function memoryOptionalPlugins(
  summary?: MemoryPluginCatalogSummary | null,
): MemoryPluginInfo[] {
  if (!Array.isArray(summary?.optional_plugins)) return [];
  return summary.optional_plugins.filter(
    (item): item is MemoryPluginInfo =>
      Boolean(item) && typeof item.name === "string" && item.name.length > 0,
  );
}

export function memoryGatedPlugins(
  summary?: MemoryPluginCatalogSummary | null,
): MemoryPluginInfo[] {
  if (!Array.isArray(summary?.gated_plugins)) return [];
  return summary.gated_plugins.filter(
    (item): item is MemoryPluginInfo =>
      Boolean(item) && typeof item.name === "string" && item.name.length > 0,
  );
}

export function memoryPluginStatusRows(raw: unknown): MemoryPluginStatusView[] {
  if (!Array.isArray(raw)) return [];
  const rows: MemoryPluginStatusView[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const record = item as Partial<MemoryPluginStatus>;
    if (typeof record.name !== "string" || !record.name.trim()) continue;
    rows.push({
      name: record.name,
      label: typeof record.label === "string" && record.label.trim() ? record.label : record.name,
      required: record.required !== false,
      status: typeof record.status === "string" && record.status.trim() ? record.status : "unknown",
      rows: asNumberOrNull(record.rows),
      elapsedSeconds: asNumberOrNull(record.elapsed_seconds),
      artifact: typeof record.artifact === "string" && record.artifact ? record.artifact : null,
      sha256: typeof record.sha256 === "string" && record.sha256 ? record.sha256 : null,
      error: typeof record.error === "string" && record.error ? record.error : null,
    });
  }
  return rows;
}

export function memoryCoverageSummary(raw: unknown): MemoryCoverageView | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const record = raw as Record<string, unknown>;
  return {
    profile: typeof record.profile === "string" && record.profile ? record.profile : null,
    requiredPlugins: asStringList(record.required_plugins),
    completedRequiredPlugins: asStringList(record.completed_required_plugins),
    optionalRequested: asStringList(record.optional_plugins_requested),
    optionalCompleted: asStringList(record.completed_optional_plugins),
    optionalSkipped: asStringList(record.skipped_optional_plugins),
    pluginCompleteness: asNumberOrNull(record.plugin_completeness),
    modelFeatureCompleteness: asNumberOrNull(record.model_feature_completeness),
    catalogDiscoveredCount: asNumberOrNull(record.catalog_discovered_count),
  };
}

export function percentLabel(value: number | null): string {
  if (value === null) return "unknown";
  return `${Math.round(value * 1000) / 10}%`;
}
