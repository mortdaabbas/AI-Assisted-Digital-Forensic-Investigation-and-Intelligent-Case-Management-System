export type Verdict = "MALICIOUS" | "SUSPICIOUS" | "BENIGN" | string | null;

/** Update channel preference: auto follows the installed build's prerelease state. */
export type UpdateChannelPreference = "auto" | "stable" | "beta";

/** Destinations reachable from the system tray menu. */
export type TrayNavigationTarget = "settings";

/** Allow-listed generic Discord activity tokens; Rust maps each token to fixed copy. */
export type DiscordActivityToken =
  | "welcome"
  | "dashboard"
  | "cases"
  | "case_detail"
  | "timeline"
  | "evidence"
  | "machine_test"
  | "scans"
  | "training"
  | "test_bench"
  | "trace_lab"
  | "ioc_lab"
  | "models"
  | "datasets"
  | "database"
  | "audit"
  | "settings"
  | "machine_test:prepare"
  | "machine_test:eventlog"
  | "machine_test:cmdline"
  | "machine_test:memory"
  | "machine_test:combine"
  | "machine_test:complete"
  | "machine_test:other"
  | "training:prepare"
  | "training:validate"
  | "training:fit"
  | "training:write"
  | "training:complete"
  | "training:other"
  | "test_bench:prepare"
  | "test_bench:score"
  | "test_bench:summarize"
  | "test_bench:complete"
  | "test_bench:other"
  | "trace_lab:extract"
  | "trace_lab:score"
  | "trace_lab:complete"
  | "trace_lab:other";

export interface DiscordStatus {
  configured: boolean;
  enabled: boolean;
  connected: boolean;
}

export interface RuntimeStatus {
  elevated: boolean;
  admin_required: boolean;
  platform: string;
}

export interface RegistryInfo {
  engine: string;
  role: string;
  activated_at: string;
}

export interface ModelManifest {
  schema_version?: number;
  engine?: string;
  provenance_source?: string;
  generated_at_utc?: string;
  code_commit?: string | null;
  model?: { path?: string; sha256?: string; trained_at_utc?: string };
  dataset?: {
    name?: string;
    path?: string;
    sha256?: string;
    rows?: number;
    label_counts?: Record<string, number>;
  };
  features?: {
    schema_version?: string;
    names?: string[];
    mode?: string;
    classes?: string[];
    class_count?: number;
  };
  split?: Record<string, unknown>;
  params?: Record<string, unknown>;
  metrics?: ModelMetrics;
  seed?: number;
  family_only?: boolean;
  warnings?: string[];
  notes?: string;
}

/** Multiclass (malware-family) metrics recorded for Behavior Trace models. */
export interface PerFamilyMetric {
  precision?: number;
  recall?: number;
  f1?: number;
  support?: number;
}

export interface OffDiagonalConfusion {
  actual: string;
  predicted: string;
  count: number;
}

export interface ModelMetrics {
  test_rows?: number;
  accuracy?: number;
  macro_f1?: number;
  weighted_f1?: number;
  precision_malicious?: number;
  recall_malicious?: number;
  f1_malicious?: number;
  precision_benign?: number;
  recall_benign?: number;
  f1_benign?: number;
  confusion_matrix?: { tn?: number; fp?: number; fn?: number; tp?: number };
  roc_auc?: number | null;
  pr_auc?: number | null;
  /** Present for multiclass family-only (Behavior Trace) models. */
  class_count?: number;
  top3_accuracy?: number;
  per_family?: Record<string, PerFamilyMetric>;
  confusion_top_offdiag?: OffDiagonalConfusion[];
  confusion_offdiag_total?: number;
  [key: string]: unknown;
}

export interface Model {
  id: number;
  engine: string;
  version: string | null;
  path: string | null;
  sha256: string | null;
  params: Record<string, unknown>;
  metrics: ModelMetrics;
  trained_at: string | null;
  created_at: string;
  dataset_id: number | null;
  dataset_name: string | null;
  dataset_sha256: string | null;
  feature_schema_version: string | null;
  split: Record<string, unknown>;
  code_commit: string | null;
  train_rows: number | null;
  test_rows: number | null;
  manifest_path: string | null;
  provenance_source: string | null;
  provenance_note: string | null;
  retired_at: string | null;
  validation_status: string | null;
  validation_note: string | null;
  registry: RegistryInfo | null;
  active: boolean;
  manifest: ModelManifest | null;
  artifact_exists: boolean;
  artifact_sha256_actual: string | null;
}

export interface Dataset {
  id: number;
  name: string;
  path: string | null;
  rows: number | null;
  created_at: string;
  summary: Record<string, unknown>;
  status: string;
  label_counts: Record<string, number>;
}

export interface Run {
  id: number;
  case_id: number | null;
  engine: string | null;
  model_id: number | null;
  risk: number | null;
  verdict: Verdict;
  created_at: string;
  dataset_id: number | null;
  thresholds: Record<string, unknown>;
  feature_version: string | null;
  model_link: string | null;
  feature_id: number | null;
  source_document_id: number | null;
  external_id: string | null;
  probability: number | null;
  ground_truth_label: number | null;
  evaluation_kind: string | null;
  score_source: string | null;
  holdout_kind: string | null;
  holdout_probability: number | null;
  holdout_risk: number | null;
  holdout_verdict: Verdict;
  config: Record<string, unknown>;
  reasons: Record<string, unknown>;
  model_version?: string | null;
  validation_status?: string | null;
  model_retired_at?: string | null;
  dataset_name?: string | null;
  policy_adjustment?: string | null;
}

export interface Feature {
  id: number;
  case_id: number;
  engine: string;
  schema_version: string | null;
  completeness: number | null;
  created_at: string;
  feature_status: string | null;
  payload: Record<string, unknown>;
  missing: unknown;
}

export interface CaseRecord {
  id: number;
  name: string;
  label: number | null;
  os_version: string | null;
  source: string | null;
  notes: string | null;
  created_at: string;
  kind: string;
  split_role: string | null;
  metadata: Record<string, unknown>;
  runs: Run[];
  features: Feature[];
  verdict: Verdict;
}

export interface AlertRecord {
  id: number;
  run_id: number | null;
  severity: string | null;
  rule: string | null;
  message: string | null;
  created_at: string;
  engine?: string | null;
  case_id?: number | null;
  case_name?: string | null;
  verdict?: Verdict;
  risk?: number | null;
  evidence: Record<string, unknown>;
}

export interface ArtifactRecord {
  id: number;
  case_id: number;
  family: string | null;
  type: string | null;
  name: string;
  path: string;
  ext: string | null;
  sha256: string | null;
  size_bytes: number | null;
  modified_at: string | null;
  created_at: string;
  case_name?: string | null;
  metadata: Record<string, unknown>;
}

export interface DocumentRecord {
  id: number;
  name: string;
  path: string;
  kind: string;
  engine: string | null;
  case_id: number | null;
  size_bytes: number | null;
  sha256: string | null;
  modified_at: string | null;
  imported_at: string;
  payload: unknown;
  metadata: Record<string, unknown> | null;
  exists: boolean;
}

export interface TimelineEvent {
  id: string;
  kind: "capture" | "run" | string;
  case_id: number | null;
  case_name: string | null;
  start?: string | null;
  end?: string | null;
  timestamp?: string | null;
  engine?: string | null;
  verdict?: Verdict;
  risk?: number | null;
  label?: number | null;
  split_role?: string | null;
  run_id?: number;
}

export interface GraphNode {
  id: string;
  kind: "case" | "run" | "model" | "dataset" | string;
  label: string;
  case_id?: number | null;
  run_id?: number | null;
  model_id?: number | null;
  dataset_id?: number | null;
  engine?: string | null;
  verdict?: Verdict;
  risk?: number | null;
  probability?: number | null;
  validation?: string | null;
  status?: string | null;
  rows?: number | null;
  label_value?: number | null;
  split_role?: string | null;
  active?: boolean;
  retired?: boolean;
  created_at?: string | null;
  trained_at?: string | null;
  retired_at?: string | null;
  sha256?: string | null;
  evaluation_kind?: string | null;
  model_attribution?: string | null;
  provenance_warning?: string | null;
  raw_verdict?: Verdict;
  policy_adjustment?: string | null;
}

export interface GraphLink {
  source: string;
  target: string;
  kind: string;
  provenance?: string | null;
  note?: string | null;
  active?: boolean;
  retired?: boolean;
}

export interface TableColumn {
  name: string;
  type: string;
  pk: boolean;
  notnull: boolean;
}

export interface TableData {
  name: string;
  columns: TableColumn[];
  rows: Array<Array<string | number | null>>;
  row_count: number;
  truncated: boolean;
}

export interface AuditIssue {
  kind: string;
  detail: string;
  run_id?: number;
  model_id?: number;
  case_id?: number;
  [key: string]: unknown;
}

export interface SyncStatus {
  state: "synced" | "syncing" | "checking" | "offline" | "error" | "preview" | string;
  last_synced_at: string | null;
  data_version: string | null;
  source_commit: string | null;
  message: string;
  changed: number;
  update_available?: boolean;
  latest_app_version?: string | null;
  release_notes?: string | null;
}

export interface UpdateProgressEvent {
  stage: string;
  channel: string;
  endpoint?: string | null;
  current_version?: string | null;
  version?: string | null;
  target?: string | null;
  download_url?: string | null;
  file_name?: string | null;
  published_at?: string | null;
  release_notes?: string | null;
  bytes_downloaded?: number;
  content_length?: number | null;
  percent?: number | null;
  speed_bytes_per_sec?: number;
  eta_seconds?: number | null;
  elapsed_seconds?: number;
  message?: string;
  error?: string | null;
}

export interface ScanSession {
  id?: number;
  scan_id: string;
  started_at: string;
  finished_at?: string | null;
  status: string;
  window_minutes?: number | null;
  channels?: string[];
  verdict?: Verdict;
  threat_level?: string | null;
  risk_score?: number | null;
  summary?: string | null;
  report?: Record<string, unknown> | null;
  evidence_dir?: string | null;
  artifacts?: Array<Record<string, unknown>>;
  label?: number | null;
  label_note?: string | null;
  labeled_by?: string | null;
  labeled_at?: string | null;
}

export interface CandidateModel {
  candidate_id: string;
  engine: string;
  name?: string | null;
  model_path?: string | null;
  manifest_path?: string | null;
  manifest?: ModelManifest | null;
  status: string;
  created_at: string;
  activated_at?: string | null;
  metrics?: ModelMetrics | null;
  warnings?: string[] | null;
  dataset_path?: string | null;
  dataset_sha256?: string | null;
  validation_status?: string | null;
}

export interface AuditLogEntry {
  id: number;
  ts: string;
  kind: string;
  subject: string | null;
  detail: Record<string, unknown> | null;
  prev_hash: string | null;
  entry_hash: string | null;
}

export interface AuditChainVerification {
  ok: boolean;
  entries: number;
  verified_hashes: boolean;
  detail: string;
  broken_at?: number | null;
}

export interface DataPackCheck {
  ok: boolean;
  format: string;
  schema_version: number;
  pack_version: string;
  created_at: string | null;
  app_version: string | null;
  source_commit: string | null;
  notes: string | null;
  manifest_sha256: string;
  zip_path: string;
  zip_sha256: string;
  signature_verified: boolean;
  signature_trusted_comment: string;
  files: Array<{ path: string; size: number; sha256: string }>;
  file_count: number;
  total_bytes: number;
  requires_confirmation: boolean;
  note: string;
}

export interface MemoryPluginInfo {
  name: string;
  label: string;
  purpose?: string;
  feature_prefix?: string;
  tier?: string;
  required?: boolean;
  available: boolean;
  selectable?: boolean;
  requires_config?: boolean;
}

export interface MemoryPluginProfile {
  label: string;
  description: string;
  schema: string;
  feature_count: number;
  available: boolean;
  missing_plugins: string[];
  plugins: MemoryPluginInfo[];
}

export interface MemoryPluginCatalogSummary {
  discovered: boolean;
  catalog_parsed: boolean;
  discovered_count: number;
  profiles: Record<string, MemoryPluginProfile>;
  optional_plugins: MemoryPluginInfo[];
  gated_plugins: MemoryPluginInfo[];
  error?: string | null;
}

export interface MemoryPluginStatus {
  name: string;
  label?: string;
  tier?: string;
  required?: boolean;
  status: string;
  rows?: number | null;
  elapsed_seconds?: number | null;
  artifact?: string | null;
  sha256?: string | null;
  error?: string | null;
}

export interface MemoryCoverage {
  profile?: string;
  required_plugins?: string[];
  completed_required_plugins?: string[];
  optional_plugins_requested?: string[];
  completed_optional_plugins?: string[];
  skipped_optional_plugins?: string[];
  plugin_completeness?: number;
  model_feature_completeness?: number;
  catalog_discovered_count?: number;
}

export interface TraceCapabilityInfo {
  feature_schema: string;
  feature_count: number;
  family_only: boolean;
  extract_requires_model: boolean;
  scoring_requires_active_model: boolean;
  label_source_modes: string[];
  auto_label_precedence: string[];
}

export interface MachineCapabilities {
  preview?: boolean;
  trace?: TraceCapabilityInfo;
  platform?: string;
  python_version?: string | null;
  backend_available: boolean;
  xgboost_available: boolean;
  evtx_available: boolean;
  volatility_available: boolean;
  volatility_version?: string | null;
  xgboost_version?: string | null;
  memory_plugins?: MemoryPluginCatalogSummary;
  wevtutil_available: boolean;
  powershell_available: boolean;
  memory_requires_volatility: boolean;
  read_only: boolean;
  reasons?: string[];
  tools?: {
    wevtutil?: string | null;
    powershell?: string | null;
    volatility?: string | null;
    volatility_prefix?: string[];
  };
}

export interface SysmonStatus {
  supported: boolean;
  installed: boolean;
  channel_available: boolean;
  service_installed: boolean;
  service_running: boolean;
  service_name?: string | null;
  service_state?: string | null;
  driver_installed: boolean;
  driver_running: boolean;
  driver_name?: string | null;
  driver_state?: string | null;
  binary_path?: string | null;
  config_sha256: string;
  download_url: string;
  eula_url: string;
  note: string;
}

export interface SysmonInstallResult {
  message: string;
  status: SysmonStatus;
  signature: Record<string, unknown>;
  zip_sha256: string;
  exe_sha256: string;
  config_path: string;
  config_sha256: string;
  install_dir: string;
  installer_output: string;
  download_url: string;
  final_download_url: string;
  eula_url: string;
  audited: boolean;
  audit_error?: string | null;
}

export interface TestCaptureResult {
  capture: string;
  case_id?: number | null;
  engine: string;
  verdict: Verdict;
  risk: number | null;
  probability: number | null;
  threat_level?: string | null;
  flags?: Array<Record<string, unknown> | string>;
  evidence?: Record<string, unknown> | null;
  reasons?: unknown;
  label?: number | null;
  source?: string | null;
  feature_id?: number | null;
  warnings?: string[];
  policy_adjustment?: string | null;
  corroborated?: boolean | null;
  corroboration_reasons?: string[];
  [key: string]: unknown;
}

export interface TestSummary {
  captures?: number;
  labelled?: number;
  correct?: number;
  accuracy?: number | null;
  confusion_matrix?: { tn?: number; fp?: number; fn?: number; tp?: number };
  verdict_counts?: Record<string, number>;
  [key: string]: unknown;
}

export interface TestResult {
  engine: string;
  mode: string;
  model?: {
    id?: number | null;
    version?: string | null;
    path?: string | null;
    validation_status?: string | null;
    validation_note?: string | null;
    [key: string]: unknown;
  };
  warnings: string[];
  captures: TestCaptureResult[];
  summary?: TestSummary;
  generated_at?: string;
  [key: string]: unknown;
}

export interface TrainingResult {
  candidate_id: string;
  engine: string;
  name?: string;
  model_path: string;
  manifest_path: string;
  manifest?: Record<string, unknown> | null;
  metrics?: ModelMetrics | null;
  warnings?: string[];
  dataset_path: string;
  dataset_sha256: string;
  validation_status?: string | null;
  rows: number;
  label_counts?: Record<string, number>;
  created_at?: string;
  params?: Record<string, unknown>;
  raw_rows?: number;
  classes?: string[];
  class_count?: number;
  min_class_count?: number;
  skipped?: Record<string, number>;
  duplicate_rows_dropped?: number;
  feature_schema?: string;
  split?: Record<string, unknown>;
  candidate_only?: boolean;
  family_only?: boolean;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Trace Lab (Behavior Trace / WinMET-MALVADA family-only workspace)
// ---------------------------------------------------------------------------
export type TraceLabelSourceMode = "auto" | "avclass" | "cape" | "embedded";
export type TraceMode = "single" | "folder";

export interface TraceFamilyProbability {
  rank?: number;
  family: string;
  probability: number;
}

export interface TraceFeatureContribution {
  feature: string;
  value: number;
  contribution: number;
}

export interface TraceFamilyContribution {
  bias?: number;
  features: TraceFeatureContribution[];
}

/** Family-only score result from `trace_test`. Never contains a verdict or risk score. */
export interface TraceScore {
  engine?: string;
  mode?: string;
  family_only?: boolean;
  semantics?: string;
  generated_at?: string;
  sample_sha256?: string | null;
  report_sha256?: string | null;
  file_name?: string | null;
  file_size?: number | null;
  feature_schema?: string;
  model?: Record<string, unknown> | null;
  predicted_family: string;
  top_probability?: number;
  top_families?: TraceFamilyProbability[];
  probabilities: TraceFamilyProbability[];
  feature_contributions?: Record<string, TraceFamilyContribution>;
  warnings?: string[];
  [key: string]: unknown;
}

export interface TraceProcessView {
  process_id?: string | number | null;
  parent_id?: string | number | null;
  process_name?: string | null;
  module_path?: string | null;
  depth?: number;
  call_count?: number;
  failed_calls?: number;
  repeated_calls?: number;
  categories?: Record<string, number>;
  top_apis?: Array<{ api: string; count: number }>;
  sample_calls?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface TraceSummaryView {
  processes?: {
    count?: number;
    root_count?: number;
    max_depth?: number;
    max_children?: number;
    avg_calls_per_proc?: number;
    max_calls_per_proc?: number;
    empty_call_share?: number;
    distinct_name_count?: number;
    system_path_share?: number;
    user_writable_path_share?: number;
    [key: string]: unknown;
  };
  calls?: {
    total?: number;
    distinct_api_count?: number;
    distinct_category_count?: number;
    failed_share?: number;
    repeated_share?: number;
    distinct_thread_count?: number;
    distinct_caller_count?: number;
    max_api_share?: number;
    top10_api_share?: number;
    api_entropy_norm?: number;
    bucket_counts?: Record<string, number>;
    bucket_shares?: Record<string, number>;
    [key: string]: unknown;
  };
  summary_lists?: Record<string, number>;
  summary_total?: number;
  summary_write_delete_share?: number;
  summary_command_share?: number;
  path?: Record<string, unknown>;
  registry?: {
    entries?: number;
    hkcu_share?: number;
    hklm_share?: number;
    autorun_hits?: number;
    [key: string]: unknown;
  };
  command?: {
    count?: number;
    max_len?: number;
    powershell_share?: number;
    cmd_share?: number;
    encoded_share?: number;
    download_share?: number;
    [key: string]: unknown;
  };
  behavior?: Record<string, number>;
  args?: {
    total?: number;
    avg_per_call?: number;
    empty_call_share?: number;
    long_string_call_share?: number;
    [key: string]: unknown;
  };
  pe?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface TracePayloadView {
  file?: Record<string, unknown>;
  process_count?: number;
  call_count?: number;
  omitted_processes?: number;
  processes?: TraceProcessView[];
  api_buckets?: Record<string, number>;
  summary?: Record<string, { total?: number; samples?: string[]; truncated?: boolean }>;
  behavior?: Record<string, number>;
  pe?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface TraceLabelCandidates {
  selected?: string | null;
  selected_display?: string | null;
  source?: string | null;
  source_mode?: string | null;
  candidates?: Record<string, unknown>;
  [key: string]: unknown;
}

/** One extracted trace analysis payload from `trace_extract`. */
export interface TraceAnalysisPayload {
  kind?: string;
  generated_at?: string;
  sample_sha256?: string;
  sample_sha_derived?: boolean;
  report_sha256?: string;
  file_name?: string;
  file_size?: number | null;
  relative_path?: string;
  mode?: TraceMode | string;
  input_path?: string;
  label?: string | null;
  label_display?: string | null;
  label_source?: string | null;
  labels?: TraceLabelCandidates;
  feature_schema?: string;
  features?: Record<string, number>;
  summary?: TraceSummaryView;
  view?: TracePayloadView;
  warnings?: string[];
  family_only?: boolean;
  [key: string]: unknown;
}

/** Saved Trace Lab library record (`ws_trace_analyses`, flattened by bootstrap). */
export interface TraceAnalysis {
  id: number;
  analysis_id: string;
  created_at: string;
  updated_at?: string | null;
  mode?: string | null;
  file_name?: string | null;
  input_path?: string | null;
  sample_sha256?: string | null;
  report_sha256?: string | null;
  label?: string | null;
  label_source?: string | null;
  feature_schema?: string | null;
  payload: TraceAnalysisPayload;
  score: TraceScore | null;
  scored_at?: string | null;
}

export interface TraceSaveResult {
  analysis_id: string;
  updated: boolean;
  created_at: string;
  updated_at: string;
  has_score: boolean;
  scored_at?: string | null;
}

export interface TraceFolderResult {
  mode: "folder";
  kind: "trace_analysis_batch";
  generated_at: string;
  input_path: string;
  total_files: number;
  selected_files: number;
  processed: number;
  failed: number;
  skipped_oversized: number;
  omitted: number;
  unlabeled: number;
  label_counts: Record<string, number>;
  consensus_labels_used: boolean;
  label_source_mode: string;
  analyses: TraceAnalysisPayload[];
  errors: Array<{ file: string; error: string }>;
  warnings: string[];
}

export type TraceExtractResult = TraceAnalysisPayload | TraceFolderResult;

export function isTraceFolderResult(value: unknown): value is TraceFolderResult {
  return (
    Boolean(value) &&
    typeof value === "object" &&
    (value as { kind?: unknown }).kind === "trace_analysis_batch"
  );
}

export interface MachineScanResult {
  scan_id: string;
  started_at: string;
  finished_at?: string | null;
  status?: string;
  window_minutes?: number | null;
  channels?: string[];
  verdict?: Verdict;
  threat_level?: string | null;
  risk_score?: number | null;
  summary?: string | null;
  report?: Record<string, unknown> | null;
  evidence_dir?: string | null;
  artifacts?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface StageResult {
  dataset_path: string;
  manifest_path: string;
  dataset_sha256: string;
  rows: number;
  label_counts: Record<string, number>;
  engine: string;
  version: number;
  created_at: string;
  warnings?: string[];
}

export interface JobEvent {
  type: "phase" | "progress" | "log" | "result" | "error" | "done" | string;
  job_id?: string;
  phase?: string;
  label?: string;
  progress?: number | null;
  level?: string;
  message?: string;
  data?: unknown;
  [key: string]: unknown;
}

export interface JobRecord {
  job_id: string;
  kind: string;
  title?: string | null;
  status: string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  result?: unknown;
}

export interface BootstrapData {
  schema_version: number;
  generated_at: string;
  preview: boolean;
  workspace: {
    name: string;
    path: string;
    db_path: string;
    mode: string;
  };
  app: {
    version: string;
    display_version: string;
    brand: string;
    name: string;
    meta: Record<string, string>;
  };
  sync: SyncStatus;
  health: {
    integrity: string;
    foreign_key_issues: number;
    schema_version: number;
    audit: AuditIssue[];
    audit_ok: boolean;
    seed_sha256: string;
  };
  stats: {
    cases: number;
    runs: number;
    models: number;
    active_models: number;
    registry: number;
    datasets: number;
    documents: number;
    features: number;
    alerts: number;
    artifacts: number;
    feature_values: number;
    scans: number;
    candidates: number;
    trace_analyses: number;
  };
  models: Model[];
  registry: Array<{ model_id: number; engine: string; role: string; activated_at: string }>;
  datasets: Dataset[];
  cases: CaseRecord[];
  runs: Run[];
  alerts: AlertRecord[];
  artifacts: ArtifactRecord[];
  documents: DocumentRecord[];
  timeline: TimelineEvent[];
  graph: { nodes: GraphNode[]; links: GraphLink[] };
  tables: TableData[];
  scans: ScanSession[];
  candidates: CandidateModel[];
  trace_analyses: TraceAnalysis[];
  jobs: JobRecord[];
  audit_log?: AuditLogEntry[];
}

/**
 * Local-only IOC layer (`docs/IOC_LAYER.md`). The store is a user-local SQLite
 * file: no network calls, no IOC data bundled in the repository or seed
 * database, and the integrated `cases.db` is never written.
 */
export interface IocFeedFilters {
  families?: string[];
  tags?: string[];
  file_types?: string[];
  min_confidence?: number;
  seen_since?: string;
  seen_until?: string;
  limit?: number;
}

export interface IocCounts {
  indicators: number;
  sha256: number;
  families: number;
  observations: number;
  matches: number;
}

export interface IocFeedRecord {
  id: number;
  source: string;
  feed_format: string;
  source_path?: string | null;
  source_sha256?: string | null;
  source_bytes?: number | null;
  feed_timestamp?: string | null;
  imported_at: string;
  rows_seen: number;
  rows_added: number;
  rows_updated: number;
  rows_skipped: number;
  rows_filtered: number;
  filters: IocFeedFilters;
  filter_sha256: string;
  warnings: string[];
  metadata: Record<string, unknown>;
}

export interface IocFacets {
  families: string[];
  tags: string[];
  file_types: string[];
  source_feeds: string[];
}

export interface IocStoreStatus {
  schema: string;
  local_only: boolean;
  network_calls: number;
  read_only: boolean;
  store_path: string;
  exists: boolean;
  schema_version: string;
  feeds: IocFeedRecord[];
  counts: IocCounts;
  facets: IocFacets;
}

export interface IocIndicator {
  id?: number;
  type: string;
  value: string;
  malware_family?: string | null;
  signature?: string | null;
  file_type?: string | null;
  mime_type?: string | null;
  tags: string[];
  confidence?: number | null;
  first_seen?: string | null;
  last_seen?: string | null;
  source_feed?: string | null;
  reference?: string | null;
  extra?: Record<string, unknown>;
  reporter?: string | null;
  imported_at?: string;
  updated_at?: string;
}

export interface IocMatchRecord {
  id: number;
  match_id: number;
  observation_id: number;
  indicator_id: number;
  match_type: string;
  match_value: string;
  malware_family?: string | null;
  file_type?: string | null;
  tags: string[];
  confidence?: number | null;
  created_at: string;
  case_name: string;
  evidence_path: string;
  evidence_sha256?: string | null;
  evidence_kind: string;
  artifact_name: string;
  line_number?: number | null;
  byte_offset?: number | null;
  context?: string | null;
  observed_at?: string | null;
  source_feed?: string | null;
  reference?: string | null;
}

export interface IocQueryResult<T> {
  schema: string;
  local_only: boolean;
  network_calls: number;
  read_only: boolean;
  target: string;
  store_path: string;
  store_exists: boolean;
  total: number;
  count: number;
  limit: number;
  offset: number;
  sort: string;
  filters: Record<string, unknown>;
  items: T[];
}

export interface IocImportResult {
  schema: string;
  local_only: boolean;
  store_path: string;
  already_imported: boolean;
  feed_id: number;
  source: string;
  format: string;
  source_path?: string | null;
  source_sha256?: string | null;
  source_bytes?: number | null;
  feed_timestamp?: string | null;
  imported_at: string;
  filters: IocFeedFilters;
  filter_sha256: string;
  rows_seen: number;
  rows_added: number;
  rows_updated: number;
  rows_skipped: number;
  rows_filtered: number;
  warnings: string[];
  store_counts: IocCounts;
}

export interface IocObservation {
  evidence_path: string;
  evidence_sha256?: string | null;
  artifact_name: string;
  evidence_kind: string;
  line_number?: number | null;
  byte_offset?: number | null;
  context?: string | null;
}

export interface IocFinding {
  indicator: IocIndicator;
  observations: IocObservation[];
}

export interface IocScanFilters {
  include_patterns: string[];
  exclude_patterns: string[];
  hash_artifacts: boolean;
  scan_content: boolean;
  max_files: number;
  families: string[];
  tags: string[];
  file_types: string[];
  min_confidence: number | null;
  source_feed: string[];
}

export interface IocScanSummary {
  files_scanned: number;
  files_hashed: number;
  files_skipped: number;
  files_filtered: number;
  hashes_observed: number;
  matched_hashes: number;
  matched_observations: number;
  filtered_hashes: number;
  filtered_observations: number;
  unmatched_hashes: number;
}

export interface IocScanResult {
  schema: string;
  local_only: boolean;
  network_calls: number;
  store_path: string;
  case_name?: string | null;
  inputs: string[];
  filters: IocScanFilters;
  summary: IocScanSummary;
  findings: IocFinding[];
  unmatched_hashes: string[];
  warnings: string[];
  generated_at: string;
  report_markdown?: string;
}
