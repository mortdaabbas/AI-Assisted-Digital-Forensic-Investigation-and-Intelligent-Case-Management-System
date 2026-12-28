export type Verdict = "MALICIOUS" | "SUSPICIOUS" | "BENIGN" | string | null;

/** Update channel preference: auto follows the installed build's prerelease state. */
export type UpdateChannelPreference = "auto" | "stable" | "beta";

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
  | "test_bench:other";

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
  features?: { schema_version?: string; names?: string[]; mode?: string };
  split?: Record<string, unknown>;
  params?: Record<string, unknown>;
  metrics?: ModelMetrics;
  seed?: number;
  notes?: string;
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

export interface MachineCapabilities {
  preview?: boolean;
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
  [key: string]: unknown;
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
  jobs: JobRecord[];
  audit_log?: AuditLogEntry[];
}
