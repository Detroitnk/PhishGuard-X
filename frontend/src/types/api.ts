export type ScanState =
  | "SUBMITTED"
  | "VALIDATION"
  | "ANALYSIS"
  | "BROWSER_INSPECTION"
  | "REPORT_GENERATION"
  | "COMPLETED"
  | "PARTIAL"
  | "FAILED"
  | "CANCELLED";

export type StageStatus =
  | "pending"
  | "in_progress"
  | "completed"
  | "skipped"
  | "unavailable"
  | "failed"
  | "cancelled";

export type VerdictTone =
  | "elevated"
  | "review"
  | "low_signal"
  | "incomplete"
  | "positive"
  | "caution"
  | "danger"
  | "info"
  | "neutral";

export interface WorkerReadiness {
  ready: boolean;
  status: string;
  process_integrity: string;
  docker_available: boolean;
  daemon_reachable: boolean;
  image_present: boolean;
  summary: string;
  remediation: string;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  api_version: string;
  model_loaded: boolean;
  calibration_active: boolean;
  integrity_verified: boolean;
  worker_readiness: WorkerReadiness;
  storage?: {
    mode: string;
    persistent: boolean;
    total_scans: number;
  };
  fingerprint_key?: {
    configured: boolean;
    mode: string;
    key_id: string;
    rotation_keys_loaded: number;
  };
}

export interface ScanStageItem {
  key: string;
  label: string;
  status: StageStatus;
  detail: string;
  updated_at: string;
}

export interface ScanStatusResponse {
  scan_id: string;
  url: string;
  canonical_url?: string;
  url_fingerprint?: string;
  use_browser: boolean;
  scan_mode?: "standard" | "deep_inspection";
  status: ScanState;
  is_terminal: boolean;
  partial: boolean;
  is_rescan?: boolean;
  previous_scan_id?: string | null;
  current_stage: string;
  stages: ScanStageItem[];
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  error: { code: string; message: string } | null;
}

export interface ScanIndicatorPill {
  label: string;
  value: string;
  tone: VerdictTone;
}

export interface DomainSummary {
  submitted_url: string;
  scheme: string;
  hostname: string;
  registrable_domain: string;
  final_destination: string;
  destination_changed: boolean;
  host_changed: boolean;
  meta_refresh: boolean;
  page_title: string;
  inspection_engine: string;
  subdomains_count: number;
  uses_https: boolean;
  normalized_path?: string;
  url_length?: number;
  has_query?: boolean;
  query_param_count?: number;
}

export interface CoverageCheckItem {
  category: string;
  status: "Completed" | "Partial" | "Not requested" | "Unavailable" | "Failed" | string;
  tone: VerdictTone;
  detail: string;
}

export interface FootprintMetric {
  metric: string;
  value: string;
  status: "observed" | "unavailable";
  detail: string;
}

export interface BrowserFinding {
  finding_id: string;
  category: string;
  observation_ids: string[];
  fact: string;
  interpretation: string;
  severity: "info" | "low" | "medium" | "high";
  confidence: string;
  confidence_basis: string;
  limitations: string[];
}

export interface FormActionItem {
  action: string;
  method: string;
  scheme: string;
  host: string;
  page_host: string;
  cross_host: boolean;
  resolved: boolean;
}

export interface CoverageItem {
  channel: string;
  status: string;
  note: string;
}

export type IssueCategory =
  | "phishing"
  | "appears_legitimate"
  | "incorrect_result"
  | "incomplete_scan"
  | "other";

export interface FeedbackSummary {
  total: number;
  by_response: {
    legitimate: number;
    suspicious: number;
    unsure: number;
  };
  by_category?: Record<string, number>;
  by_status?: Record<string, number>;
  agreements: number;
  disagreements: number;
  unsure_count: number;
  pending_validation?: number;
  accepted_candidates?: number;
  rejected?: number;
  duplicates?: number;
  reviewed?: number;
  included_in_dataset?: number;
  used_in_training?: number;
  conflicts?: number;
  unique_domains?: number;
  curated_samples?: number;
  curated_dataset_version?: string | null;
}

export interface FeedbackLifecycleResponse {
  automatic_training_enabled: boolean;
  production_version: string;
  production_hash_prefix: string;
  previous_version: string | null;
  latest_candidate: {
    version_id: string;
    status: string;
    created_at: string;
    gate_passed: boolean;
    gate_reasons: string[];
    dataset_version: string;
    feedback_rows_used: number;
    deltas: Record<string, number>;
  } | null;
  rollback_available: boolean;
  versions_count: number;
  feedback_summary: FeedbackSummary;
}

export interface ScanReportResponse {
  scan_id: string;
  status: ScanState;
  partial: boolean;
  scan_mode?: "standard" | "deep_inspection";
  url_fingerprint?: string;
  is_rescan?: boolean;
  previous_scan_id?: string | null;
  created_at: string;
  completed_at: string;
  target: DomainSummary;
  coverage_checks?: CoverageCheckItem[];
  verdict: {
    title: string;
    badge: string;
    tone: VerdictTone;
    assessment_level: string;
    confidence: string;
    confidence_explanation: string;
    confidence_basis: string;
    headline: string;
    what_this_means: string;
    engine_state: string;
    non_safety_note: string;
  };
  indicators: ScanIndicatorPill[];
  ml: {
    model: string;
    model_version?: string;
    label: number;
    label_name: string;
    phishing_probability: number;
    phishing_probability_pct: number;
    raw_probability: number;
    raw_probability_pct: number;
    score_type: string;
    calibration_method: string | null;
    risk_band: string;
    prediction_summary: string;
    calibration_note: string;
  };
  browser: {
    requested: boolean;
    collected: boolean;
    status: string;
    status_label: string;
    reason_code: string;
    reason: string;
    image: string;
    page_title: string;
    page_excerpt: string;
    observation_summary: string;
    summary_metrics: Record<string, unknown>;
    findings: BrowserFinding[];
    form_actions: FormActionItem[];
    coverage: CoverageItem[];
    truncation: Array<{ field: string; truncated: boolean }>;
    limitations: string[];
  };
  narrative: {
    prediction_summary: string;
    observation_summary: string;
    inference_summary: string;
    why_points: string[];
    probability_vs_certainty_note: string;
    limitations: string[];
    recommended_actions: string[];
  };
  preview: {
    available: boolean;
    reason: string;
    screenshot_data_url?: string | null;
  };
  footprint: FootprintMetric[];
  stages: Array<{ step: string; status: string; detail: string }>;
  feedback_summary: FeedbackSummary;
  exports: {
    markdown: string;
    json_text: string;
  };
}

export interface SignalRow {
  signal: string;
  category: string;
  severity: "High" | "Medium" | "Informational" | "Clear";
  explanation: string;
  evidence: string;
  status: string;
  signal_type?: string;
  why_it_matters?: string;
  limitation?: string;
}

export interface ScanInsightsResponse {
  scan_id: string;
  status: ScanState;
  signals: SignalRow[];
  plain_indicators: Array<{
    source: string;
    label: string;
    status: string;
    detail: string;
  }>;
  score_breakdown: {
    model_name: string;
    calibrated_pct: number;
    raw_pct: number | null;
    calibration_method: string;
    score_type: string;
    risk_band: string;
    assessment_level: string;
    confidence: string;
    confidence_basis: string;
    top_features: Array<{
      feature: string;
      label: string;
      observed_value: string | number;
      global_weight: number | null;
      description: string;
    }>;
    drivers: Array<{
      source: string;
      finding_id: string | null;
      severity: string;
      detail: string;
    }>;
  };
  feature_measurements: Array<{
    key: string;
    label: string;
    value: number;
    description: string;
    severity: string;
  }>;
  redirect_timeline: {
    status: string;
    changed: boolean;
    coverage_note: string;
    steps: Array<{
      stage: string;
      url: string;
      note: string;
      status: string;
    }>;
  };
  iocs: {
    domains: string[];
    sanitized_urls: string[];
    ip_addresses: string[];
    external_form_actions: string[];
    total_count: number;
  };
}

export interface ScanHistoryItem {
  scan_id: string;
  url: string;
  canonical_url?: string;
  url_fingerprint?: string;
  registrable_domain: string;
  use_browser: boolean;
  scan_mode?: "standard" | "deep_inspection";
  status: ScanState;
  partial: boolean;
  is_rescan?: boolean;
  previous_scan_id?: string | null;
  verdict_title: string;
  verdict_badge: string;
  verdict_tone: VerdictTone;
  assessment_level: string;
  ml_probability_pct: number | null;
  risk_band: string;
  browser_status: string;
  created_at: string;
  completed_at: string | null;
  age_seconds?: number | null;
  is_stale?: boolean;
}

export interface ScanHistoryGroup {
  url_fingerprint: string;
  url: string;
  canonical_url: string;
  registrable_domain: string;
  scan_count: number;
  latest_scan: ScanHistoryItem;
  previous_scans: ScanHistoryItem[];
  modes_used: string[];
  has_active_scan: boolean;
}

export interface ScanHistoryResponse {
  items: ScanHistoryItem[];
  total: number;
  storage_mode?: string;
  groups?: ScanHistoryGroup[];
}

export interface UrlLookupResponse {
  found: boolean;
  canonical_sanitized_url: string;
  url_fingerprint: string;
  total_scans: number;
  freshness_window_seconds: number;
  active_scan: ScanHistoryItem | null;
  latest_scan: ScanHistoryItem | null;
  latest_same_mode_scan: ScanHistoryItem | null;
  latest_standard_scan: ScanHistoryItem | null;
  latest_deep_scan: ScanHistoryItem | null;
  previous_scans: ScanHistoryItem[];
}

export interface ModelMetadataResponse {
  metrics: Array<Record<string, unknown>>;
  calibration: {
    method: string | null;
    calibration_domains?: number;
    calibration_rows?: number;
    uncalibrated_brier?: number;
    calibrated_brier?: number;
    uncalibrated_ece?: number;
    calibrated_ece?: number;
    bins_platt: Array<{ confidence: number; accuracy: number; range: string; count: number }>;
    bins_uncalibrated: Array<{ confidence: number; accuracy: number; range: string; count: number }>;
  };
  feature_importances: Array<{ feature: string; importance: number }>;
  dataset: {
    name?: string;
    source?: string;
    sha256?: string;
    rows_used?: number;
    label_counts?: Record<string, number>;
  };
  training: {
    model_saved?: string;
    calibrator_saved?: string;
    split_strategy?: string;
    rows_train?: number;
    rows_calib?: number;
    rows_test?: number;
    domains_train?: number;
    domains_calib?: number;
    domains_test?: number;
    domain_overlap?: number;
  };
}
