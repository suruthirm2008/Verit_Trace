export type CaseStatus = 'active' | 'closed' | 'archived';
export type CaseSortBy = 'updated_at' | 'created_at' | 'title' | 'status' | 'evidence_count';
export type SortOrder = 'asc' | 'desc';
export type EvidenceFileType = 'csv' | 'json';
export type IntegrityStatus = 'verified' | 'mismatch' | 'missing' | 'unverified';
export type IntegrityCheckOutcome = 'verified' | 'mismatch' | 'missing' | 'inaccessible';

export interface CaseEvidenceSummary {
  total: number;
  csv: number;
  json: number;
  verified: number;
  mismatch: number;
  missing: number;
  unverified: number;
}

export interface CaseRecentActivity {
  id: string;
  action: string;
  details: string;
  created_at: string;
}

export interface InvestigationCase {
  id: string;
  title: string;
  description: string;
  investigation_scope: string;
  source_information: string;
  status: CaseStatus;
  evidence_count: number;
  evidence_summary?: CaseEvidenceSummary;
  latest_activity?: CaseRecentActivity | null;
  created_at: string;
  updated_at: string;
}

export interface CaseListResponse {
  items: InvestigationCase[];
  total: number;
  page?: number;
  page_size?: number;
  total_pages?: number;
  sort_by?: CaseSortBy;
  sort_order?: SortOrder;
}

export interface CaseCreatePayload {
  title: string;
  description: string;
  investigation_scope: string;
  source_information: string;
}

export interface CaseUpdatePayload {
  title?: string;
  description?: string;
  investigation_scope?: string;
  source_information?: string;
  status?: 'active' | 'closed';
}

export interface EvidenceRecord {
  id: string;
  case_id: string;
  case_title: string | null;
  original_filename: string;
  file_type: EvidenceFileType;
  file_size: number;
  sha256_hash: string;
  storage_reference: string;
  integrity_status: IntegrityStatus;
  uploaded_at: string;
  last_verified_at: string | null;
}

export interface EvidenceListResponse {
  items: EvidenceRecord[];
  total: number;
}

export interface EvidenceVerificationResult {
  check_id?: string | null;
  evidence_id: string;
  case_id: string;
  original_filename: string;
  recorded_sha256: string;
  computed_sha256: string | null;
  matches: boolean;
  integrity_status: IntegrityStatus;
  check_outcome?: IntegrityCheckOutcome | null;
  checked_at: string;
  message: string;
}

// Phase 1 — Person 4: Evidence Integrity, History & Manifests
export type IntegrityTriggerSource = 'single_verify' | 'case_batch_verify';

export interface IntegrityHistoryItem {
  id: string;
  case_id: string;
  evidence_id: string;
  original_filename: string;
  recorded_sha256: string;
  computed_sha256: string | null;
  matches: boolean;
  check_outcome: IntegrityCheckOutcome;
  trigger_source: IntegrityTriggerSource;
  details: string;
  checked_at: string;
}

export interface IntegrityHistoryListResponse {
  items: IntegrityHistoryItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface CaseIntegrityVerifyResponse {
  case_id: string;
  case_title: string;
  checked_at: string;
  total_checked: number;
  verified_count: number;
  mismatch_count: number;
  missing_count: number;
  inaccessible_count: number;
  items: EvidenceVerificationResult[];
}

export interface ManifestEvidenceItem {
  evidence_id: string;
  original_filename: string;
  file_type: EvidenceFileType;
  file_size: number;
  recorded_sha256: string;
  storage_reference: string;
  integrity_status: IntegrityStatus;
  uploaded_at: string;
  last_verified_at: string | null;
  latest_check_id: string | null;
  latest_check_outcome: IntegrityCheckOutcome | null;
  latest_verified_sha256: string | null;
  latest_checked_at: string | null;
}

export interface EvidenceManifest {
  manifest_version: string;
  hash_algorithm: string;
  generated_at: string;
  hash_provenance_note: string;
  case: {
    id: string;
    title: string;
    status: CaseStatus;
    description: string;
    investigation_scope: string;
    source_information: string;
    created_at: string;
    updated_at: string;
  };
  integrity_summary: {
    total_evidence: number;
    verified: number;
    mismatch: number;
    missing: number;
    unverified: number;
  };
  evidence_items: ManifestEvidenceItem[];
  manifest_sha256: string;
}

export type BatchItemStatus = 'uploaded' | 'duplicate' | 'rejected' | 'failed';

export interface BatchEvidenceItemResult {
  original_filename: string;
  status: BatchItemStatus;
  file_size: number;
  sha256_hash: string | null;
  error_code: string | null;
  message: string;
  evidence: EvidenceRecord | null;
  existing_evidence_id: string | null;
  existing_original_filename: string | null;
}

export interface BatchEvidenceUploadResponse {
  case_id: string;
  total_files: number;
  uploaded_count: number;
  duplicate_count: number;
  failed_count: number;
  results: BatchEvidenceItemResult[];
}

export interface ActivityLogRecord {
  id: string;
  case_id: string | null;
  case_title: string | null;
  evidence_id: string | null;
  evidence_filename: string | null;
  action: string;
  details: string;
  created_at: string;
}

export interface ActivityLogListResponse {
  items: ActivityLogRecord[];
  total: number;
}

export interface DashboardSummary {
  total_cases: number;
  active_cases: number;
  closed_cases: number;
  archived_cases: number;
  total_evidence: number;
  integrity_breakdown: {
    verified: number;
    mismatch: number;
    missing: number;
    unverified: number;
  };
  file_type_breakdown: {
    csv: number;
    json: number;
  };
  recent_cases: InvestigationCase[];
  recent_activities: ActivityLogRecord[];
  system_status: {
    backend_status: string;
    database_status: string;
    checked_at: string;
  };
}

export interface HealthResponse {
  status: string;
  app_name: string;
  app_stage: string;
  version: string;
  backend: string;
  database: string;
  database_engine: string;
  storage: {
    vault_mode: string;
    allowed_formats: string[];
    max_upload_size_mb: number;
    hash_algorithm: string;
    encryption_at_rest: boolean;
    integrity_note: string;
  };
  checked_at: string;
}

export interface ApiErrorDetail {
  field: string;
  message: string;
}

export interface ApiErrorBody {
  error_code?: string;
  message?: string;
  details?: ApiErrorDetail[];
}

// Phase 1 — Person 3: Log Processing & Normalization
export type ProcessingRunStatus = 'completed' | 'completed_with_errors' | 'failed';
export type DuplicateStatus = 'unique' | 'exact_duplicate' | 'equivalent_duplicate' | 'conflict';
export type EventCategory = 'auth' | 'non_auth';

export interface ProcessingWarning {
  code: string;
  message: string;
}

export interface LogProcessingRun {
  id: string;
  case_id: string;
  evidence_id: string;
  original_filename: string;
  evidence_sha256: string;
  duplicate_scope: string;
  status: ProcessingRunStatus;
  is_superseded: boolean;
  superseded_by_run_id: string | null;
  superseded_at: string | null;
  detected_schema: string;
  external_case_id: string | null;
  external_case_title: string | null;
  total_records: number;
  auth_accepted_count: number;
  non_auth_count: number;
  rejected_count: number;
  unique_count: number;
  exact_duplicate_count: number;
  equivalent_duplicate_count: number;
  conflict_count: number;
  warning_count: number;
  warnings: ProcessingWarning[];
  error_summary: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface LogProcessingRunListResponse {
  items: LogProcessingRun[];
  total: number;
}

export interface NormalizedEvent {
  id: string;
  ingestion_run_id: string;
  case_id: string;
  evidence_id: string;
  original_filename: string;
  evidence_sha256: string;
  source_row_or_index: string;
  record_index: number;
  external_case_id: string | null;
  event_id: string;
  timestamp_utc: string;
  raw_timestamp: string;
  host: string;
  account: string;
  source_ip: string | null;
  action: string;
  outcome: string;
  event_type: string;
  event_category: EventCategory;
  resource: string;
  details: string;
  record_origin: string;
  source_reference: string;
  duplicate_status: DuplicateStatus;
  duplicate_of_event_id: string | null;
  canonical_fingerprint: string;
  conflict_details: string | null;
  warnings: ProcessingWarning[];
  created_at: string;
}

export interface NormalizedEventListResponse {
  items: NormalizedEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface RejectedLogRecord {
  id: string;
  ingestion_run_id: string;
  case_id: string;
  evidence_id: string;
  original_filename: string;
  evidence_sha256: string;
  source_row_or_index: string;
  record_index: number;
  raw_event_id: string | null;
  error_codes: string[];
  error_messages: string[];
  raw_record: Record<string, unknown>;
  created_at: string;
}

export interface RejectedLogRecordListResponse {
  items: RejectedLogRecord[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ProcessEvidenceResponse {
  run: LogProcessingRun;
  message: string;
}

// Phase 2 — Module 5: Incident Timeline Reconstruction (Person 2)
export type TimelineSortOrder = 'asc' | 'desc';
export type TimelineCategoryFilter = 'auth' | 'non_auth' | 'all';

export interface TimelineCaseMetadata {
  id: string;
  title: string;
  status: CaseStatus;
}

export interface TimelineEventItem {
  id: string;
  ingestion_run_id: string;
  run_is_superseded: boolean;
  case_id: string;
  external_case_id: string | null;
  timestamp_utc: string;
  raw_timestamp: string;
  has_timezone_difference: boolean;
  event_id: string;
  host: string;
  account: string;
  source_ip: string | null;
  action: string;
  outcome: string;
  event_type: string;
  event_category: EventCategory;
  resource: string;
  details: string;
  duplicate_status: DuplicateStatus;
  duplicate_of_event_id: string | null;
  canonical_fingerprint: string;
  conflict_details: string | null;
  warnings: ProcessingWarning[];
  evidence_id: string;
  original_filename: string;
  evidence_file_type: EvidenceFileType;
  evidence_storage_reference: string;
  evidence_sha256: string;
  current_recorded_sha256: string;
  hash_matches_current_baseline: boolean;
  evidence_integrity_status: IntegrityStatus;
  evidence_last_verified_at: string | null;
  source_row_or_index: string;
  record_index: number;
  record_origin: string;
  source_reference: string;
  created_at: string;
}

export interface TimelineEvidenceFacet {
  id: string;
  original_filename: string;
  file_type: EvidenceFileType;
  integrity_status: IntegrityStatus;
  event_count: number;
}

export interface TimelineFacets {
  accounts: string[];
  source_ips: string[];
  event_types: string[];
  outcomes: string[];
  evidence_sources: TimelineEvidenceFacet[];
}

export interface TimelineSummary {
  total_matching_events: number;
  earliest_timestamp_utc: string | null;
  latest_timestamp_utc: string | null;
  success_count: number;
  failed_count: number;
  denied_count: number;
  blocked_count: number;
  other_outcome_count: number;
  auth_count: number;
  non_auth_count: number;
  unique_count: number;
  exact_duplicate_count: number;
  equivalent_duplicate_count: number;
  conflict_count: number;
  case_rejected_records_count: number;
  case_non_auth_events_count: number;
  case_unprocessed_evidence_count: number;
  unprocessed_evidence_filenames: string[];
  case_failed_runs_count: number;
  case_flagged_evidence_count: number;
  flagged_evidence_filenames: string[];
  case_superseded_runs_count: number;
}

export interface TimelineResponse {
  case: TimelineCaseMetadata;
  items: TimelineEventItem[];
  summary: TimelineSummary;
  facets: TimelineFacets;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  sort_order: TimelineSortOrder;
  event_category: TimelineCategoryFilter;
  include_superseded: boolean;
}

// Phase 2 — Module 6: Suspicious Activity Detection (Person 1)
export type DetectionSeverity = 'high' | 'medium' | 'low' | 'info';
export type DetectionFindingType = 'behavioral_indicator' | 'data_quality';

export interface DetectionThresholds {
  failed_login_threshold: number;
  failed_login_window_minutes: number;
  fail_then_success_min_failures: number;
  fail_then_success_window_minutes: number;
  burst_threshold: number;
  burst_window_minutes: number;
  multi_ip_threshold: number;
  multi_ip_window_minutes: number;
  multi_host_threshold: number;
  multi_host_window_minutes: number;
  shared_ip_account_threshold: number;
  shared_ip_window_minutes: number;
}

export interface DetectionEvidenceSource {
  evidence_id: string;
  original_filename: string;
  file_type: EvidenceFileType;
  storage_reference: string;
  integrity_status: IntegrityStatus;
  last_verified_at: string | null;
  event_count: number;
}

export interface SupportingDetectionEvent {
  id: string;
  ingestion_run_id: string;
  run_is_superseded: boolean;
  case_id: string;
  external_case_id: string | null;
  event_id: string;
  timestamp_utc: string;
  raw_timestamp: string;
  host: string;
  account: string;
  source_ip: string | null;
  action: string;
  outcome: string;
  event_type: string;
  event_category: EventCategory;
  resource: string;
  details: string;
  record_origin: string;
  source_reference: string;
  duplicate_status: DuplicateStatus;
  duplicate_of_event_id: string | null;
  canonical_fingerprint: string;
  conflict_details: string | null;
  warnings: ProcessingWarning[];
  created_at: string;
  evidence_id: string;
  original_filename: string;
  evidence_file_type: EvidenceFileType;
  evidence_storage_reference: string;
  evidence_sha256: string;
  current_recorded_sha256: string;
  hash_matches_current_baseline: boolean;
  evidence_integrity_status: IntegrityStatus;
  evidence_last_verified_at: string | null;
  source_row_or_index: string;
  record_index: number;
  collapsed_copy_count: number;
  collapsed_from_files: string[];
}

export interface DetectionFinding {
  finding_id: string;
  rule_id: string;
  rule_name: string;
  rule_description: string;
  finding_type: DetectionFindingType;
  severity: DetectionSeverity;
  title: string;
  observed_facts: string[];
  analytical_interpretation: string;
  threshold_applied: string;
  account: string | null;
  accounts: string[];
  source_ip: string | null;
  source_ips: string[];
  hosts: string[];
  first_seen_utc: string;
  last_seen_utc: string;
  event_count: number;
  excluded_duplicate_count: number;
  supporting_event_ids: string[];
  supporting_events: SupportingDetectionEvent[];
  evidence_sources: DetectionEvidenceSource[];
  uncertainty_notes: string[];
}

export interface DetectionSummary {
  total_findings: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  by_rule: Record<string, number>;
  raw_auth_events_count: number;
  evaluated_auth_events_count: number;
  excluded_within_file_duplicates_count: number;
  collapsed_cross_file_copies_count: number;
  conflict_auth_events_count: number;
  cross_file_conflict_events_count: number;
  missing_source_ip_events_count: number;
  missing_host_events_count: number;
  case_non_auth_events_count: number;
  case_rejected_records_count: number;
  case_unprocessed_evidence_count: number;
  unprocessed_evidence_filenames: string[];
  case_failed_runs_count: number;
  case_flagged_evidence_count: number;
  flagged_evidence_filenames: string[];
  case_superseded_runs_count: number;
}

export interface DetectionFacets {
  accounts: string[];
  source_ips: string[];
  rule_ids: string[];
  evidence_sources: DetectionEvidenceSource[];
}

export interface DetectionReportResponse {
  case: {
    id: string;
    title: string;
    status: CaseStatus;
  };
  disclaimer: string;
  thresholds: DetectionThresholds;
  summary: DetectionSummary;
  findings: DetectionFinding[];
  facets: DetectionFacets;
  include_superseded: boolean;
}

// Phase 2 — Module 7: Event Correlation (Person 3)
export type CorrelationConfidenceTier =
  | 'directly_observed'
  | 'possible_review'
  | 'weak_ambiguous'
  | 'contradictory_or_missing';

export interface CorrelationThresholds {
  resource_window_minutes: number;
  session_window_minutes: number;
  failed_auth_window_minutes: number;
  network_window_minutes: number;
  ip_reference_window_minutes: number;
  max_group_span_minutes: number;
}

export interface CorrelationEvidenceSource {
  evidence_id: string;
  original_filename: string;
  file_type: EvidenceFileType;
  storage_reference: string;
  integrity_status: IntegrityStatus;
  last_verified_at: string | null;
  event_count: number;
}

export interface CorrelationEventRef {
  id: string;
  ingestion_run_id: string;
  run_is_superseded: boolean;
  case_id: string;
  external_case_id: string | null;
  event_id: string;
  timestamp_utc: string;
  raw_timestamp: string;
  host: string;
  account: string;
  source_ip: string | null;
  action: string;
  outcome: string;
  event_type: string;
  event_category: EventCategory;
  resource: string;
  details: string;
  record_origin: string;
  source_reference: string;
  duplicate_status: DuplicateStatus;
  duplicate_of_event_id: string | null;
  canonical_fingerprint: string;
  conflict_details: string | null;
  warnings: ProcessingWarning[];
  created_at: string;
  evidence_id: string;
  original_filename: string;
  evidence_file_type: EvidenceFileType;
  evidence_storage_reference: string;
  evidence_sha256: string;
  current_recorded_sha256: string;
  hash_matches_current_baseline: boolean;
  evidence_integrity_status: IntegrityStatus;
  evidence_last_verified_at: string | null;
  source_row_or_index: string;
  record_index: number;
  collapsed_copy_count: number;
  collapsed_from_files: string[];
}

export interface CorrelationDetectionAnchor {
  finding_id: string;
  rule_id: string;
  rule_name: string;
  severity: string;
  finding_type: string;
  title: string;
  supporting_event_ids: string[];
  linked_group_ids: string[];
}

export interface CorrelationLink {
  correlation_id: string;
  rule_id: string;
  relationship_type: string;
  confidence_tier: CorrelationConfidenceTier;
  base_confidence_tier: CorrelationConfidenceTier;
  title: string;
  time_delta_seconds: number | null;
  matched_attributes: string[];
  unmatched_or_missing_attributes: string[];
  observed_facts: string[];
  analytical_interpretation: string;
  caution_note: string;
  source_event: CorrelationEventRef;
  target_event: CorrelationEventRef | null;
  related_events: CorrelationEventRef[];
  linked_finding_ids: string[];
  evidence_sources: CorrelationEvidenceSource[];
  uncertainty_notes: string[];
}

export interface CandidateIncidentGroup {
  group_id: string;
  title: string;
  grouping_basis: string;
  max_group_span_minutes: number;
  actual_span_seconds: number;
  account: string;
  host: string;
  source_ip: string;
  first_seen_utc: string;
  last_seen_utc: string;
  event_count: number;
  correlation_count: number;
  confidence_breakdown: Record<string, number>;
  event_ids: string[];
  events: CorrelationEventRef[];
  correlation_ids: string[];
  linked_finding_ids: string[];
  evidence_sources: CorrelationEvidenceSource[];
  uncertainty_notes: string[];
}

export interface ContextualMarkerItem {
  event: CorrelationEventRef;
  isolation_reason: string;
}

export interface CorrelationSummary {
  total_candidate_groups: number;
  total_correlations: number;
  directly_observed_count: number;
  possible_review_count: number;
  weak_ambiguous_count: number;
  contradictory_or_missing_count: number;
  by_rule: Record<string, number>;
  links_truncated: boolean;
  max_links_cap: number;
  raw_events_count: number;
  evaluated_events_count: number;
  excluded_within_file_duplicates_count: number;
  collapsed_cross_file_copies_count: number;
  conflict_events_count: number;
  cross_file_conflict_events_count: number;
  contextual_markers_count: number;
  detection_anchors_count: number;
  missing_source_ip_events_count: number;
  missing_host_events_count: number;
  case_rejected_records_count: number;
  case_unprocessed_evidence_count: number;
  unprocessed_evidence_filenames: string[];
  case_failed_runs_count: number;
  case_flagged_evidence_count: number;
  flagged_evidence_filenames: string[];
  case_superseded_runs_count: number;
}

export interface CorrelationFacets {
  accounts: string[];
  source_ips: string[];
  hosts: string[];
  resources: string[];
  rule_ids: string[];
  evidence_sources: CorrelationEvidenceSource[];
}

export interface CorrelationReportResponse {
  case: {
    id: string;
    title: string;
    status: CaseStatus;
  };
  disclaimer: string;
  thresholds: CorrelationThresholds;
  summary: CorrelationSummary;
  candidate_groups: CandidateIncidentGroup[];
  correlations: CorrelationLink[];
  contextual_markers: ContextualMarkerItem[];
  detection_anchors: CorrelationDetectionAnchor[];
  facets: CorrelationFacets;
  include_superseded: boolean;
  include_contextual_markers: boolean;
}

// Phase 2 — Module 8: Evidence Explorer (Person 4)
export type ExplorerProcessedState = 'all' | 'processed' | 'unprocessed';
export type ExplorerSortBy = 'uploaded_at' | 'original_filename' | 'file_size' | 'integrity_status';
export type ExplorerPreviewMode = 'csv_table' | 'json_records' | 'json_object' | 'raw_text';
export type ExplorerFileState = 'available' | 'mismatch' | 'missing' | 'inaccessible';

export interface ExplorerEvidenceListItem {
  id: string;
  case_id: string;
  case_title: string | null;
  case_status: CaseStatus | null;
  original_filename: string;
  file_type: EvidenceFileType;
  file_size: number;
  sha256_hash: string;
  storage_reference: string;
  integrity_status: IntegrityStatus;
  uploaded_at: string;
  last_verified_at: string | null;
  is_processed: boolean;
  latest_run_status: string | null;
  active_runs_count: number;
  superseded_runs_count: number;
  normalized_events_count: number;
  auth_events_count: number;
  non_auth_events_count: number;
  rejected_records_count: number;
  conflict_events_count: number;
  integrity_checks_count: number;
}

export interface ExplorerEvidenceListResponse {
  items: ExplorerEvidenceListItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  sort_by: ExplorerSortBy;
  sort_order: SortOrder;
}

export interface ExplorerDetectionRef {
  finding_id: string;
  rule_id: string;
  rule_name: string;
  finding_type: string;
  severity: string;
  title: string;
  account: string | null;
  first_seen_utc: string;
  last_seen_utc: string;
  supporting_event_ids: string[];
}

export interface ExplorerCorrelationGroupRef {
  group_id: string;
  title: string;
  account: string;
  host: string;
  source_ip: string;
  event_count: number;
  first_seen_utc: string;
  last_seen_utc: string;
  event_ids: string[];
}

export interface ExplorerCorrelationLinkRef {
  correlation_id: string;
  rule_id: string;
  relationship_type: string;
  confidence_tier: string;
  title: string;
  source_event_id: string;
  target_event_id: string | null;
}

export interface ExplorerEvidenceDetailResponse {
  evidence: ExplorerEvidenceListItem;
  case: {
    id: string;
    title: string;
    status: CaseStatus;
    description: string;
    investigation_scope: string;
    source_information: string;
  };
  hash_context_note: string;
  access_control_note: string;
  timeline_summary: {
    total_events: number;
    auth_events: number;
    non_auth_events: number;
    earliest_timestamp_utc: string | null;
    latest_timestamp_utc: string | null;
  };
  processing_runs: LogProcessingRun[];
  integrity_history: IntegrityHistoryItem[];
  integrity_history_total: number;
  detection_findings: ExplorerDetectionRef[];
  correlation_groups: ExplorerCorrelationGroupRef[];
  correlation_links: ExplorerCorrelationLinkRef[];
  correlation_links_total: number;
  recent_activities: ActivityLogRecord[];
  uncertainty_notes: string[];
}

export interface ExplorerPreviewResponse {
  evidence_id: string;
  case_id: string;
  original_filename: string;
  file_type: EvidenceFileType;
  file_size: number;
  storage_reference: string;
  recorded_sha256: string;
  db_integrity_status: IntegrityStatus;
  db_last_verified_at: string | null;
  file_state: ExplorerFileState;
  observed_bytes_sha256: string | null;
  matches_recorded_sha256: boolean | null;
  preview_mode: ExplorerPreviewMode;
  hash_comparison_note: string;
  encoding: string;
  columns: string[];
  rows: string[][];
  json_items: unknown[];
  json_structure_note: string | null;
  raw_excerpt: string;
  raw_excerpt_bytes: number;
  max_raw_bytes: number;
  truncated: boolean;
  parse_warning: string | null;
  page: number;
  page_size: number;
  total_rows_or_items: number;
  total_pages: number;
}
