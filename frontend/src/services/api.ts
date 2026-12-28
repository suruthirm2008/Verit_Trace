import type {
  ActivityLogListResponse,
  ApiErrorBody,
  ApiErrorDetail,
  BatchEvidenceUploadResponse,
  CaseCreatePayload,
  CaseIntegrityVerifyResponse,
  CaseListResponse,
  CaseUpdatePayload,
  CorrelationReportResponse,
  CorrelationThresholds,
  DashboardSummary,
  DetectionReportResponse,
  DetectionThresholds,
  EvidenceListResponse,
  EvidenceManifest,
  EvidenceRecord,
  EvidenceVerificationResult,
  ExplorerEvidenceDetailResponse,
  ExplorerEvidenceListResponse,
  ExplorerPreviewResponse,
  ExplorerProcessedState,
  ExplorerSortBy,
  HealthResponse,
  IntegrityHistoryListResponse,
  InvestigationCase,
  LogProcessingRunListResponse,
  NormalizedEventListResponse,
  ProcessEvidenceResponse,
  RejectedLogRecordListResponse,
  SortOrder,
  TimelineCategoryFilter,
  TimelineResponse,
  TimelineSortOrder,
} from '../types/api';

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, '') || '/api';

export class ApiClientError extends Error {
  status: number;
  errorCode: string;
  details?: ApiErrorDetail[];

  constructor(message: string, status: number, errorCode = 'request_error', details?: ApiErrorDetail[]) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.errorCode = errorCode;
    this.details = details;
  }
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init.body instanceof FormData ? {} : init.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init.headers || {}),
      },
    });
  } catch {
    throw new ApiClientError(
      'Unable to reach the backend server. Ensure the FastAPI service is running on port 8000.',
      0,
      'network_error'
    );
  }

  if (!response.ok) {
    let body: ApiErrorBody = {};
    try {
      body = (await response.json()) as ApiErrorBody;
    } catch {
      // Non-JSON error response
    }
    const message = body.message || `Request failed with status ${response.status}.`;
    throw new ApiClientError(message, response.status, body.error_code || 'http_error', body.details);
  }

  return (await response.json()) as T;
}

function toQueryString(params: Record<string, string | number | undefined>): string {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([key, val]) => {
    if (val !== undefined && val !== '' && val !== 'all') {
      sp.set(key, String(val));
    }
  });
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

export const api = {
  health: () => requestJson<HealthResponse>('/health'),

  dashboardSummary: () => requestJson<DashboardSummary>('/dashboard/summary'),

  // Cases
  listCases: (
    params: {
      search?: string;
      status?: string;
      sort_by?: string;
      sort_order?: string;
      page?: number;
      page_size?: number;
      limit?: number;
      offset?: number;
    } = {}
  ) => requestJson<CaseListResponse>(`/cases${toQueryString(params)}`),

  getCase: (caseId: string) => requestJson<InvestigationCase>(`/cases/${encodeURIComponent(caseId)}`),

  createCase: (payload: CaseCreatePayload) =>
    requestJson<InvestigationCase>('/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateCase: (caseId: string, payload: CaseUpdatePayload) =>
    requestJson<InvestigationCase>(`/cases/${encodeURIComponent(caseId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  archiveCase: (caseId: string) =>
    requestJson<InvestigationCase>(`/cases/${encodeURIComponent(caseId)}/archive`, {
      method: 'PATCH',
    }),

  // Evidence
  listEvidence: (params: {
    case_id?: string;
    file_type?: string;
    integrity_status?: string;
    search?: string;
    limit?: number;
  } = {}) => requestJson<EvidenceListResponse>(`/evidence${toQueryString(params)}`),

  listCaseEvidence: (caseId: string) =>
    requestJson<EvidenceListResponse>(`/cases/${encodeURIComponent(caseId)}/evidence`),

  getEvidence: (evidenceId: string) =>
    requestJson<EvidenceRecord>(`/evidence/${encodeURIComponent(evidenceId)}`),

  uploadEvidence: (caseId: string, file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    return requestJson<EvidenceRecord>(`/cases/${encodeURIComponent(caseId)}/evidence`, {
      method: 'POST',
      body: formData,
    });
  },

  uploadEvidenceBatch: (caseId: string, files: File[]) => {
    const formData = new FormData();
    files.forEach((file) => formData.append('files', file));
    return requestJson<BatchEvidenceUploadResponse>(
      `/cases/${encodeURIComponent(caseId)}/evidence/batch`,
      {
        method: 'POST',
        body: formData,
      }
    );
  },

  verifyEvidence: (evidenceId: string) =>
    requestJson<EvidenceVerificationResult>(`/evidence/${encodeURIComponent(evidenceId)}/verify`, {
      method: 'POST',
    }),

  // Evidence Integrity, History & Manifests (Phase 1 — Person 4)
  verifyCaseIntegrity: (caseId: string) =>
    requestJson<CaseIntegrityVerifyResponse>(
      `/cases/${encodeURIComponent(caseId)}/integrity/verify`,
      {
        method: 'POST',
      }
    ),

  listCaseIntegrityHistory: (
    caseId: string,
    params: {
      evidence_id?: string;
      check_outcome?: string;
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<IntegrityHistoryListResponse>(
      `/cases/${encodeURIComponent(caseId)}/integrity/history${toQueryString(params)}`
    ),

  listEvidenceIntegrityHistory: (
    evidenceId: string,
    params: { page?: number; page_size?: number } = {}
  ) =>
    requestJson<IntegrityHistoryListResponse>(
      `/evidence/${encodeURIComponent(evidenceId)}/integrity/history${toQueryString(params)}`
    ),

  getCaseManifest: (caseId: string) =>
    requestJson<EvidenceManifest>(
      `/cases/${encodeURIComponent(caseId)}/integrity/manifest?format=json&download=false`
    ),

  downloadCaseManifest: async (caseId: string, format: 'json' | 'sha256sums') => {
    let response: Response;
    try {
      response = await fetch(
        `${API_BASE}/cases/${encodeURIComponent(caseId)}/integrity/manifest?format=${encodeURIComponent(
          format
        )}&download=true`,
        {
          headers: {
            Accept: format === 'json' ? 'application/json' : 'text/plain',
          },
        }
      );
    } catch {
      throw new ApiClientError(
        'Unable to reach the backend server. Ensure the FastAPI service is running on port 8000.',
        0,
        'network_error'
      );
    }

    if (!response.ok) {
      let body: ApiErrorBody = {};
      try {
        body = (await response.json()) as ApiErrorBody;
      } catch {
        // Non-JSON response
      }
      throw new ApiClientError(
        body.message || `Manifest download failed with status ${response.status}.`,
        response.status,
        body.error_code || 'http_error',
        body.details
      );
    }

    const blob = await response.blob();
    const shortCase = caseId.slice(0, 8);
    const filename =
      format === 'sha256sums'
        ? `case-${shortCase}-SHA256SUMS.txt`
        : `case-${shortCase}-manifest.json`;
    return { blob, filename };
  },

  // Activity
  listActivity: (params: { case_id?: string; action?: string; search?: string; limit?: number } = {}) =>
    requestJson<ActivityLogListResponse>(`/activity${toQueryString(params)}`),

  // Log Processing & Normalization (Phase 1 — Person 3)
  processEvidenceLogs: (evidenceId: string) =>
    requestJson<ProcessEvidenceResponse>(`/evidence/${encodeURIComponent(evidenceId)}/process`, {
      method: 'POST',
    }),

  listEvidenceLogRuns: (evidenceId: string, includeSuperseded = true) =>
    requestJson<LogProcessingRunListResponse>(
      `/evidence/${encodeURIComponent(evidenceId)}/logs/runs${toQueryString({
        include_superseded: String(includeSuperseded),
      })}`
    ),

  listCaseLogRuns: (caseId: string, includeSuperseded = true) =>
    requestJson<LogProcessingRunListResponse>(
      `/cases/${encodeURIComponent(caseId)}/logs/runs${toQueryString({
        include_superseded: String(includeSuperseded),
      })}`
    ),

  listCaseLogEvents: (
    caseId: string,
    params: {
      evidence_id?: string;
      run_id?: string;
      event_category?: string;
      outcome?: string;
      duplicate_status?: string;
      search?: string;
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<NormalizedEventListResponse>(
      `/cases/${encodeURIComponent(caseId)}/logs/events${toQueryString(params)}`
    ),

  listCaseRejectedLogs: (
    caseId: string,
    params: {
      evidence_id?: string;
      run_id?: string;
      search?: string;
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<RejectedLogRecordListResponse>(
      `/cases/${encodeURIComponent(caseId)}/logs/rejected${toQueryString(params)}`
    ),

  listCaseLogConflicts: (
    caseId: string,
    params: {
      evidence_id?: string;
      run_id?: string;
      duplicate_status?: string;
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<NormalizedEventListResponse>(
      `/cases/${encodeURIComponent(caseId)}/logs/conflicts${toQueryString(params)}`
    ),

  // Incident Timeline Reconstruction (Phase 2 — Module 5, Person 2)
  getCaseTimeline: (
    caseId: string,
    params: {
      start_time?: string;
      end_time?: string;
      evidence_id?: string;
      account?: string;
      source_ip?: string;
      event_type?: string;
      outcome?: string;
      event_category?: TimelineCategoryFilter;
      duplicate_status?: string;
      search?: string;
      sort_order?: TimelineSortOrder;
      include_superseded?: boolean;
      page?: number;
      page_size?: number;
    } = {}
  ) => {
    const query: Record<string, string | number | undefined> = {
      start_time: params.start_time,
      end_time: params.end_time,
      evidence_id: params.evidence_id,
      account: params.account,
      source_ip: params.source_ip,
      event_type: params.event_type,
      outcome: params.outcome,
      event_category: params.event_category,
      duplicate_status: params.duplicate_status,
      search: params.search,
      sort_order: params.sort_order,
      include_superseded:
        params.include_superseded !== undefined ? String(params.include_superseded) : undefined,
      page: params.page,
      page_size: params.page_size,
    };
    return requestJson<TimelineResponse>(
      `/cases/${encodeURIComponent(caseId)}/timeline${toQueryString(query)}`
    );
  },

  // Suspicious Activity Detection (Phase 2 — Module 6, Person 1)
  getCaseDetections: (
    caseId: string,
    params: {
      severity?: string;
      rule_id?: string;
      account?: string;
      source_ip?: string;
      evidence_id?: string;
      search?: string;
      include_superseded?: boolean;
      thresholds?: Partial<DetectionThresholds>;
    } = {}
  ) => {
    const query: Record<string, string | number | undefined> = {
      severity: params.severity,
      rule_id: params.rule_id,
      account: params.account,
      source_ip: params.source_ip,
      evidence_id: params.evidence_id,
      search: params.search,
      include_superseded:
        params.include_superseded !== undefined ? String(params.include_superseded) : undefined,
      ...(params.thresholds || {}),
    };
    return requestJson<DetectionReportResponse>(
      `/cases/${encodeURIComponent(caseId)}/detections${toQueryString(query)}`
    );
  },

  // Event Correlation (Phase 2 — Module 7, Person 3)
  getCaseCorrelations: (
    caseId: string,
    params: {
      confidence_tier?: string;
      rule_id?: string;
      account?: string;
      source_ip?: string;
      host?: string;
      resource?: string;
      evidence_id?: string;
      search?: string;
      include_superseded?: boolean;
      include_contextual_markers?: boolean;
      thresholds?: Partial<CorrelationThresholds>;
    } = {}
  ) => {
    const query: Record<string, string | number | undefined> = {
      confidence_tier: params.confidence_tier,
      rule_id: params.rule_id,
      account: params.account,
      source_ip: params.source_ip,
      host: params.host,
      resource: params.resource,
      evidence_id: params.evidence_id,
      search: params.search,
      include_superseded:
        params.include_superseded !== undefined ? String(params.include_superseded) : undefined,
      include_contextual_markers:
        params.include_contextual_markers !== undefined
          ? String(params.include_contextual_markers)
          : undefined,
      ...(params.thresholds || {}),
    };
    return requestJson<CorrelationReportResponse>(
      `/cases/${encodeURIComponent(caseId)}/correlations${toQueryString(query)}`
    );
  },

  // Evidence Explorer (Phase 2 — Module 8, Person 4 — Read-only, no raw download)
  listExplorerEvidence: (
    params: {
      case_id?: string;
      file_type?: string;
      integrity_status?: string;
      processed_state?: ExplorerProcessedState;
      search?: string;
      sort_by?: ExplorerSortBy;
      sort_order?: SortOrder;
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<ExplorerEvidenceListResponse>(`/explorer/evidence${toQueryString(params)}`),

  getExplorerEvidence: (evidenceId: string, caseId?: string) =>
    requestJson<ExplorerEvidenceDetailResponse>(
      `/explorer/evidence/${encodeURIComponent(evidenceId)}${toQueryString({
        case_id: caseId,
      })}`
    ),

  previewExplorerEvidence: (
    evidenceId: string,
    params: {
      case_id?: string;
      mode?: 'auto' | 'structured' | 'raw';
      page?: number;
      page_size?: number;
    } = {}
  ) =>
    requestJson<ExplorerPreviewResponse>(
      `/explorer/evidence/${encodeURIComponent(evidenceId)}/preview${toQueryString(params)}`
    ),
};
