import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const evidenceId = '91008646-3ab3-40d8-9d8f-2fc51360d56a';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Phase 1 log processing test case.',
  investigation_scope: 'Workstation WS-104.',
  source_information: 'Phase 1 suite',
  status: 'active',
  evidence_count: 1,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const sampleEvidence = {
  id: evidenceId,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'auth_events_v1.csv',
  file_type: 'csv',
  file_size: 5127,
  sha256_hash: 'f4656edbf00e9977dd8be4e38cd7c227244b596707d6bdfcf8a02ec05519f7b0',
  storage_reference: `vault://evidence/${caseId}/${evidenceId}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T00:00:00Z',
};

const sampleRun = {
  id: 'run-1',
  case_id: caseId,
  evidence_id: evidenceId,
  original_filename: 'auth_events_v1.csv',
  evidence_sha256: sampleEvidence.sha256_hash,
  duplicate_scope: 'within_evidence',
  status: 'completed_with_errors',
  is_superseded: false,
  superseded_by_run_id: null,
  superseded_at: null,
  detected_schema: 'phase1_v1',
  external_case_id: 'fae28314',
  external_case_title: null,
  total_records: 3,
  auth_accepted_count: 2,
  non_auth_count: 1,
  rejected_count: 1,
  unique_count: 1,
  exact_duplicate_count: 0,
  equivalent_duplicate_count: 0,
  conflict_count: 1,
  warning_count: 1,
  warnings: [
    {
      code: 'external_case_prefix_match',
      message: "Evidence declares short external case reference 'fae28314'.",
    },
  ],
  error_summary: '1 record(s) rejected during validation.',
  started_at: '2026-12-25T03:00:00Z',
  completed_at: '2026-12-25T03:00:01Z',
};

const sampleAuthEvent = {
  id: 'ev-row-1',
  ingestion_run_id: 'run-1',
  case_id: caseId,
  evidence_id: evidenceId,
  original_filename: 'auth_events_v1.csv',
  evidence_sha256: sampleEvidence.sha256_hash,
  source_row_or_index: 'csv_line=2',
  record_index: 0,
  external_case_id: 'fae28314',
  event_id: 'AUTH-1001',
  timestamp_utc: '2026-12-20T18:42:11Z',
  raw_timestamp: '2026-12-20T18:42:11Z',
  host: 'WS-104',
  account: 'EMP-204',
  source_ip: '203.0.113.24',
  action: 'interactive_login',
  outcome: 'failed',
  event_type: 'login',
  event_category: 'auth',
  resource: 'workstation',
  details: 'Failed authentication.',
  record_origin: 'original',
  source_reference: 'original_csv_line=2;original_json_index=0',
  duplicate_status: 'unique',
  duplicate_of_event_id: null,
  canonical_fingerprint: 'c'.repeat(64),
  conflict_details: null,
  warnings: [],
  created_at: '2026-12-25T03:00:01Z',
};

const sampleConflictEvent = {
  ...sampleAuthEvent,
  id: 'ev-row-2',
  source_row_or_index: 'csv_line=3',
  record_index: 1,
  outcome: 'success',
  duplicate_status: 'conflict',
  duplicate_of_event_id: 'ev-row-1',
  conflict_details: "Conflict on event_id 'AUTH-1001': outcome ('success' vs baseline 'failed')",
};

const sampleNonAuthEvent = {
  ...sampleAuthEvent,
  id: 'ev-row-3',
  event_id: 'FILE-2004',
  action: 'read',
  outcome: 'denied',
  event_type: 'file_access',
  event_category: 'non_auth',
  resource: 'Legal/Contract_Draft.pdf',
};

const sampleRejected = {
  id: 'rej-1',
  ingestion_run_id: 'run-1',
  case_id: caseId,
  evidence_id: evidenceId,
  original_filename: 'test_malformed.csv',
  evidence_sha256: sampleEvidence.sha256_hash,
  source_row_or_index: 'csv_line=5',
  record_index: 3,
  raw_event_id: 'BAD-04',
  error_codes: ['missing_timezone'],
  error_messages: ["Timestamp '2026-12-22T10:00:00' is missing a required timezone offset or 'Z'."],
  raw_record: { event_id: 'BAD-04' },
  created_at: '2026-12-25T03:00:01Z',
};

const healthPayload = {
  status: 'healthy',
  app_name: 'Evidence-Grounded AI Digital Forensics',
  app_stage: 'Stage 0 Foundation',
  version: '0.1.0',
  backend: 'online',
  database: 'connected',
  database_engine: 'SQLite',
  storage: {
    vault_mode: 'isolated_local_storage',
    allowed_formats: ['CSV', 'JSON'],
    max_upload_size_mb: 10,
    hash_algorithm: 'SHA-256',
    encryption_at_rest: false,
    integrity_note: 'Integrity check only.',
  },
  checked_at: '2026-12-25T03:00:00Z',
};

describe('Phase 1 Person 3 — Log Processing UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('triggers explicit log processing and displays normalized events, conflicts, non-auth records, rejected records, and provenance', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/cases?') || url.endsWith('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/evidence`)) {
        return new Response(JSON.stringify({ items: [sampleEvidence], total: 1 }), { status: 200 });
      }
      if (url.includes(`/api/evidence/${evidenceId}/process`) && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            run: sampleRun,
            message: 'Processed 3 record(s): 2 auth, 1 non-auth, 1 rejected, 1 conflict(s).',
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/api/evidence/${evidenceId}`) && !url.includes('/logs')) {
        return new Response(JSON.stringify(sampleEvidence), { status: 200 });
      }
      if (url.includes('/logs/runs')) {
        return new Response(JSON.stringify({ items: [sampleRun], total: 1 }), { status: 200 });
      }
      if (url.includes('/logs/events')) {
        const items = url.includes('event_category=non_auth')
          ? [sampleNonAuthEvent]
          : [sampleAuthEvent];
        return new Response(
          JSON.stringify({
            items,
            total: 1,
            page: 1,
            page_size: 25,
            total_pages: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes('/logs/rejected')) {
        return new Response(
          JSON.stringify({
            items: [sampleRejected],
            total: 1,
            page: 1,
            page_size: 25,
            total_pages: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes('/logs/conflicts')) {
        return new Response(
          JSON.stringify({
            items: [sampleConflictEvent],
            total: 1,
            page: 1,
            page_size: 25,
            total_pages: 1,
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/logs?caseId=${caseId}&evidenceId=${evidenceId}`);
    render(<App />);

    expect(await screen.findByText('Log Processing & Normalization')).toBeInTheDocument();
    expect(await screen.findByText('AUTH-1001')).toBeInTheDocument();
    expect(screen.getByText(/external_case_prefix_match/)).toBeInTheDocument();

    // Trigger explicit POST /process
    fireEvent.click(screen.getByRole('button', { name: 'Process Evidence Logs' }));
    await waitFor(() => {
      const calls = fetchSpy.mock.calls;
      expect(
        calls.some(
          ([u, opts]) =>
            String(u).includes(`/evidence/${evidenceId}/process`) && opts?.method === 'POST'
        )
      ).toBe(true);
    });

    // Open provenance dialog
    fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(await screen.findByText('Evidence Traceability & Provenance')).toBeInTheDocument();
    expect(screen.getByText('original_csv_line=2;original_json_index=0')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));

    // Inspect Conflicts tab
    fireEvent.click(screen.getByRole('tab', { name: /Duplicates & Conflicts/i }));
    const conflictsTable = await screen.findByRole('region', {
      name: 'Normalized log events table',
    });
    expect(within(conflictsTable).getByText('Conflict')).toBeInTheDocument();

    // Inspect Non-Auth tab
    fireEvent.click(screen.getByRole('tab', { name: /Non-Auth Events/i }));
    expect(await screen.findByText('FILE-2004')).toBeInTheDocument();

    // Inspect Rejected Records tab
    fireEvent.click(screen.getByRole('tab', { name: /Rejected Records/i }));
    expect(await screen.findByText('missing_timezone')).toBeInTheDocument();
    expect(screen.getByText('BAD-04')).toBeInTheDocument();
  });

  it('displays integrity gate warning and surfaces 409 block for mismatch evidence', async () => {
    const mismatchEvidence = { ...sampleEvidence, integrity_status: 'mismatch' };
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/cases?') || url.endsWith('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/evidence`)) {
        return new Response(JSON.stringify({ items: [mismatchEvidence], total: 1 }), {
          status: 200,
        });
      }
      if (url.includes(`/api/evidence/${evidenceId}/process`) && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            error_code: 'conflict',
            message: "Processing blocked: evidence integrity status is 'mismatch'.",
          }),
          { status: 409 }
        );
      }
      if (url.includes(`/api/evidence/${evidenceId}`) && !url.includes('/logs')) {
        return new Response(JSON.stringify(mismatchEvidence), { status: 200 });
      }
      return new Response(
        JSON.stringify({ items: [], total: 0, page: 1, page_size: 25, total_pages: 0 }),
        { status: 200 }
      );
    });

    window.history.pushState({}, '', `/logs?caseId=${caseId}&evidenceId=${evidenceId}`);
    render(<App />);

    expect(await screen.findByText(/Integrity gate active:/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Process Evidence Logs' }));
    const blockedAlerts = await screen.findAllByText(
      "Processing blocked: evidence integrity status is 'mismatch'."
    );
    expect(blockedAlerts.length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Processing blocked')).toBeInTheDocument();
  });

  it('disables processing button and shows read-only notice for archived cases', async () => {
    const archivedCase = { ...sampleCase, status: 'archived' };
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/cases?') || url.endsWith('/api/cases')) {
        return new Response(JSON.stringify({ items: [archivedCase], total: 1 }), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/evidence`)) {
        return new Response(JSON.stringify({ items: [sampleEvidence], total: 1 }), {
          status: 200,
        });
      }
      if (url.includes(`/api/evidence/${evidenceId}`) && !url.includes('/logs')) {
        return new Response(JSON.stringify(sampleEvidence), { status: 200 });
      }
      return new Response(
        JSON.stringify({ items: [], total: 0, page: 1, page_size: 25, total_pages: 0 }),
        { status: 200 }
      );
    });

    window.history.pushState({}, '', `/logs?caseId=${caseId}&evidenceId=${evidenceId}`);
    render(<App />);

    expect(
      await screen.findByText(/Archived case \(read-only for processing\):/i)
    ).toBeInTheDocument();
    const btn = screen.getByRole('button', { name: 'Processing Disabled (Archived)' });
    expect(btn).toBeDisabled();
  });
});
