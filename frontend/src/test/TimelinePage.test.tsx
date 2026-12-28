import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const evId = '0d465e22-645f-4afc-9517-bb55fc5fd341';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Phase 2 timeline test case.',
  investigation_scope: 'Workstation WS-104.',
  source_information: 'Phase 2 Module 5 suite',
  status: 'active',
  evidence_count: 2,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const sampleEvidence = {
  id: evId,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'synthetic_unauthorized_access_evidence.json',
  file_type: 'json',
  file_size: 4774,
  sha256_hash: 'a'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/${evId}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T00:10:00Z',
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
  checked_at: '2026-12-25T04:00:00Z',
};

const timelinePayload = {
  case: { id: caseId, title: sampleCase.title, status: 'active' },
  items: [
    {
      id: 'row-1',
      ingestion_run_id: 'run-1',
      run_is_superseded: false,
      case_id: caseId,
      external_case_id: 'fae28314',
      timestamp_utc: '2026-12-20T18:42:11Z',
      raw_timestamp: '2026-12-20T20:42:11+02:00',
      has_timezone_difference: true,
      event_id: 'AUTH-1001',
      host: 'WS-104',
      account: 'EMP-204',
      source_ip: '203.0.113.24',
      action: 'interactive_login',
      outcome: 'failed',
      event_type: 'login',
      event_category: 'auth',
      resource: 'workstation',
      details: 'Invalid password attempt.',
      duplicate_status: 'unique',
      duplicate_of_event_id: null,
      canonical_fingerprint: 'c'.repeat(64),
      conflict_details: null,
      warnings: [],
      evidence_id: evId,
      original_filename: sampleEvidence.original_filename,
      evidence_file_type: 'json',
      evidence_storage_reference: sampleEvidence.storage_reference,
      evidence_sha256: 'a'.repeat(64),
      current_recorded_sha256: 'a'.repeat(64),
      hash_matches_current_baseline: true,
      evidence_integrity_status: 'verified',
      evidence_last_verified_at: '2026-12-25T00:10:00Z',
      source_row_or_index: 'json_index=0',
      record_index: 0,
      record_origin: 'original',
      source_reference: 'original_json_index=0',
      created_at: '2026-12-25T00:05:00Z',
    },
    {
      id: 'row-2',
      ingestion_run_id: 'run-1',
      run_is_superseded: false,
      case_id: caseId,
      external_case_id: 'fae28314',
      timestamp_utc: '2026-12-20T18:47:29Z',
      raw_timestamp: '2026-12-20T18:47:29Z',
      has_timezone_difference: false,
      event_id: 'AUTH-1001',
      host: 'WS-104',
      account: 'EMP-204',
      source_ip: null,
      action: 'interactive_login',
      outcome: 'success',
      event_type: 'login',
      event_category: 'auth',
      resource: 'workstation',
      details: 'Conflicting login success.',
      duplicate_status: 'conflict',
      duplicate_of_event_id: 'row-1',
      canonical_fingerprint: 'd'.repeat(64),
      conflict_details: "Conflict on event_id 'AUTH-1001': outcome ('success' vs baseline 'failed')",
      warnings: [],
      evidence_id: evId,
      original_filename: sampleEvidence.original_filename,
      evidence_file_type: 'json',
      evidence_storage_reference: sampleEvidence.storage_reference,
      evidence_sha256: 'a'.repeat(64),
      current_recorded_sha256: 'a'.repeat(64),
      hash_matches_current_baseline: true,
      evidence_integrity_status: 'mismatch',
      evidence_last_verified_at: '2026-12-25T00:20:00Z',
      source_row_or_index: 'json_index=1',
      record_index: 1,
      record_origin: 'original',
      source_reference: 'original_json_index=1',
      created_at: '2026-12-25T00:05:00Z',
    },
  ],
  summary: {
    total_matching_events: 2,
    earliest_timestamp_utc: '2026-12-20T18:42:11Z',
    latest_timestamp_utc: '2026-12-20T18:47:29Z',
    success_count: 1,
    failed_count: 1,
    denied_count: 0,
    blocked_count: 0,
    other_outcome_count: 0,
    auth_count: 2,
    non_auth_count: 0,
    unique_count: 1,
    exact_duplicate_count: 0,
    equivalent_duplicate_count: 0,
    conflict_count: 1,
    case_rejected_records_count: 2,
    case_non_auth_events_count: 7,
    case_unprocessed_evidence_count: 1,
    unprocessed_evidence_filenames: ['synthetic_unauthorized_access_evidence.csv'],
    case_failed_runs_count: 0,
    case_flagged_evidence_count: 1,
    flagged_evidence_filenames: [sampleEvidence.original_filename],
    case_superseded_runs_count: 1,
  },
  facets: {
    accounts: ['EMP-204'],
    source_ips: ['203.0.113.24'],
    event_types: ['login', 'logout'],
    outcomes: ['failed', 'success'],
    evidence_sources: [
      {
        id: evId,
        original_filename: sampleEvidence.original_filename,
        file_type: 'json',
        integrity_status: 'mismatch',
        event_count: 2,
      },
    ],
  },
  total: 2,
  page: 1,
  page_size: 50,
  total_pages: 1,
  sort_order: 'asc',
  event_category: 'auth',
  include_superseded: false,
};

describe('Phase 2 Module 5 — Incident Timeline Reconstruction UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders chronological timeline with uncertainty banners, raw timestamps, conflict alerts, and traceability dialogs', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/timeline`)) {
        return new Response(JSON.stringify(timelinePayload), { status: 200 });
      }
      if (url.includes(`/api/evidence/${evId}/integrity/history`)) {
        return new Response(
          JSON.stringify({ items: [], total: 0, page: 1, page_size: 5, total_pages: 0 }),
          { status: 200 }
        );
      }
      if (url.includes(`/api/evidence/${evId}`)) {
        return new Response(JSON.stringify(sampleEvidence), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/timeline?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Incident Timeline Reconstruction' })
    ).toBeInTheDocument();

    // Uncertainty & completeness notices are visible
    expect(await screen.findByText(/synthetic_unauthorized_access_evidence\.csv/)).toBeInTheDocument();
    expect(screen.getByText(/2 rejected record\(s\)/i)).toBeInTheDocument();
    expect(screen.getByText(/7 non-authentication event\(s\)/i)).toBeInTheDocument();
    expect(screen.getByText(/1 conflicting event record\(s\)/i)).toBeInTheDocument();
    expect(screen.getByText(/1 superseded processing run\(s\)/i)).toBeInTheDocument();
    expect(screen.getByText(/currently flagged mismatch or missing/i)).toBeInTheDocument();

    // Timeline rail shows converted raw timestamp, missing IP text, and conflict diff
    const rail = screen.getByRole('region', { name: 'Chronological incident timeline' });
    expect(within(rail).getByText('Offset Converted')).toBeInTheDocument();
    expect(within(rail).getByText('2026-12-20T20:42:11+02:00')).toBeInTheDocument();
    expect(within(rail).getByText('Not recorded')).toBeInTheDocument();
    expect(within(rail).getByText(/Conflicting Record \(Not Merged\)/i)).toBeInTheDocument();
    expect(within(rail).getAllByText(/DB baseline hash comparison only/i).length).toBeGreaterThanOrEqual(1);

    // Open Event Provenance dialog (LogEventDetailDialog)
    const provenanceButtons = within(rail).getAllByRole('button', { name: 'Event Provenance' });
    fireEvent.click(provenanceButtons[0]);
    expect(await screen.findByText('Evidence Traceability & Provenance')).toBeInTheDocument();
    expect(screen.getByText('original_json_index=0')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));

    // Open Inspect Evidence dialog (EvidenceDetailDialog)
    const inspectButtons = within(rail).getAllByRole('button', { name: 'Inspect Evidence' });
    fireEvent.click(inspectButtons[0]);
    expect(await screen.findByText(/Previous Verification History/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Evidence artifact details' })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));
  });

  it('sends filter and sort parameters and validates invalid timestamp range locally', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/timeline`)) {
        return new Response(
          JSON.stringify({
            ...timelinePayload,
            items: [],
            total: 0,
            total_pages: 0,
            summary: { ...timelinePayload.summary, total_matching_events: 0 },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/timeline?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Incident Timeline Reconstruction' })
    ).toBeInTheDocument();
    // Wait for dynamic facet options from the initial /timeline response before filtering
    expect(await screen.findByRole('option', { name: 'EMP-204' })).toBeInTheDocument();

    // Sort newest first & filter account + category
    fireEvent.click(screen.getByRole('button', { name: /Switch to newest-first ordering/i }));
    fireEvent.change(screen.getByLabelText('Event category'), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText('Account'), { target: { value: 'EMP-204' } });

    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        calls.some(
          (u) =>
            u.includes(`/api/cases/${caseId}/timeline`) &&
            u.includes('sort_order=desc') &&
            u.includes('account=EMP-204')
        )
      ).toBe(true);
    });

    // Missing timezone validation
    fireEvent.change(screen.getByLabelText('Start time (ISO-8601 + TZ)'), {
      target: { value: '2026-12-20T18:00:00' },
    });
    expect(await screen.findByText(/missing a required timezone offset/i)).toBeInTheDocument();

    // start > end validation
    fireEvent.change(screen.getByLabelText('Start time (ISO-8601 + TZ)'), {
      target: { value: '2026-12-22T00:00:00Z' },
    });
    fireEvent.change(screen.getByLabelText('End time (ISO-8601 + TZ)'), {
      target: { value: '2026-12-20T00:00:00Z' },
    });
    expect(
      await screen.findByText('Start time must be earlier than or equal to end time.')
    ).toBeInTheDocument();

    // Clear filters recovers cleanly
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.queryByText('Invalid timestamp range')).not.toBeInTheDocument();
  });

  it('reads initial account query parameter, syncs selection to URL, and clears it cleanly', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/timeline`)) {
        return new Response(JSON.stringify(timelinePayload), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/timeline?caseId=${caseId}&account=EMP-204`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Incident Timeline Reconstruction' })
    ).toBeInTheDocument();

    const accountSelect = screen.getByLabelText('Account') as HTMLSelectElement;
    expect(accountSelect.value).toBe('EMP-204');

    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        calls.some(
          (u) => u.includes(`/api/cases/${caseId}/timeline`) && u.includes('account=EMP-204')
        )
      ).toBe(true);
    });

    // Changing back to All accounts removes account from URL and triggers unfiltered request
    fireEvent.change(accountSelect, { target: { value: 'all' } });
    expect(window.location.search).not.toContain('account=');
    await waitFor(() => {
      const calls = fetchSpy.mock.calls.filter(([u]) =>
        String(u).includes(`/api/cases/${caseId}/timeline`)
      );
      expect(String(calls[calls.length - 1][0])).not.toContain('account=');
    });
  });
});
