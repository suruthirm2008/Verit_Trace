import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const evId = '91008646-3ab3-40d8-9d8f-2fc51360d56a';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Module 8 Explorer test case.',
  investigation_scope: 'CSV and JSON artifacts.',
  source_information: 'Phase 2 Module 8 suite',
  status: 'active',
  evidence_count: 1,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const listItem = {
  id: evId,
  case_id: caseId,
  case_title: sampleCase.title,
  case_status: 'active',
  original_filename: 'auth_events_v1.csv',
  file_type: 'csv',
  file_size: 5127,
  sha256_hash: 'a'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/${evId}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T00:10:00Z',
  is_processed: true,
  latest_run_status: 'completed',
  active_runs_count: 1,
  superseded_runs_count: 0,
  normalized_events_count: 24,
  auth_events_count: 24,
  non_auth_events_count: 0,
  rejected_records_count: 0,
  conflict_events_count: 0,
  integrity_checks_count: 1,
};

const detailPayload = {
  evidence: listItem,
  case: {
    id: caseId,
    title: sampleCase.title,
    status: 'active',
    description: sampleCase.description,
    investigation_scope: sampleCase.investigation_scope,
    source_information: sampleCase.source_information,
  },
  hash_context_note: 'Recorded SHA-256 is the upload baseline.',
  access_control_note: 'User authentication and RBAC are not yet implemented.',
  timeline_summary: {
    total_events: 24,
    auth_events: 24,
    non_auth_events: 0,
    earliest_timestamp_utc: '2026-12-20T18:42:11Z',
    latest_timestamp_utc: '2026-12-23T00:00:07Z',
  },
  processing_runs: [],
  integrity_history: [
    {
      id: 'chk-1',
      case_id: caseId,
      evidence_id: evId,
      original_filename: 'auth_events_v1.csv',
      recorded_sha256: 'a'.repeat(64),
      computed_sha256: 'a'.repeat(64),
      matches: true,
      check_outcome: 'verified',
      trigger_source: 'single_verify',
      details: 'Matched baseline.',
      checked_at: '2026-12-25T00:10:00Z',
    },
  ],
  integrity_history_total: 1,
  detection_findings: [
    {
      finding_id: 'fnd-1234567890abcdef',
      rule_id: 'AUTH-R2',
      rule_name: 'Failed Attempts Followed by Successful Login',
      finding_type: 'behavioral_indicator',
      severity: 'high',
      title: '2 failed login(s) followed by success for EMP-204',
      account: 'EMP-204',
      first_seen_utc: '2026-12-20T18:42:11Z',
      last_seen_utc: '2026-12-20T18:47:29Z',
      supporting_event_ids: ['AUTH-1001', 'AUTH-1002', 'AUTH-1003'],
    },
  ],
  correlation_groups: [],
  correlation_links: [],
  correlation_links_total: 0,
  recent_activities: [],
  uncertainty_notes: [],
};

const previewPayload = {
  evidence_id: evId,
  case_id: caseId,
  original_filename: 'auth_events_v1.csv',
  file_type: 'csv',
  file_size: 5127,
  storage_reference: `vault://evidence/${caseId}/${evId}`,
  recorded_sha256: 'a'.repeat(64),
  db_integrity_status: 'verified',
  db_last_verified_at: '2026-12-25T00:10:00Z',
  file_state: 'mismatch',
  observed_bytes_sha256: 'b'.repeat(64),
  matches_recorded_sha256: false,
  preview_mode: 'csv_table',
  hash_comparison_note:
    'WARNING: In-memory preview SHA-256 DOES NOT MATCH the recorded upload hash. Database integrity status was NOT modified by this preview.',
  encoding: 'utf-8',
  columns: ['event_id', 'account', 'outcome'],
  rows: [['AUTH-1001', 'EMP-204', 'failed']],
  json_items: [],
  json_structure_note: null,
  raw_excerpt: 'event_id,account,outcome\nAUTH-1001,EMP-204,failed\n',
  raw_excerpt_bytes: 50,
  max_raw_bytes: 131072,
  truncated: false,
  parse_warning: null,
  page: 1,
  page_size: 50,
  total_rows_or_items: 1,
  total_pages: 1,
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
  checked_at: '2026-12-25T05:30:00Z',
};

describe('Phase 2 Module 8 — Evidence Explorer UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders unified dossier, cross-module links, read-only bounded CSV preview with mismatch warning, and history/findings tabs', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) return new Response(JSON.stringify(healthPayload), { status: 200 });
      if (url.includes(`/api/explorer/evidence/${evId}/preview`)) {
        return new Response(JSON.stringify(previewPayload), { status: 200 });
      }
      if (url.includes(`/api/explorer/evidence/${evId}`)) {
        return new Response(JSON.stringify(detailPayload), { status: 200 });
      }
      if (url.includes('/api/explorer/evidence')) {
        return new Response(
          JSON.stringify({
            items: [listItem],
            total: 1,
            page: 1,
            page_size: 15,
            total_pages: 1,
            sort_by: 'uploaded_at',
            sort_order: 'desc',
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/explorer/${evId}?caseId=${caseId}`);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Evidence Explorer' })).toBeInTheDocument();
    expect(await screen.findByText(/RBAC are not yet implemented/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /download/i })).not.toBeInTheDocument();

    // Open Bounded File Preview tab -> confirm mismatch warning & DB status unchanged notice
    fireEvent.click(screen.getByRole('tab', { name: /Bounded File Preview/i }));
    expect(
      await screen.findByText(/In-memory preview SHA-256 DOES NOT MATCH/i)
    ).toBeInTheDocument();
    const tableRegion = screen.getByRole('region', { name: 'Read-only CSV preview table' });
    expect(within(tableRegion).getByText('AUTH-1001')).toBeInTheDocument();

    // Switch to Raw Text mode
    fireEvent.click(screen.getByRole('button', { name: 'Raw Text' }));
    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(urls.some((u) => u.includes('mode=raw'))).toBe(true);
    });

    // Switch to Integrity & Activity and Findings tabs
    fireEvent.click(screen.getByRole('tab', { name: /Integrity & Activity/i }));
    expect(await screen.findByText('Matched baseline.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Findings & Correlations/i }));
    expect(await screen.findByText(/AUTH-R2 · HIGH/i)).toBeInTheDocument();
  });

  it('sends unverified integrity filter and processed_state parameters', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) return new Response(JSON.stringify(healthPayload), { status: 200 });
      if (url.includes('/api/explorer/evidence')) {
        return new Response(
          JSON.stringify({
            items: [],
            total: 0,
            page: 1,
            page_size: 15,
            total_pages: 0,
            sort_by: 'uploaded_at',
            sort_order: 'desc',
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', '/explorer');
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Evidence Explorer' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Integrity'), { target: { value: 'unverified' } });
    fireEvent.change(screen.getByLabelText('Processing'), { target: { value: 'unprocessed' } });

    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        urls.some(
          (u) =>
            u.includes('/api/explorer/evidence') &&
            u.includes('integrity_status=unverified') &&
            u.includes('processed_state=unprocessed')
        )
      ).toBe(true);
    });
  });
});
