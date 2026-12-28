import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const ev1Id = '91008646-3ab3-40d8-9d8f-2fc51360d56a';
const ev2Id = '0d465e22-645f-4afc-9517-bb55fc5fd341';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Module 6 detection test case.',
  investigation_scope: 'Authentication logs.',
  source_information: 'Phase 2 Module 6 suite',
  status: 'active',
  evidence_count: 2,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const sampleEvidence = {
  id: ev1Id,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'auth_events_v1.csv',
  file_type: 'csv',
  file_size: 5127,
  sha256_hash: 'a'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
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

const detectionsPayload = {
  case: { id: caseId, title: sampleCase.title, status: 'active' },
  disclaimer:
    'Findings are rule-based investigation indicators and do NOT prove malicious activity.',
  thresholds: {
    failed_login_threshold: 3,
    failed_login_window_minutes: 15,
    fail_then_success_min_failures: 2,
    fail_then_success_window_minutes: 30,
    burst_threshold: 5,
    burst_window_minutes: 10,
    multi_ip_threshold: 2,
    multi_ip_window_minutes: 1440,
    multi_host_threshold: 2,
    multi_host_window_minutes: 1440,
    shared_ip_account_threshold: 2,
    shared_ip_window_minutes: 1440,
  },
  summary: {
    total_findings: 2,
    high_count: 1,
    medium_count: 0,
    low_count: 0,
    info_count: 1,
    by_rule: { 'AUTH-R2': 1, 'DQ-R1': 1 },
    raw_auth_events_count: 48,
    evaluated_auth_events_count: 24,
    excluded_within_file_duplicates_count: 2,
    collapsed_cross_file_copies_count: 24,
    conflict_auth_events_count: 1,
    cross_file_conflict_events_count: 0,
    missing_source_ip_events_count: 1,
    missing_host_events_count: 0,
    case_non_auth_events_count: 7,
    case_rejected_records_count: 1,
    case_unprocessed_evidence_count: 1,
    unprocessed_evidence_filenames: ['pending_auth.csv'],
    case_failed_runs_count: 0,
    case_flagged_evidence_count: 1,
    flagged_evidence_filenames: ['tampered.csv'],
    case_superseded_runs_count: 1,
  },
  findings: [
    {
      finding_id: 'fnd-1234567890abcdef',
      rule_id: 'AUTH-R2',
      rule_name: 'Failed Attempts Followed by Successful Login',
      rule_description: 'Flags multiple failed logins followed by success.',
      finding_type: 'behavioral_indicator',
      severity: 'high',
      title: '2 failed login(s) followed by success for EMP-204',
      observed_facts: [
        "Account 'EMP-204' experienced 2 distinct failed login(s) followed by successful login 'AUTH-1003'.",
      ],
      analytical_interpretation:
        'May indicate credential guessing or legitimate repeated mistyped credentials.',
      threshold_applied: '>= 2 failed login(s) followed by success within 30 min.',
      account: 'EMP-204',
      accounts: ['EMP-204'],
      source_ip: '203.0.113.24',
      source_ips: ['203.0.113.24'],
      hosts: ['WS-104'],
      first_seen_utc: '2026-12-20T18:42:11Z',
      last_seen_utc: '2026-12-20T18:47:29Z',
      event_count: 3,
      excluded_duplicate_count: 3,
      supporting_event_ids: ['AUTH-1001', 'AUTH-1002', 'AUTH-1003'],
      supporting_events: [
        {
          id: 'row-1',
          ingestion_run_id: 'run-1',
          run_is_superseded: false,
          case_id: caseId,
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
          details: 'Failed login.',
          record_origin: 'original',
          source_reference: 'csv_line=2',
          duplicate_status: 'unique',
          duplicate_of_event_id: null,
          canonical_fingerprint: 'c'.repeat(64),
          conflict_details: null,
          warnings: [],
          created_at: '2026-12-25T00:05:00Z',
          evidence_id: ev1Id,
          original_filename: 'auth_events_v1.csv',
          evidence_file_type: 'csv',
          evidence_storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
          evidence_sha256: 'a'.repeat(64),
          current_recorded_sha256: 'a'.repeat(64),
          hash_matches_current_baseline: true,
          evidence_integrity_status: 'verified',
          evidence_last_verified_at: '2026-12-25T00:10:00Z',
          source_row_or_index: 'csv_line=2',
          record_index: 0,
          collapsed_copy_count: 1,
          collapsed_from_files: ['auth_events_v1.csv', 'auth_events_v1.json'],
        },
      ],
      evidence_sources: [
        {
          evidence_id: ev1Id,
          original_filename: 'auth_events_v1.csv',
          file_type: 'csv',
          storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
          integrity_status: 'verified',
          last_verified_at: '2026-12-25T00:10:00Z',
          event_count: 1,
        },
        {
          evidence_id: ev2Id,
          original_filename: 'auth_events_v1.json',
          file_type: 'json',
          storage_reference: `vault://evidence/${caseId}/${ev2Id}`,
          integrity_status: 'verified',
          last_verified_at: '2026-12-25T00:10:00Z',
          event_count: 1,
        },
      ],
      uncertainty_notes: [
        'Collapsed 3 identical cross-file duplicate copy/copies for counting; all originating files remain linked.',
      ],
    },
    {
      finding_id: 'fnd-dq00000000000001',
      rule_id: 'DQ-R1',
      rule_name: 'Conflicting Authentication Event Records',
      rule_description: 'Data-quality conflict alert.',
      finding_type: 'data_quality',
      severity: 'info',
      title: 'Conflicting records for authentication event AUTH-9999',
      observed_facts: ["Event ID 'AUTH-9999' appears in 2 non-identical record(s)."],
      analytical_interpretation: 'Evidence-consistency issue, not a confirmed attack.',
      threshold_applied: '>= 1 conflicting auth record.',
      account: 'EMP-204',
      accounts: ['EMP-204'],
      source_ip: null,
      source_ips: [],
      hosts: ['WS-104'],
      first_seen_utc: '2026-12-20T19:00:00Z',
      last_seen_utc: '2026-12-20T19:00:00Z',
      event_count: 2,
      excluded_duplicate_count: 0,
      supporting_event_ids: ['AUTH-9999'],
      supporting_events: [],
      evidence_sources: [],
      uncertainty_notes: ['Conflicting records are never automatically merged.'],
    },
  ],
  facets: {
    accounts: ['EMP-204'],
    source_ips: ['203.0.113.24'],
    rule_ids: ['AUTH-R1', 'AUTH-R2', 'AUTH-R3', 'AUTH-R4', 'AUTH-R5', 'AUTH-R6', 'DQ-R1'],
    evidence_sources: [
      {
        evidence_id: ev1Id,
        original_filename: 'auth_events_v1.csv',
        file_type: 'csv',
        storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
        integrity_status: 'verified',
        last_verified_at: '2026-12-25T00:10:00Z',
        event_count: 24,
      },
    ],
  },
  include_superseded: false,
};

describe('Phase 2 Module 6 — Suspicious Activity Detection UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders findings with Observed Facts vs Analytical Interpretation, uncertainty banners, and traceability dialogs', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/detections`)) {
        return new Response(JSON.stringify(detectionsPayload), { status: 200 });
      }
      if (url.includes(`/api/evidence/${ev1Id}/integrity/history`)) {
        return new Response(
          JSON.stringify({ items: [], total: 0, page: 1, page_size: 5, total_pages: 0 }),
          { status: 200 }
        );
      }
      if (url.includes(`/api/evidence/${ev1Id}`)) {
        return new Response(JSON.stringify(sampleEvidence), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/detections?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Suspicious Activity Detection' })
    ).toBeInTheDocument();

    // Disclaimer & completeness notices
    expect(await screen.findByText(/do NOT prove malicious activity/i)).toBeInTheDocument();
    expect(screen.getByText(/pending_auth\.csv/)).toBeInTheDocument();
    expect(screen.getByText(/tampered\.csv/)).toBeInTheDocument();
    expect(screen.getByText(/24 identical cross-file copy\/copies collapsed/i)).toBeInTheDocument();
    expect(screen.getByText(/7 non-authentication event\(s\)/i)).toBeInTheDocument();

    // Findings & Fact-vs-Interpretation separation
    const findingsRegion = screen.getByRole('region', { name: 'Detection findings' });
    expect(within(findingsRegion).getByText('AUTH-R2')).toBeInTheDocument();
    expect(within(findingsRegion).getByText('DQ-R1')).toBeInTheDocument();
    expect(within(findingsRegion).getAllByText('Observed Facts (Evidence-Backed)').length).toBe(2);
    expect(
      within(findingsRegion).getAllByText('Analytical Interpretation (Not Proof of Attack)').length
    ).toBe(2);
    // Both collapsed files remain linked
    expect(within(findingsRegion).getByText('auth_events_v1.csv')).toBeInTheDocument();
    expect(within(findingsRegion).getByText('auth_events_v1.json')).toBeInTheDocument();

    // Expand supporting events & open Event Provenance dialog
    fireEvent.click(within(findingsRegion).getByRole('button', { name: /Show Supporting Events \(1\)/i }));
    const evTable = await screen.findByRole('region', {
      name: 'Supporting events for fnd-1234567890abcdef',
    });
    expect(within(evTable).getByText(/\+1 identical copy/i)).toBeInTheDocument();
    fireEvent.click(within(evTable).getByRole('button', { name: 'Event Provenance' }));
    expect(await screen.findByText('Evidence Traceability & Provenance')).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));

    // Open Inspect Evidence dialog
    const inspectBtns = within(findingsRegion).getAllByRole('button', { name: 'Inspect Evidence' });
    fireEvent.click(inspectBtns[0]);
    expect(await screen.findByText(/Previous Verification History/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));
  });

  it('sends filters, include_superseded, and custom rule thresholds cleanly', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/detections`)) {
        return new Response(
          JSON.stringify({
            ...detectionsPayload,
            findings: [],
            summary: { ...detectionsPayload.summary, total_findings: 0 },
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/detections?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Suspicious Activity Detection' })
    ).toBeInTheDocument();
    expect(await screen.findByRole('option', { name: 'EMP-204' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'high' } });
    fireEvent.change(screen.getByLabelText('Account'), { target: { value: 'EMP-204' } });
    fireEvent.click(screen.getByRole('checkbox', { name: /Include superseded runs/i }));

    fireEvent.click(screen.getByRole('button', { name: 'Rule Thresholds' }));
    fireEvent.change(screen.getByLabelText('AUTH-R1 min failed logins'), { target: { value: '4' } });
    fireEvent.change(screen.getByLabelText('AUTH-R4 window (min)'), { target: { value: '720' } });
    fireEvent.change(screen.getByLabelText('AUTH-R5 window (min)'), { target: { value: '360' } });
    fireEvent.change(screen.getByLabelText('AUTH-R6 min accounts / IP'), { target: { value: '3' } });
    fireEvent.change(screen.getByLabelText('AUTH-R6 window (min)'), { target: { value: '180' } });

    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        urls.some(
          (u) =>
            u.includes(`/api/cases/${caseId}/detections`) &&
            u.includes('severity=high') &&
            u.includes('account=EMP-204') &&
            u.includes('include_superseded=true') &&
            u.includes('failed_login_threshold=4') &&
            u.includes('multi_ip_window_minutes=720') &&
            u.includes('multi_host_window_minutes=360') &&
            u.includes('shared_ip_account_threshold=3') &&
            u.includes('shared_ip_window_minutes=180')
        )
      ).toBe(true);
    });

    // Reset restores backend defaults
    fireEvent.click(screen.getByRole('button', { name: 'Reset to defaults' }));
    await waitFor(() => {
      expect((screen.getByLabelText('AUTH-R4 window (min)') as HTMLInputElement).value).toBe('1440');
      expect((screen.getByLabelText('AUTH-R5 window (min)') as HTMLInputElement).value).toBe('1440');
      expect((screen.getByLabelText('AUTH-R6 min accounts / IP') as HTMLInputElement).value).toBe('2');
      expect((screen.getByLabelText('AUTH-R6 window (min)') as HTMLInputElement).value).toBe('1440');
    });
  });
});
