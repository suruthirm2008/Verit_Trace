import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const evId = '0d465e22-645f-4afc-9517-bb55fc5fd341';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Module 7 correlation test case.',
  investigation_scope: 'Cross-category events.',
  source_information: 'Phase 2 Module 7 suite',
  status: 'active',
  evidence_count: 1,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const sampleEvidence = {
  id: evId,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'incident.json',
  file_type: 'json',
  file_size: 4774,
  sha256_hash: 'a'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/${evId}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T00:10:00Z',
};

const makeEvRef = (id: string, eventId: string, eventType: string, action: string, outcome: string, resource: string) => ({
  id,
  ingestion_run_id: 'run-1',
  run_is_superseded: false,
  case_id: caseId,
  external_case_id: 'fae28314',
  event_id: eventId,
  timestamp_utc: '2026-12-20T18:51:16Z',
  raw_timestamp: '2026-12-20T18:51:16Z',
  host: 'WS-104',
  account: 'EMP-204',
  source_ip: '203.0.113.24',
  action,
  outcome,
  event_type: eventType,
  event_category: eventType === 'login' ? 'auth' : 'non_auth',
  resource,
  details: 'Synthetic test event.',
  record_origin: 'original',
  source_reference: `src=${eventId}`,
  duplicate_status: 'unique',
  duplicate_of_event_id: null,
  canonical_fingerprint: 'c'.repeat(64),
  conflict_details: null,
  warnings: [],
  created_at: '2026-12-25T00:05:00Z',
  evidence_id: evId,
  original_filename: 'incident.json',
  evidence_file_type: 'json',
  evidence_storage_reference: sampleEvidence.storage_reference,
  evidence_sha256: 'a'.repeat(64),
  current_recorded_sha256: 'a'.repeat(64),
  hash_matches_current_baseline: true,
  evidence_integrity_status: 'verified',
  evidence_last_verified_at: '2026-12-25T00:10:00Z',
  source_row_or_index: 'json_index=0',
  record_index: 0,
  collapsed_copy_count: 0,
  collapsed_from_files: [],
});

const correlationPayload = {
  case: { id: caseId, title: sampleCase.title, status: 'active' },
  disclaimer:
    'Correlated events or candidate groups do NOT prove shared causality or data exfiltration.',
  thresholds: {
    resource_window_minutes: 60,
    session_window_minutes: 120,
    failed_auth_window_minutes: 30,
    network_window_minutes: 30,
    ip_reference_window_minutes: 1440,
    max_group_span_minutes: 240,
  },
  summary: {
    total_candidate_groups: 1,
    total_correlations: 1,
    directly_observed_count: 1,
    possible_review_count: 0,
    weak_ambiguous_count: 0,
    contradictory_or_missing_count: 0,
    by_rule: { 'CORR-R1': 1 },
    links_truncated: false,
    max_links_cap: 2000,
    raw_events_count: 3,
    evaluated_events_count: 3,
    excluded_within_file_duplicates_count: 0,
    collapsed_cross_file_copies_count: 0,
    conflict_events_count: 0,
    cross_file_conflict_events_count: 0,
    contextual_markers_count: 1,
    detection_anchors_count: 1,
    missing_source_ip_events_count: 0,
    missing_host_events_count: 0,
    case_rejected_records_count: 0,
    case_unprocessed_evidence_count: 0,
    unprocessed_evidence_filenames: [],
    case_failed_runs_count: 0,
    case_flagged_evidence_count: 0,
    flagged_evidence_filenames: [],
    case_superseded_runs_count: 0,
  },
  candidate_groups: [
    {
      group_id: 'grp-0123456789abcdef',
      title: 'Candidate group: EMP-204 @ WS-104 (203.0.113.24) — 2 events',
      grouping_basis: 'Bounded connected component of directly_observed and possible_review links.',
      max_group_span_minutes: 240,
      actual_span_seconds: 652,
      account: 'EMP-204',
      host: 'WS-104',
      source_ip: '203.0.113.24',
      first_seen_utc: '2026-12-20T18:51:16Z',
      last_seen_utc: '2026-12-20T19:02:08Z',
      event_count: 2,
      correlation_count: 1,
      confidence_breakdown: { directly_observed: 1, possible_review: 0 },
      event_ids: ['FILE-2001', 'FILE-2003'],
      events: [
        makeEvRef('r1', 'FILE-2001', 'file_access', 'read', 'success', 'Finance/Q4_Budget.xlsx'),
        makeEvRef('r2', 'FILE-2003', 'file_access', 'modify', 'success', 'Finance/Q4_Budget.xlsx'),
      ],
      correlation_ids: ['corr-abcdef0123456789'],
      linked_finding_ids: ['fnd-auth000000000001'],
      evidence_sources: [
        {
          evidence_id: evId,
          original_filename: 'incident.json',
          file_type: 'json',
          storage_reference: sampleEvidence.storage_reference,
          integrity_status: 'verified',
          last_verified_at: '2026-12-25T00:10:00Z',
          event_count: 2,
        },
      ],
      uncertainty_notes: ['Requires analyst review — not a confirmed incident.'],
    },
  ],
  correlations: [
    {
      correlation_id: 'corr-abcdef0123456789',
      rule_id: 'CORR-R1',
      relationship_type: 'same_resource_sequence',
      confidence_tier: 'directly_observed',
      base_confidence_tier: 'directly_observed',
      title: 'FILE-2001 (read) -> FILE-2003 (modify) on Finance/Q4_Budget.xlsx',
      time_delta_seconds: 652,
      matched_attributes: ['resource=Finance/Q4_Budget.xlsx', 'account=EMP-204'],
      unmatched_or_missing_attributes: ['missing_field=process_id', 'missing_field=session_id'],
      observed_facts: ["Both events reference exact resource 'Finance/Q4_Budget.xlsx'."],
      analytical_interpretation: 'Repeated operations warrant sequence review.',
      caution_note: 'No process_id exists in source logs.',
      source_event: makeEvRef('r1', 'FILE-2001', 'file_access', 'read', 'success', 'Finance/Q4_Budget.xlsx'),
      target_event: makeEvRef('r2', 'FILE-2003', 'file_access', 'modify', 'success', 'Finance/Q4_Budget.xlsx'),
      related_events: [],
      linked_finding_ids: ['fnd-auth000000000001'],
      evidence_sources: [
        {
          evidence_id: evId,
          original_filename: 'incident.json',
          file_type: 'json',
          storage_reference: sampleEvidence.storage_reference,
          integrity_status: 'verified',
          last_verified_at: '2026-12-25T00:10:00Z',
          event_count: 2,
        },
      ],
      uncertainty_notes: [],
    },
  ],
  contextual_markers: [
    {
      event: makeEvRef('r3', 'SYS-4001', 'integrity_check', 'collection_complete', 'success', 'evidence_dataset'),
      isolation_reason: 'Dataset marker isolated from operational chains.',
    },
  ],
  detection_anchors: [],
  facets: {
    accounts: ['EMP-204'],
    source_ips: ['203.0.113.24'],
    hosts: ['WS-104'],
    resources: ['Finance/Q4_Budget.xlsx'],
    rule_ids: ['CORR-R1', 'CORR-R2', 'CORR-R3', 'CORR-R4', 'CORR-R5', 'CORR-R6', 'CORR-R7', 'CORR-DQ'],
    evidence_sources: [],
  },
  include_superseded: false,
  include_contextual_markers: true,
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
  checked_at: '2026-12-25T05:00:00Z',
};

describe('Phase 2 Module 7 — Event Correlation UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders candidate group, links, isolated markers, and traceability dialogs', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) return new Response(JSON.stringify(healthPayload), { status: 200 });
      if (url.includes(`/api/cases/${caseId}/correlations`)) {
        return new Response(JSON.stringify(correlationPayload), { status: 200 });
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

    window.history.pushState({}, '', `/correlations?caseId=${caseId}`);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Event Correlation' })).toBeInTheDocument();
    expect(await screen.findByText(/do NOT prove shared causality/i)).toBeInTheDocument();

    const groupsRegion = await screen.findByRole('region', { name: 'Candidate event groups' });
    expect(within(groupsRegion).getByText('fnd-auth000000000001')).toBeInTheDocument();

    // Expand group events and open Event Provenance dialog
    fireEvent.click(within(groupsRegion).getByRole('button', { name: /Show Events \(2\)/i }));
    const grpTable = await screen.findByRole('region', { name: 'Grouped events for grp-0123456789abcdef' });
    fireEvent.click(within(grpTable).getAllByRole('button', { name: 'Event Provenance' })[0]);
    expect(await screen.findByText('Evidence Traceability & Provenance')).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));

    // Open Inspect Evidence dialog
    fireEvent.click(within(groupsRegion).getByRole('button', { name: 'Inspect Evidence' }));
    expect(await screen.findByText(/Previous Verification History/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));

    // Switch to All Correlation Links tab
    fireEvent.click(screen.getByRole('tab', { name: /All Correlation Links/i }));
    const linksRegion = await screen.findByRole('region', { name: 'Correlation links list' });
    expect(within(linksRegion).getByText('CORR-R1')).toBeInTheDocument();
    expect(within(linksRegion).getByText(/missing_field=process_id/i)).toBeInTheDocument();

    // Switch to Isolated Contextual Markers tab
    fireEvent.click(screen.getByRole('tab', { name: /Isolated Contextual Markers/i }));
    const markersRegion = await screen.findByRole('region', { name: 'Isolated contextual markers' });
    expect(within(markersRegion).getByText('SYS-4001')).toBeInTheDocument();
  });

  it('sends confidence, rule, account, and bounded window parameters', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) return new Response(JSON.stringify(healthPayload), { status: 200 });
      if (url.includes(`/api/cases/${caseId}/correlations`)) {
        return new Response(
          JSON.stringify({
            ...correlationPayload,
            candidate_groups: [],
            correlations: [],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/correlations?caseId=${caseId}`);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Event Correlation' })).toBeInTheDocument();
    expect(await screen.findByRole('option', { name: 'EMP-204' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Confidence tier'), { target: { value: 'weak_ambiguous' } });
    fireEvent.change(screen.getByLabelText('Account'), { target: { value: 'EMP-204' } });
    fireEvent.click(screen.getByRole('button', { name: 'Correlation Windows' }));
    fireEvent.change(screen.getByLabelText('Max candidate group span (min)'), { target: { value: '180' } });

    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        urls.some(
          (u) =>
            u.includes(`/api/cases/${caseId}/correlations`) &&
            u.includes('confidence_tier=weak_ambiguous') &&
            u.includes('account=EMP-204') &&
            u.includes('max_group_span_minutes=180')
        )
      ).toBe(true);
    });
  });
});
