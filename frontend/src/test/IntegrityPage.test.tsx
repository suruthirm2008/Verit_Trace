import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const ev1Id = '91008646-3ab3-40d8-9d8f-2fc51360d56a';
const ev2Id = '0d465e22-645f-4afc-9517-bb55fc5fd341';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Integrity verification test case.',
  investigation_scope: 'Workstation WS-104.',
  source_information: 'Phase 1 Person 4 suite',
  status: 'active',
  evidence_count: 2,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const ev1 = {
  id: ev1Id,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'auth_events_v1.csv',
  file_type: 'csv',
  file_size: 5127,
  sha256_hash: 'f4656edbf00e9977dd8be4e38cd7c227244b596707d6bdfcf8a02ec05519f7b0',
  storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T01:00:00Z',
};

const ev2 = {
  id: ev2Id,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'auth_events_v1.json',
  file_type: 'json',
  file_size: 12270,
  sha256_hash: '3210cd2d34b9a061ae84fbdae2aa0d499a32cf376422b80bbf35d158f757311a',
  storage_reference: `vault://evidence/${caseId}/${ev2Id}`,
  integrity_status: 'unverified',
  uploaded_at: '2026-12-25T00:05:00Z',
  last_verified_at: null,
};

const manifestPayload = {
  manifest_version: '1.0',
  hash_algorithm: 'SHA-256',
  generated_at: '2026-12-25T04:00:00Z',
  hash_provenance_note:
    'recorded_sha256 is captured at upload time; latest_verified_sha256 reflects the most recent explicit integrity check. Generating a manifest does NOT verify files.',
  case: {
    id: caseId,
    title: sampleCase.title,
    status: 'active',
    description: sampleCase.description,
    investigation_scope: sampleCase.investigation_scope,
    source_information: sampleCase.source_information,
    created_at: sampleCase.created_at,
    updated_at: sampleCase.updated_at,
  },
  integrity_summary: {
    total_evidence: 2,
    verified: 1,
    mismatch: 0,
    missing: 0,
    unverified: 1,
  },
  evidence_items: [
    {
      evidence_id: ev1Id,
      original_filename: ev1.original_filename,
      file_type: 'csv',
      file_size: ev1.file_size,
      recorded_sha256: ev1.sha256_hash,
      storage_reference: ev1.storage_reference,
      integrity_status: 'verified',
      uploaded_at: ev1.uploaded_at,
      last_verified_at: ev1.last_verified_at,
      latest_check_id: 'chk-1',
      latest_check_outcome: 'verified',
      latest_verified_sha256: ev1.sha256_hash,
      latest_checked_at: '2026-12-25T01:00:00Z',
    },
    {
      evidence_id: ev2Id,
      original_filename: ev2.original_filename,
      file_type: 'json',
      file_size: ev2.file_size,
      recorded_sha256: ev2.sha256_hash,
      storage_reference: ev2.storage_reference,
      integrity_status: 'unverified',
      uploaded_at: ev2.uploaded_at,
      last_verified_at: null,
      latest_check_id: null,
      latest_check_outcome: null,
      latest_verified_sha256: null,
      latest_checked_at: null,
    },
  ],
  manifest_sha256: 'e'.repeat(64),
};

const historyItems = [
  {
    id: 'chk-2',
    case_id: caseId,
    evidence_id: ev2Id,
    original_filename: 'auth_events_v1.json',
    recorded_sha256: ev2.sha256_hash,
    computed_sha256: null,
    matches: false,
    check_outcome: 'inaccessible',
    trigger_source: 'case_batch_verify',
    details: 'Verification read failure for auth_events_v1.json.',
    checked_at: '2026-12-25T04:01:00Z',
  },
  {
    id: 'chk-1',
    case_id: caseId,
    evidence_id: ev1Id,
    original_filename: 'auth_events_v1.csv',
    recorded_sha256: ev1.sha256_hash,
    computed_sha256: ev1.sha256_hash,
    matches: true,
    check_outcome: 'verified',
    trigger_source: 'single_verify',
    details: 'Verified SHA-256 for auth_events_v1.csv.',
    checked_at: '2026-12-25T01:00:00Z',
  },
];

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

describe('Phase 1 Person 4 — Evidence Integrity & Manifests UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
    if (!URL.createObjectURL) {
      URL.createObjectURL = vi.fn(() => 'blob:mock-manifest');
    } else {
      vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-manifest');
    }
    if (!URL.revokeObjectURL) {
      URL.revokeObjectURL = vi.fn();
    } else {
      vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    }
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('displays manifest preview, executes Verify All Evidence, renders preserved history, and exports JSON/SHA256SUMS manifests', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/integrity/verify`) && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            case_id: caseId,
            case_title: sampleCase.title,
            checked_at: '2026-12-25T04:01:00Z',
            total_checked: 2,
            verified_count: 1,
            mismatch_count: 0,
            missing_count: 0,
            inaccessible_count: 1,
            items: [],
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/api/cases/${caseId}/integrity/manifest`)) {
        if (url.includes('format=sha256sums')) {
          return new Response(`${ev1.sha256_hash}  auth_events_v1.csv\n`, { status: 200 });
        }
        return new Response(JSON.stringify(manifestPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/integrity/history`)) {
        return new Response(
          JSON.stringify({
            items: historyItems,
            total: 2,
            page: 1,
            page_size: 25,
            total_pages: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/api/cases/${caseId}/evidence`)) {
        return new Response(JSON.stringify({ items: [ev1, ev2], total: 2 }), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/integrity?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Evidence Integrity & Manifests' })
    ).toBeInTheDocument();

    // Manifest clearly differentiates recorded vs explicitly checked hashes
    const manifestRegion = await screen.findByRole('region', { name: 'Evidence manifest preview' });
    expect(within(manifestRegion).getByText('auth_events_v1.csv')).toBeInTheDocument();
    expect(within(manifestRegion).getByText('Not yet explicitly checked')).toBeInTheDocument();

    // History table shows both single & case batch records including inaccessible outcome
    const historyRegion = screen.getByRole('region', { name: 'Integrity verification history table' });
    expect(within(historyRegion).getByText('Inaccessible')).toBeInTheDocument();
    expect(within(historyRegion).getByText('Case Batch')).toBeInTheDocument();
    expect(within(historyRegion).getByText('Single Verify')).toBeInTheDocument();

    // Verify All Evidence button triggers POST /integrity/verify
    fireEvent.click(screen.getByRole('button', { name: 'Verify All Evidence' }));
    expect(
      await screen.findByText(/Case verification complete \(2 checked\): 1 verified · 0 mismatch · 0 missing · 1 inaccessible/i)
    ).toBeInTheDocument();

    // Download JSON & SHA256SUMS.txt manifests sequentially (group locks while downloading)
    fireEvent.click(screen.getByRole('button', { name: 'Download JSON Manifest' }));
    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(urls.some((u) => u.includes('format=json&download=true'))).toBe(true);
      expect(screen.getByRole('button', { name: 'Download SHA256SUMS.txt' })).not.toBeDisabled();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Download SHA256SUMS.txt' }));
    await waitFor(() => {
      const urls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(urls.some((u) => u.includes('format=sha256sums&download=true'))).toBe(true);
    });
  });

  it('loads previous verification history inside EvidenceDetailDialog when Inspect is clicked', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/evidence/${ev1Id}/integrity/history`)) {
        return new Response(
          JSON.stringify({
            items: [historyItems[1]],
            total: 1,
            page: 1,
            page_size: 5,
            total_pages: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/evidence')) {
        return new Response(JSON.stringify({ items: [ev1], total: 1 }), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/evidence?caseId=${caseId}`);
    render(<App />);

    const inspectBtn = await screen.findByRole('button', { name: 'Inspect auth_events_v1.csv' });
    fireEvent.click(inspectBtn);

    expect(await screen.findByText('Previous Verification History (1)')).toBeInTheDocument();
    const dialogHist = await screen.findByRole('list', { name: 'Evidence verification history' });
    expect(within(dialogHist).getByText('Verified')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-verify integrity' })).toBeInTheDocument();
  });
});
