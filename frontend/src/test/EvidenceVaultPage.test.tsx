import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';
const ev1Id = '91008646-3ab3-40d8-9d8f-2fc51360d56a';

const sampleCase = {
  id: caseId,
  title: 'Unauthorized Access to Confidential Files',
  description: 'Phase 1 upload testing.',
  investigation_scope: 'Workstation WS-104.',
  source_information: 'Phase 1 suite',
  status: 'active',
  evidence_count: 1,
  created_at: '2026-12-25T00:00:00Z',
  updated_at: '2026-12-25T00:00:00Z',
};

const existingEvidence = {
  id: ev1Id,
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'existing.csv',
  file_type: 'csv',
  file_size: 2048,
  sha256_hash: 'a'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/${ev1Id}`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T00:00:00Z',
  last_verified_at: '2026-12-25T00:00:00Z',
};

const uploadedJsonEvidence = {
  id: '0d465e22-645f-4afc-9517-bb55fc5fd341',
  case_id: caseId,
  case_title: sampleCase.title,
  original_filename: 'auth_events_v1.json',
  file_type: 'json',
  file_size: 12270,
  sha256_hash: 'b'.repeat(64),
  storage_reference: `vault://evidence/${caseId}/0d465e22-645f-4afc-9517-bb55fc5fd341`,
  integrity_status: 'verified',
  uploaded_at: '2026-12-25T03:00:00Z',
  last_verified_at: '2026-12-25T03:00:00Z',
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

describe('Phase 1 Person 2 — Evidence Vault Multi-File Upload & Duplicate UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('queues multiple files, rejects invalid local picks, submits batch upload, and displays per-file results while keeping Inspect/Logs/Verify controls', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/evidence/batch`) && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            case_id: caseId,
            total_files: 3,
            uploaded_count: 1,
            duplicate_count: 1,
            failed_count: 1,
            results: [
              {
                original_filename: 'auth_events_v1.json',
                status: 'uploaded',
                file_size: 12270,
                sha256_hash: uploadedJsonEvidence.sha256_hash,
                error_code: null,
                message: 'Stored and verified SHA-256 (bbbbbbbbbbbb...).',
                evidence: uploadedJsonEvidence,
                existing_evidence_id: null,
                existing_original_filename: null,
              },
              {
                original_filename: 'dup.csv',
                status: 'duplicate',
                file_size: 2048,
                sha256_hash: existingEvidence.sha256_hash,
                error_code: 'duplicate_evidence',
                message: "Duplicate file detected in this case: 'existing.csv' already has identical SHA-256.",
                evidence: null,
                existing_evidence_id: ev1Id,
                existing_original_filename: 'existing.csv',
              },
              {
                original_filename: 'broken.json',
                status: 'rejected',
                file_size: 0,
                sha256_hash: null,
                error_code: 'validation_error',
                message: 'Invalid JSON syntax at line 1, column 2.',
                evidence: null,
                existing_evidence_id: null,
                existing_original_filename: null,
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/api/evidence')) {
        return new Response(JSON.stringify({ items: [existingEvidence], total: 1 }), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/evidence?caseId=${caseId}`);
    render(<App />);

    expect(
      await screen.findByRole('heading', { name: 'Evidence Vault' })
    ).toBeInTheDocument();
    expect(await screen.findByText('existing.csv')).toBeInTheDocument();

    // Preserve Inspect, Logs, Verify controls in existing table
    expect(screen.getByRole('button', { name: 'Inspect existing.csv' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Process or view logs for existing.csv' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Verify integrity of existing.csv' })).toBeInTheDocument();

    const fileInput = screen.getByLabelText(/Evidence files/i) as HTMLInputElement;
    expect(fileInput.multiple).toBe(true);

    const validJson = new File(['[{"a":1}]'], 'auth_events_v1.json', { type: 'application/json' });
    const dupCsv = new File(['a,b\n1,2\n'], 'dup.csv', { type: 'text/csv' });
    const brokenJson = new File(['{bad'], 'broken.json', { type: 'application/json' });
    const badExe = new File(['MZ'], 'malware.exe', { type: 'application/octet-stream' });

    fireEvent.change(fileInput, { target: { files: [validJson, dupCsv, brokenJson, badExe] } });

    // Local unsupported extension notice shown, while valid/structural picks queued
    expect(await screen.findByText(/malware\.exe.*unsupported format/i)).toBeInTheDocument();
    const queueList = screen.getByRole('list', { name: 'Queued evidence files' });
    expect(within(queueList).getByText('auth_events_v1.json')).toBeInTheDocument();
    expect(within(queueList).getByText('dup.csv')).toBeInTheDocument();
    expect(within(queueList).getByText('broken.json')).toBeInTheDocument();

    // Submit batch upload
    fireEvent.click(screen.getByRole('button', { name: /Upload 3 Files & Compute SHA-256/i }));

    await waitFor(() => {
      const batchCalls = fetchSpy.mock.calls.filter(([u]) => String(u).includes('/evidence/batch'));
      expect(batchCalls.length).toBe(1);
    });

    const summaryRegion = await screen.findByRole('region', { name: 'Batch upload results' });
    expect(within(summaryRegion).getByText('1 Uploaded')).toBeInTheDocument();
    expect(within(summaryRegion).getByText('1 Duplicate')).toBeInTheDocument();
    expect(within(summaryRegion).getByText('1 Rejected / Failed')).toBeInTheDocument();
    expect(within(summaryRegion).getByText(/Duplicate file detected in this case/i)).toBeInTheDocument();
    expect(within(summaryRegion).getByText(/Invalid JSON syntax/i)).toBeInTheDocument();
  });

  it('surfaces HTTP 409 duplicate error cleanly for single-file upload', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes(`/api/cases/${caseId}/evidence`) && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            error_code: 'duplicate_evidence',
            message: "Duplicate file detected in this case: 'existing.csv' already has identical SHA-256.",
          }),
          { status: 409 }
        );
      }
      if (url.includes('/api/evidence')) {
        return new Response(JSON.stringify({ items: [existingEvidence], total: 1 }), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/evidence?caseId=${caseId}`);
    render(<App />);

    expect(await screen.findByText('existing.csv')).toBeInTheDocument();

    const fileInput = screen.getByLabelText(/Evidence files/i);
    const singleFile = new File(['a,b\n1,2\n'], 'copy.csv', { type: 'text/csv' });
    fireEvent.change(fileInput, { target: { files: [singleFile] } });

    fireEvent.click(screen.getByRole('button', { name: 'Upload & Compute SHA-256' }));

    const matches = await screen.findAllByText(
      "Duplicate file detected in this case: 'existing.csv' already has identical SHA-256."
    );
    expect(matches.length).toBeGreaterThanOrEqual(1);
  });

  it('supports filtering evidence by unverified integrity status', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/evidence')) {
        return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify({ items: [sampleCase], total: 1 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/evidence?caseId=${caseId}`);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Evidence Vault' })).toBeInTheDocument();
    const integritySelect = screen.getByLabelText('Integrity');
    expect(within(integritySelect).getByRole('option', { name: 'Unverified' })).toBeInTheDocument();
    fireEvent.change(integritySelect, { target: { value: 'unverified' } });

    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        calls.some((u) => u.includes('/api/evidence') && u.includes('integrity_status=unverified'))
      ).toBe(true);
    });
  });
});
