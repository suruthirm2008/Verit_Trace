import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const caseId = 'fae28314-bb98-45bf-a6f8-e86e235799a5';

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

const sampleLogs = [
  {
    id: 'act-1',
    case_id: caseId,
    case_title: 'Test Case',
    evidence_id: null,
    evidence_filename: null,
    action: 'logs.processed',
    details: 'Processed evidence file.',
    created_at: '2026-12-25T01:00:00Z',
  },
  {
    id: 'act-2',
    case_id: caseId,
    case_title: 'Test Case',
    evidence_id: null,
    evidence_filename: null,
    action: 'logs.process_failed',
    details: 'Parsing failed for bad JSON.',
    created_at: '2026-12-25T01:05:00Z',
  },
  {
    id: 'act-3',
    case_id: caseId,
    case_title: 'Test Case',
    evidence_id: null,
    evidence_filename: null,
    action: 'integrity.case_verified',
    details: 'Verified all evidence.',
    created_at: '2026-12-25T01:10:00Z',
  },
  {
    id: 'act-4',
    case_id: caseId,
    case_title: 'Test Case',
    evidence_id: null,
    evidence_filename: null,
    action: 'integrity.manifest_exported',
    details: 'Exported JSON manifest.',
    created_at: '2026-12-25T01:15:00Z',
  },
];

describe('Activity Logs Page — Phase 1 Action Filters', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('includes Phase 1 action filter options and sends selected action to /api/activity', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/activity')) {
        return new Response(JSON.stringify({ items: sampleLogs, total: sampleLogs.length }), {
          status: 200,
        });
      }
      if (url.includes('/api/cases')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: caseId,
                title: 'Test Case',
                description: 'Desc',
                investigation_scope: 'Scope',
                source_information: 'Source',
                status: 'active',
                evidence_count: 0,
                created_at: '2026-12-25T00:00:00Z',
                updated_at: '2026-12-25T00:00:00Z',
              },
            ],
            total: 1,
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', '/activity');
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Activity Logs' })).toBeInTheDocument();

    const actionSelect = screen.getByLabelText('Action type');
    expect(within(actionSelect).getByRole('option', { name: 'Logs Processed' })).toBeInTheDocument();
    expect(
      within(actionSelect).getByRole('option', { name: 'Log Processing Failed' })
    ).toBeInTheDocument();
    expect(
      within(actionSelect).getByRole('option', { name: 'Case Integrity Checked' })
    ).toBeInTheDocument();
    expect(
      within(actionSelect).getByRole('option', { name: 'Manifest Exported' })
    ).toBeInTheDocument();

    fireEvent.change(actionSelect, { target: { value: 'logs.processed' } });
    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(
        calls.some((u) => u.includes('/api/activity') && u.includes('action=logs.processed'))
      ).toBe(true);
    });
  });
});
