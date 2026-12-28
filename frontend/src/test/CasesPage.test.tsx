import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const casePage1 = {
  items: [
    {
      id: 'fae28314-bb98-45bf-a6f8-e86e235799a5',
      title: 'Unauthorized Access Review',
      description: 'Reviewing failed logins and follow-up activity.',
      investigation_scope: 'Workstation WS-104 logs.',
      source_information: 'Ticket INC-100',
      status: 'active',
      evidence_count: 2,
      evidence_summary: {
        total: 2,
        csv: 1,
        json: 1,
        verified: 1,
        mismatch: 1,
        missing: 0,
        unverified: 0,
      },
      latest_activity: {
        id: 'act-1',
        action: 'evidence.verified_failed',
        details: 'Integrity check failed for auth.json.',
        created_at: '2026-12-25T02:00:00Z',
      },
      created_at: '2026-12-24T20:00:00Z',
      updated_at: '2026-12-25T02:00:00Z',
    },
  ],
  total: 12,
  page: 1,
  page_size: 10,
  total_pages: 2,
  sort_by: 'updated_at',
  sort_order: 'desc',
};

const archivedCaseDetail = {
  ...casePage1.items[0],
  status: 'archived',
  latest_activity: {
    id: 'act-2',
    action: 'case.archived',
    details: 'Archived case. Preserved 2 linked evidence record(s).',
    created_at: '2026-12-25T02:30:00Z',
  },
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
  checked_at: '2026-12-25T02:30:00Z',
};

describe('Phase 1 Person 1 — Case Management UI', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    fetchSpy.mockReset();
    vi.stubGlobal('fetch', fetchSpy);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('displays evidence summaries, latest activity, and triggers sorting & pagination', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/api/cases')) {
        return new Response(JSON.stringify(casePage1), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', '/cases');
    render(<App />);

    expect(await screen.findByText('Unauthorized Access Review')).toBeInTheDocument();
    expect(screen.getByText('1 CSV · 1 JSON')).toBeInTheDocument();
    expect(screen.getByText('1 Flagged')).toBeInTheDocument();
    expect(screen.getByText('1 Verified')).toBeInTheDocument();
    expect(screen.getByText('Integrity Failed')).toBeInTheDocument();

    const paginationNav = screen.getByRole('navigation', { name: 'Case list pagination' });
    expect(paginationNav).toHaveTextContent('Page 1 of 2');

    // Change sort option and verify backend query params
    fireEvent.change(screen.getByLabelText('Sort by'), { target: { value: 'evidence_count' } });
    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(calls.some((u) => u.includes('sort_by=evidence_count'))).toBe(true);
    });

    // Advance to page 2 and verify page parameter
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(calls.some((u) => u.includes('page=2'))).toBe(true);
    });

    // Toggle sort direction and per-page size
    fireEvent.click(screen.getByRole('button', { name: /Sort order:/i }));
    fireEvent.change(screen.getByLabelText('Per page'), { target: { value: '25' } });
    await waitFor(() => {
      const calls = fetchSpy.mock.calls.map(([u]) => String(u));
      expect(calls.some((u) => u.includes('sort_order=asc') && u.includes('page_size=25'))).toBe(true);
    });
  });

  it('handles empty filtered case results with clear-filters recovery', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          items: [],
          total: 0,
          page: 1,
          page_size: 10,
          total_pages: 0,
          sort_by: 'updated_at',
          sort_order: 'desc',
        }),
        { status: 200 }
      );
    });

    window.history.pushState({}, '', '/cases');
    render(<App />);

    expect(await screen.findByText('No investigation cases yet')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Search cases'), { target: { value: 'nonexistent' } });
    expect(await screen.findByText('No matching cases found')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByLabelText('Search cases')).toHaveValue('');
  });

  it('renders enhanced Case Details with evidence summary cards, records, and archived preservation notice', async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/health')) {
        return new Response(JSON.stringify(healthPayload), { status: 200 });
      }
      if (url.includes('/evidence')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'ev-1',
                case_id: archivedCaseDetail.id,
                case_title: archivedCaseDetail.title,
                original_filename: 'auth.csv',
                file_type: 'csv',
                file_size: 1024,
                sha256_hash: 'a'.repeat(64),
                storage_reference: `vault://evidence/${archivedCaseDetail.id}/ev-1`,
                integrity_status: 'verified',
                uploaded_at: '2026-12-25T01:00:00Z',
                last_verified_at: '2026-12-25T01:05:00Z',
              },
            ],
            total: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes('/activity')) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: 'act-2',
                case_id: archivedCaseDetail.id,
                case_title: archivedCaseDetail.title,
                evidence_id: null,
                evidence_filename: null,
                action: 'case.archived',
                details: 'Archived case. Preserved 2 linked evidence record(s).',
                created_at: '2026-12-25T02:30:00Z',
              },
            ],
            total: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes(`/cases/${archivedCaseDetail.id}`)) {
        return new Response(JSON.stringify(archivedCaseDetail), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    });

    window.history.pushState({}, '', `/cases/${archivedCaseDetail.id}`);
    render(<App />);

    expect(
      await screen.findByText('Archived (Read-Only for New Uploads & Processing):')
    ).toBeInTheDocument();
    expect(screen.getByText('1 CSV · 1 JSON')).toBeInTheDocument();
    expect(screen.getByText('Most Recent Activity')).toBeInTheDocument();
    expect(screen.getByText('1 Flagged · 0 Unverified')).toBeInTheDocument();
    expect(screen.getByText('Case Activity History')).toBeInTheDocument();

    const evidenceRegion = screen.getByRole('region', {
      name: 'Evidence records linked to this case',
    });
    expect(within(evidenceRegion).getByText('auth.csv')).toBeInTheDocument();
    expect(within(evidenceRegion).getByText('Verified')).toBeInTheDocument();
  });
});
