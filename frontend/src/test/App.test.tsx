import { render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

const emptySummary = {
  total_cases: 0,
  active_cases: 0,
  closed_cases: 0,
  archived_cases: 0,
  total_evidence: 0,
  integrity_breakdown: { verified: 0, mismatch: 0, missing: 0, unverified: 0 },
  file_type_breakdown: { csv: 0, json: 0 },
  recent_cases: [],
  recent_activities: [],
  system_status: {
    backend_status: 'online',
    database_status: 'connected',
    checked_at: '2026-12-25T00:00:00Z',
  },
};

const healthyResponse = {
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
    integrity_note: 'SHA-256 hashing provides integrity verification only.',
  },
  checked_at: '2026-12-25T00:00:00Z',
};

describe('Stage 0 Frontend', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/dashboard/summary')) {
          return new Response(JSON.stringify(emptySummary), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.includes('/health')) {
          return new Response(JSON.stringify(healthyResponse), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ items: [], total: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders empty-state dashboard strictly from API response', async () => {
    render(<App />);
    expect(await screen.findByText('Investigation Dashboard')).toBeInTheDocument();
    expect(await screen.findByText('No investigation cases yet')).toBeInTheDocument();
    expect(screen.getByText('No evidence artifacts ingested')).toBeInTheDocument();
    expect(screen.getByText('No recorded activity')).toBeInTheDocument();
    expect(screen.getByText('Connected')).toBeInTheDocument();
  });

  it('surfaces backend connection error clearly when API is unreachable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Dashboard unavailable')).toBeInTheDocument();
    });
    expect(
      screen.getByText(/Unable to reach the backend server/i)
    ).toBeInTheDocument();
  });
});
