import { useCallback, useEffect, useState } from 'react';
import { Database, HardDrive, RefreshCw, RotateCcw, Server, SlidersHorizontal } from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type { HealthResponse } from '../types/api';
import { ConnectionBadge } from '../components/StatusBadge';
import { ErrorBanner, LoadingState } from '../components/StatePanels';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { useToast } from '../components/ToastProvider';
import { formatTimestamp } from '../utils/format';

export function SettingsPage() {
  usePageTitle('Settings');
  const { preferences, updatePreference, resetPreferences } = usePreferences();
  const { notify } = useToast();

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const checkHealth = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.health();
      setHealth(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach backend health endpoint.');
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
  }, [checkHealth]);

  return (
    <AppLayout
      title="Settings & System Information"
      description="Application metadata, live backend and SQLite connectivity status, non-secret evidence storage settings, and local interface preferences."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Settings' }]}
      actions={
        <button
          type="button"
          onClick={() => void checkHealth()}
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          Recheck Status
        </button>
      }
    >
      <div className="space-y-6">
        {loading && <LoadingState label="Checking backend & database health..." />}
        {!loading && error && (
          <ErrorBanner title="Backend connection failed" message={error} onRetry={() => void checkHealth()} />
        )}

        {!loading && health && (
          <>
            {/* Application Info & Status */}
            <section className="grid gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-6">
                <div className="flex items-center gap-2.5">
                  <Server className="h-5 w-5 text-blue-400" aria-hidden="true" />
                  <h2 className="text-base font-semibold text-slate-100">Application Information</h2>
                </div>
                <dl className="mt-4 space-y-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Application Name</dt>
                    <dd className="font-medium text-slate-100">{health.app_name}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Current Stage</dt>
                    <dd className="font-mono text-xs text-cyan-300">{health.app_stage}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Version</dt>
                    <dd className="font-mono text-xs text-slate-200">{health.version}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Backend API</dt>
                    <dd>
                      <ConnectionBadge ok={health.backend === 'online'} label={health.backend} />
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-slate-400">Last Health Check</dt>
                    <dd className="font-mono text-xs text-slate-300">
                      {formatTimestamp(health.checked_at, preferences.timestampDisplay)}
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="rounded-xl border border-navy-700 bg-navy-850 p-6">
                <div className="flex items-center gap-2.5">
                  <Database className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                  <h2 className="text-base font-semibold text-slate-100">Database &amp; Storage</h2>
                </div>
                <dl className="mt-4 space-y-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Database Engine</dt>
                    <dd className="font-medium text-slate-100">{health.database_engine}</dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Connection Status</dt>
                    <dd>
                      <ConnectionBadge
                        ok={health.database === 'connected'}
                        label={health.database}
                      />
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Allowed Evidence Formats</dt>
                    <dd className="font-mono text-xs text-cyan-300">
                      {health.storage.allowed_formats.join(', ')}
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700/70 pb-2.5">
                    <dt className="text-slate-400">Max Upload Size</dt>
                    <dd className="font-mono text-xs text-slate-200">
                      {health.storage.max_upload_size_mb} MB
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <dt className="text-slate-400">Integrity Algorithm</dt>
                    <dd className="font-mono text-xs text-emerald-300">
                      {health.storage.hash_algorithm}
                    </dd>
                  </div>
                </dl>
              </div>
            </section>

            {/* Vault Safety Note */}
            <section className="rounded-xl border border-navy-700 bg-navy-850 p-6">
              <div className="flex items-center gap-2.5">
                <HardDrive className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-100">
                  Evidence Vault Security Posture (Stage 0)
                </h2>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-300">
                {health.storage.integrity_note}
              </p>
              <ul className="mt-3 grid gap-2 text-xs text-slate-400 sm:grid-cols-2">
                <li className="rounded-lg border border-navy-700 bg-navy-900 px-3.5 py-2.5">
                  Storage Mode: <span className="font-mono text-slate-200">Isolated local directory</span>
                </li>
                <li className="rounded-lg border border-navy-700 bg-navy-900 px-3.5 py-2.5">
                  Encryption at Rest:{' '}
                  <span className="font-mono text-amber-300">
                    {health.storage.encryption_at_rest ? 'Enabled' : 'Not enabled in Stage 0'}
                  </span>
                </li>
              </ul>
              <p className="mt-3 text-xs text-slate-500">
                Secrets, credentials, and private host filesystem paths are never exposed by the API
                or rendered in Settings.
              </p>
            </section>
          </>
        )}

        {/* Local UI Preferences */}
        <section className="rounded-xl border border-navy-700 bg-navy-850 p-6">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <SlidersHorizontal className="h-5 w-5 text-blue-400" aria-hidden="true" />
              <div>
                <h2 className="text-base font-semibold text-slate-100">Interface Preferences</h2>
                <p className="text-xs text-slate-400">Stored locally in your browser via localStorage</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                resetPreferences();
                notify('info', 'Preferences reset', 'Restored default Stage 0 display settings.');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-navy-600 bg-navy-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-navy-700"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Reset defaults
            </button>
          </div>

          <div className="grid gap-5 md:grid-cols-3">
            <fieldset>
              <legend className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                Table Density
              </legend>
              <div className="space-y-2">
                <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="table-density"
                    checked={preferences.tableDensity === 'comfortable'}
                    onChange={() => {
                      updatePreference('tableDensity', 'comfortable');
                      notify('info', 'Preference saved', 'Table density set to comfortable.');
                    }}
                    className="accent-cyan-500"
                  />
                  Comfortable
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="table-density"
                    checked={preferences.tableDensity === 'compact'}
                    onChange={() => {
                      updatePreference('tableDensity', 'compact');
                      notify('info', 'Preference saved', 'Table density set to compact.');
                    }}
                    className="accent-cyan-500"
                  />
                  Compact
                </label>
              </div>
            </fieldset>

            <fieldset>
              <legend className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                Timestamp Format
              </legend>
              <div className="space-y-2">
                <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="timestamp-mode"
                    checked={preferences.timestampDisplay === 'utc'}
                    onChange={() => {
                      updatePreference('timestampDisplay', 'utc');
                      notify('info', 'Preference saved', 'Timestamps displayed in UTC.');
                    }}
                    className="accent-cyan-500"
                  />
                  UTC Only (Forensic Standard)
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="timestamp-mode"
                    checked={preferences.timestampDisplay === 'local_with_utc'}
                    onChange={() => {
                      updatePreference('timestampDisplay', 'local_with_utc');
                      notify('info', 'Preference saved', 'Timestamps show Local + UTC.');
                    }}
                    className="accent-cyan-500"
                  />
                  Local + UTC
                </label>
              </div>
            </fieldset>

            <div>
              <label
                htmlFor="pref-default-case-filter"
                className="mb-2 block text-xs font-semibold uppercase tracking-wide text-slate-400"
              >
                Default Case Filter
              </label>
              <select
                id="pref-default-case-filter"
                value={preferences.defaultCaseFilter}
                onChange={(e) => {
                  updatePreference(
                    'defaultCaseFilter',
                    e.target.value as 'all' | 'active' | 'closed' | 'archived'
                  );
                  notify('info', 'Preference saved', 'Updated default case filter.');
                }}
                className="forensic-input"
              >
                <option value="all">All statuses</option>
                <option value="active">Active only</option>
                <option value="closed">Closed only</option>
                <option value="archived">Archived only</option>
              </select>
            </div>
          </div>
        </section>
      </div>
    </AppLayout>
  );
}
