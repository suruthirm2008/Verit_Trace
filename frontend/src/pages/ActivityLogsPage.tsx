import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, RefreshCw, Search } from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type { ActivityLogRecord, InvestigationCase } from '../types/api';
import { EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatActionLabel, formatTimestamp, shortId } from '../utils/format';

const ACTION_OPTIONS = [
  { value: 'all', label: 'All actions' },
  { value: 'case.created', label: 'Case Created' },
  { value: 'case.updated', label: 'Case Updated' },
  { value: 'case.status_changed', label: 'Status Changed' },
  { value: 'case.archived', label: 'Case Archived' },
  { value: 'evidence.uploaded', label: 'Evidence Uploaded' },
  { value: 'evidence.verified_ok', label: 'Integrity Verified' },
  { value: 'evidence.verified_failed', label: 'Integrity Failed' },
  { value: 'integrity.case_verified', label: 'Case Integrity Checked' },
  { value: 'integrity.manifest_exported', label: 'Manifest Exported' },
  { value: 'logs.processed', label: 'Logs Processed' },
  { value: 'logs.process_failed', label: 'Log Processing Failed' },
];

export function ActivityLogsPage() {
  usePageTitle('Activity Logs');
  const { preferences } = usePreferences();

  const [logs, setLogs] = useState<ActivityLogRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [actionFilter, setActionFilter] = useState('all');
  const [caseFilter, setCaseFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [actRes, caseRes] = await Promise.all([
        api.listActivity({
          action: actionFilter,
          case_id: caseFilter || undefined,
          search: search.trim(),
          limit: 200,
        }),
        api.listCases({ limit: 500 }),
      ]);
      setLogs(actRes.items);
      setTotal(actRes.total);
      setCases(caseRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch activity logs.');
    } finally {
      setLoading(false);
    }
  }, [actionFilter, caseFilter, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadLogs(), 180);
    return () => window.clearTimeout(timer);
  }, [loadLogs]);

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3.5';

  const getActionTone = (action: string) => {
    if (action === 'evidence.verified_failed' || action === 'logs.process_failed') {
      return 'border-rose-500/40 bg-rose-500/15 text-rose-200';
    }
    if (action === 'evidence.verified_ok' || action === 'integrity.case_verified') {
      return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300';
    }
    if (action === 'evidence.uploaded' || action === 'logs.processed') {
      return 'border-cyan-500/35 bg-cyan-500/10 text-cyan-200';
    }
    if (action === 'case.archived' || action === 'integrity.manifest_exported') {
      return 'border-slate-500/40 bg-slate-500/10 text-slate-300';
    }
    return 'border-blue-500/35 bg-blue-500/10 text-blue-200';
  };

  return (
    <AppLayout
      title="Activity Logs"
      description="Traceable log of actual Stage 0 actions persisted in SQLite, including case lifecycle changes, evidence uploads, and integrity verifications."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Activity Logs' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadLogs()}
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          Refresh
        </button>
      }
    >
      <search className="mb-5 rounded-xl border border-navy-700 bg-navy-850 p-4">
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label htmlFor="act-search" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
              Search details
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="act-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search action details or ID..."
                className="forensic-input pl-9"
              />
            </div>
          </div>

          <div>
            <label htmlFor="act-filter-action" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
              Action type
            </label>
            <select
              id="act-filter-action"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="forensic-input"
            >
              {ACTION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="act-filter-case" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
              Associated case
            </label>
            <select
              id="act-filter-case"
              value={caseFilter}
              onChange={(e) => setCaseFilter(e.target.value)}
              className="forensic-input"
            >
              <option value="">All cases</option>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.title}
                </option>
              ))}
            </select>
          </div>
        </div>
      </search>

      {loading && <LoadingState label="Loading activity logs..." />}
      {!loading && error && (
        <ErrorBanner title="Activity logs unavailable" message={error} onRetry={() => void loadLogs()} />
      )}
      {!loading && !error && logs.length === 0 && (
        <EmptyState
          icon={<Activity className="h-6 w-6" aria-hidden="true" />}
          title="No activity records yet"
          description="Activity logs are generated strictly by real application actions. Create a case or upload evidence to populate this log."
        />
      )}

      {!loading && !error && logs.length > 0 && (
        <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
          <div className="border-b border-navy-700 px-4 py-3 text-xs text-slate-400">
            <span id="activity-table-caption">
              Showing <strong className="text-slate-200">{logs.length}</strong> of{' '}
              <strong className="text-slate-200">{total}</strong> recorded event(s)
            </span>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="activity-table-caption"
            className="responsive-table-wrapper"
          >
            <table className="responsive-table stack-mobile text-left text-sm">
              <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>ID</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Action</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Case</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Evidence</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Details</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-700/70">
                {logs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-navy-800/40">
                    <th scope="row" className={`${cellPad} whitespace-nowrap font-mono text-xs font-normal text-slate-400`}>
                      {shortId(entry.id)}
                    </th>
                    <td data-label="Action" className={`${cellPad} whitespace-nowrap`}>
                      <span
                        className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-medium ${getActionTone(
                          entry.action
                        )}`}
                      >
                        {formatActionLabel(entry.action)}
                      </span>
                    </td>
                    <td data-label="Case" className={`${cellPad} max-w-[12rem] truncate`}>
                      {entry.case_id ? (
                        <Link
                          to={`/cases/${entry.case_id}`}
                          className="text-xs text-blue-300 hover:text-cyan-300"
                        >
                          {entry.case_title || shortId(entry.case_id)}
                        </Link>
                      ) : (
                        <span className="text-xs text-slate-500">—</span>
                      )}
                    </td>
                    <td data-label="Evidence" className={`${cellPad} max-w-[12rem] truncate text-xs text-slate-300`}>
                      {entry.evidence_filename || (entry.evidence_id ? shortId(entry.evidence_id) : '—')}
                    </td>
                    <td data-label="Details" className={`${cellPad} min-w-[14rem] text-xs leading-relaxed text-slate-300`}>
                      {entry.details}
                    </td>
                    <td data-label="Timestamp" className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-400`}>
                      {formatTimestamp(entry.created_at, preferences.timestampDisplay)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
