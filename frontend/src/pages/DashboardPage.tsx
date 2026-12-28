import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Database,
  FolderKanban,
  FolderPlus,
  HardDriveUpload,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type { DashboardSummary } from '../types/api';
import { CaseStatusBadge, ConnectionBadge } from '../components/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { formatActionLabel, formatTimestamp, shortId } from '../utils/format';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';

export function DashboardPage() {
  usePageTitle('Dashboard');
  const { preferences } = usePreferences();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchSummary = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.dashboardSummary();
      setSummary(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard summary.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchSummary();
  }, [fetchSummary]);

  const integrityChartData = summary
    ? [
        { name: 'Verified', count: summary.integrity_breakdown.verified, fill: '#10b981' },
        { name: 'Mismatch', count: summary.integrity_breakdown.mismatch, fill: '#f43f5e' },
        { name: 'Missing', count: summary.integrity_breakdown.missing, fill: '#fb7185' },
        { name: 'Unverified', count: summary.integrity_breakdown.unverified, fill: '#f59e0b' },
      ]
    : [];

  const integrityIssueCount = summary
    ? summary.integrity_breakdown.mismatch + summary.integrity_breakdown.missing
    : 0;

  return (
    <AppLayout
      title="Investigation Dashboard"
      description="Live operational overview sourced strictly from the SQLite database. All counts, case records, and activity events reflect actual application state."
      actions={
        <>
          <button
            type="button"
            onClick={() => void fetchSummary()}
            className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 transition hover:bg-navy-700"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
          <Link
            to="/cases/new"
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-sm font-semibold text-white transition hover:bg-blue-500"
          >
            <FolderPlus className="h-4 w-4" aria-hidden="true" />
            New Case
          </Link>
        </>
      }
    >
      {loading && <LoadingState label="Fetching live database metrics..." />}

      {!loading && error && (
        <ErrorBanner title="Dashboard unavailable" message={error} onRetry={() => void fetchSummary()} />
      )}

      {!loading && !error && summary && (
        <div className="space-y-6">
          {/* Primary KPI Row */}
          <section aria-label="Key metrics" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <article className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Total Cases
                </p>
                <FolderKanban className="h-5 w-5 text-blue-400" aria-hidden="true" />
              </div>
              <p className="mt-3 text-3xl font-bold tabular-nums text-slate-100">
                {summary.total_cases}
              </p>
              <p className="mt-1.5 text-xs text-slate-400">
                {summary.closed_cases} closed · {summary.archived_cases} archived
              </p>
            </article>

            <article className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Active Cases
                </p>
                <Activity className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              </div>
              <p className="mt-3 text-3xl font-bold tabular-nums text-emerald-300">
                {summary.active_cases}
              </p>
              <p className="mt-1.5 text-xs text-slate-400">Accepting CSV &amp; JSON uploads</p>
            </article>

            <article className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Evidence Files
                </p>
                <HardDriveUpload className="h-5 w-5 text-cyan-400" aria-hidden="true" />
              </div>
              <p className="mt-3 text-3xl font-bold tabular-nums text-cyan-300">
                {summary.total_evidence}
              </p>
              <p className="mt-1.5 text-xs text-slate-400">
                {summary.file_type_breakdown.csv} CSV · {summary.file_type_breakdown.json} JSON
              </p>
            </article>

            <article className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Integrity Status
                </p>
                {integrityIssueCount > 0 ? (
                  <ShieldAlert className="h-5 w-5 text-rose-400" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                )}
              </div>
              {summary.total_evidence === 0 ? (
                <>
                  <p className="mt-3 text-lg font-semibold text-slate-300">No Evidence Yet</p>
                  <p className="mt-1.5 text-xs text-slate-400">Upload files to run SHA-256 checks</p>
                </>
              ) : integrityIssueCount > 0 ? (
                <>
                  <p className="mt-3 text-2xl font-bold tabular-nums text-rose-300">
                    {integrityIssueCount} Flagged
                  </p>
                  <p className="mt-1.5 text-xs text-rose-200/80">
                    {summary.integrity_breakdown.mismatch} mismatch ·{' '}
                    {summary.integrity_breakdown.missing} missing
                  </p>
                </>
              ) : (
                <>
                  <p className="mt-3 text-2xl font-bold tabular-nums text-emerald-300">
                    {summary.integrity_breakdown.verified}/{summary.total_evidence} Verified
                  </p>
                  <p className="mt-1.5 text-xs text-slate-400">All recorded SHA-256 hashes match</p>
                </>
              )}
            </article>
          </section>

          {/* System Health + Evidence Integrity Breakdown */}
          <div className="grid gap-6 lg:grid-cols-3">
            <section className="rounded-xl border border-navy-700 bg-navy-850 p-5 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    Evidence Integrity Distribution
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Real counts grouped by SHA-256 verification status
                  </p>
                </div>
                <Link
                  to="/evidence"
                  className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200"
                >
                  Open vault
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {summary.total_evidence === 0 ? (
                <div className="mt-6">
                  <EmptyState
                    icon={<ShieldCheck className="h-6 w-6" aria-hidden="true" />}
                    title="No evidence artifacts ingested"
                    description="Upload CSV or JSON evidence to populate real SHA-256 integrity metrics."
                    action={
                      <Link
                        to="/evidence"
                        className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                      >
                        Go to Evidence Vault
                      </Link>
                    }
                  />
                </div>
              ) : (
                <div className="mt-4 h-56 w-full" role="img" aria-label="Bar chart showing evidence integrity counts across Verified, Mismatch, Missing, and Unverified statuses">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={integrityChartData} margin={{ top: 10, right: 16, left: -16, bottom: 0 }}>
                      <XAxis dataKey="name" stroke="#8496b3" fontSize={12} tickLine={false} axisLine={false} />
                      <YAxis
                        allowDecimals={false}
                        stroke="#8496b3"
                        fontSize={12}
                        tickLine={false}
                        axisLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: 'rgba(59, 130, 246, 0.08)' }}
                        contentStyle={{
                          backgroundColor: '#0c1425',
                          borderColor: '#33486e',
                          borderRadius: '0.5rem',
                          color: '#f1f5f9',
                          fontSize: '0.75rem',
                        }}
                      />
                      <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
                        {integrityChartData.map((entry) => (
                          <Cell key={entry.name} fill={entry.fill} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </section>

            <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <h2 className="text-base font-semibold text-slate-100">System Connection</h2>
              <p className="mt-0.5 text-xs text-slate-400">Live backend &amp; database checks</p>

              <div className="mt-4 space-y-3">
                <div className="flex items-center justify-between rounded-lg border border-navy-700 bg-navy-900 p-3.5">
                  <div className="flex items-center gap-2.5">
                    <Server className="h-4.5 w-4.5 text-blue-400" aria-hidden="true" />
                    <div>
                      <p className="text-sm font-medium text-slate-200">FastAPI Backend</p>
                      <p className="text-xs text-slate-400">REST API Service</p>
                    </div>
                  </div>
                  <ConnectionBadge
                    ok={summary.system_status.backend_status === 'online'}
                    label={summary.system_status.backend_status === 'online' ? 'Online' : 'Offline'}
                  />
                </div>

                <div className="flex items-center justify-between rounded-lg border border-navy-700 bg-navy-900 p-3.5">
                  <div className="flex items-center gap-2.5">
                    <Database className="h-4.5 w-4.5 text-cyan-400" aria-hidden="true" />
                    <div>
                      <p className="text-sm font-medium text-slate-200">SQLite Database</p>
                      <p className="text-xs text-slate-400">Persistent storage</p>
                    </div>
                  </div>
                  <ConnectionBadge
                    ok={summary.system_status.database_status === 'connected'}
                    label={
                      summary.system_status.database_status === 'connected'
                        ? 'Connected'
                        : 'Unreachable'
                    }
                  />
                </div>
              </div>

              <p className="mt-4 text-xs text-slate-400">
                Checked: {formatTimestamp(summary.system_status.checked_at, preferences.timestampDisplay)}
              </p>
              <Link
                to="/settings"
                className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200"
              >
                View configuration details
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </section>
          </div>

          {/* Recent Cases + Recent Activity */}
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="mb-4 flex items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-100">Recent Cases</h2>
                <Link
                  to="/cases"
                  className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200"
                >
                  View all
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {summary.recent_cases.length === 0 ? (
                <EmptyState
                  icon={<FolderKanban className="h-6 w-6" aria-hidden="true" />}
                  title="No investigation cases yet"
                  description="Create your first investigation case to begin storing CSV and JSON evidence."
                  action={
                    <Link
                      to="/cases/new"
                      className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                    >
                      <FolderPlus className="h-4 w-4" aria-hidden="true" />
                      Create First Case
                    </Link>
                  }
                />
              ) : (
                <ul className="divide-y divide-navy-700/80">
                  {summary.recent_cases.map((c) => (
                    <li key={c.id} className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0">
                      <div className="min-w-0 flex-1">
                        <Link
                          to={`/cases/${c.id}`}
                          className="block truncate text-sm font-semibold text-slate-100 hover:text-cyan-300"
                        >
                          {c.title}
                        </Link>
                        <p className="mt-0.5 text-xs text-slate-400">
                          <span className="font-mono">{shortId(c.id)}</span> · {c.evidence_count}{' '}
                          evidence file(s)
                        </p>
                      </div>
                      <CaseStatusBadge status={c.status} />
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
              <div className="mb-4 flex items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-100">Recent Activity</h2>
                <Link
                  to="/activity"
                  className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 hover:text-cyan-200"
                >
                  Full log
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </div>

              {summary.recent_activities.length === 0 ? (
                <EmptyState
                  icon={<Activity className="h-6 w-6" aria-hidden="true" />}
                  title="No recorded activity"
                  description="Real case creations, evidence uploads, and SHA-256 verifications will appear here."
                />
              ) : (
                <ul className="divide-y divide-navy-700/80">
                  {summary.recent_activities.map((entry) => (
                    <li key={entry.id} className="py-3 first:pt-0 last:pb-0">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-cyan-300">
                          {formatActionLabel(entry.action)}
                        </span>
                        <span className="font-mono text-[11px] text-slate-400">
                          {formatTimestamp(entry.created_at, preferences.timestampDisplay)}
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-300">{entry.details}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
