import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  CopyCheck,
  Eye,
  FileWarning,
  Filter,
  History,
  Layers,
  Loader2,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  DuplicateStatus,
  EvidenceRecord,
  InvestigationCase,
  LogProcessingRun,
  NormalizedEvent,
  RejectedLogRecord,
} from '../types/api';
import { IntegrityBadge } from '../components/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { LogEventDetailDialog } from '../components/LogEventDetailDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatTimestamp, shortId } from '../utils/format';

type LogTab = 'auth' | 'conflicts' | 'rejected' | 'non_auth' | 'runs';

function DuplicateBadge({ status }: { status: DuplicateStatus }) {
  if (status === 'unique') {
    return (
      <span className="inline-flex rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
        Unique
      </span>
    );
  }
  if (status === 'conflict') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
        Conflict
      </span>
    );
  }
  if (status === 'equivalent_duplicate') {
    return (
      <span className="inline-flex rounded-full border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
        Equivalent Dup
      </span>
    );
  }
  return (
    <span className="inline-flex rounded-full border border-slate-500/40 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-300">
      Exact Dup
    </span>
  );
}

function OutcomeBadge({ outcome }: { outcome: string }) {
  const lower = outcome.toLowerCase();
  const styles =
    lower === 'success'
      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
      : lower === 'failed' || lower === 'denied' || lower === 'blocked'
      ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
      : 'border-slate-500/40 bg-slate-500/10 text-slate-300';
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${styles}`}>
      {outcome}
    </span>
  );
}

export function LogProcessingPage() {
  usePageTitle('Log Processing');
  const [searchParams, setSearchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';
  const initialEvidenceId = searchParams.get('evidenceId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId);
  const [caseEvidence, setCaseEvidence] = useState<EvidenceRecord[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState(initialEvidenceId);

  const [activeTab, setActiveTab] = useState<LogTab>('auth');
  const [runs, setRuns] = useState<LogProcessingRun[]>([]);
  const [events, setEvents] = useState<NormalizedEvent[]>([]);
  const [rejected, setRejected] = useState<RejectedLogRecord[]>([]);
  const [conflicts, setConflicts] = useState<NormalizedEvent[]>([]);

  const [eventsTotal, setEventsTotal] = useState(0);
  const [rejectedTotal, setRejectedTotal] = useState(0);
  const [conflictsTotal, setConflictsTotal] = useState(0);

  const [search, setSearch] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('all');
  const [dupFilter, setDupFilter] = useState('all');
  const [page, setPage] = useState(1);

  const [loadingInit, setLoadingInit] = useState(true);
  const [loadingData, setLoadingData] = useState(false);
  const [processing, setProcessing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastRunMessage, setLastRunMessage] = useState<{ type: 'ok' | 'warn' | 'err'; text: string } | null>(
    null
  );

  const [inspectingEvent, setInspectingEvent] = useState<NormalizedEvent | null>(null);

  const pageSize = 25;

  // Initial load of cases (and resolve caseId if only evidenceId was provided)
  useEffect(() => {
    let active = true;
    async function init() {
      setLoadingInit(true);
      setError(null);
      try {
        const [caseRes, evDetail] = await Promise.all([
          api.listCases({ limit: 500 }),
          initialEvidenceId ? api.getEvidence(initialEvidenceId).catch(() => null) : Promise.resolve(null),
        ]);
        if (!active) return;
        setCases(caseRes.items);

        if (evDetail) {
          setSelectedCaseId(evDetail.case_id);
          setSelectedEvidenceId(evDetail.id);
        } else if (initialCaseId) {
          setSelectedCaseId(initialCaseId);
        } else if (caseRes.items.length > 0) {
          setSelectedCaseId(caseRes.items[0].id);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load cases for log processing.');
        }
      } finally {
        if (active) setLoadingInit(false);
      }
    }
    void init();
    return () => {
      active = false;
    };
  }, [initialCaseId, initialEvidenceId]);

  // Load evidence belonging to the selected case
  useEffect(() => {
    if (!selectedCaseId) {
      setCaseEvidence([]);
      return;
    }
    let active = true;
    api
      .listCaseEvidence(selectedCaseId)
      .then((res) => {
        if (!active) return;
        setCaseEvidence(res.items);
        if (selectedEvidenceId && !res.items.some((e) => e.id === selectedEvidenceId)) {
          setSelectedEvidenceId('');
        }
      })
      .catch(() => {
        if (active) setCaseEvidence([]);
      });
    return () => {
      active = false;
    };
  }, [selectedCaseId, selectedEvidenceId]);

  const loadLogData = useCallback(async () => {
    if (!selectedCaseId) return;
    setLoadingData(true);
    setError(null);
    try {
      const evScope = selectedEvidenceId || undefined;
      const [runsRes, authOrNonAuthRes, rejectedRes, conflictsRes] = await Promise.all([
        api.listCaseLogRuns(selectedCaseId, true),
        api.listCaseLogEvents(selectedCaseId, {
          evidence_id: evScope,
          event_category: activeTab === 'non_auth' ? 'non_auth' : 'auth',
          outcome: activeTab === 'auth' ? outcomeFilter : undefined,
          duplicate_status: activeTab === 'auth' ? dupFilter : undefined,
          search: search.trim(),
          page,
          page_size: pageSize,
        }),
        api.listCaseRejectedLogs(selectedCaseId, {
          evidence_id: evScope,
          search: search.trim(),
          page,
          page_size: pageSize,
        }),
        api.listCaseLogConflicts(selectedCaseId, {
          evidence_id: evScope,
          duplicate_status: activeTab === 'conflicts' ? dupFilter : undefined,
          page,
          page_size: pageSize,
        }),
      ]);

      setRuns(runsRes.items);
      setEvents(authOrNonAuthRes.items);
      setEventsTotal(authOrNonAuthRes.total);
      setRejected(rejectedRes.items);
      setRejectedTotal(rejectedRes.total);
      setConflicts(conflictsRes.items);
      setConflictsTotal(conflictsRes.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load processed log records.');
    } finally {
      setLoadingData(false);
    }
  }, [activeTab, dupFilter, outcomeFilter, page, search, selectedCaseId, selectedEvidenceId]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadLogData(), 160);
    return () => window.clearTimeout(timer);
  }, [loadLogData]);

  const selectedCase = cases.find((c) => c.id === selectedCaseId) || null;
  const isSelectedCaseArchived = selectedCase?.status === 'archived';
  const selectedEvidence = caseEvidence.find((e) => e.id === selectedEvidenceId) || null;
  const activeRuns = runs.filter(
    (r) => !r.is_superseded && (!selectedEvidenceId || r.evidence_id === selectedEvidenceId)
  );
  const latestScopedRun = activeRuns[0] || runs.find((r) => !selectedEvidenceId || r.evidence_id === selectedEvidenceId) || null;

  const handleCaseSelect = (nextCaseId: string) => {
    setSelectedCaseId(nextCaseId);
    setSelectedEvidenceId('');
    setPage(1);
    setLastRunMessage(null);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  const handleEvidenceSelect = (nextEvId: string) => {
    setSelectedEvidenceId(nextEvId);
    setPage(1);
    setLastRunMessage(null);
    if (selectedCaseId) {
      setSearchParams(nextEvId ? { caseId: selectedCaseId, evidenceId: nextEvId } : { caseId: selectedCaseId });
    }
  };

  const handleProcessEvidence = async () => {
    if (!selectedEvidence || isSelectedCaseArchived) return;
    setProcessing(true);
    setLastRunMessage(null);
    try {
      const res = await api.processEvidenceLogs(selectedEvidence.id);
      if (res.run.status === 'failed') {
        setLastRunMessage({ type: 'err', text: res.message });
        notify('error', 'Log processing failed', res.message);
      } else if (res.run.rejected_count > 0 || res.run.conflict_count > 0) {
        setLastRunMessage({ type: 'warn', text: res.message });
        notify('info', 'Processed with findings', res.message);
        if (res.run.rejected_count > 0 && res.run.auth_accepted_count === 0) {
          setActiveTab('rejected');
        }
      } else {
        setLastRunMessage({ type: 'ok', text: res.message });
        notify('success', 'Logs normalized', res.message);
      }
      setPage(1);
      await loadLogData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not process evidence file.';
      setLastRunMessage({ type: 'err', text: msg });
      notify('error', 'Processing blocked', msg);
    } finally {
      setProcessing(false);
    }
  };

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3';

  const currentTotal =
    activeTab === 'rejected'
      ? rejectedTotal
      : activeTab === 'conflicts'
      ? conflictsTotal
      : activeTab === 'runs'
      ? runs.length
      : eventsTotal;
  const totalPages = currentTotal > 0 ? Math.ceil(currentTotal / pageSize) : 0;

  return (
    <AppLayout
      title="Log Processing & Normalization"
      description="Explicitly parse CSV and JSON authentication logs into a unified UTC schema with record-level validation, non-auth separation, within-evidence duplicate/conflict classification, and full evidence traceability."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Log Processing' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadLogData()}
          disabled={!selectedCaseId || loadingData}
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700 disabled:opacity-50"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          Refresh
        </button>
      }
    >
      {loadingInit && <LoadingState label="Loading investigation cases..." />}

      {!loadingInit && error && !selectedCaseId && (
        <ErrorBanner title="Log Processing unavailable" message={error} />
      )}

      {!loadingInit && cases.length === 0 && (
        <EmptyState
          icon={<Layers className="h-6 w-6" aria-hidden="true" />}
          title="No investigation cases found"
          description="Create a case and upload verified CSV or JSON evidence before running log normalization."
          action={
            <Link
              to="/cases/new"
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Create First Case
            </Link>
          }
        />
      )}

      {!loadingInit && cases.length > 0 && (
        <div className="space-y-6">
          {/* Case & Evidence Target + Explicit Trigger */}
          <section
            className="rounded-xl border border-navy-700 bg-navy-850 p-5"
            aria-labelledby="log-target-heading"
          >
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 id="log-target-heading" className="text-base font-semibold text-slate-100">
                  Target Case &amp; Evidence Artifact
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Within-evidence duplicate detection · Original vault files remain byte-for-byte unchanged
                </p>
              </div>
              {selectedEvidence && <IntegrityBadge status={selectedEvidence.integrity_status} />}
            </div>

            <div className="grid gap-4 md:grid-cols-12 md:items-end">
              <div className="md:col-span-5">
                <label
                  htmlFor="log-case-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Investigation case
                </label>
                <select
                  id="log-case-select"
                  value={selectedCaseId}
                  onChange={(e) => handleCaseSelect(e.target.value)}
                  className="forensic-input"
                >
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.title} ({shortId(c.id)})
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-4">
                <label
                  htmlFor="log-evidence-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Evidence artifact
                </label>
                <select
                  id="log-evidence-select"
                  value={selectedEvidenceId}
                  onChange={(e) => handleEvidenceSelect(e.target.value)}
                  className="forensic-input"
                >
                  <option value="">All evidence in case ({caseEvidence.length})</option>
                  {caseEvidence.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.original_filename} [{ev.file_type.toUpperCase()} · {ev.integrity_status}]
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-3">
                <button
                  type="button"
                  onClick={() => void handleProcessEvidence()}
                  disabled={!selectedEvidence || processing || isSelectedCaseArchived}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {processing ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Play className="h-4 w-4" aria-hidden="true" />
                  )}
                  {isSelectedCaseArchived
                    ? 'Processing Disabled (Archived)'
                    : selectedEvidence
                    ? 'Process Evidence Logs'
                    : 'Select Evidence to Process'}
                </button>
              </div>
            </div>

            {isSelectedCaseArchived && (
              <div
                role="status"
                className="mt-4 flex items-start gap-2.5 rounded-lg border border-slate-500/45 bg-slate-900/75 px-4 py-3 text-xs text-slate-200"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
                <span>
                  <strong>Archived case (read-only for processing):</strong> New log processing and
                  reprocessing runs are disabled for archived cases. Existing normalized events,
                  analysis views, and integrity verification remain available.
                </span>
              </div>
            )}

            {selectedEvidence && !isSelectedCaseArchived && selectedEvidence.integrity_status !== 'verified' && (
              <div
                role="alert"
                className="mt-4 flex items-start gap-2.5 rounded-lg border border-rose-500/45 bg-rose-950/35 px-4 py-3 text-xs text-rose-100"
              >
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                <span>
                  <strong>Integrity gate active:</strong> Selected evidence status is{' '}
                  <code className="font-mono">{selectedEvidence.integrity_status}</code>. Only{' '}
                  <code className="font-mono">verified</code> evidence can be processed.
                </span>
              </div>
            )}

            {lastRunMessage && (
              <div
                role={lastRunMessage.type === 'err' ? 'alert' : 'status'}
                className={`mt-4 flex items-start gap-2.5 rounded-lg border px-4 py-3 text-xs ${
                  lastRunMessage.type === 'ok'
                    ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
                    : lastRunMessage.type === 'warn'
                    ? 'border-amber-500/40 bg-amber-950/30 text-amber-100'
                    : 'border-rose-500/45 bg-rose-950/35 text-rose-100'
                }`}
              >
                {lastRunMessage.type === 'ok' ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                )}
                <span>{lastRunMessage.text}</span>
              </div>
            )}

            {latestScopedRun && latestScopedRun.warnings.length > 0 && (
              <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-100">
                <p className="font-semibold text-amber-200">
                  Run Warnings ({latestScopedRun.original_filename})
                </p>
                <ul className="mt-1 space-y-0.5">
                  {latestScopedRun.warnings.map((w, i) => (
                    <li key={`${w.code}-${i}`}>
                      <span className="font-mono text-amber-300">[{w.code}]</span> {w.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {/* Active Processing Summary Cards */}
          {latestScopedRun && (
            <section aria-label="Latest processing run summary" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Auth Events
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                  {activeRuns.reduce((sum, r) => sum + r.auth_accepted_count, 0)}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Non-Auth Separated
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-cyan-300">
                  {activeRuns.reduce((sum, r) => sum + r.non_auth_count, 0)}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Rejected Records
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-rose-300">
                  {activeRuns.reduce((sum, r) => sum + r.rejected_count, 0)}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Duplicates
                </p>
                <p className="mt-1.5 text-lg font-bold tabular-nums text-amber-300">
                  {activeRuns.reduce(
                    (sum, r) => sum + r.exact_duplicate_count + r.equivalent_duplicate_count,
                    0
                  )}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Conflicts Flagged
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-rose-300">
                  {activeRuns.reduce((sum, r) => sum + r.conflict_count, 0)}
                </p>
              </div>
            </section>
          )}

          {/* Navigation Tabs */}
          <div className="flex flex-wrap gap-2 border-b border-navy-700 pb-3" role="tablist" aria-label="Log processing views">
            {[
              { id: 'auth' as LogTab, label: 'Normalized Auth Events', icon: Layers },
              { id: 'conflicts' as LogTab, label: `Duplicates & Conflicts (${conflictsTotal})`, icon: CopyCheck },
              { id: 'rejected' as LogTab, label: `Rejected Records (${rejectedTotal})`, icon: FileWarning },
              { id: 'non_auth' as LogTab, label: 'Non-Auth Events', icon: Filter },
              { id: 'runs' as LogTab, label: `Processing Runs (${runs.length})`, icon: History },
            ].map((tab) => {
              const Icon = tab.icon;
              const isSelected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => {
                    setActiveTab(tab.id);
                    setPage(1);
                  }}
                  className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
                    isSelected
                      ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200'
                      : 'border-navy-700 bg-navy-900 text-slate-300 hover:bg-navy-800'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  {tab.label}
                </button>
              );
            })}
          </div>

          {/* Filter Toolbar (for event/rejected/conflict tabs) */}
          {activeTab !== 'runs' && (
            <search className="rounded-xl border border-navy-700 bg-navy-850 p-4">
              <div className="grid gap-3 md:grid-cols-4">
                <div className="md:col-span-2">
                  <label
                    htmlFor="logs-search"
                    className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                  >
                    Search records
                  </label>
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                      aria-hidden="true"
                    />
                    <input
                      id="logs-search"
                      type="search"
                      value={search}
                      onChange={(e) => {
                        setSearch(e.target.value);
                        setPage(1);
                      }}
                      placeholder="Event ID, account, host, IP, or error code..."
                      className="forensic-input pl-9"
                    />
                  </div>
                </div>

                {activeTab === 'auth' && (
                  <div>
                    <label
                      htmlFor="logs-outcome-filter"
                      className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                    >
                      Outcome
                    </label>
                    <select
                      id="logs-outcome-filter"
                      value={outcomeFilter}
                      onChange={(e) => {
                        setOutcomeFilter(e.target.value);
                        setPage(1);
                      }}
                      className="forensic-input"
                    >
                      <option value="all">All outcomes</option>
                      <option value="success">Success</option>
                      <option value="failed">Failed</option>
                    </select>
                  </div>
                )}

                {(activeTab === 'auth' || activeTab === 'conflicts') && (
                  <div>
                    <label
                      htmlFor="logs-dup-filter"
                      className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                    >
                      Duplicate Status
                    </label>
                    <select
                      id="logs-dup-filter"
                      value={dupFilter}
                      onChange={(e) => {
                        setDupFilter(e.target.value);
                        setPage(1);
                      }}
                      className="forensic-input"
                    >
                      <option value="all">All classifications</option>
                      {activeTab === 'auth' && <option value="unique">Unique</option>}
                      <option value="exact_duplicate">Exact duplicate</option>
                      <option value="equivalent_duplicate">Equivalent duplicate</option>
                      <option value="conflict">Conflict</option>
                    </select>
                  </div>
                )}
              </div>
            </search>
          )}

          {loadingData && <LoadingState label="Loading log processing records..." />}
          {!loadingData && error && <ErrorBanner title="Error loading logs" message={error} onRetry={() => void loadLogData()} />}

          {/* TAB: Auth Events / Non-Auth Events / Conflicts */}
          {!loadingData && !error && (activeTab === 'auth' || activeTab === 'non_auth' || activeTab === 'conflicts') && (
            <>
              {(activeTab === 'conflicts' ? conflicts : events).length === 0 ? (
                <EmptyState
                  icon={<Layers className="h-6 w-6" aria-hidden="true" />}
                  title="No records to display"
                  description={
                    runs.length === 0
                      ? 'Select an evidence artifact above and click "Process Evidence Logs" to normalize records.'
                      : 'No normalized records match the selected tab and filters.'
                  }
                />
              ) : (
                <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
                  <div
                    tabIndex={0}
                    role="region"
                    aria-label="Normalized log events table"
                    className="responsive-table-wrapper"
                  >
                    <table className="responsive-table stack-mobile text-left text-sm">
                      <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                        <tr>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Event ID</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Timestamp (UTC)</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Account / Host</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Source IP</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Action / Outcome</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Classification</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Source</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700 text-right`}>Inspect</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-navy-700/70">
                        {(activeTab === 'conflicts' ? conflicts : events).map((ev) => (
                          <tr key={ev.id} className="hover:bg-navy-800/40">
                            <th scope="row" className={`${cellPad} font-mono text-xs font-semibold text-cyan-300`}>
                              {ev.event_id}
                            </th>
                            <td data-label="Timestamp" className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-300`}>
                              {formatTimestamp(ev.timestamp_utc, preferences.timestampDisplay)}
                            </td>
                            <td data-label="Account" className={`${cellPad} text-xs text-slate-200`}>
                              <span className="font-mono font-semibold">{ev.account}</span>
                              <span className="text-slate-400"> @ {ev.host}</span>
                            </td>
                            <td data-label="Source IP" className={`${cellPad} font-mono text-xs text-slate-300`}>
                              {ev.source_ip || '—'}
                            </td>
                            <td data-label="Outcome" className={`${cellPad} text-xs`}>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-slate-300">{ev.action}</span>
                                <OutcomeBadge outcome={ev.outcome} />
                              </div>
                            </td>
                            <td data-label="Classification" className={cellPad}>
                              <DuplicateBadge status={ev.duplicate_status} />
                            </td>
                            <td data-label="Source" className={`${cellPad} text-xs text-slate-400`}>
                              <div className="max-w-[10rem] truncate font-mono">{ev.original_filename}</div>
                              <div className="font-mono text-[11px] text-slate-500">{ev.source_row_or_index}</div>
                            </td>
                            <td data-label="Inspect" className={`${cellPad} text-right`}>
                              <button
                                type="button"
                                onClick={() => setInspectingEvent(ev)}
                                className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                              >
                                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                                Details
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}

          {/* TAB: Rejected Records */}
          {!loadingData && !error && activeTab === 'rejected' && (
            <>
              {rejected.length === 0 ? (
                <EmptyState
                  icon={<CheckCircle2 className="h-6 w-6" aria-hidden="true" />}
                  title="No rejected records"
                  description="All parsed rows in the active processing run(s) satisfied record-level validation."
                />
              ) : (
                <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
                  <div tabIndex={0} role="region" aria-label="Rejected log records table" className="responsive-table-wrapper">
                    <table className="responsive-table stack-mobile text-left text-sm">
                      <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                        <tr>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Location</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Raw Event ID</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Error Codes</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Validation Errors</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>File</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-navy-700/70">
                        {rejected.map((rej) => (
                          <tr key={rej.id} className="hover:bg-navy-800/40">
                            <th scope="row" className={`${cellPad} whitespace-nowrap font-mono text-xs text-rose-300`}>
                              {rej.source_row_or_index}
                            </th>
                            <td data-label="Event ID" className={`${cellPad} font-mono text-xs text-slate-200`}>
                              {rej.raw_event_id || '—'}
                            </td>
                            <td data-label="Error Codes" className={cellPad}>
                              <div className="flex flex-wrap gap-1">
                                {rej.error_codes.map((code, idx) => (
                                  <span
                                    key={`${code}-${idx}`}
                                    className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[11px] text-rose-200"
                                  >
                                    {code}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td data-label="Errors" className={`${cellPad} text-xs text-slate-300`}>
                              <ul className="space-y-0.5">
                                {rej.error_messages.map((msg, idx) => (
                                  <li key={idx}>{msg}</li>
                                ))}
                              </ul>
                            </td>
                            <td data-label="File" className={`${cellPad} font-mono text-xs text-slate-400`}>
                              {rej.original_filename}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}

          {/* TAB: Processing Runs History */}
          {!loadingData && !error && activeTab === 'runs' && (
            <>
              {runs.length === 0 ? (
                <EmptyState
                  icon={<History className="h-6 w-6" aria-hidden="true" />}
                  title="No processing runs recorded"
                  description="Trigger explicit log processing on a verified evidence file to record a processing run."
                />
              ) : (
                <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
                  <div tabIndex={0} role="region" aria-label="Log processing run history" className="responsive-table-wrapper">
                    <table className="responsive-table stack-mobile text-left text-sm">
                      <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                        <tr>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Run</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Evidence</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Status</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Counts</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Schema</th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>Completed</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-navy-700/70">
                        {runs.map((r) => (
                          <tr key={r.id} className={r.is_superseded ? 'opacity-65' : 'hover:bg-navy-800/40'}>
                            <th scope="row" className={`${cellPad} font-mono text-xs text-slate-300`}>
                              <div>{shortId(r.id)}</div>
                              {r.is_superseded && (
                                <span className="mt-1 inline-flex rounded border border-slate-600 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                                  Superseded
                                </span>
                              )}
                            </th>
                            <td data-label="Evidence" className={`${cellPad} text-xs text-slate-200`}>
                              <div className="font-medium">{r.original_filename}</div>
                              <div className="font-mono text-[11px] text-slate-400">
                                {shortId(r.evidence_sha256, 12)}…
                              </div>
                            </td>
                            <td data-label="Status" className={`${cellPad} text-xs`}>
                              <span className="font-mono text-cyan-300">{r.status}</span>
                              {r.error_summary && (
                                <p className="mt-0.5 text-[11px] text-rose-300">{r.error_summary}</p>
                              )}
                            </td>
                            <td data-label="Counts" className={`${cellPad} font-mono text-xs text-slate-300`}>
                              {r.auth_accepted_count} auth · {r.non_auth_count} non-auth · {r.rejected_count} rejected · {r.conflict_count} conflict
                            </td>
                            <td data-label="Schema" className={`${cellPad} font-mono text-xs text-slate-400`}>
                              {r.detected_schema}
                            </td>
                            <td data-label="Completed" className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-400`}>
                              {formatTimestamp(r.completed_at || r.started_at, preferences.timestampDisplay)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}

          {/* Pagination Footer */}
          {activeTab !== 'runs' && totalPages > 1 && (
            <nav
              aria-label="Log records pagination"
              className="flex items-center justify-between rounded-xl border border-navy-700 bg-navy-900/60 px-4 py-3 text-xs text-slate-300"
            >
              <span>
                Page <strong className="text-slate-100">{page}</strong> of{' '}
                <strong className="text-slate-100">{totalPages}</strong> ({currentTotal} total)
              </span>
              <div className="inline-flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page <= 1}
                  className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 disabled:opacity-45"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </button>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={page >= totalPages}
                  className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 disabled:opacity-45"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </nav>
          )}
        </div>
      )}

      <LogEventDetailDialog
        event={inspectingEvent}
        timestampMode={preferences.timestampDisplay}
        onClose={() => setInspectingEvent(null)}
      />
    </AppLayout>
  );
}
