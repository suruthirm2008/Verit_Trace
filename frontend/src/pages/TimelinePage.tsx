import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowDownNarrowWide,
  ArrowUpWideNarrow,
  Ban,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Eye,
  FileSearch,
  FileWarning,
  GitBranch,
  HardDrive,
  History,
  Layers,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  DuplicateStatus,
  EvidenceRecord,
  EvidenceVerificationResult,
  InvestigationCase,
  NormalizedEvent,
  TimelineCategoryFilter,
  TimelineEventItem,
  TimelineResponse,
  TimelineSortOrder,
} from '../types/api';
import { CaseStatusBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { EvidenceDetailDialog } from '../components/EvidenceDetailDialog';
import { LogEventDetailDialog } from '../components/LogEventDetailDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatTimestamp, shortId } from '../utils/format';

function validateIsoTimestampInput(value: string, label: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!trimmed.includes('T') && !trimmed.includes('t') && !trimmed.includes(' ')) {
    return `${label} must be a full ISO-8601 datetime with time and timezone (e.g. 2026-12-20T18:40:00Z).`;
  }
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  if (!hasTimezone) {
    return `${label} is missing a required timezone offset or 'Z' (e.g. 2026-12-20T18:40:00Z).`;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    return `${label} is not a valid ISO-8601 datetime.`;
  }
  return null;
}

function toNormalizedEvent(item: TimelineEventItem): NormalizedEvent {
  return {
    id: item.id,
    ingestion_run_id: item.ingestion_run_id,
    case_id: item.case_id,
    evidence_id: item.evidence_id,
    original_filename: item.original_filename,
    evidence_sha256: item.evidence_sha256,
    source_row_or_index: item.source_row_or_index,
    record_index: item.record_index,
    external_case_id: item.external_case_id,
    event_id: item.event_id,
    timestamp_utc: item.timestamp_utc,
    raw_timestamp: item.raw_timestamp,
    host: item.host,
    account: item.account,
    source_ip: item.source_ip,
    action: item.action,
    outcome: item.outcome,
    event_type: item.event_type,
    event_category: item.event_category,
    resource: item.resource,
    details: item.details,
    record_origin: item.record_origin,
    source_reference: item.source_reference,
    duplicate_status: item.duplicate_status,
    duplicate_of_event_id: item.duplicate_of_event_id,
    canonical_fingerprint: item.canonical_fingerprint,
    conflict_details: item.conflict_details,
    warnings: item.warnings,
    created_at: item.created_at,
  };
}

function TimelineOutcomeBadge({ outcome }: { outcome: string }) {
  const lower = outcome.toLowerCase();
  if (lower === 'success') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        success
      </span>
    );
  }
  if (lower === 'failed') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
        <XCircle className="h-3 w-3" aria-hidden="true" />
        failed
      </span>
    );
  }
  if (lower === 'denied') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-200">
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
        denied
      </span>
    );
  }
  if (lower === 'blocked') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-950/50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
        <Ban className="h-3 w-3" aria-hidden="true" />
        blocked
      </span>
    );
  }
  return (
    <span className="inline-flex rounded-full border border-slate-500/40 bg-slate-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-300">
      {outcome}
    </span>
  );
}

function DuplicateStatusBadge({ status }: { status: DuplicateStatus }) {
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
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-200">
        <GitBranch className="h-3 w-3" aria-hidden="true" />
        Equivalent Dup
      </span>
    );
  }
  if (status === 'exact_duplicate') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-slate-500/40 bg-slate-500/10 px-2 py-0.5 text-[11px] font-medium text-slate-300">
        <GitBranch className="h-3 w-3" aria-hidden="true" />
        Exact Dup
      </span>
    );
  }
  return (
    <span className="inline-flex rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
      Unique
    </span>
  );
}

function nodeAccentClasses(item: TimelineEventItem): string {
  if (item.duplicate_status === 'conflict') {
    return 'border-rose-400 bg-rose-500/30 ring-2 ring-rose-500/35';
  }
  const lower = item.outcome.toLowerCase();
  if (lower === 'success') {
    return 'border-emerald-400 bg-emerald-500/25';
  }
  if (lower === 'failed' || lower === 'blocked') {
    return 'border-rose-400 bg-rose-500/25';
  }
  if (lower === 'denied') {
    return 'border-amber-400 bg-amber-500/25';
  }
  return 'border-cyan-400 bg-cyan-500/20';
}

export function TimelinePage() {
  usePageTitle('Incident Timeline');
  const [searchParams, setSearchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';
  const initialEvidenceId = searchParams.get('evidenceId') || '';
  const initialAccount = searchParams.get('account')?.trim() || 'all';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId);
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);

  // Filters & sorting
  const [eventCategory, setEventCategory] = useState<TimelineCategoryFilter>('auth');
  const [sortOrder, setSortOrder] = useState<TimelineSortOrder>('asc');
  const [evidenceFilter, setEvidenceFilter] = useState(initialEvidenceId);
  const [accountFilter, setAccountFilter] = useState(initialAccount);
  const [sourceIpFilter, setSourceIpFilter] = useState('all');
  const [eventTypeFilter, setEventTypeFilter] = useState('all');
  const [outcomeFilter, setOutcomeFilter] = useState('all');
  const [duplicateFilter, setDuplicateFilter] = useState('all');
  const [startTimeInput, setStartTimeInput] = useState('');
  const [endTimeInput, setEndTimeInput] = useState('');
  const [search, setSearch] = useState('');
  const [includeSuperseded, setIncludeSuperseded] = useState(false);
  const [page, setPage] = useState(1);

  const [loadingInit, setLoadingInit] = useState(true);
  const [loadingData, setLoadingData] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Traceability modals
  const [inspectingEvent, setInspectingEvent] = useState<NormalizedEvent | null>(null);
  const [inspectingEvidence, setInspectingEvidence] = useState<EvidenceRecord | null>(null);
  const [loadingEvidenceId, setLoadingEvidenceId] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<EvidenceVerificationResult | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  const pageSize = 50;

  // Validate start/end timestamps client-side before sending requests
  const timeRangeValidationError = useMemo(() => {
    const startErr = validateIsoTimestampInput(startTimeInput, 'Start time');
    if (startErr) return startErr;
    const endErr = validateIsoTimestampInput(endTimeInput, 'End time');
    if (endErr) return endErr;
    if (startTimeInput.trim() && endTimeInput.trim()) {
      if (Date.parse(startTimeInput.trim()) > Date.parse(endTimeInput.trim())) {
        return 'Start time must be earlier than or equal to end time.';
      }
    }
    return null;
  }, [startTimeInput, endTimeInput]);

  const hasActiveFilters = Boolean(
    evidenceFilter ||
      accountFilter !== 'all' ||
      sourceIpFilter !== 'all' ||
      eventTypeFilter !== 'all' ||
      outcomeFilter !== 'all' ||
      duplicateFilter !== 'all' ||
      startTimeInput.trim() ||
      endTimeInput.trim() ||
      search.trim() ||
      eventCategory !== 'auth' ||
      includeSuperseded
  );

  // Initial load of cases (resolve caseId if only evidenceId was provided)
  useEffect(() => {
    let active = true;
    async function init() {
      setLoadingInit(true);
      setError(null);
      try {
        const [caseRes, evDetail] = await Promise.all([
          api.listCases({ limit: 500 }),
          initialEvidenceId
            ? api.getEvidence(initialEvidenceId).catch(() => null)
            : Promise.resolve(null),
        ]);
        if (!active) return;
        setCases(caseRes.items);

        if (evDetail) {
          setSelectedCaseId(evDetail.case_id);
          setEvidenceFilter(evDetail.id);
        } else if (initialCaseId) {
          setSelectedCaseId(initialCaseId);
        } else if (caseRes.items.length > 0) {
          setSelectedCaseId(caseRes.items[0].id);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load investigation cases.');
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

  const loadTimeline = useCallback(async () => {
    if (!selectedCaseId) return;
    if (timeRangeValidationError) {
      setError(timeRangeValidationError);
      return;
    }
    setLoadingData(true);
    setError(null);
    try {
      const data = await api.getCaseTimeline(selectedCaseId, {
        start_time: startTimeInput.trim() || undefined,
        end_time: endTimeInput.trim() || undefined,
        evidence_id: evidenceFilter || undefined,
        account: accountFilter !== 'all' ? accountFilter : undefined,
        source_ip: sourceIpFilter !== 'all' ? sourceIpFilter : undefined,
        event_type: eventTypeFilter !== 'all' ? eventTypeFilter : undefined,
        outcome: outcomeFilter !== 'all' ? outcomeFilter : undefined,
        event_category: eventCategory,
        duplicate_status: duplicateFilter !== 'all' ? duplicateFilter : undefined,
        search: search.trim() || undefined,
        sort_order: sortOrder,
        include_superseded: includeSuperseded,
        page,
        page_size: pageSize,
      });
      setTimeline(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reconstruct incident timeline.');
    } finally {
      setLoadingData(false);
    }
  }, [
    accountFilter,
    duplicateFilter,
    endTimeInput,
    eventCategory,
    eventTypeFilter,
    evidenceFilter,
    includeSuperseded,
    outcomeFilter,
    page,
    search,
    selectedCaseId,
    sortOrder,
    sourceIpFilter,
    startTimeInput,
    timeRangeValidationError,
  ]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadTimeline(), 160);
    return () => window.clearTimeout(timer);
  }, [loadTimeline]);

  const handleAccountFilterChange = (nextAccount: string) => {
    setAccountFilter(nextAccount);
    setPage(1);
    const nextParams = new URLSearchParams(searchParams);
    if (selectedCaseId) {
      nextParams.set('caseId', selectedCaseId);
    }
    if (nextAccount === 'all') {
      nextParams.delete('account');
    } else {
      nextParams.set('account', nextAccount);
    }
    setSearchParams(nextParams, { replace: true });
  };

  // Sync account filter when URL query param changes via external link navigation
  const urlAccountParam = searchParams.get('account')?.trim() || 'all';
  useEffect(() => {
    setAccountFilter((prev) => (prev === urlAccountParam ? prev : urlAccountParam));
  }, [urlAccountParam]);

  const handleCaseChange = (nextCaseId: string) => {
    setSelectedCaseId(nextCaseId);
    setEvidenceFilter('');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setEventTypeFilter('all');
    setOutcomeFilter('all');
    setDuplicateFilter('all');
    setStartTimeInput('');
    setEndTimeInput('');
    setSearch('');
    setIncludeSuperseded(false);
    setPage(1);
    setTimeline(null);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  const handleClearFilters = () => {
    setEventCategory('auth');
    setEvidenceFilter('');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setEventTypeFilter('all');
    setOutcomeFilter('all');
    setDuplicateFilter('all');
    setStartTimeInput('');
    setEndTimeInput('');
    setSearch('');
    setIncludeSuperseded(false);
    setPage(1);
    if (selectedCaseId) {
      setSearchParams({ caseId: selectedCaseId });
    }
  };

  const handleInspectEvidence = async (evidenceId: string) => {
    setLoadingEvidenceId(evidenceId);
    try {
      const record = await api.getEvidence(evidenceId);
      setVerifyResult(null);
      setInspectingEvidence(record);
    } catch (err) {
      notify(
        'error',
        'Could not load evidence',
        err instanceof Error ? err.message : 'Unable to fetch originating evidence metadata.'
      );
    } finally {
      setLoadingEvidenceId(null);
    }
  };

  const handleVerifyEvidence = async (evidenceId: string) => {
    setVerifyingId(evidenceId);
    try {
      const result = await api.verifyEvidence(evidenceId);
      setVerifyResult(result);
      notify(
        result.matches ? 'success' : 'error',
        result.matches ? 'Integrity verified' : 'Integrity verification failed',
        result.message
      );
      const refreshed = await api.getEvidence(evidenceId);
      setInspectingEvidence(refreshed);
      await loadTimeline();
    } catch (err) {
      notify(
        'error',
        'Verification error',
        err instanceof Error ? err.message : 'Could not verify evidence file.'
      );
    } finally {
      setVerifyingId(null);
    }
  };

  const summary = timeline?.summary;
  const facets = timeline?.facets;
  const items = timeline?.items ?? [];

  return (
    <AppLayout
      title="Incident Timeline Reconstruction"
      description="Read-only chronological timeline reconstructed from Phase 1 normalized events. Events are sorted by normalized UTC timestamps while preserving verbatim original timestamps, duplicates, conflicts, and originating evidence provenance."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Incident Timeline' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadTimeline()}
          disabled={!selectedCaseId || loadingData || Boolean(timeRangeValidationError)}
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700 disabled:opacity-50"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          Refresh
        </button>
      }
    >
      {loadingInit && <LoadingState label="Loading investigation cases..." />}

      {!loadingInit && error && !selectedCaseId && (
        <ErrorBanner title="Timeline unavailable" message={error} />
      )}

      {!loadingInit && cases.length === 0 && (
        <EmptyState
          icon={<Clock className="h-6 w-6" aria-hidden="true" />}
          title="No investigation cases found"
          description="Create an investigation case, upload evidence, and run Log Processing to reconstruct a chronological incident timeline."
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
          {/* Case Selector, Category Scope & Chronological Sort Controls */}
          <section
            className="rounded-xl border border-navy-700 bg-navy-850 p-5"
            aria-labelledby="timeline-scope-heading"
          >
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h2 id="timeline-scope-heading" className="text-base font-semibold text-slate-100">
                  Case Scope &amp; Timeline Order
                </h2>
                {timeline && <CaseStatusBadge status={timeline.case.status} />}
              </div>
              <p className="text-xs text-slate-400">
                Read-only view over <code className="font-mono">normalized_events</code> · Original files untouched
              </p>
            </div>

            <div className="grid gap-4 md:grid-cols-12 md:items-end">
              <div className="md:col-span-5">
                <label
                  htmlFor="timeline-case-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Investigation case
                </label>
                <select
                  id="timeline-case-select"
                  value={selectedCaseId}
                  onChange={(e) => handleCaseChange(e.target.value)}
                  className="forensic-input"
                >
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.title} ({shortId(c.id)}) · {c.status}
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-4">
                <label
                  htmlFor="timeline-category-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Event category
                </label>
                <select
                  id="timeline-category-select"
                  value={eventCategory}
                  onChange={(e) => {
                    setEventCategory(e.target.value as TimelineCategoryFilter);
                    setPage(1);
                  }}
                  className="forensic-input"
                >
                  <option value="auth">Authentication Events (Default)</option>
                  <option value="all">All Normalized Events</option>
                  <option value="non_auth">Non-Auth Only</option>
                </select>
              </div>

              <div className="md:col-span-3">
                <button
                  type="button"
                  onClick={() => {
                    setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'));
                    setPage(1);
                  }}
                  aria-label={
                    sortOrder === 'asc'
                      ? 'Switch to newest-first ordering'
                      : 'Switch to oldest-first ordering'
                  }
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
                >
                  {sortOrder === 'asc' ? (
                    <>
                      <ArrowDownNarrowWide className="h-4 w-4" aria-hidden="true" />
                      Oldest first (UTC)
                    </>
                  ) : (
                    <>
                      <ArrowUpWideNarrow className="h-4 w-4" aria-hidden="true" />
                      Newest first (UTC)
                    </>
                  )}
                </button>
              </div>
            </div>
          </section>

          {/* Completeness & Uncertainty Banners */}
          {summary && (
            <div className="space-y-3" aria-label="Timeline completeness and uncertainty notices">
              {summary.case_flagged_evidence_count > 0 && (
                <div
                  role="alert"
                  className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-xs text-rose-100"
                >
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                    <div>
                      <p className="font-semibold">
                        Integrity warning: {summary.case_flagged_evidence_count} linked evidence file(s) currently flagged mismatch or missing
                      </p>
                      <p className="mt-0.5 text-rose-200/90">
                        Affected artifact(s):{' '}
                        <span className="font-mono">
                          {summary.flagged_evidence_filenames.join(', ')}
                        </span>
                        . Review live integrity verification before relying on derived events.
                      </p>
                    </div>
                  </div>
                  <Link
                    to={`/integrity?caseId=${encodeURIComponent(selectedCaseId)}`}
                    className="shrink-0 rounded-lg border border-rose-400/45 bg-rose-500/20 px-3 py-1.5 font-semibold text-rose-100 hover:bg-rose-500/30"
                  >
                    Open Integrity View
                  </Link>
                </div>
              )}

              {summary.case_unprocessed_evidence_count > 0 && (
                <div
                  role="status"
                  className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-100"
                >
                  <div className="flex items-start gap-2.5">
                    <HardDrive className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                    <div>
                      <p className="font-semibold">
                        Incomplete timeline: {summary.case_unprocessed_evidence_count} evidence file(s) have not produced normalized events
                      </p>
                      <p className="mt-0.5 text-amber-200/90">
                        Unprocessed:{' '}
                        <span className="font-mono">
                          {summary.unprocessed_evidence_filenames.join(', ')}
                        </span>
                        {summary.case_failed_runs_count > 0 &&
                          ` · ${summary.case_failed_runs_count} failed processing run(s) recorded.`}
                      </p>
                    </div>
                  </div>
                  <Link
                    to={`/logs?caseId=${encodeURIComponent(selectedCaseId)}`}
                    className="shrink-0 rounded-lg border border-amber-400/45 bg-amber-500/15 px-3 py-1.5 font-semibold text-amber-100 hover:bg-amber-500/25"
                  >
                    Go to Log Processing
                  </Link>
                </div>
              )}

              {summary.case_rejected_records_count > 0 && (
                <div
                  role="status"
                  className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-950/25 px-4 py-3 text-xs text-rose-100"
                >
                  <div className="flex items-start gap-2.5">
                    <FileWarning className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                    <p>
                      <strong>{summary.case_rejected_records_count} rejected record(s)</strong>{' '}
                      failed validation (such as missing or invalid timestamps) and are excluded from
                      the timeline. No missing timestamps or fields were invented.
                    </p>
                  </div>
                  <Link
                    to={`/logs?caseId=${encodeURIComponent(selectedCaseId)}`}
                    className="shrink-0 font-semibold text-rose-200 underline-offset-2 hover:underline"
                  >
                    Inspect Rejected Records
                  </Link>
                </div>
              )}

              {summary.conflict_count > 0 && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-xl border border-rose-500/45 bg-rose-950/35 px-4 py-3 text-xs text-rose-100"
                >
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                  <p>
                    <strong>{summary.conflict_count} conflicting event record(s)</strong> are
                    displayed separately in chronological order alongside baseline records. Conflicts
                    are never automatically merged or removed.
                  </p>
                </div>
              )}

              {eventCategory === 'auth' && summary.case_non_auth_events_count > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-950/20 px-4 py-2.5 text-xs text-cyan-100">
                  <span>
                    Showing authentication events only.{' '}
                    <strong>{summary.case_non_auth_events_count} non-authentication event(s)</strong>{' '}
                    (e.g. file access, network, integrity checks) are currently hidden by the
                    category filter.
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setEventCategory('all');
                      setPage(1);
                    }}
                    className="rounded border border-cyan-400/40 bg-cyan-500/15 px-2.5 py-1 font-semibold text-cyan-200 hover:bg-cyan-500/25"
                  >
                    Show All Events
                  </button>
                </div>
              )}

              {summary.case_superseded_runs_count > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-navy-600 bg-navy-900/70 px-4 py-2.5 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-slate-400" aria-hidden="true" />
                    <span>
                      <strong>{summary.case_superseded_runs_count} superseded processing run(s)</strong>{' '}
                      exist in case history ({includeSuperseded ? 'currently included' : 'excluded by default to avoid double-counting'}).
                    </span>
                  </div>
                  <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-slate-200">
                    <input
                      type="checkbox"
                      checked={includeSuperseded}
                      onChange={(e) => {
                        setIncludeSuperseded(e.target.checked);
                        setPage(1);
                      }}
                      className="h-4 w-4 rounded border-navy-500 bg-navy-950 accent-cyan-500"
                    />
                    Include superseded runs
                  </label>
                </div>
              )}
            </div>
          )}

          {/* Database-Backed Summary Cards */}
          {summary && (
            <section
              aria-label="Timeline summary metrics"
              className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
            >
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Matching Events
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-slate-100">
                  {summary.total_matching_events}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Success
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                  {summary.success_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Failed
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-rose-300">
                  {summary.failed_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Denied / Blocked
                </p>
                <p className="mt-1.5 text-lg font-bold tabular-nums text-amber-300">
                  {summary.denied_count} / {summary.blocked_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Dup / Conflicts
                </p>
                <p className="mt-1.5 text-lg font-bold tabular-nums text-rose-300">
                  {summary.exact_duplicate_count + summary.equivalent_duplicate_count} /{' '}
                  {summary.conflict_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Time Span (UTC)
                </p>
                <p className="mt-1.5 font-mono text-[11px] leading-relaxed text-cyan-200">
                  {summary.earliest_timestamp_utc && summary.latest_timestamp_utc ? (
                    <>
                      <span>{formatTimestamp(summary.earliest_timestamp_utc, 'utc')}</span>
                      <span className="block text-slate-400">
                        → {formatTimestamp(summary.latest_timestamp_utc, 'utc')}
                      </span>
                    </>
                  ) : (
                    <span className="text-slate-400">—</span>
                  )}
                </p>
              </div>
            </section>
          )}

          {/* Filter & Search Panel */}
          <div
            role="search"
            aria-label="Filter incident timeline"
            className="rounded-xl border border-navy-700 bg-navy-850 p-5"
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Search &amp; Filters
              </p>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={handleClearFilters}
                  className="inline-flex items-center gap-1.5 rounded border border-navy-600 bg-navy-900 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:bg-navy-800"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Clear filters
                </button>
              )}
            </div>

            <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
              <div className="md:col-span-2">
                <label
                  htmlFor="timeline-search"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Search events
                </label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    id="timeline-search"
                    type="search"
                    value={search}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      setPage(1);
                    }}
                    placeholder="Event ID, account, host, IP, action, resource, details, filename..."
                    className="forensic-input pl-9"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="timeline-start-time"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Start time (ISO-8601 + TZ)
                </label>
                <input
                  id="timeline-start-time"
                  type="text"
                  value={startTimeInput}
                  onChange={(e) => {
                    setStartTimeInput(e.target.value);
                    setPage(1);
                  }}
                  placeholder="2026-12-20T18:40:00Z"
                  className="forensic-input font-mono text-xs"
                />
              </div>

              <div>
                <label
                  htmlFor="timeline-end-time"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  End time (ISO-8601 + TZ)
                </label>
                <input
                  id="timeline-end-time"
                  type="text"
                  value={endTimeInput}
                  onChange={(e) => {
                    setEndTimeInput(e.target.value);
                    setPage(1);
                  }}
                  placeholder="2026-12-20T20:00:00Z"
                  className="forensic-input font-mono text-xs"
                />
              </div>

              <div>
                <label
                  htmlFor="timeline-account-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Account
                </label>
                <select
                  id="timeline-account-filter"
                  value={accountFilter}
                  onChange={(e) => handleAccountFilterChange(e.target.value)}
                  className="forensic-input"
                >
                  <option value="all">All accounts</option>
                  {accountFilter !== 'all' &&
                    !(facets?.accounts ?? []).includes(accountFilter) && (
                      <option value={accountFilter}>{accountFilter}</option>
                    )}
                  {facets?.accounts.map((acct) => (
                    <option key={acct} value={acct}>
                      {acct}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="timeline-ip-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Source IP
                </label>
                <select
                  id="timeline-ip-filter"
                  value={sourceIpFilter}
                  onChange={(e) => {
                    setSourceIpFilter(e.target.value);
                    setPage(1);
                  }}
                  className="forensic-input font-mono"
                >
                  <option value="all">All source IPs</option>
                  {facets?.source_ips.map((ip) => (
                    <option key={ip} value={ip}>
                      {ip}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="timeline-type-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Event type
                </label>
                <select
                  id="timeline-type-filter"
                  value={eventTypeFilter}
                  onChange={(e) => {
                    setEventTypeFilter(e.target.value);
                    setPage(1);
                  }}
                  className="forensic-input"
                >
                  <option value="all">All event types</option>
                  {facets?.event_types.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="timeline-outcome-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Outcome
                </label>
                <select
                  id="timeline-outcome-filter"
                  value={outcomeFilter}
                  onChange={(e) => {
                    setOutcomeFilter(e.target.value);
                    setPage(1);
                  }}
                  className="forensic-input"
                >
                  <option value="all">All outcomes</option>
                  {Array.from(
                    new Set(['success', 'failed', 'denied', 'blocked', ...(facets?.outcomes ?? [])])
                  ).map((out) => (
                    <option key={out} value={out}>
                      {out}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="timeline-dup-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Duplicate status
                </label>
                <select
                  id="timeline-dup-filter"
                  value={duplicateFilter}
                  onChange={(e) => {
                    setDuplicateFilter(e.target.value);
                    setPage(1);
                  }}
                  className="forensic-input"
                >
                  <option value="all">All classifications</option>
                  <option value="unique">Unique</option>
                  <option value="exact_duplicate">Exact duplicate</option>
                  <option value="equivalent_duplicate">Equivalent duplicate</option>
                  <option value="conflict">Conflict</option>
                </select>
              </div>

              <div className="md:col-span-2 lg:col-span-3">
                <label
                  htmlFor="timeline-evidence-filter"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Evidence file
                </label>
                <select
                  id="timeline-evidence-filter"
                  value={evidenceFilter}
                  onChange={(e) => {
                    setEvidenceFilter(e.target.value);
                    setPage(1);
                  }}
                  className="forensic-input"
                >
                  <option value="">All evidence files in case</option>
                  {facets?.evidence_sources.map((src) => (
                    <option key={src.id} value={src.id}>
                      {src.original_filename} [{src.file_type.toUpperCase()} · {src.integrity_status} · {src.event_count} event(s)]
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <p className="mt-2.5 text-[11px] text-slate-400">
              Time filters require an explicit timezone offset or <code className="font-mono">Z</code> (for example, <code className="font-mono">2026-12-20T18:40:00Z</code> or <code className="font-mono">2026-12-20T23:30:00+05:30</code>).
            </p>
          </div>

          {timeRangeValidationError && (
            <ErrorBanner title="Invalid timestamp range" message={timeRangeValidationError} />
          )}

          {!timeRangeValidationError && loadingData && (
            <LoadingState label="Reconstructing chronological timeline..." />
          )}

          {!timeRangeValidationError && !loadingData && error && (
            <ErrorBanner
              title="Timeline error"
              message={error}
              onRetry={() => void loadTimeline()}
            />
          )}

          {/* Chronological Timeline Rail */}
          {!timeRangeValidationError && !loadingData && !error && timeline && (
            <>
              {items.length === 0 ? (
                <EmptyState
                  icon={<Clock className="h-6 w-6" aria-hidden="true" />}
                  title={
                    hasActiveFilters
                      ? 'No timeline events match the current filters'
                      : summary && summary.case_unprocessed_evidence_count > 0
                      ? 'Evidence has not been processed into normalized events yet'
                      : summary && summary.case_rejected_records_count > 0
                      ? 'Only rejected records exist for this scope'
                      : 'Timeline is empty'
                  }
                  description={
                    hasActiveFilters
                      ? 'Try clearing or broadening your time range, account, IP, event type, outcome, or category filters.'
                      : summary && summary.case_unprocessed_evidence_count > 0
                      ? 'Run explicit Log Processing on uploaded CSV or JSON evidence to populate normalized authentication events here.'
                      : summary && summary.case_rejected_records_count > 0
                      ? 'Rejected rows lacked valid timestamps or required fields and were preserved in Log Processing without inventing timeline entries.'
                      : 'Upload and process verified evidence artifacts for this case to reconstruct the incident timeline.'
                  }
                  action={
                    hasActiveFilters ? (
                      <button
                        type="button"
                        onClick={handleClearFilters}
                        className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
                      >
                        <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                        Clear filters
                      </button>
                    ) : (
                      <Link
                        to={`/logs?caseId=${encodeURIComponent(selectedCaseId)}`}
                        className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                      >
                        <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                        Open Log Processing
                      </Link>
                    )
                  }
                />
              ) : (
                <section aria-label="Chronological incident timeline">
                  <ol className="relative ml-3 space-y-4 border-l-2 border-navy-700 pl-6 sm:ml-4 sm:pl-8">
                    {items.map((item) => {
                      const isFlagged =
                        item.evidence_integrity_status === 'mismatch' ||
                        item.evidence_integrity_status === 'missing';
                      return (
                        <li
                          key={item.id}
                          className={`relative rounded-xl border p-4 transition sm:p-5 ${
                            item.duplicate_status === 'conflict'
                              ? 'border-rose-500/50 bg-rose-950/20'
                              : item.run_is_superseded
                              ? 'border-navy-600/80 bg-navy-900/60 opacity-85'
                              : 'border-navy-700 bg-navy-850 hover:border-navy-600'
                          }`}
                        >
                          {/* Timeline Axis Node */}
                          <span
                            aria-hidden="true"
                            className={`absolute top-6 -left-[1.95rem] h-3.5 w-3.5 rounded-full border-2 sm:-left-[2.45rem] ${nodeAccentClasses(
                              item
                            )}`}
                          />

                          {/* Header Row: Timestamps + Event Identity + Outcome & Duplicate Badges */}
                          <div className="flex flex-col gap-2 border-b border-navy-700/70 pb-3 lg:flex-row lg:items-start lg:justify-between">
                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <time
                                  dateTime={item.timestamp_utc}
                                  className="font-mono text-sm font-semibold text-cyan-300"
                                >
                                  {formatTimestamp(item.timestamp_utc, preferences.timestampDisplay)}
                                </time>
                                {item.has_timezone_difference && (
                                  <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-200">
                                    Offset Converted
                                  </span>
                                )}
                                {item.run_is_superseded && (
                                  <span className="rounded border border-slate-500/40 bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-slate-300">
                                    Superseded Run
                                  </span>
                                )}
                              </div>
                              <p className="font-mono text-[11px] text-slate-400">
                                Original timestamp: <span className="text-slate-300">{item.raw_timestamp}</span>
                              </p>
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="rounded border border-navy-600 bg-navy-900 px-2 py-0.5 font-mono text-xs font-semibold text-slate-100">
                                {item.event_id}
                              </span>
                              <span className="rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 font-mono text-[11px] uppercase text-blue-200">
                                {item.event_category === 'auth' ? 'auth' : 'non-auth'}
                              </span>
                              <TimelineOutcomeBadge outcome={item.outcome} />
                              <DuplicateStatusBadge status={item.duplicate_status} />
                            </div>
                          </div>

                          {/* Conflict / Warning Callouts */}
                          {item.conflict_details && (
                            <div
                              role="alert"
                              className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/45 bg-rose-950/40 px-3 py-2 text-xs text-rose-100"
                            >
                              <ShieldAlert
                                className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                                aria-hidden="true"
                              />
                              <div>
                                <p className="font-semibold">Conflicting Record (Not Merged)</p>
                                <p className="mt-0.5 leading-relaxed">{item.conflict_details}</p>
                              </div>
                            </div>
                          )}

                          {item.duplicate_of_event_id && item.duplicate_status !== 'unique' && (
                            <p className="mt-2 font-mono text-[11px] text-amber-200/90">
                              References baseline record ID: {shortId(item.duplicate_of_event_id, 12)}…
                            </p>
                          )}

                          {/* Event Attribute Grid */}
                          <dl className="mt-3 grid gap-2.5 text-xs sm:grid-cols-2 lg:grid-cols-4">
                            <div>
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Account
                              </dt>
                              <dd className="mt-0.5 font-mono font-semibold text-slate-100">
                                {item.account}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Source IP
                              </dt>
                              <dd className="mt-0.5 font-mono text-slate-200">
                                {item.source_ip || 'Not recorded'}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Host
                              </dt>
                              <dd className="mt-0.5 font-mono text-slate-200">{item.host}</dd>
                            </div>
                            <div>
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Event Type / Action
                              </dt>
                              <dd className="mt-0.5 font-mono text-slate-200">
                                {item.event_type} · {item.action}
                              </dd>
                            </div>
                            <div className="sm:col-span-2">
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Resource
                              </dt>
                              <dd className="mt-0.5 font-mono text-slate-300 break-all">
                                {item.resource || '—'}
                              </dd>
                            </div>
                            <div className="sm:col-span-2">
                              <dt className="text-[11px] uppercase tracking-wide text-slate-400">
                                Details
                              </dt>
                              <dd className="mt-0.5 text-slate-200 leading-relaxed">
                                {item.details || '—'}
                              </dd>
                            </div>
                          </dl>

                          {/* Evidence Traceability Footer */}
                          <div className="mt-4 flex flex-col gap-3 rounded-lg border border-navy-700/90 bg-navy-950/75 p-3 lg:flex-row lg:items-center lg:justify-between">
                            <div className="space-y-1.5 text-xs">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-medium text-slate-200">
                                  {item.original_filename}
                                </span>
                                <span className="font-mono text-[11px] text-slate-400">
                                  ({item.source_row_or_index})
                                </span>
                                <IntegrityBadge status={item.evidence_integrity_status} />
                              </div>

                              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-400">
                                <span className="inline-flex items-center gap-1">
                                  Recorded hash at processing: {shortId(item.evidence_sha256, 12)}…
                                  <CopyButton value={item.evidence_sha256} label="evidence SHA-256" />
                                </span>
                                <span>
                                  {item.evidence_last_verified_at
                                    ? `Last disk check: ${formatTimestamp(
                                        item.evidence_last_verified_at,
                                        preferences.timestampDisplay
                                      )}`
                                    : 'No disk check timestamp recorded'}
                                </span>
                                {!item.hash_matches_current_baseline && (
                                  <span className="text-rose-300 font-semibold">
                                    Processing snapshot differs from DB baseline hash
                                  </span>
                                )}
                                {isFlagged && (
                                  <span className="text-rose-300 font-semibold">
                                    Current status flagged — do not assume file is intact
                                  </span>
                                )}
                              </div>
                              <p className="text-[10px] text-slate-500">
                                DB baseline hash comparison only — does not re-hash stored bytes on disk.
                              </p>
                            </div>

                            <div className="flex shrink-0 flex-wrap items-center gap-2">
                              <button
                                type="button"
                                onClick={() => setInspectingEvent(toNormalizedEvent(item))}
                                className="inline-flex items-center gap-1.5 rounded border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                              >
                                <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
                                Event Provenance
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleInspectEvidence(item.evidence_id)}
                                disabled={loadingEvidenceId === item.evidence_id}
                                className="inline-flex items-center gap-1.5 rounded border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                              >
                                {loadingEvidenceId === item.evidence_id ? (
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                                ) : (
                                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                                )}
                                Inspect Evidence
                              </button>
                              <Link
                                to={`/integrity?caseId=${encodeURIComponent(
                                  item.case_id
                                )}&evidenceId=${encodeURIComponent(item.evidence_id)}`}
                                className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                                Integrity
                              </Link>
                              <Link
                                to={`/logs?caseId=${encodeURIComponent(
                                  item.case_id
                                )}&evidenceId=${encodeURIComponent(item.evidence_id)}`}
                                className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-navy-800"
                              >
                                <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                                Logs
                              </Link>
                            </div>
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                </section>
              )}

              {/* Pagination */}
              {timeline.total_pages > 1 && (
                <nav
                  aria-label="Timeline pagination"
                  className="flex items-center justify-between rounded-xl border border-navy-700 bg-navy-900/60 px-4 py-3 text-xs text-slate-300"
                >
                  <span>
                    Page <strong className="text-slate-100">{timeline.page}</strong> of{' '}
                    <strong className="text-slate-100">{timeline.total_pages}</strong> (
                    {timeline.total} total event(s))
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
                      onClick={() => setPage((p) => Math.min(timeline.total_pages, p + 1))}
                      disabled={page >= timeline.total_pages}
                      className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 disabled:opacity-45"
                    >
                      Next
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </nav>
              )}
            </>
          )}
        </div>
      )}

      <LogEventDetailDialog
        event={inspectingEvent}
        timestampMode={preferences.timestampDisplay}
        onClose={() => setInspectingEvent(null)}
      />

      <EvidenceDetailDialog
        record={inspectingEvidence}
        verificationResult={verifyResult}
        verifying={inspectingEvidence ? verifyingId === inspectingEvidence.id : false}
        timestampMode={preferences.timestampDisplay}
        onClose={() => setInspectingEvidence(null)}
        onVerify={(id) => void handleVerifyEvidence(id)}
      />
    </AppLayout>
  );
}
