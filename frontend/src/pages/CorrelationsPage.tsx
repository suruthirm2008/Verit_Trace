import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Clock,
  Eye,
  FileSearch,
  FileWarning,
  GitMerge,
  HardDrive,
  History,
  Info,
  Layers,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  CandidateIncidentGroup,
  CorrelationConfidenceTier,
  CorrelationEventRef,
  CorrelationLink,
  CorrelationReportResponse,
  CorrelationThresholds,
  EvidenceRecord,
  EvidenceVerificationResult,
  InvestigationCase,
  NormalizedEvent,
} from '../types/api';
import { CaseStatusBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { EvidenceDetailDialog } from '../components/EvidenceDetailDialog';
import { LogEventDetailDialog } from '../components/LogEventDetailDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatTimestamp, shortId } from '../utils/format';

type CorrelationTab = 'groups' | 'links' | 'markers';

const DEFAULT_THRESHOLDS: CorrelationThresholds = {
  resource_window_minutes: 60,
  session_window_minutes: 120,
  failed_auth_window_minutes: 30,
  network_window_minutes: 30,
  ip_reference_window_minutes: 1440,
  max_group_span_minutes: 240,
};

function ConfidenceBadge({ tier }: { tier: CorrelationConfidenceTier }) {
  if (tier === 'directly_observed') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-200">
        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
        Directly Observed
      </span>
    );
  }
  if (tier === 'possible_review') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-blue-500/40 bg-blue-500/15 px-2.5 py-0.5 text-xs font-semibold text-blue-200">
        <Info className="h-3.5 w-3.5" aria-hidden="true" />
        Possible Review
      </span>
    );
  }
  if (tier === 'weak_ambiguous') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/45 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-200">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        Weak / Ambiguous
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/50 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-200">
      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
      Contradictory / Missing
    </span>
  );
}

function toNormalizedEvent(ev: CorrelationEventRef): NormalizedEvent {
  return {
    id: ev.id,
    ingestion_run_id: ev.ingestion_run_id,
    case_id: ev.case_id,
    evidence_id: ev.evidence_id,
    original_filename: ev.original_filename,
    evidence_sha256: ev.evidence_sha256,
    source_row_or_index: ev.source_row_or_index,
    record_index: ev.record_index,
    external_case_id: ev.external_case_id,
    event_id: ev.event_id,
    timestamp_utc: ev.timestamp_utc,
    raw_timestamp: ev.raw_timestamp,
    host: ev.host,
    account: ev.account,
    source_ip: ev.source_ip,
    action: ev.action,
    outcome: ev.outcome,
    event_type: ev.event_type,
    event_category: ev.event_category,
    resource: ev.resource,
    details: ev.details,
    record_origin: ev.record_origin,
    source_reference: ev.source_reference,
    duplicate_status: ev.duplicate_status,
    duplicate_of_event_id: ev.duplicate_of_event_id,
    canonical_fingerprint: ev.canonical_fingerprint,
    conflict_details: ev.conflict_details,
    warnings: ev.warnings,
    created_at: ev.created_at,
  };
}

export function CorrelationsPage() {
  usePageTitle('Event Correlation');
  const [searchParams, setSearchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';
  const initialEvidenceId = searchParams.get('evidenceId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId);
  const [report, setReport] = useState<CorrelationReportResponse | null>(null);
  const [activeTab, setActiveTab] = useState<CorrelationTab>('groups');

  // Filters
  const [confidenceFilter, setConfidenceFilter] = useState('all');
  const [ruleFilter, setRuleFilter] = useState('all');
  const [accountFilter, setAccountFilter] = useState('all');
  const [sourceIpFilter, setSourceIpFilter] = useState('all');
  const [hostFilter, setHostFilter] = useState('all');
  const [resourceFilter, setResourceFilter] = useState('all');
  const [evidenceFilter, setEvidenceFilter] = useState(initialEvidenceId);
  const [search, setSearch] = useState('');
  const [includeSuperseded, setIncludeSuperseded] = useState(false);

  // Window overrides
  const [showWindows, setShowWindows] = useState(false);
  const [thresholds, setThresholds] = useState<CorrelationThresholds>(DEFAULT_THRESHOLDS);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  const [loadingInit, setLoadingInit] = useState(true);
  const [loadingData, setLoadingData] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Traceability modals
  const [inspectingEvent, setInspectingEvent] = useState<NormalizedEvent | null>(null);
  const [inspectingEvidence, setInspectingEvidence] = useState<EvidenceRecord | null>(null);
  const [loadingEvidenceId, setLoadingEvidenceId] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<EvidenceVerificationResult | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  const hasActiveFilters = Boolean(
    confidenceFilter !== 'all' ||
      ruleFilter !== 'all' ||
      accountFilter !== 'all' ||
      sourceIpFilter !== 'all' ||
      hostFilter !== 'all' ||
      resourceFilter !== 'all' ||
      evidenceFilter ||
      search.trim() ||
      includeSuperseded
  );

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

  const loadCorrelations = useCallback(async () => {
    if (!selectedCaseId) return;
    setLoadingData(true);
    setError(null);
    try {
      const data = await api.getCaseCorrelations(selectedCaseId, {
        confidence_tier: confidenceFilter,
        rule_id: ruleFilter,
        account: accountFilter !== 'all' ? accountFilter : undefined,
        source_ip: sourceIpFilter !== 'all' ? sourceIpFilter : undefined,
        host: hostFilter !== 'all' ? hostFilter : undefined,
        resource: resourceFilter !== 'all' ? resourceFilter : undefined,
        evidence_id: evidenceFilter || undefined,
        search: search.trim() || undefined,
        include_superseded: includeSuperseded,
        include_contextual_markers: true,
        thresholds,
      });
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to compute event correlations.');
    } finally {
      setLoadingData(false);
    }
  }, [
    accountFilter,
    confidenceFilter,
    evidenceFilter,
    hostFilter,
    includeSuperseded,
    resourceFilter,
    ruleFilter,
    search,
    selectedCaseId,
    sourceIpFilter,
    thresholds,
  ]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadCorrelations(), 160);
    return () => window.clearTimeout(timer);
  }, [loadCorrelations]);

  const handleCaseChange = (nextCaseId: string) => {
    setSelectedCaseId(nextCaseId);
    setConfidenceFilter('all');
    setRuleFilter('all');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setHostFilter('all');
    setResourceFilter('all');
    setEvidenceFilter('');
    setSearch('');
    setIncludeSuperseded(false);
    setExpandedGroups({});
    setReport(null);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  const handleClearFilters = () => {
    setConfidenceFilter('all');
    setRuleFilter('all');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setHostFilter('all');
    setResourceFilter('all');
    setEvidenceFilter('');
    setSearch('');
    setIncludeSuperseded(false);
    if (selectedCaseId) {
      setSearchParams({ caseId: selectedCaseId });
    }
  };

  const handleWindowChange = (
    key: keyof CorrelationThresholds,
    raw: string,
    min: number,
    max: number
  ) => {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isNaN(parsed)) return;
    setThresholds((prev) => ({ ...prev, [key]: Math.max(min, Math.min(max, parsed)) }));
  };

  const handleInspectEvidence = async (evidenceId: string) => {
    setLoadingEvidenceId(evidenceId);
    try {
      const rec = await api.getEvidence(evidenceId);
      setVerifyResult(null);
      setInspectingEvidence(rec);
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
      await loadCorrelations();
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

  const summary = report?.summary;
  const facets = report?.facets;
  const groups: CandidateIncidentGroup[] = report?.candidate_groups ?? [];
  const links: CorrelationLink[] = report?.correlations ?? [];
  const markers = report?.contextual_markers ?? [];

  return (
    <AppLayout
      title="Event Correlation"
      description="Read-only cross-category correlation across normalized authentication, file-access, network-activity, and integrity-check events. Separates directly observed relationships, possible review links, weak/ambiguous proximity, and contradictions."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Event Correlation' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadCorrelations()}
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
        <ErrorBanner title="Event Correlation unavailable" message={error} />
      )}

      {!loadingInit && cases.length === 0 && (
        <EmptyState
          icon={<GitMerge className="h-6 w-6" aria-hidden="true" />}
          title="No investigation cases found"
          description="Create an investigation case, upload evidence, and process logs before running event correlation."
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
          {/* Case Selector & Window Settings */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
            <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
              <div className="flex-1 md:max-w-lg">
                <label
                  htmlFor="corr-case-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Target investigation case
                </label>
                <select
                  id="corr-case-select"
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
              <div className="flex flex-wrap items-center gap-2.5">
                {report && <CaseStatusBadge status={report.case.status} />}
                <button
                  type="button"
                  onClick={() => setShowWindows((prev) => !prev)}
                  aria-expanded={showWindows}
                  className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                >
                  <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />
                  Correlation Windows
                </button>
              </div>
            </div>

            {report && (
              <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-blue-500/30 bg-blue-950/25 px-4 py-3 text-xs leading-relaxed text-blue-100">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-300" aria-hidden="true" />
                <p>{report.disclaimer}</p>
              </div>
            )}

            {showWindows && (
              <div className="mt-4 rounded-lg border border-navy-700 bg-navy-900/70 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Bounded Correlation Windows (Minutes)
                  </p>
                  <button
                    type="button"
                    onClick={() => setThresholds(DEFAULT_THRESHOLDS)}
                    className="inline-flex items-center gap-1.5 rounded border border-navy-600 bg-navy-800 px-2.5 py-1 text-xs text-cyan-300 hover:bg-navy-700"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Reset to defaults
                  </button>
                </div>
                <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
                  <label className="space-y-1 text-slate-300">
                    <span>CORR-R1 resource window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.resource_window_minutes}
                      onChange={(e) => handleWindowChange('resource_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>CORR-R2 session window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.session_window_minutes}
                      onChange={(e) => handleWindowChange('session_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>CORR-R3 failed-auth window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.failed_auth_window_minutes}
                      onChange={(e) => handleWindowChange('failed_auth_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>CORR-R4 network window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.network_window_minutes}
                      onChange={(e) => handleWindowChange('network_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>CORR-R6 IP ref window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={10080}
                      value={thresholds.ip_reference_window_minutes}
                      onChange={(e) => handleWindowChange('ip_reference_window_minutes', e.target.value, 1, 10080)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>Max candidate group span (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.max_group_span_minutes}
                      onChange={(e) => handleWindowChange('max_group_span_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                </div>
              </div>
            )}
          </section>

          {/* Uncertainty & Completeness Notices */}
          {summary && (
            <div className="space-y-3" aria-label="Correlation completeness and uncertainty notices">
              {summary.case_flagged_evidence_count > 0 && (
                <div
                  role="alert"
                  className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-xs text-rose-100"
                >
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                    <div>
                      <p className="font-semibold">
                        Integrity warning: {summary.case_flagged_evidence_count} evidence file(s) currently flagged mismatch or missing
                      </p>
                      <p className="mt-0.5 text-rose-200/90">
                        Affected artifact(s):{' '}
                        <span className="font-mono">
                          {summary.flagged_evidence_filenames.join(', ')}
                        </span>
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
                        Incomplete correlation: {summary.case_unprocessed_evidence_count} evidence file(s) have not been processed
                      </p>
                      <p className="mt-0.5 text-amber-200/90">
                        Unprocessed:{' '}
                        <span className="font-mono">
                          {summary.unprocessed_evidence_filenames.join(', ')}
                        </span>
                      </p>
                    </div>
                  </div>
                  <Link
                    to={`/logs?caseId=${encodeURIComponent(selectedCaseId)}`}
                    className="shrink-0 rounded-lg border border-amber-400/45 bg-amber-500/15 px-3 py-1.5 font-semibold text-amber-100 hover:bg-amber-500/25"
                  >
                    Open Log Processing
                  </Link>
                </div>
              )}

              {(summary.collapsed_cross_file_copies_count > 0 ||
                summary.excluded_within_file_duplicates_count > 0 ||
                summary.conflict_events_count > 0 ||
                summary.case_rejected_records_count > 0 ||
                summary.contextual_markers_count > 0 ||
                summary.links_truncated) && (
                <div
                  role="status"
                  className="flex flex-wrap items-center gap-x-4 gap-y-1.5 rounded-xl border border-navy-600 bg-navy-900/80 px-4 py-3 text-xs text-slate-300"
                >
                  <FileWarning className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  <span>
                    <strong className="text-slate-100">{summary.evaluated_events_count}</strong>{' '}
                    unique event(s) evaluated from{' '}
                    <strong className="text-slate-100">{summary.raw_events_count}</strong> raw row(s).
                  </span>
                  {summary.collapsed_cross_file_copies_count > 0 && (
                    <span className="text-cyan-200">
                      {summary.collapsed_cross_file_copies_count} identical cross-file copy/copies collapsed.
                    </span>
                  )}
                  {summary.excluded_within_file_duplicates_count > 0 && (
                    <span className="text-amber-200">
                      {summary.excluded_within_file_duplicates_count} within-file duplicate(s) excluded.
                    </span>
                  )}
                  {summary.conflict_events_count > 0 && (
                    <span className="text-rose-200">
                      {summary.conflict_events_count} conflict event(s) isolated (CORR-DQ).
                    </span>
                  )}
                  {summary.case_rejected_records_count > 0 && (
                    <span className="text-rose-200">
                      {summary.case_rejected_records_count} rejected row(s) excluded.
                    </span>
                  )}
                  {summary.contextual_markers_count > 0 && (
                    <span className="text-slate-300">
                      {summary.contextual_markers_count} integrity_check marker(s) isolated from chains.
                    </span>
                  )}
                  {summary.links_truncated && (
                    <span className="text-amber-300 font-semibold">
                      Link cap ({summary.max_links_cap}) reached — narrow filters or windows.
                    </span>
                  )}
                </div>
              )}

              {summary.case_superseded_runs_count > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-navy-600 bg-navy-900/70 px-4 py-2.5 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-slate-400" aria-hidden="true" />
                    <span>
                      <strong>{summary.case_superseded_runs_count} superseded run(s)</strong>{' '}
                      exist ({includeSuperseded ? 'included' : 'excluded by default'}).
                    </span>
                  </div>
                  <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-slate-200">
                    <input
                      type="checkbox"
                      checked={includeSuperseded}
                      onChange={(e) => setIncludeSuperseded(e.target.checked)}
                      className="h-4 w-4 rounded border-navy-500 bg-navy-950 accent-cyan-500"
                    />
                    Include superseded runs
                  </label>
                </div>
              )}
            </div>
          )}

          {/* Summary Strip */}
          {summary && (
            <section
              aria-label="Correlation summary metrics"
              className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
            >
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Candidate Groups
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-indigo-300">
                  {summary.total_candidate_groups}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Directly Observed
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                  {summary.directly_observed_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Possible Review
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-blue-300">
                  {summary.possible_review_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Weak / Ambiguous
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-amber-300">
                  {summary.weak_ambiguous_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Contradictory
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-rose-300">
                  {summary.contradictory_or_missing_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Isolated Markers
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-slate-200">
                  {summary.contextual_markers_count}
                </p>
              </div>
            </section>
          )}

          {/* Filter Panel */}
          <div
            role="search"
            aria-label="Filter event correlations"
            className="rounded-xl border border-navy-700 bg-navy-850 p-5"
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Filter Relationships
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
                <label htmlFor="corr-search" className="mb-1 block text-xs font-medium text-slate-300">
                  Search correlations
                </label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    id="corr-search"
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Event ID, rule, resource, filename, finding ID..."
                    className="forensic-input pl-9"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="corr-confidence-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Confidence tier
                </label>
                <select
                  id="corr-confidence-filter"
                  value={confidenceFilter}
                  onChange={(e) => setConfidenceFilter(e.target.value)}
                  className="forensic-input"
                >
                  <option value="all">All tiers</option>
                  <option value="directly_observed">Directly Observed</option>
                  <option value="possible_review">Possible Review</option>
                  <option value="weak_ambiguous">Weak / Ambiguous</option>
                  <option value="contradictory_or_missing">Contradictory / Missing</option>
                </select>
              </div>

              <div>
                <label htmlFor="corr-rule-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Correlation rule
                </label>
                <select
                  id="corr-rule-filter"
                  value={ruleFilter}
                  onChange={(e) => setRuleFilter(e.target.value)}
                  className="forensic-input font-mono"
                >
                  <option value="all">All rules</option>
                  {(facets?.rule_ids ?? [
                    'CORR-R1',
                    'CORR-R2',
                    'CORR-R3',
                    'CORR-R4',
                    'CORR-R5',
                    'CORR-R6',
                    'CORR-R7',
                    'CORR-DQ',
                  ]).map((rid) => (
                    <option key={rid} value={rid}>
                      {rid}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="corr-account-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Account
                </label>
                <select
                  id="corr-account-filter"
                  value={accountFilter}
                  onChange={(e) => setAccountFilter(e.target.value)}
                  className="forensic-input"
                >
                  <option value="all">All accounts</option>
                  {facets?.accounts.map((acct) => (
                    <option key={acct} value={acct}>
                      {acct}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="corr-host-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Host
                </label>
                <select
                  id="corr-host-filter"
                  value={hostFilter}
                  onChange={(e) => setHostFilter(e.target.value)}
                  className="forensic-input font-mono"
                >
                  <option value="all">All hosts</option>
                  {facets?.hosts.map((h) => (
                    <option key={h} value={h}>
                      {h}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="corr-ip-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Source IP
                </label>
                <select
                  id="corr-ip-filter"
                  value={sourceIpFilter}
                  onChange={(e) => setSourceIpFilter(e.target.value)}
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
                <label htmlFor="corr-resource-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Resource
                </label>
                <select
                  id="corr-resource-filter"
                  value={resourceFilter}
                  onChange={(e) => setResourceFilter(e.target.value)}
                  className="forensic-input font-mono"
                >
                  <option value="all">All resources</option>
                  {facets?.resources.map((res) => (
                    <option key={res} value={res}>
                      {res}
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-2 lg:col-span-4">
                <label htmlFor="corr-evidence-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Evidence file
                </label>
                <select
                  id="corr-evidence-filter"
                  value={evidenceFilter}
                  onChange={(e) => setEvidenceFilter(e.target.value)}
                  className="forensic-input"
                >
                  <option value="">All evidence files in case</option>
                  {facets?.evidence_sources.map((src) => (
                    <option key={src.evidence_id} value={src.evidence_id}>
                      {src.original_filename} [{src.integrity_status} · {src.event_count} event(s)]
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          {/* View Tabs */}
          <div
            role="tablist"
            aria-label="Correlation views"
            className="flex flex-wrap gap-2 border-b border-navy-700 pb-3"
          >
            {[
              { id: 'groups' as CorrelationTab, label: `Candidate Event Groups (${groups.length})` },
              { id: 'links' as CorrelationTab, label: `All Correlation Links (${links.length})` },
              { id: 'markers' as CorrelationTab, label: `Isolated Contextual Markers (${markers.length})` },
            ].map((tab) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveTab(tab.id)}
                  className={`rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
                    selected
                      ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200'
                      : 'border-navy-700 bg-navy-900 text-slate-300 hover:bg-navy-800'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {loadingData && <LoadingState label="Correlating case events..." />}
          {!loadingData && error && (
            <ErrorBanner
              title="Correlation error"
              message={error}
              onRetry={() => void loadCorrelations()}
            />
          )}

          {/* TAB: Candidate Event Groups */}
          {!loadingData && !error && activeTab === 'groups' && (
            <>
              {groups.length === 0 ? (
                <EmptyState
                  icon={<GitMerge className="h-6 w-6" aria-hidden="true" />}
                  title="No bounded candidate event groups formed"
                  description="Candidate groups merge only directly_observed and possible_review links sharing identical non-loopback (account, host, source_ip) within the max group span. Inspect 'All Correlation Links' for weak, ambiguous, or contradictory relationships."
                />
              ) : (
                <section aria-label="Candidate event groups" className="space-y-4">
                  {groups.map((grp) => {
                    const expanded = Boolean(expandedGroups[grp.group_id]);
                    return (
                      <article
                        key={grp.group_id}
                        className="rounded-xl border border-indigo-500/35 bg-navy-850 p-5"
                      >
                        <div className="flex flex-col gap-3 border-b border-navy-700 pb-3 lg:flex-row lg:items-start lg:justify-between">
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="rounded border border-indigo-400/40 bg-indigo-500/15 px-2 py-0.5 text-[11px] font-semibold text-indigo-200">
                                Candidate Review Group
                              </span>
                              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400">
                                {grp.group_id}
                                <CopyButton value={grp.group_id} label="group ID" />
                              </span>
                            </div>
                            <h3 className="text-base font-semibold text-slate-100">{grp.title}</h3>
                            <p className="text-xs leading-relaxed text-slate-400">
                              {grp.grouping_basis}
                            </p>
                          </div>

                          <div className="text-left font-mono text-[11px] text-slate-300 lg:text-right">
                            <p>{formatTimestamp(grp.first_seen_utc, preferences.timestampDisplay)}</p>
                            <p className="text-slate-400">
                              → {formatTimestamp(grp.last_seen_utc, preferences.timestampDisplay)}
                            </p>
                            <p className="mt-1 text-cyan-300">
                              Span: {Math.round(grp.actual_span_seconds / 60)}m / {grp.max_group_span_minutes}m max
                            </p>
                          </div>
                        </div>

                        {grp.linked_finding_ids.length > 0 && (
                          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                            <span className="font-semibold text-amber-200">Module 6 Anchors:</span>
                            {grp.linked_finding_ids.map((fid) => (
                              <Link
                                key={fid}
                                to={`/detections?caseId=${encodeURIComponent(selectedCaseId)}`}
                                className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-200 hover:bg-amber-500/20"
                              >
                                {fid}
                              </Link>
                            ))}
                          </div>
                        )}

                        {grp.uncertainty_notes.length > 0 && (
                          <ul className="mt-3 list-disc space-y-0.5 rounded-lg border border-amber-500/30 bg-amber-950/20 px-5 py-2.5 text-xs text-amber-100">
                            {grp.uncertainty_notes.map((note, idx) => (
                              <li key={idx}>{note}</li>
                            ))}
                          </ul>
                        )}

                        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                          <div className="flex flex-wrap items-center gap-2">
                            {grp.evidence_sources.map((src) => (
                              <div
                                key={src.evidence_id}
                                className="inline-flex flex-wrap items-center gap-1.5 rounded-lg border border-navy-700 bg-navy-950/80 px-2.5 py-1 text-xs"
                              >
                                <span className="font-mono text-slate-200">{src.original_filename}</span>
                                <IntegrityBadge status={src.integrity_status} />
                                <button
                                  type="button"
                                  onClick={() => void handleInspectEvidence(src.evidence_id)}
                                  disabled={loadingEvidenceId === src.evidence_id}
                                  className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                                >
                                  {loadingEvidenceId === src.evidence_id ? (
                                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                                  ) : (
                                    <Eye className="h-3 w-3" aria-hidden="true" />
                                  )}
                                  Inspect Evidence
                                </button>
                              </div>
                            ))}
                          </div>

                          <div className="flex items-center gap-2">
                            <Link
                              to={`/timeline?caseId=${encodeURIComponent(selectedCaseId)}`}
                              className="inline-flex items-center gap-1 rounded border border-blue-500/35 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/20"
                            >
                              <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                              Timeline
                            </Link>
                            <button
                              type="button"
                              aria-expanded={expanded}
                              onClick={() =>
                                setExpandedGroups((prev) => ({
                                  ...prev,
                                  [grp.group_id]: !prev[grp.group_id],
                                }))
                              }
                              className="inline-flex items-center gap-1.5 rounded border border-navy-600 bg-navy-900 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-cyan-500/50"
                            >
                              {expanded ? (
                                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                              ) : (
                                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                              )}
                              {expanded ? 'Hide' : 'Show'} Events ({grp.events.length})
                            </button>
                          </div>
                        </div>

                        {expanded && (
                          <div
                            tabIndex={0}
                            role="region"
                            aria-label={`Grouped events for ${grp.group_id}`}
                            className="responsive-table-wrapper mt-4 rounded-lg border border-navy-700"
                          >
                            <table className="responsive-table stack-mobile text-left text-xs">
                              <thead className="bg-navy-900 uppercase tracking-wider text-slate-400">
                                <tr>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Event ID</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Timestamp (UTC)</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Type / Action</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Outcome</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Resource</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2 text-right">Provenance</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-navy-700/70">
                                {grp.events.map((ev) => (
                                  <tr key={ev.id} className="hover:bg-navy-800/40">
                                    <th scope="row" className="px-3 py-2 font-mono font-semibold text-cyan-300">
                                      {ev.event_id}
                                    </th>
                                    <td data-label="Timestamp" className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">
                                      <div>{formatTimestamp(ev.timestamp_utc, preferences.timestampDisplay)}</div>
                                      <div className="text-[10px] text-slate-500">Raw: {ev.raw_timestamp}</div>
                                    </td>
                                    <td data-label="Action" className="px-3 py-2 font-mono text-slate-200">
                                      {ev.event_type} · {ev.action}
                                    </td>
                                    <td data-label="Outcome" className="px-3 py-2 font-mono text-slate-200">
                                      {ev.outcome}
                                    </td>
                                    <td data-label="Resource" className="px-3 py-2 font-mono text-slate-300 break-all">
                                      {ev.resource || '—'}
                                    </td>
                                    <td data-label="Provenance" className="px-3 py-2 text-right">
                                      <button
                                        type="button"
                                        onClick={() => setInspectingEvent(toNormalizedEvent(ev))}
                                        className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/50"
                                      >
                                        <FileSearch className="h-3 w-3" aria-hidden="true" />
                                        Event Provenance
                                      </button>
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}
                      </article>
                    );
                  })}
                </section>
              )}
            </>
          )}

          {/* TAB: All Correlation Links */}
          {!loadingData && !error && activeTab === 'links' && (
            <>
              {links.length === 0 ? (
                <EmptyState
                  icon={<GitMerge className="h-6 w-6" aria-hidden="true" />}
                  title="No correlation links match current filters"
                  description="Try clearing filters or processing additional evidence files."
                />
              ) : (
                <section aria-label="Correlation links list" className="space-y-3">
                  {links.map((lnk) => (
                    <article
                      key={lnk.correlation_id}
                      className={`rounded-xl border p-4 ${
                        lnk.confidence_tier === 'contradictory_or_missing'
                          ? 'border-rose-500/45 bg-rose-950/15'
                          : 'border-navy-700 bg-navy-850'
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-navy-700/70 pb-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <ConfidenceBadge tier={lnk.confidence_tier} />
                            <span className="rounded border border-navy-600 bg-navy-900 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                              {lnk.rule_id}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400">
                              {lnk.relationship_type}
                            </span>
                          </div>
                          <h3 className="text-sm font-semibold text-slate-100">{lnk.title}</h3>
                        </div>
                        <span className="font-mono text-[11px] text-slate-400">
                          {lnk.time_delta_seconds !== null ? `Δ ${lnk.time_delta_seconds}s` : 'Anchor / DQ'}
                        </span>
                      </div>

                      <div className="mt-3 grid gap-3 text-xs lg:grid-cols-2">
                        <div className="rounded-lg border border-navy-700 bg-navy-900/75 p-3">
                          <p className="text-[11px] font-semibold uppercase tracking-wide text-emerald-300">
                            Observed Facts &amp; Matched Attributes
                          </p>
                          <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-slate-200">
                            {lnk.observed_facts.map((f, i) => (
                              <li key={i}>{f}</li>
                            ))}
                          </ul>
                          <p className="mt-2 font-mono text-[11px] text-cyan-300">
                            Matched: {lnk.matched_attributes.join(' · ') || '—'}
                          </p>
                        </div>

                        <div className="rounded-lg border border-navy-700 bg-navy-900/75 p-3">
                          <p className="text-[11px] font-semibold uppercase tracking-wide text-amber-300">
                            Analytical Interpretation &amp; Caution
                          </p>
                          <p className="mt-1.5 text-slate-200">{lnk.analytical_interpretation}</p>
                          <p className="mt-1.5 text-amber-200/90">{lnk.caution_note}</p>
                          {lnk.unmatched_or_missing_attributes.length > 0 && (
                            <p className="mt-2 font-mono text-[11px] text-rose-200">
                              Unmatched / Missing: {lnk.unmatched_or_missing_attributes.join(' · ')}
                            </p>
                          )}
                        </div>
                      </div>

                      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          {lnk.evidence_sources.map((src) => (
                            <span
                              key={src.evidence_id}
                              className="inline-flex items-center gap-1 rounded border border-navy-700 bg-navy-950 px-2 py-0.5 font-mono text-[11px] text-slate-300"
                            >
                              {src.original_filename}
                              <IntegrityBadge status={src.integrity_status} />
                            </span>
                          ))}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setInspectingEvent(toNormalizedEvent(lnk.source_event))}
                            className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/50"
                          >
                            <FileSearch className="h-3 w-3" aria-hidden="true" />
                            Source Provenance
                          </button>
                          {lnk.target_event && (
                            <button
                              type="button"
                              onClick={() => setInspectingEvent(toNormalizedEvent(lnk.target_event!))}
                              className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/50"
                            >
                              <FileSearch className="h-3 w-3" aria-hidden="true" />
                              Target Provenance
                            </button>
                          )}
                          <Link
                            to={`/logs?caseId=${encodeURIComponent(selectedCaseId)}`}
                            className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-300 hover:bg-navy-800"
                          >
                            <Layers className="h-3 w-3" aria-hidden="true" />
                            Logs
                          </Link>
                        </div>
                      </div>
                    </article>
                  ))}
                </section>
              )}
            </>
          )}

          {/* TAB: Isolated Contextual Markers */}
          {!loadingData && !error && activeTab === 'markers' && (
            <>
              {markers.length === 0 ? (
                <EmptyState
                  icon={<ShieldCheck className="h-6 w-6 text-emerald-400" aria-hidden="true" />}
                  title="No isolated contextual markers"
                  description="No integrity_check or collection marker records were found in active runs for this case."
                />
              ) : (
                <section aria-label="Isolated contextual markers" className="space-y-3">
                  {markers.map((m) => (
                    <article
                      key={m.event.id}
                      className="rounded-xl border border-navy-600 bg-navy-850 p-4 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded border border-slate-500/40 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                            CORR-R7 · Isolated Marker
                          </span>
                          <span className="font-mono font-semibold text-cyan-300">
                            {m.event.event_id}
                          </span>
                          <span className="font-mono text-slate-300">
                            {formatTimestamp(m.event.timestamp_utc, preferences.timestampDisplay)}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => setInspectingEvent(toNormalizedEvent(m.event))}
                          className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/50"
                        >
                          <FileSearch className="h-3 w-3" aria-hidden="true" />
                          Event Provenance
                        </button>
                      </div>
                      <p className="mt-2 text-slate-300">{m.isolation_reason}</p>
                      <p className="mt-1 font-mono text-[11px] text-slate-400">
                        {m.event.original_filename} ({m.event.source_row_or_index}) · IP:{' '}
                        {m.event.source_ip || 'Not recorded'} · Resource: {m.event.resource || '—'}
                      </p>
                    </article>
                  ))}
                </section>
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
