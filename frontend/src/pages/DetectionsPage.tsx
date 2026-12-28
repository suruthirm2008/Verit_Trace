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
  DetectionFinding,
  DetectionReportResponse,
  DetectionSeverity,
  DetectionThresholds,
  EvidenceRecord,
  EvidenceVerificationResult,
  InvestigationCase,
  NormalizedEvent,
  SupportingDetectionEvent,
} from '../types/api';
import { CaseStatusBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { EvidenceDetailDialog } from '../components/EvidenceDetailDialog';
import { LogEventDetailDialog } from '../components/LogEventDetailDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatTimestamp, shortId } from '../utils/format';

const DEFAULT_THRESHOLDS: DetectionThresholds = {
  failed_login_threshold: 3,
  failed_login_window_minutes: 15,
  fail_then_success_min_failures: 2,
  fail_then_success_window_minutes: 30,
  burst_threshold: 5,
  burst_window_minutes: 10,
  multi_ip_threshold: 2,
  multi_ip_window_minutes: 1440,
  multi_host_threshold: 2,
  multi_host_window_minutes: 1440,
  shared_ip_account_threshold: 2,
  shared_ip_window_minutes: 1440,
};

function SeverityBadge({ severity }: { severity: DetectionSeverity }) {
  if (severity === 'high') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/50 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-rose-200">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        High
      </span>
    );
  }
  if (severity === 'medium') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/45 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-amber-200">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        Medium
      </span>
    );
  }
  if (severity === 'low') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-blue-500/40 bg-blue-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-blue-200">
        <Info className="h-3.5 w-3.5" aria-hidden="true" />
        Low
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide text-cyan-200">
      <Info className="h-3.5 w-3.5" aria-hidden="true" />
      Info
    </span>
  );
}

function toNormalizedEvent(ev: SupportingDetectionEvent): NormalizedEvent {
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

export function DetectionsPage() {
  usePageTitle('Suspicious Activity Detection');
  const [searchParams, setSearchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';
  const initialEvidenceId = searchParams.get('evidenceId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId);
  const [report, setReport] = useState<DetectionReportResponse | null>(null);

  // Filters
  const [severityFilter, setSeverityFilter] = useState('all');
  const [ruleFilter, setRuleFilter] = useState('all');
  const [accountFilter, setAccountFilter] = useState('all');
  const [sourceIpFilter, setSourceIpFilter] = useState('all');
  const [evidenceFilter, setEvidenceFilter] = useState(initialEvidenceId);
  const [search, setSearch] = useState('');
  const [includeSuperseded, setIncludeSuperseded] = useState(false);

  // Configurable thresholds
  const [showThresholds, setShowThresholds] = useState(false);
  const [thresholds, setThresholds] = useState<DetectionThresholds>(DEFAULT_THRESHOLDS);

  const [expandedFindingIds, setExpandedFindingIds] = useState<Record<string, boolean>>({});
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
    severityFilter !== 'all' ||
      ruleFilter !== 'all' ||
      accountFilter !== 'all' ||
      sourceIpFilter !== 'all' ||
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

  const loadDetections = useCallback(async () => {
    if (!selectedCaseId) return;
    setLoadingData(true);
    setError(null);
    try {
      const data = await api.getCaseDetections(selectedCaseId, {
        severity: severityFilter,
        rule_id: ruleFilter,
        account: accountFilter !== 'all' ? accountFilter : undefined,
        source_ip: sourceIpFilter !== 'all' ? sourceIpFilter : undefined,
        evidence_id: evidenceFilter || undefined,
        search: search.trim() || undefined,
        include_superseded: includeSuperseded,
        thresholds,
      });
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to run suspicious activity detection.');
    } finally {
      setLoadingData(false);
    }
  }, [
    accountFilter,
    evidenceFilter,
    includeSuperseded,
    ruleFilter,
    search,
    selectedCaseId,
    severityFilter,
    sourceIpFilter,
    thresholds,
  ]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadDetections(), 160);
    return () => window.clearTimeout(timer);
  }, [loadDetections]);

  const handleCaseChange = (nextCaseId: string) => {
    setSelectedCaseId(nextCaseId);
    setSeverityFilter('all');
    setRuleFilter('all');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setEvidenceFilter('');
    setSearch('');
    setIncludeSuperseded(false);
    setExpandedFindingIds({});
    setReport(null);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  const handleClearFilters = () => {
    setSeverityFilter('all');
    setRuleFilter('all');
    setAccountFilter('all');
    setSourceIpFilter('all');
    setEvidenceFilter('');
    setSearch('');
    setIncludeSuperseded(false);
    if (selectedCaseId) {
      setSearchParams({ caseId: selectedCaseId });
    }
  };

  const handleToggleFinding = (findingId: string) => {
    setExpandedFindingIds((prev) => ({
      ...prev,
      [findingId]: !prev[findingId],
    }));
  };

  const handleThresholdChange = (key: keyof DetectionThresholds, raw: string, min: number, max: number) => {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isNaN(parsed)) return;
    const clamped = Math.max(min, Math.min(max, parsed));
    setThresholds((prev) => ({ ...prev, [key]: clamped }));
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
      await loadDetections();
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
  const findings: DetectionFinding[] = report?.findings ?? [];

  return (
    <AppLayout
      title="Suspicious Activity Detection"
      description="Deterministic, read-only rule evaluation over normalized authentication events. Outputs evidence-grounded investigation indicators separating observed facts from analytical interpretation."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Suspicious Activity' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadDetections()}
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
        <ErrorBanner title="Detection unavailable" message={error} />
      )}

      {!loadingInit && cases.length === 0 && (
        <EmptyState
          icon={<ShieldAlert className="h-6 w-6" aria-hidden="true" />}
          title="No investigation cases found"
          description="Create an investigation case, upload evidence, and run Log Processing before evaluating suspicious authentication indicators."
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
          {/* Case Selector & Indicator Disclaimer */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
            <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
              <div className="flex-1 md:max-w-lg">
                <label
                  htmlFor="detections-case-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Target investigation case
                </label>
                <select
                  id="detections-case-select"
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
                  onClick={() => setShowThresholds((prev) => !prev)}
                  aria-expanded={showThresholds}
                  className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20"
                >
                  <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />
                  Rule Thresholds
                </button>
              </div>
            </div>

            {report && (
              <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-blue-500/30 bg-blue-950/25 px-4 py-3 text-xs leading-relaxed text-blue-100">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-300" aria-hidden="true" />
                <p>{report.disclaimer}</p>
              </div>
            )}

            {/* Collapsible Threshold Controls */}
            {showThresholds && (
              <div className="mt-4 rounded-lg border border-navy-700 bg-navy-900/70 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Configurable Rule Thresholds (Read-Only Evaluation)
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
                <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R1 min failed logins</span>
                    <input
                      type="number"
                      min={2}
                      max={50}
                      value={thresholds.failed_login_threshold}
                      onChange={(e) => handleThresholdChange('failed_login_threshold', e.target.value, 2, 50)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R1 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.failed_login_window_minutes}
                      onChange={(e) => handleThresholdChange('failed_login_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R2 min prior failures</span>
                    <input
                      type="number"
                      min={1}
                      max={20}
                      value={thresholds.fail_then_success_min_failures}
                      onChange={(e) => handleThresholdChange('fail_then_success_min_failures', e.target.value, 1, 20)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R2 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.fail_then_success_window_minutes}
                      onChange={(e) => handleThresholdChange('fail_then_success_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R3 burst logins</span>
                    <input
                      type="number"
                      min={3}
                      max={100}
                      value={thresholds.burst_threshold}
                      onChange={(e) => handleThresholdChange('burst_threshold', e.target.value, 3, 100)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R3 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={thresholds.burst_window_minutes}
                      onChange={(e) => handleThresholdChange('burst_window_minutes', e.target.value, 1, 1440)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R4 min distinct IPs</span>
                    <input
                      type="number"
                      min={2}
                      max={20}
                      value={thresholds.multi_ip_threshold}
                      onChange={(e) => handleThresholdChange('multi_ip_threshold', e.target.value, 2, 20)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R4 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={10080}
                      value={thresholds.multi_ip_window_minutes}
                      onChange={(e) => handleThresholdChange('multi_ip_window_minutes', e.target.value, 1, 10080)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R5 min distinct hosts</span>
                    <input
                      type="number"
                      min={2}
                      max={20}
                      value={thresholds.multi_host_threshold}
                      onChange={(e) => handleThresholdChange('multi_host_threshold', e.target.value, 2, 20)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R5 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={10080}
                      value={thresholds.multi_host_window_minutes}
                      onChange={(e) => handleThresholdChange('multi_host_window_minutes', e.target.value, 1, 10080)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R6 min accounts / IP</span>
                    <input
                      type="number"
                      min={2}
                      max={20}
                      value={thresholds.shared_ip_account_threshold}
                      onChange={(e) => handleThresholdChange('shared_ip_account_threshold', e.target.value, 2, 20)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                  <label className="space-y-1 text-slate-300">
                    <span>AUTH-R6 window (min)</span>
                    <input
                      type="number"
                      min={1}
                      max={10080}
                      value={thresholds.shared_ip_window_minutes}
                      onChange={(e) => handleThresholdChange('shared_ip_window_minutes', e.target.value, 1, 10080)}
                      className="forensic-input font-mono text-xs"
                    />
                  </label>
                </div>
                <p className="mt-2.5 text-[11px] text-slate-400">
                  Note: No hardcoded after-hours rule is enabled because local organization timezone
                  and business-hour baselines are not present in evidence metadata.
                </p>
              </div>
            )}
          </section>

          {/* Completeness & Uncertainty Banners */}
          {summary && (
            <div className="space-y-3" aria-label="Detection completeness and uncertainty notices">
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
                        Incomplete analysis: {summary.case_unprocessed_evidence_count} evidence file(s) have not been processed into normalized events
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

              {(summary.case_rejected_records_count > 0 ||
                summary.conflict_auth_events_count > 0 ||
                summary.collapsed_cross_file_copies_count > 0 ||
                summary.excluded_within_file_duplicates_count > 0 ||
                summary.missing_source_ip_events_count > 0) && (
                <div
                  role="status"
                  className="flex flex-wrap items-center gap-x-4 gap-y-1.5 rounded-xl border border-navy-600 bg-navy-900/80 px-4 py-3 text-xs text-slate-300"
                >
                  <FileWarning className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  <span>
                    <strong className="text-slate-100">{summary.evaluated_auth_events_count}</strong>{' '}
                    unique auth event(s) evaluated from{' '}
                    <strong className="text-slate-100">{summary.raw_auth_events_count}</strong> raw auth row(s).
                  </span>
                  {summary.collapsed_cross_file_copies_count > 0 && (
                    <span className="text-cyan-200">
                      {summary.collapsed_cross_file_copies_count} identical cross-file copy/copies collapsed (all files linked).
                    </span>
                  )}
                  {summary.excluded_within_file_duplicates_count > 0 && (
                    <span className="text-amber-200">
                      {summary.excluded_within_file_duplicates_count} within-file duplicate(s) excluded from counts.
                    </span>
                  )}
                  {summary.conflict_auth_events_count > 0 && (
                    <span className="text-rose-200">
                      {summary.conflict_auth_events_count} conflict record(s) separated (DQ-R1).
                    </span>
                  )}
                  {summary.case_rejected_records_count > 0 && (
                    <span className="text-rose-200">
                      {summary.case_rejected_records_count} rejected log row(s) excluded.
                    </span>
                  )}
                  {summary.missing_source_ip_events_count > 0 && (
                    <span className="text-amber-200">
                      {summary.missing_source_ip_events_count} auth event(s) missing source_ip.
                    </span>
                  )}
                </div>
              )}

              {summary.case_non_auth_events_count > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-950/20 px-4 py-2.5 text-xs text-cyan-100">
                  <span>
                    Module 6 evaluates authentication events only.{' '}
                    <strong>{summary.case_non_auth_events_count} non-authentication event(s)</strong>{' '}
                    remain visible in Incident Timeline and Log Processing.
                  </span>
                  <Link
                    to={`/timeline?caseId=${encodeURIComponent(selectedCaseId)}`}
                    className="rounded border border-cyan-400/40 bg-cyan-500/15 px-2.5 py-1 font-semibold text-cyan-200 hover:bg-cyan-500/25"
                  >
                    Open Timeline
                  </Link>
                </div>
              )}

              {summary.case_superseded_runs_count > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-navy-600 bg-navy-900/70 px-4 py-2.5 text-xs text-slate-300">
                  <div className="flex items-center gap-2">
                    <History className="h-4 w-4 text-slate-400" aria-hidden="true" />
                    <span>
                      <strong>{summary.case_superseded_runs_count} superseded processing run(s)</strong>{' '}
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

          {/* Summary Cards */}
          {summary && (
            <section
              aria-label="Detection summary metrics"
              className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
            >
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Total Findings
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-slate-100">
                  {summary.total_findings}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  High
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-rose-300">
                  {summary.high_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Medium
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-amber-300">
                  {summary.medium_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Low
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-blue-300">
                  {summary.low_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Info (Conflicts)
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-cyan-300">
                  {summary.info_count}
                </p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Auth Evaluated
                </p>
                <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                  {summary.evaluated_auth_events_count}
                </p>
              </div>
            </section>
          )}

          {/* Filter Panel */}
          <div
            role="search"
            aria-label="Filter suspicious activity findings"
            className="rounded-xl border border-navy-700 bg-navy-850 p-5"
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Filter Indicators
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

            <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
              <div className="md:col-span-2 lg:col-span-1">
                <label htmlFor="detections-search" className="mb-1 block text-xs font-medium text-slate-300">
                  Search findings
                </label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    id="detections-search"
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Event ID, account, IP, rule, filename..."
                    className="forensic-input pl-9"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="detections-severity-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Severity
                </label>
                <select
                  id="detections-severity-filter"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="forensic-input"
                >
                  <option value="all">All severities</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info (Data Quality)</option>
                </select>
              </div>

              <div>
                <label htmlFor="detections-rule-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Detection rule
                </label>
                <select
                  id="detections-rule-filter"
                  value={ruleFilter}
                  onChange={(e) => setRuleFilter(e.target.value)}
                  className="forensic-input font-mono"
                >
                  <option value="all">All rules</option>
                  {(facets?.rule_ids ?? [
                    'AUTH-R1',
                    'AUTH-R2',
                    'AUTH-R3',
                    'AUTH-R4',
                    'AUTH-R5',
                    'AUTH-R6',
                    'DQ-R1',
                  ]).map((rid) => (
                    <option key={rid} value={rid}>
                      {rid}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="detections-account-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Account
                </label>
                <select
                  id="detections-account-filter"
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
                <label htmlFor="detections-ip-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Source IP
                </label>
                <select
                  id="detections-ip-filter"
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
                <label htmlFor="detections-evidence-filter" className="mb-1 block text-xs font-medium text-slate-300">
                  Evidence file
                </label>
                <select
                  id="detections-evidence-filter"
                  value={evidenceFilter}
                  onChange={(e) => setEvidenceFilter(e.target.value)}
                  className="forensic-input"
                >
                  <option value="">All evidence files in case</option>
                  {facets?.evidence_sources.map((src) => (
                    <option key={src.evidence_id} value={src.evidence_id}>
                      {src.original_filename} [{src.integrity_status} · {src.event_count} auth]
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          {loadingData && <LoadingState label="Evaluating authentication indicators..." />}

          {!loadingData && error && (
            <ErrorBanner
              title="Detection evaluation failed"
              message={error}
              onRetry={() => void loadDetections()}
            />
          )}

          {/* Findings List */}
          {!loadingData && !error && report && (
            <>
              {findings.length === 0 ? (
                <EmptyState
                  icon={<ShieldCheck className="h-6 w-6 text-emerald-400" aria-hidden="true" />}
                  title={
                    hasActiveFilters
                      ? 'No findings match the active filters'
                      : summary && summary.raw_auth_events_count === 0
                      ? 'No processed authentication events available'
                      : 'No suspicious-activity indicators triggered'
                  }
                  description={
                    hasActiveFilters
                      ? 'Try clearing or broadening your severity, rule, account, IP, or evidence filters.'
                      : summary && summary.raw_auth_events_count === 0
                      ? 'Upload and process CSV or JSON evidence in Log Processing to run detection rules.'
                      : 'Evaluated normalized authentication events did not meet any active rule thresholds. (Remember to review unprocessed or rejected evidence notices above if present.)'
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
                    ) : undefined
                  }
                />
              ) : (
                <section aria-label="Detection findings" className="space-y-4">
                  {findings.map((finding) => {
                    const isExpanded = Boolean(expandedFindingIds[finding.finding_id]);
                    return (
                      <article
                        key={finding.finding_id}
                        className={`rounded-xl border p-5 ${
                          finding.severity === 'high'
                            ? 'border-rose-500/45 bg-rose-950/15'
                            : finding.finding_type === 'data_quality'
                            ? 'border-cyan-500/40 bg-cyan-950/15'
                            : 'border-navy-700 bg-navy-850'
                        }`}
                      >
                        {/* Header */}
                        <div className="flex flex-col gap-3 border-b border-navy-700/70 pb-3.5 lg:flex-row lg:items-start lg:justify-between">
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={finding.severity} />
                              <span className="rounded border border-navy-600 bg-navy-900 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                                {finding.rule_id}
                              </span>
                              <span className="rounded border border-navy-600 bg-navy-900/70 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                                {finding.finding_type === 'data_quality'
                                  ? 'Data Quality Indicator'
                                  : 'Behavioral Indicator'}
                              </span>
                              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-400">
                                ID: {finding.finding_id}
                                <CopyButton value={finding.finding_id} label="finding ID" />
                              </span>
                            </div>
                            <h3 className="text-base font-semibold text-slate-100">
                              {finding.title}
                            </h3>
                            <p className="text-xs text-slate-400">{finding.rule_name}</p>
                          </div>

                          <div className="text-left font-mono text-[11px] text-slate-300 lg:text-right">
                            <p>{formatTimestamp(finding.first_seen_utc, preferences.timestampDisplay)}</p>
                            <p className="text-slate-400">
                              → {formatTimestamp(finding.last_seen_utc, preferences.timestampDisplay)}
                            </p>
                          </div>
                        </div>

                        {/* Fact vs Interpretation */}
                        <div className="mt-4 grid gap-3 lg:grid-cols-2">
                          <div className="rounded-lg border border-navy-700 bg-navy-900/80 p-3.5">
                            <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                              Observed Facts (Evidence-Backed)
                            </p>
                            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs leading-relaxed text-slate-200">
                              {finding.observed_facts.map((fact, idx) => (
                                <li key={idx}>{fact}</li>
                              ))}
                            </ul>
                          </div>

                          <div className="rounded-lg border border-navy-700 bg-navy-900/80 p-3.5">
                            <p className="text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                              Analytical Interpretation (Not Proof of Attack)
                            </p>
                            <p className="mt-2 text-xs leading-relaxed text-slate-200">
                              {finding.analytical_interpretation}
                            </p>
                            <p className="mt-2.5 border-t border-navy-700/70 pt-2 font-mono text-[11px] text-slate-400">
                              Rule threshold: <span className="text-slate-300">{finding.threshold_applied}</span>
                            </p>
                          </div>
                        </div>

                        {/* Uncertainty Notes */}
                        {finding.uncertainty_notes.length > 0 && (
                          <div className="mt-3 rounded-lg border border-amber-500/35 bg-amber-950/25 px-3.5 py-2.5 text-xs text-amber-100">
                            <p className="font-semibold text-amber-200">Uncertainty &amp; Context Notes</p>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4">
                              {finding.uncertainty_notes.map((note, idx) => (
                                <li key={idx}>{note}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {/* Originating Evidence & Expand Toggle */}
                        <div className="mt-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                              Originating Evidence:
                            </span>
                            {finding.evidence_sources.map((src) => (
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

                          <div className="flex shrink-0 flex-wrap items-center gap-2">
                            <Link
                              to={`/timeline?caseId=${encodeURIComponent(selectedCaseId)}${
                                finding.account ? `&account=${encodeURIComponent(finding.account)}` : ''
                              }`}
                              className="inline-flex items-center gap-1 rounded border border-blue-500/35 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/20"
                            >
                              <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                              Timeline
                            </Link>
                            <Link
                              to={`/integrity?caseId=${encodeURIComponent(selectedCaseId)}`}
                              className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20"
                            >
                              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                              Integrity
                            </Link>
                            <button
                              type="button"
                              onClick={() => handleToggleFinding(finding.finding_id)}
                              aria-expanded={isExpanded}
                              className="inline-flex items-center gap-1.5 rounded border border-navy-600 bg-navy-900 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-cyan-500/50"
                            >
                              {isExpanded ? (
                                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                              ) : (
                                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                              )}
                              {isExpanded ? 'Hide' : 'Show'} Supporting Events ({finding.supporting_events.length})
                            </button>
                          </div>
                        </div>

                        {/* Expandable Supporting Events Table */}
                        {isExpanded && (
                          <div
                            tabIndex={0}
                            role="region"
                            aria-label={`Supporting events for ${finding.finding_id}`}
                            className="responsive-table-wrapper mt-4 rounded-lg border border-navy-700"
                          >
                            <table className="responsive-table stack-mobile text-left text-xs">
                              <thead className="bg-navy-900 uppercase tracking-wider text-slate-400">
                                <tr>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Event ID</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">UTC Timestamp</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Account / Host</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Source IP</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Outcome</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2">Origin</th>
                                  <th scope="col" className="border-b border-navy-700 px-3 py-2 text-right">Provenance</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-navy-700/70">
                                {finding.supporting_events.map((ev) => (
                                  <tr key={ev.id} className="hover:bg-navy-800/40">
                                    <th scope="row" className="px-3 py-2 font-mono font-semibold text-cyan-300">
                                      {ev.event_id}
                                    </th>
                                    <td data-label="Timestamp" className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">
                                      <div>{formatTimestamp(ev.timestamp_utc, preferences.timestampDisplay)}</div>
                                      <div className="text-[10px] text-slate-500">Raw: {ev.raw_timestamp}</div>
                                    </td>
                                    <td data-label="Account" className="px-3 py-2 font-mono text-slate-200">
                                      {ev.account || '—'} @ {ev.host || '—'}
                                    </td>
                                    <td data-label="Source IP" className="px-3 py-2 font-mono text-slate-300">
                                      {ev.source_ip || 'Not recorded'}
                                    </td>
                                    <td data-label="Outcome" className="px-3 py-2 font-mono text-slate-200">
                                      {ev.outcome}
                                    </td>
                                    <td data-label="Origin" className="px-3 py-2 text-slate-400">
                                      <div className="font-mono text-slate-200">{ev.original_filename}</div>
                                      <div className="font-mono text-[10px]">{ev.source_row_or_index}</div>
                                      {ev.collapsed_copy_count > 0 && (
                                        <div className="text-[10px] text-cyan-300">
                                          +{ev.collapsed_copy_count} identical copy ({ev.collapsed_from_files.join(', ')})
                                        </div>
                                      )}
                                    </td>
                                    <td data-label="Provenance" className="px-3 py-2 text-right">
                                      <div className="inline-flex items-center gap-1.5">
                                        <button
                                          type="button"
                                          onClick={() => setInspectingEvent(toNormalizedEvent(ev))}
                                          className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/50"
                                        >
                                          <FileSearch className="h-3 w-3" aria-hidden="true" />
                                          Event Provenance
                                        </button>
                                        <Link
                                          to={`/logs?caseId=${encodeURIComponent(ev.case_id)}&evidenceId=${encodeURIComponent(ev.evidence_id)}`}
                                          className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2 py-1 text-[11px] font-medium text-slate-300 hover:bg-navy-800"
                                        >
                                          <Layers className="h-3 w-3" aria-hidden="true" />
                                          Logs
                                        </Link>
                                      </div>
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
