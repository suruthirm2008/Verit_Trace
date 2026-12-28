import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  Activity,
  Archive,
  Clock,
  Eye,
  FolderSearch,
  GitMerge,
  HardDriveUpload,
  Layers,
  Loader2,
  Pencil,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  ActivityLogRecord,
  CaseUpdatePayload,
  EvidenceRecord,
  EvidenceVerificationResult,
  InvestigationCase,
} from '../types/api';
import { CaseStatusBadge, FileTypeBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { EditCaseDialog } from '../components/EditCaseDialog';
import { ConfirmArchiveDialog } from '../components/ConfirmArchiveDialog';
import { EvidenceDetailDialog } from '../components/EvidenceDetailDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatActionLabel, formatBytes, formatTimestamp, shortId } from '../utils/format';

export function CaseDetailsPage() {
  const { caseId } = useParams<{ caseId: string }>();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const [caseData, setCaseData] = useState<InvestigationCase | null>(null);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [activities, setActivities] = useState<ActivityLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editOpen, setEditOpen] = useState(false);
  const [archiveOpen, setArchiveOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceRecord | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<EvidenceVerificationResult | null>(null);

  usePageTitle(caseData ? caseData.title : 'Case Details');

  const loadAll = useCallback(async () => {
    if (!caseId) return;
    setLoading(true);
    setError(null);
    try {
      const [c, ev, act] = await Promise.all([
        api.getCase(caseId),
        api.listCaseEvidence(caseId),
        api.listActivity({ case_id: caseId, limit: 25 }),
      ]);
      setCaseData(c);
      setEvidence(ev.items);
      setActivities(act.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load case details.');
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveEdit = async (id: string, payload: CaseUpdatePayload) => {
    setSubmitting(true);
    try {
      const updated = await api.updateCase(id, payload);
      setEditOpen(false);
      notify('success', 'Case updated', `Saved changes to "${updated.title}".`);
      await loadAll();
    } catch (err) {
      notify('error', 'Update failed', err instanceof Error ? err.message : 'Could not update case.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmArchive = async () => {
    if (!caseData) return;
    setSubmitting(true);
    try {
      await api.archiveCase(caseData.id);
      setArchiveOpen(false);
      notify('success', 'Case archived', 'All linked evidence records have been preserved.');
      await loadAll();
    } catch (err) {
      notify('error', 'Archive failed', err instanceof Error ? err.message : 'Could not archive case.');
    } finally {
      setSubmitting(false);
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
      await loadAll();
      if (selectedEvidence && selectedEvidence.id === evidenceId) {
        const refreshed = await api.getEvidence(evidenceId);
        setSelectedEvidence(refreshed);
      }
    } catch (err) {
      notify('error', 'Verification error', err instanceof Error ? err.message : 'Could not verify file.');
    } finally {
      setVerifyingId(null);
    }
  };

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3';
  const evSummary = caseData?.evidence_summary ?? {
    total: evidence.length,
    csv: evidence.filter((e) => e.file_type === 'csv').length,
    json: evidence.filter((e) => e.file_type === 'json').length,
    verified: evidence.filter((e) => e.integrity_status === 'verified').length,
    mismatch: evidence.filter((e) => e.integrity_status === 'mismatch').length,
    missing: evidence.filter((e) => e.integrity_status === 'missing').length,
    unverified: evidence.filter((e) => e.integrity_status === 'unverified').length,
  };
  const flaggedCount = evSummary.mismatch + evSummary.missing;

  return (
    <AppLayout
      title={caseData ? caseData.title : 'Case Details'}
      breadcrumbs={[
        { label: 'Dashboard', to: '/' },
        { label: 'Cases', to: '/cases' },
        { label: caseData ? shortId(caseData.id) : 'Details' },
      ]}
      actions={
        caseData && (
          <>
            {caseData.status !== 'archived' && (
              <Link
                to={`/evidence?caseId=${encodeURIComponent(caseData.id)}`}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400"
              >
                <HardDriveUpload className="h-4 w-4" aria-hidden="true" />
                Upload Evidence
              </Link>
            )}
            <Link
              to={`/logs?caseId=${encodeURIComponent(caseData.id)}`}
              className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3.5 py-2 text-sm font-medium text-cyan-200 transition hover:bg-cyan-500/20"
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              Log Processing
            </Link>
            <Link
              to={`/timeline?caseId=${encodeURIComponent(caseData.id)}`}
              className="inline-flex items-center gap-2 rounded-lg border border-blue-500/35 bg-blue-500/10 px-3.5 py-2 text-sm font-medium text-blue-200 transition hover:bg-blue-500/20"
            >
              <Clock className="h-4 w-4" aria-hidden="true" />
              Incident Timeline
            </Link>
            <Link
              to={`/detections?caseId=${encodeURIComponent(caseData.id)}`}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-sm font-medium text-amber-200 transition hover:bg-amber-500/20"
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              Suspicious Activity
            </Link>
            <Link
              to={`/correlations?caseId=${encodeURIComponent(caseData.id)}`}
              className="inline-flex items-center gap-2 rounded-lg border border-indigo-400/35 bg-indigo-500/10 px-3.5 py-2 text-sm font-medium text-indigo-200 transition hover:bg-indigo-500/20"
            >
              <GitMerge className="h-4 w-4" aria-hidden="true" />
              Event Correlation
            </Link>
            <Link
              to={`/integrity?caseId=${encodeURIComponent(caseData.id)}`}
              className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-sm font-medium text-emerald-200 transition hover:bg-emerald-500/20"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Integrity &amp; Manifest
            </Link>
            <button
              type="button"
              onClick={() => setEditOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
            >
              <Pencil className="h-4 w-4" aria-hidden="true" />
              Edit
            </button>
            {caseData.status !== 'archived' && (
              <button
                type="button"
                onClick={() => setArchiveOpen(true)}
                className="inline-flex items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-sm font-medium text-amber-200 hover:bg-amber-500/20"
              >
                <Archive className="h-4 w-4" aria-hidden="true" />
                Archive
              </button>
            )}
          </>
        )
      }
    >
      {loading && <LoadingState label="Loading investigation case details..." />}
      {!loading && error && (
        <ErrorBanner title="Case unavailable" message={error} onRetry={() => void loadAll()} />
      )}

      {!loading && !error && caseData && (
        <div className="space-y-6">
          {/* Lifecycle Status Context */}
          <div
            role="status"
            className={`rounded-xl border px-4 py-3 text-xs leading-relaxed ${
              caseData.status === 'archived'
                ? 'border-slate-500/40 bg-slate-900/80 text-slate-200'
                : caseData.status === 'closed'
                ? 'border-amber-500/35 bg-amber-950/25 text-amber-100'
                : 'border-emerald-500/30 bg-emerald-950/20 text-emerald-100'
            }`}
          >
            {caseData.status === 'archived' && (
              <span>
                <strong>Archived (Read-Only for New Uploads &amp; Processing):</strong> New evidence
                uploads and log processing runs are blocked. All <strong>{evSummary.total}</strong>{' '}
                linked evidence record(s), existing normalized events, analysis views, and integrity
                verification remain preserved and available.
              </span>
            )}
            {caseData.status === 'closed' && (
              <span>
                <strong>Closed Investigation:</strong> This case is marked closed. You can edit its
                metadata, reopen it to Active, or archive it while preserving all linked evidence.
              </span>
            )}
            {caseData.status === 'active' && (
              <span>
                <strong>Active Investigation:</strong> This case accepts CSV and JSON evidence
                uploads and ongoing integrity verification.
              </span>
            )}
          </div>

          {/* Case Overview Card */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-navy-700 pb-4">
              <div className="flex flex-wrap items-center gap-3">
                <CaseStatusBadge status={caseData.status} />
                <span className="inline-flex items-center gap-2 font-mono text-xs text-slate-400">
                  ID: {caseData.id}
                  <CopyButton value={caseData.id} label="case ID" />
                </span>
              </div>
              <span className="rounded-lg border border-navy-700 bg-navy-900 px-3 py-1 text-xs font-medium text-cyan-300">
                {evSummary.total} Evidence Record(s)
              </span>
            </div>

            <dl className="mt-5 grid gap-5 md:grid-cols-2">
              <div className="md:col-span-2">
                <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Description
                </dt>
                <dd className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-200">
                  {caseData.description}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Investigation Scope
                </dt>
                <dd className="mt-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-200">
                  {caseData.investigation_scope}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Source Information
                </dt>
                <dd className="mt-1.5 text-sm leading-relaxed text-slate-200">
                  {caseData.source_information}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Created At
                </dt>
                <dd className="mt-1 font-mono text-xs text-slate-300">
                  {formatTimestamp(caseData.created_at, preferences.timestampDisplay)}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Last Updated
                </dt>
                <dd className="mt-1 font-mono text-xs text-slate-300">
                  {formatTimestamp(caseData.updated_at, preferences.timestampDisplay)}
                </dd>
              </div>
            </dl>

            {caseData.latest_activity && (
              <div className="mt-5 rounded-lg border border-navy-700 bg-navy-900/70 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                    Most Recent Activity
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {formatTimestamp(caseData.latest_activity.created_at, preferences.timestampDisplay)}
                  </span>
                </div>
                <p className="mt-1 text-xs font-semibold text-cyan-300">
                  {formatActionLabel(caseData.latest_activity.action)}
                </p>
                <p className="mt-0.5 text-xs leading-relaxed text-slate-300">
                  {caseData.latest_activity.details}
                </p>
              </div>
            )}
          </section>

          {/* Evidence Summary Breakdown */}
          <section aria-label="Case evidence summary" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Total Evidence
              </p>
              <p className="mt-1.5 text-2xl font-bold tabular-nums text-slate-100">
                {evSummary.total}
              </p>
            </div>
            <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Formats (CSV / JSON)
              </p>
              <p className="mt-1.5 font-mono text-lg font-semibold text-cyan-300">
                {evSummary.csv} CSV · {evSummary.json} JSON
              </p>
            </div>
            <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Verified Integrity
              </p>
              <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                {evSummary.verified}
              </p>
            </div>
            <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Flagged / Unverified
              </p>
              <p
                className={`mt-1.5 text-lg font-bold tabular-nums ${
                  flaggedCount > 0 ? 'text-rose-300' : 'text-slate-300'
                }`}
              >
                {flaggedCount} Flagged · {evSummary.unverified} Unverified
              </p>
            </div>
          </section>

          {/* Associated Evidence */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-6">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Associated Evidence</h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Original CSV &amp; JSON artifacts preserved in the isolated vault
                </p>
              </div>
              {caseData.status !== 'archived' && (
                <Link
                  to={`/evidence?caseId=${encodeURIComponent(caseData.id)}`}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 hover:text-cyan-200"
                >
                  <HardDriveUpload className="h-3.5 w-3.5" aria-hidden="true" />
                  Add Evidence
                </Link>
              )}
            </div>

            {evidence.length === 0 ? (
              <EmptyState
                icon={<HardDriveUpload className="h-6 w-6" aria-hidden="true" />}
                title="No evidence uploaded for this case"
                description={
                  caseData.status === 'archived'
                    ? 'This case is archived and does not accept new evidence uploads.'
                    : 'Upload CSV or JSON evidence to calculate SHA-256 hashes and preserve artifacts.'
                }
                action={
                  caseData.status !== 'archived' ? (
                    <Link
                      to={`/evidence?caseId=${encodeURIComponent(caseData.id)}`}
                      className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                    >
                      Go to Evidence Upload
                    </Link>
                  ) : undefined
                }
              />
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-label="Evidence records linked to this case"
                className="responsive-table-wrapper"
              >
                <table className="responsive-table stack-mobile text-left text-sm">
                  <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                    <tr>
                      <th scope="col" className={`${cellPad} border-b border-navy-700`}>Filename</th>
                      <th scope="col" className={`${cellPad} border-b border-navy-700`}>Type</th>
                      <th scope="col" className={`${cellPad} border-b border-navy-700`}>Size</th>
                      <th scope="col" className={`${cellPad} border-b border-navy-700`}>SHA-256</th>
                      <th scope="col" className={`${cellPad} border-b border-navy-700`}>Integrity</th>
                      <th scope="col" className={`${cellPad} border-b border-navy-700 text-right`}>Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-700/70">
                    {evidence.map((ev) => (
                      <tr key={ev.id} className="hover:bg-navy-800/40">
                        <th scope="row" className={`${cellPad} font-medium text-slate-100`}>
                          {ev.original_filename}
                        </th>
                        <td data-label="Type" className={cellPad}>
                          <FileTypeBadge fileType={ev.file_type} />
                        </td>
                        <td data-label="Size" className={`${cellPad} font-mono text-xs text-slate-300`}>
                          {formatBytes(ev.file_size)}
                        </td>
                        <td data-label="SHA-256" className={`${cellPad} font-mono text-xs text-cyan-300`}>
                          {shortId(ev.sha256_hash, 12)}…
                        </td>
                        <td data-label="Integrity" className={cellPad}>
                          <IntegrityBadge status={ev.integrity_status} />
                        </td>
                        <td data-label="Actions" className={`${cellPad} whitespace-nowrap sm:text-right`}>
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => setSelectedEvidence(ev)}
                              className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                            >
                              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                              Inspect
                            </button>
                            <Link
                              to={`/explorer/${encodeURIComponent(ev.id)}?caseId=${encodeURIComponent(ev.case_id)}`}
                              className="inline-flex items-center gap-1 rounded border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-500/20"
                              aria-label={`Explore ${ev.original_filename}`}
                            >
                              <FolderSearch className="h-3.5 w-3.5" aria-hidden="true" />
                              Explore
                            </Link>
                            <button
                              type="button"
                              onClick={() => void handleVerifyEvidence(ev.id)}
                              disabled={verifyingId === ev.id}
                              className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
                            >
                              {verifyingId === ev.id ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                              ) : (
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                              )}
                              Verify
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Recent Case Activity */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-6">
            <h2 className="mb-4 text-base font-semibold text-slate-100">Case Activity History</h2>
            {activities.length === 0 ? (
              <EmptyState
                icon={<Activity className="h-6 w-6" aria-hidden="true" />}
                title="No activity recorded"
                description="Actions associated with this case will appear here automatically."
              />
            ) : (
              <ul className="divide-y divide-navy-700/70">
                {activities.map((entry) => (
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
      )}

      <EditCaseDialog
        targetCase={editOpen ? caseData : null}
        submitting={submitting}
        onClose={() => setEditOpen(false)}
        onSave={handleSaveEdit}
      />

      <ConfirmArchiveDialog
        targetCase={archiveOpen ? caseData : null}
        submitting={submitting}
        onCancel={() => setArchiveOpen(false)}
        onConfirm={() => void handleConfirmArchive()}
      />

      <EvidenceDetailDialog
        record={selectedEvidence}
        verificationResult={verifyResult}
        verifying={selectedEvidence ? verifyingId === selectedEvidence.id : false}
        timestampMode={preferences.timestampDisplay}
        onClose={() => setSelectedEvidence(null)}
        onVerify={(id) => void handleVerifyEvidence(id)}
      />
    </AppLayout>
  );
}
