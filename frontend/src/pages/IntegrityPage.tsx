import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  CircleOff,
  Download,
  FileCheck2,
  FileCode2,
  FileText,
  History,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  CaseIntegrityVerifyResponse,
  EvidenceManifest,
  EvidenceRecord,
  IntegrityCheckOutcome,
  IntegrityHistoryItem,
  InvestigationCase,
} from '../types/api';
import { FileTypeBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatBytes, formatTimestamp, shortId } from '../utils/format';

function CheckOutcomeBadge({ outcome }: { outcome: IntegrityCheckOutcome }) {
  if (outcome === 'verified') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
        Verified
      </span>
    );
  }
  if (outcome === 'mismatch') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-200">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        Hash Mismatch
      </span>
    );
  }
  if (outcome === 'missing') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-200">
        <CircleOff className="h-3.5 w-3.5" aria-hidden="true" />
        File Missing
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-200">
      <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
      Inaccessible
    </span>
  );
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function IntegrityPage() {
  usePageTitle('Evidence Integrity');
  const [searchParams, setSearchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';
  const initialEvidenceId = searchParams.get('evidenceId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState(initialCaseId);
  const [caseEvidence, setCaseEvidence] = useState<EvidenceRecord[]>([]);

  const [manifest, setManifest] = useState<EvidenceManifest | null>(null);
  const [history, setHistory] = useState<IntegrityHistoryItem[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyTotalPages, setHistoryTotalPages] = useState(0);

  const [filterEvidenceId, setFilterEvidenceId] = useState(initialEvidenceId);
  const [filterOutcome, setFilterOutcome] = useState('all');
  const [page, setPage] = useState(1);

  const [loadingInit, setLoadingInit] = useState(true);
  const [loadingData, setLoadingData] = useState(false);
  const [verifyingAll, setVerifyingAll] = useState(false);
  const [downloadingFormat, setDownloadingFormat] = useState<'json' | 'sha256sums' | null>(null);
  const [batchVerifyResult, setBatchVerifyResult] = useState<CaseIntegrityVerifyResponse | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);

  const pageSize = 25;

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
          setFilterEvidenceId(evDetail.id);
        } else if (initialCaseId) {
          setSelectedCaseId(initialCaseId);
        } else if (caseRes.items.length > 0) {
          setSelectedCaseId(caseRes.items[0].id);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Unable to load cases for integrity audit.');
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

  const loadIntegrityData = useCallback(async () => {
    if (!selectedCaseId) return;
    setLoadingData(true);
    setError(null);
    try {
      const [evRes, manifestRes, historyRes] = await Promise.all([
        api.listCaseEvidence(selectedCaseId),
        api.getCaseManifest(selectedCaseId),
        api.listCaseIntegrityHistory(selectedCaseId, {
          evidence_id: filterEvidenceId || undefined,
          check_outcome: filterOutcome,
          page,
          page_size: pageSize,
        }),
      ]);
      setCaseEvidence(evRes.items);
      setManifest(manifestRes);
      setHistory(historyRes.items);
      setHistoryTotal(historyRes.total);
      setHistoryTotalPages(historyRes.total_pages);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load integrity records.');
    } finally {
      setLoadingData(false);
    }
  }, [filterEvidenceId, filterOutcome, page, selectedCaseId]);

  useEffect(() => {
    void loadIntegrityData();
  }, [loadIntegrityData]);

  const handleCaseChange = (nextCaseId: string) => {
    setSelectedCaseId(nextCaseId);
    setFilterEvidenceId('');
    setPage(1);
    setBatchVerifyResult(null);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  const handleVerifyAll = async () => {
    if (!selectedCaseId) return;
    setVerifyingAll(true);
    try {
      const result = await api.verifyCaseIntegrity(selectedCaseId);
      setBatchVerifyResult(result);
      const issues =
        result.mismatch_count + result.missing_count + result.inaccessible_count;
      if (result.total_checked === 0) {
        notify('info', 'No evidence to verify', 'This case currently has 0 evidence artifacts.');
      } else if (issues === 0) {
        notify(
          'success',
          'All evidence verified',
          `Verified ${result.verified_count}/${result.total_checked} file(s) via SHA-256.`
        );
      } else {
        notify(
          'error',
          'Integrity issues detected',
          `${result.mismatch_count} mismatch, ${result.missing_count} missing, ${result.inaccessible_count} inaccessible.`
        );
      }
      setPage(1);
      await loadIntegrityData();
    } catch (err) {
      notify(
        'error',
        'Batch verification failed',
        err instanceof Error ? err.message : 'Could not verify case evidence.'
      );
    } finally {
      setVerifyingAll(false);
    }
  };

  const handleDownloadManifest = async (format: 'json' | 'sha256sums') => {
    if (!selectedCaseId) return;
    setDownloadingFormat(format);
    try {
      const { blob, filename } = await api.downloadCaseManifest(selectedCaseId, format);
      triggerBlobDownload(blob, filename);
      notify(
        'success',
        'Manifest downloaded',
        `Saved ${filename} (baseline recorded hashes; original files untouched).`
      );
    } catch (err) {
      notify(
        'error',
        'Manifest export failed',
        err instanceof Error ? err.message : 'Unable to export manifest.'
      );
    } finally {
      setDownloadingFormat(null);
    }
  };

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3';
  const summaryCounts = manifest?.integrity_summary;

  return (
    <AppLayout
      title="Evidence Integrity & Manifests"
      description="Run SHA-256 integrity checks across case evidence, inspect immutable verification history, and export downloadable JSON or SHA256SUMS.txt manifests without modifying original files."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Evidence Integrity' }]}
      actions={
        <button
          type="button"
          onClick={() => void loadIntegrityData()}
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
        <ErrorBanner title="Evidence Integrity unavailable" message={error} />
      )}

      {!loadingInit && cases.length === 0 && (
        <EmptyState
          icon={<ShieldCheck className="h-6 w-6" aria-hidden="true" />}
          title="No investigation cases found"
          description="Create an investigation case and upload evidence before running SHA-256 integrity checks or generating manifests."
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
          {/* Case Selector & Verify All Toolbar */}
          <section className="rounded-xl border border-navy-700 bg-navy-850 p-5">
            <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
              <div className="flex-1 md:max-w-lg">
                <label
                  htmlFor="integrity-case-select"
                  className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
                >
                  Target investigation case
                </label>
                <select
                  id="integrity-case-select"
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
                <button
                  type="button"
                  onClick={() => void handleVerifyAll()}
                  disabled={!selectedCaseId || verifyingAll}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-55"
                >
                  {verifyingAll ? (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  )}
                  Verify All Evidence
                </button>
              </div>
            </div>

            {batchVerifyResult && batchVerifyResult.case_id === selectedCaseId && (
              <div
                role={
                  batchVerifyResult.mismatch_count +
                    batchVerifyResult.missing_count +
                    batchVerifyResult.inaccessible_count >
                  0
                    ? 'alert'
                    : 'status'
                }
                className={`mt-4 rounded-lg border px-4 py-3 text-xs ${
                  batchVerifyResult.mismatch_count +
                    batchVerifyResult.missing_count +
                    batchVerifyResult.inaccessible_count >
                  0
                    ? 'border-rose-500/45 bg-rose-950/35 text-rose-100'
                    : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
                }`}
              >
                <p className="font-semibold">
                  Case verification complete ({batchVerifyResult.total_checked} checked):{' '}
                  {batchVerifyResult.verified_count} verified · {batchVerifyResult.mismatch_count}{' '}
                  mismatch · {batchVerifyResult.missing_count} missing ·{' '}
                  {batchVerifyResult.inaccessible_count} inaccessible.
                </p>
              </div>
            )}
          </section>

          {loadingData && <LoadingState label="Loading integrity summary, manifest, and history..." />}
          {!loadingData && error && (
            <ErrorBanner
              title="Unable to load integrity details"
              message={error}
              onRetry={() => void loadIntegrityData()}
            />
          )}

          {!loadingData && !error && summaryCounts && manifest && (
            <>
              {/* Integrity Status Summary Cards */}
              <section
                aria-label="Case evidence integrity summary"
                className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
              >
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Total Evidence
                  </p>
                  <p className="mt-1.5 text-2xl font-bold tabular-nums text-slate-100">
                    {summaryCounts.total_evidence}
                  </p>
                </div>
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Verified
                  </p>
                  <p className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-300">
                    {summaryCounts.verified}
                  </p>
                </div>
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Hash Mismatch
                  </p>
                  <p
                    className={`mt-1.5 text-2xl font-bold tabular-nums ${
                      summaryCounts.mismatch > 0 ? 'text-rose-300' : 'text-slate-300'
                    }`}
                  >
                    {summaryCounts.mismatch}
                  </p>
                </div>
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Missing
                  </p>
                  <p
                    className={`mt-1.5 text-2xl font-bold tabular-nums ${
                      summaryCounts.missing > 0 ? 'text-rose-300' : 'text-slate-300'
                    }`}
                  >
                    {summaryCounts.missing}
                  </p>
                </div>
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Unverified
                  </p>
                  <p className="mt-1.5 text-2xl font-bold tabular-nums text-amber-300">
                    {summaryCounts.unverified}
                  </p>
                </div>
              </section>

              {/* Downloadable Evidence Manifest Section */}
              <section
                className="rounded-xl border border-navy-700 bg-navy-850 p-6"
                aria-labelledby="manifest-heading"
              >
                <div className="flex flex-col gap-4 border-b border-navy-700 pb-4 lg:flex-row lg:items-center lg:justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <FileCheck2 className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                      <h2 id="manifest-heading" className="text-base font-semibold text-slate-100">
                        Evidence Manifest
                      </h2>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {manifest.hash_provenance_note}
                    </p>
                    <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
                      <span>Manifest Digest: {shortId(manifest.manifest_sha256, 20)}…</span>
                      <CopyButton value={manifest.manifest_sha256} label="manifest SHA-256" />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => void handleDownloadManifest('json')}
                      disabled={downloadingFormat !== null}
                      className="inline-flex items-center gap-2 rounded-lg border border-blue-500/40 bg-blue-500/15 px-3.5 py-2 text-xs font-semibold text-blue-200 transition hover:bg-blue-500/25 disabled:opacity-50"
                    >
                      {downloadingFormat === 'json' ? (
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <FileCode2 className="h-4 w-4" aria-hidden="true" />
                      )}
                      Download JSON Manifest
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDownloadManifest('sha256sums')}
                      disabled={downloadingFormat !== null}
                      className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                    >
                      {downloadingFormat === 'sha256sums' ? (
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <Download className="h-4 w-4" aria-hidden="true" />
                      )}
                      Download SHA256SUMS.txt
                    </button>
                  </div>
                </div>

                {manifest.evidence_items.length === 0 ? (
                  <div className="mt-4">
                    <EmptyState
                      icon={<FileText className="h-6 w-6" aria-hidden="true" />}
                      title="No evidence in manifest"
                      description="Upload CSV or JSON evidence to this case to populate manifest hashes."
                    />
                  </div>
                ) : (
                  <div
                    tabIndex={0}
                    role="region"
                    aria-label="Evidence manifest preview"
                    className="responsive-table-wrapper mt-4"
                  >
                    <table className="responsive-table stack-mobile text-left text-sm">
                      <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                        <tr>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Filename
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Type / Size
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Recorded SHA-256 (Baseline)
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Latest Verified SHA-256
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Current Status
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-navy-700/70">
                        {manifest.evidence_items.map((item) => (
                          <tr key={item.evidence_id} className="hover:bg-navy-800/40">
                            <th scope="row" className={`${cellPad} font-medium text-slate-100`}>
                              <div>{item.original_filename}</div>
                              <div className="mt-0.5 font-mono text-[11px] font-normal text-slate-400">
                                {shortId(item.evidence_id)}
                              </div>
                            </th>
                            <td data-label="Type / Size" className={cellPad}>
                              <div className="flex items-center gap-2">
                                <FileTypeBadge fileType={item.file_type} />
                                <span className="font-mono text-xs text-slate-300">
                                  {formatBytes(item.file_size)}
                                </span>
                              </div>
                            </td>
                            <td
                              data-label="Recorded SHA-256"
                              className={`${cellPad} font-mono text-xs text-cyan-300`}
                            >
                              {shortId(item.recorded_sha256, 16)}…
                            </td>
                            <td
                              data-label="Verified SHA-256"
                              className={`${cellPad} font-mono text-xs text-slate-300`}
                            >
                              {item.latest_verified_sha256 ? (
                                <span>{shortId(item.latest_verified_sha256, 16)}…</span>
                              ) : item.latest_check_outcome ? (
                                <span className="text-rose-300">
                                  None ({item.latest_check_outcome})
                                </span>
                              ) : (
                                <span className="font-sans text-slate-500">
                                  Not yet explicitly checked
                                </span>
                              )}
                            </td>
                            <td data-label="Status" className={cellPad}>
                              <IntegrityBadge status={item.integrity_status} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* Immutable Verification History Section */}
              <section
                className="rounded-xl border border-navy-700 bg-navy-850 p-6"
                aria-labelledby="history-heading"
              >
                <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <History className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                      <h2 id="history-heading" className="text-base font-semibold text-slate-100">
                        Verification Audit History ({historyTotal})
                      </h2>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Every integrity verification attempt is preserved permanently; earlier results
                      are never overwritten.
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-3">
                    <div>
                      <label
                        htmlFor="hist-ev-filter"
                        className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-400"
                      >
                        Evidence
                      </label>
                      <select
                        id="hist-ev-filter"
                        value={filterEvidenceId}
                        onChange={(e) => {
                          setFilterEvidenceId(e.target.value);
                          setPage(1);
                        }}
                        className="forensic-input py-1.5 text-xs"
                      >
                        <option value="">All evidence ({caseEvidence.length})</option>
                        {caseEvidence.map((ev) => (
                          <option key={ev.id} value={ev.id}>
                            {ev.original_filename}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label
                        htmlFor="hist-outcome-filter"
                        className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-400"
                      >
                        Outcome
                      </label>
                      <select
                        id="hist-outcome-filter"
                        value={filterOutcome}
                        onChange={(e) => {
                          setFilterOutcome(e.target.value);
                          setPage(1);
                        }}
                        className="forensic-input py-1.5 text-xs"
                      >
                        <option value="all">All outcomes</option>
                        <option value="verified">Verified</option>
                        <option value="mismatch">Hash Mismatch</option>
                        <option value="missing">Missing</option>
                        <option value="inaccessible">Inaccessible</option>
                      </select>
                    </div>
                  </div>
                </div>

                {history.length === 0 ? (
                  <EmptyState
                    icon={<History className="h-6 w-6" aria-hidden="true" />}
                    title="No verification history recorded"
                    description='Click "Verify All Evidence" above or "Verify" on any evidence file to record persistent SHA-256 verification history.'
                  />
                ) : (
                  <div
                    tabIndex={0}
                    role="region"
                    aria-label="Integrity verification history table"
                    className="responsive-table-wrapper"
                  >
                    <table className="responsive-table stack-mobile text-left text-sm">
                      <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                        <tr>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Evidence
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Outcome
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Trigger
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Recorded vs Computed SHA-256
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Details
                          </th>
                          <th scope="col" className={`${cellPad} border-b border-navy-700`}>
                            Checked At
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-navy-700/70">
                        {history.map((row) => (
                          <tr key={row.id} className="hover:bg-navy-800/40">
                            <th scope="row" className={`${cellPad} font-medium text-slate-100`}>
                              <div>{row.original_filename}</div>
                              <div className="mt-0.5 font-mono text-[11px] font-normal text-slate-400">
                                {shortId(row.evidence_id)}
                              </div>
                            </th>
                            <td data-label="Outcome" className={cellPad}>
                              <CheckOutcomeBadge outcome={row.check_outcome} />
                            </td>
                            <td
                              data-label="Trigger"
                              className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-300`}
                            >
                              {row.trigger_source === 'case_batch_verify'
                                ? 'Case Batch'
                                : 'Single Verify'}
                            </td>
                            <td data-label="Hashes" className={`${cellPad} font-mono text-[11px]`}>
                              <div className="text-cyan-300">
                                Rec: {shortId(row.recorded_sha256, 14)}…
                              </div>
                              <div className="mt-0.5 text-slate-300">
                                Cmp:{' '}
                                {row.computed_sha256
                                  ? `${shortId(row.computed_sha256, 14)}…`
                                  : 'None'}
                              </div>
                            </td>
                            <td data-label="Details" className={`${cellPad} max-w-xs text-xs text-slate-300`}>
                              {row.details}
                            </td>
                            <td
                              data-label="Checked At"
                              className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-400`}
                            >
                              {formatTimestamp(row.checked_at, preferences.timestampDisplay)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {historyTotalPages > 1 && (
                  <nav
                    aria-label="Integrity history pagination"
                    className="mt-4 flex items-center justify-between border-t border-navy-700 pt-3 text-xs text-slate-300"
                  >
                    <span>
                      Page <strong className="text-slate-100">{page}</strong> of{' '}
                      <strong className="text-slate-100">{historyTotalPages}</strong>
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
                        onClick={() => setPage((p) => Math.min(historyTotalPages, p + 1))}
                        disabled={page >= historyTotalPages}
                        className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 disabled:opacity-45"
                      >
                        Next
                        <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </nav>
                )}
              </section>
            </>
          )}
        </div>
      )}
    </AppLayout>
  );
}
