import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Clock,
  Eye,
  FileCode2,
  FileSpreadsheet,
  FolderSearch,
  GitMerge,
  History,
  Info,
  Layers,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  ExplorerEvidenceDetailResponse,
  ExplorerEvidenceListItem,
  ExplorerPreviewResponse,
  ExplorerProcessedState,
  ExplorerSortBy,
  InvestigationCase,
  SortOrder,
} from '../types/api';
import { CaseStatusBadge, FileTypeBadge, IntegrityBadge } from '../components/StatusBadge';
import { CopyButton, EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatActionLabel, formatBytes, formatTimestamp, shortId } from '../utils/format';

type DossierTab = 'overview' | 'preview' | 'history' | 'analysis';

export function EvidenceExplorerPage() {
  usePageTitle('Evidence Explorer');
  const { evidenceId: routeEvidenceId } = useParams<{ evidenceId: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const initialCaseId = searchParams.get('caseId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [items, setItems] = useState<ExplorerEvidenceListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);

  // Listing filters & sorting
  const [caseFilter, setCaseFilter] = useState(initialCaseId);
  const [fileTypeFilter, setFileTypeFilter] = useState('all');
  const [integrityFilter, setIntegrityFilter] = useState('all');
  const [processedFilter, setProcessedFilter] = useState<ExplorerProcessedState>('all');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<ExplorerSortBy>('uploaded_at');
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc');
  const [listPage, setListPage] = useState(1);

  const [selectedId, setSelectedId] = useState<string>(routeEvidenceId || '');
  const [activeTab, setActiveTab] = useState<DossierTab>('overview');
  const [detail, setDetail] = useState<ExplorerEvidenceDetailResponse | null>(null);

  // Preview state
  const [preview, setPreview] = useState<ExplorerPreviewResponse | null>(null);
  const [previewMode, setPreviewMode] = useState<'auto' | 'raw'>('auto');
  const [previewPage, setPreviewPage] = useState(1);

  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  useEffect(() => {
    if (routeEvidenceId) {
      setSelectedId(routeEvidenceId);
    }
  }, [routeEvidenceId]);

  useEffect(() => {
    let active = true;
    api
      .listCases({ limit: 500 })
      .then((res) => {
        if (active) setCases(res.items);
      })
      .catch(() => {
        if (active) setCases([]);
      });
    return () => {
      active = false;
    };
  }, []);

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setError(null);
    try {
      const res = await api.listExplorerEvidence({
        case_id: caseFilter || undefined,
        file_type: fileTypeFilter,
        integrity_status: integrityFilter,
        processed_state: processedFilter,
        search: search.trim() || undefined,
        sort_by: sortBy,
        sort_order: sortOrder,
        page: listPage,
        page_size: 15,
      });
      setItems(res.items);
      setTotal(res.total);
      setTotalPages(res.total_pages);
      if (!routeEvidenceId && !selectedId && res.items.length > 0) {
        setSelectedId(res.items[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load evidence catalog.');
    } finally {
      setLoadingList(false);
    }
  }, [
    caseFilter,
    fileTypeFilter,
    integrityFilter,
    listPage,
    processedFilter,
    routeEvidenceId,
    search,
    selectedId,
    sortBy,
    sortOrder,
  ]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadList(), 160);
    return () => window.clearTimeout(timer);
  }, [loadList]);

  const loadDetail = useCallback(async () => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    setLoadingDetail(true);
    setDetailError(null);
    try {
      const res = await api.getExplorerEvidence(selectedId, caseFilter || undefined);
      setDetail(res);
    } catch (err) {
      setDetail(null);
      setDetailError(err instanceof Error ? err.message : 'Unable to load evidence dossier.');
    } finally {
      setLoadingDetail(false);
    }
  }, [caseFilter, selectedId]);

  useEffect(() => {
    void loadDetail();
    setPreview(null);
    setPreviewPage(1);
    setPreviewMode('auto');
  }, [loadDetail]);

  const loadPreview = useCallback(async () => {
    if (!selectedId || activeTab !== 'preview') return;
    setLoadingPreview(true);
    try {
      const res = await api.previewExplorerEvidence(selectedId, {
        case_id: caseFilter || undefined,
        mode: previewMode,
        page: previewPage,
      });
      setPreview(res);
    } catch (err) {
      setPreview(null);
      notify(
        'error',
        'Preview unavailable',
        err instanceof Error ? err.message : 'Could not load bounded file preview.'
      );
    } finally {
      setLoadingPreview(false);
    }
  }, [activeTab, caseFilter, notify, previewMode, previewPage, selectedId]);

  useEffect(() => {
    void loadPreview();
  }, [loadPreview]);

  const handleSelectEvidence = (ev: ExplorerEvidenceListItem) => {
    setSelectedId(ev.id);
    navigate(`/explorer/${encodeURIComponent(ev.id)}${caseFilter ? `?caseId=${encodeURIComponent(caseFilter)}` : ''}`, {
      replace: true,
    });
  };

  const handleExplicitVerify = async () => {
    if (!detail) return;
    setVerifying(true);
    try {
      const result = await api.verifyEvidence(detail.evidence.id);
      notify(
        result.matches ? 'success' : 'error',
        result.matches ? 'Integrity verified' : 'Integrity verification failed',
        result.message
      );
      await Promise.all([loadList(), loadDetail(), activeTab === 'preview' ? loadPreview() : Promise.resolve()]);
    } catch (err) {
      notify(
        'error',
        'Verification failed',
        err instanceof Error ? err.message : 'Unable to run explicit SHA-256 verification.'
      );
    } finally {
      setVerifying(false);
    }
  };

  const handleCaseFilterChange = (nextCaseId: string) => {
    setCaseFilter(nextCaseId);
    setListPage(1);
    setSearchParams(nextCaseId ? { caseId: nextCaseId } : {});
  };

  return (
    <AppLayout
      title="Evidence Explorer"
      description="Read-only unified evidence dossier and bounded CSV/JSON preview workspace. No raw file downloads are exposed, and previews never modify original bytes or database integrity status."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Evidence Explorer' }]}
      actions={
        <button
          type="button"
          onClick={() => {
            void loadList();
            void loadDetail();
            if (activeTab === 'preview') void loadPreview();
          }}
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          Refresh
        </button>
      }
    >
      <div className="space-y-6">
        {/* Catalog Filters */}
        <div
          role="search"
          aria-label="Filter evidence explorer catalog"
          className="rounded-xl border border-navy-700 bg-navy-850 p-4"
        >
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-6">
            <div className="lg:col-span-2">
              <label htmlFor="exp-search" className="mb-1 block text-xs font-medium text-slate-300">
                Search artifacts
              </label>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  id="exp-search"
                  type="search"
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value);
                    setListPage(1);
                  }}
                  placeholder="Filename, SHA-256 hash, ID..."
                  className="forensic-input pl-9"
                />
              </div>
            </div>

            <div>
              <label htmlFor="exp-case" className="mb-1 block text-xs font-medium text-slate-300">
                Case
              </label>
              <select
                id="exp-case"
                value={caseFilter}
                onChange={(e) => handleCaseFilterChange(e.target.value)}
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

            <div>
              <label htmlFor="exp-type" className="mb-1 block text-xs font-medium text-slate-300">
                Format
              </label>
              <select
                id="exp-type"
                value={fileTypeFilter}
                onChange={(e) => {
                  setFileTypeFilter(e.target.value);
                  setListPage(1);
                }}
                className="forensic-input"
              >
                <option value="all">All</option>
                <option value="csv">CSV</option>
                <option value="json">JSON</option>
              </select>
            </div>

            <div>
              <label htmlFor="exp-integrity" className="mb-1 block text-xs font-medium text-slate-300">
                Integrity
              </label>
              <select
                id="exp-integrity"
                value={integrityFilter}
                onChange={(e) => {
                  setIntegrityFilter(e.target.value);
                  setListPage(1);
                }}
                className="forensic-input"
              >
                <option value="all">All</option>
                <option value="verified">Verified</option>
                <option value="unverified">Unverified</option>
                <option value="mismatch">Mismatch</option>
                <option value="missing">Missing</option>
              </select>
            </div>

            <div>
              <label htmlFor="exp-processed" className="mb-1 block text-xs font-medium text-slate-300">
                Processing
              </label>
              <select
                id="exp-processed"
                value={processedFilter}
                onChange={(e) => {
                  setProcessedFilter(e.target.value as ExplorerProcessedState);
                  setListPage(1);
                }}
                className="forensic-input"
              >
                <option value="all">All</option>
                <option value="processed">Processed</option>
                <option value="unprocessed">Unprocessed</option>
              </select>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span>
              <strong className="text-slate-200">{total}</strong> artifact(s) matching filter
            </span>
            <div className="flex items-center gap-2">
              <label htmlFor="exp-sort" className="sr-only">
                Sort by
              </label>
              <select
                id="exp-sort"
                value={sortBy}
                onChange={(e) => {
                  setSortBy(e.target.value as ExplorerSortBy);
                  setListPage(1);
                }}
                className="rounded border border-navy-600 bg-navy-900 px-2 py-1 text-xs text-slate-200"
              >
                <option value="uploaded_at">Sort: Upload Date</option>
                <option value="original_filename">Sort: Filename</option>
                <option value="file_size">Sort: Size</option>
                <option value="integrity_status">Sort: Integrity</option>
              </select>
              <button
                type="button"
                onClick={() => setSortOrder((o) => (o === 'asc' ? 'desc' : 'asc'))}
                className="rounded border border-navy-600 bg-navy-900 px-2 py-1 text-xs text-slate-200 hover:bg-navy-800"
              >
                {sortOrder === 'asc' ? 'Asc' : 'Desc'}
              </button>
            </div>
          </div>
        </div>

        {/* Two-column Explorer Layout */}
        <div className="grid gap-6 xl:grid-cols-12">
          {/* Artifact List */}
          <aside className="xl:col-span-4" aria-label="Evidence artifacts list">
            {loadingList && <LoadingState label="Loading artifacts..." />}
            {!loadingList && error && (
              <ErrorBanner title="Catalog unavailable" message={error} onRetry={() => void loadList()} />
            )}
            {!loadingList && !error && items.length === 0 && (
              <EmptyState
                icon={<FolderSearch className="h-6 w-6" aria-hidden="true" />}
                title="No evidence artifacts found"
                description="Upload CSV or JSON evidence in Evidence Vault or adjust filters."
                action={
                  <Link
                    to="/evidence"
                    className="inline-flex rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                  >
                    Open Evidence Vault
                  </Link>
                }
              />
            )}
            {!loadingList && !error && items.length > 0 && (
              <div className="space-y-2.5">
                <ul className="space-y-2">
                  {items.map((ev) => {
                    const isSelected = ev.id === selectedId;
                    return (
                      <li key={ev.id}>
                        <button
                          type="button"
                          onClick={() => handleSelectEvidence(ev)}
                          className={`w-full rounded-xl border p-3.5 text-left transition ${
                            isSelected
                              ? 'border-cyan-500/60 bg-cyan-950/25'
                              : 'border-navy-700 bg-navy-850 hover:border-navy-500'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="truncate font-mono text-xs font-semibold text-slate-100">
                              {ev.original_filename}
                            </span>
                            <FileTypeBadge fileType={ev.file_type} />
                          </div>
                          <div className="mt-2 flex flex-wrap items-center gap-1.5">
                            <IntegrityBadge status={ev.integrity_status} />
                            <span
                              className={`rounded border px-2 py-0.5 text-[10px] font-medium ${
                                ev.is_processed
                                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                  : 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                              }`}
                            >
                              {ev.is_processed ? `${ev.normalized_events_count} events` : 'Unprocessed'}
                            </span>
                          </div>
                          <p className="mt-2 truncate text-[11px] text-slate-400">
                            {ev.case_title || shortId(ev.case_id)} · {formatBytes(ev.file_size)}
                          </p>
                        </button>
                      </li>
                    );
                  })}
                </ul>

                {totalPages > 1 && (
                  <nav
                    aria-label="Explorer catalog pagination"
                    className="flex items-center justify-between rounded-lg border border-navy-700 bg-navy-900 px-3 py-2 text-xs text-slate-300"
                  >
                    <span>
                      Page {listPage} / {totalPages}
                    </span>
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        disabled={listPage <= 1}
                        onClick={() => setListPage((p) => Math.max(1, p - 1))}
                        className="rounded border border-navy-600 p-1 disabled:opacity-40"
                        aria-label="Previous artifacts page"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        disabled={listPage >= totalPages}
                        onClick={() => setListPage((p) => Math.min(totalPages, p + 1))}
                        className="rounded border border-navy-600 p-1 disabled:opacity-40"
                        aria-label="Next artifacts page"
                      >
                        <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </nav>
                )}
              </div>
            )}
          </aside>

          {/* Dossier & Preview Pane */}
          <section className="xl:col-span-8" aria-label="Evidence artifact dossier">
            {loadingDetail && <LoadingState label="Loading unified evidence dossier..." />}
            {!loadingDetail && detailError && (
              <ErrorBanner
                title="Unable to inspect artifact"
                message={detailError}
                onRetry={() => void loadDetail()}
              />
            )}
            {!loadingDetail && !detailError && !detail && (
              <EmptyState
                icon={<Eye className="h-6 w-6" aria-hidden="true" />}
                title="Select an evidence artifact"
                description="Choose an artifact from the list to explore its metadata, bounded read-only file preview, integrity history, and cross-module links."
              />
            )}

            {!loadingDetail && !detailError && detail && (
              <div className="space-y-4">
                {/* Artifact Header Card */}
                <div className="rounded-xl border border-navy-700 bg-navy-850 p-5">
                  <div className="flex flex-col gap-3 border-b border-navy-700 pb-4 lg:flex-row lg:items-start lg:justify-between">
                    <div className="min-w-0 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <FileTypeBadge fileType={detail.evidence.file_type} />
                        <IntegrityBadge status={detail.evidence.integrity_status} />
                        <CaseStatusBadge status={detail.case.status} />
                      </div>
                      <h2 className="truncate font-mono text-lg font-semibold text-slate-100">
                        {detail.evidence.original_filename}
                      </h2>
                      <p className="text-xs text-slate-400">
                        Case:{' '}
                        <Link
                          to={`/cases/${encodeURIComponent(detail.case.id)}`}
                          className="text-blue-300 hover:text-cyan-300"
                        >
                          {detail.case.title}
                        </Link>
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => void handleExplicitVerify()}
                      disabled={verifying}
                      className="inline-flex shrink-0 items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-55"
                    >
                      {verifying ? (
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                      )}
                      Re-verify Integrity
                    </button>
                  </div>

                  {/* Cross-Module Quick Links */}
                  <div className="mt-3 flex flex-wrap gap-2 text-xs">
                    <Link
                      to={`/timeline?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                      className="inline-flex items-center gap-1 rounded border border-blue-500/35 bg-blue-500/10 px-2.5 py-1.5 font-medium text-blue-200 hover:bg-blue-500/20"
                    >
                      <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                      Timeline
                    </Link>
                    <Link
                      to={`/detections?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                      className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 font-medium text-amber-200 hover:bg-amber-500/20"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      Detections ({detail.detection_findings.length})
                    </Link>
                    <Link
                      to={`/correlations?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                      className="inline-flex items-center gap-1 rounded border border-indigo-400/35 bg-indigo-500/10 px-2.5 py-1.5 font-medium text-indigo-200 hover:bg-indigo-500/20"
                    >
                      <GitMerge className="h-3.5 w-3.5" aria-hidden="true" />
                      Correlations ({detail.correlation_links_total})
                    </Link>
                    <Link
                      to={`/logs?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                      className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/20"
                    >
                      <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                      Logs ({detail.evidence.normalized_events_count})
                    </Link>
                    <Link
                      to={`/integrity?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/20"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      Integrity ({detail.integrity_history_total})
                    </Link>
                  </div>

                  {/* Honest Access-Control Notice */}
                  <div className="mt-3 flex items-start gap-2 rounded-lg border border-navy-700 bg-navy-900/70 px-3 py-2 text-[11px] text-slate-400">
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                    <p>{detail.access_control_note}</p>
                  </div>
                </div>

                {/* Uncertainty Notes */}
                {detail.uncertainty_notes.length > 0 && (
                  <div
                    role="status"
                    className="rounded-xl border border-amber-500/40 bg-amber-950/25 px-4 py-3 text-xs text-amber-100"
                  >
                    <p className="font-semibold text-amber-200">Uncertainty &amp; Completeness Notes</p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {detail.uncertainty_notes.map((n, i) => (
                        <li key={i}>{n}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Dossier Tabs */}
                <div
                  role="tablist"
                  aria-label="Evidence dossier tabs"
                  className="flex flex-wrap gap-2 border-b border-navy-700 pb-3"
                >
                  {[
                    { id: 'overview' as DossierTab, label: 'Overview & Provenance' },
                    { id: 'preview' as DossierTab, label: 'Bounded File Preview (Read-Only)' },
                    {
                      id: 'history' as DossierTab,
                      label: `Integrity & Activity (${detail.integrity_history_total + detail.recent_activities.length})`,
                    },
                    {
                      id: 'analysis' as DossierTab,
                      label: `Findings & Correlations (${detail.detection_findings.length + detail.correlation_groups.length})`,
                    },
                  ].map((tab) => {
                    const selected = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={selected}
                        onClick={() => setActiveTab(tab.id)}
                        className={`rounded-lg border px-3 py-2 text-xs font-semibold transition ${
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

                {/* TAB: Overview */}
                {activeTab === 'overview' && (
                  <div className="space-y-4">
                    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                        <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                          Normalized Events
                        </p>
                        <p className="mt-1 text-2xl font-bold tabular-nums text-cyan-300">
                          {detail.evidence.normalized_events_count}
                        </p>
                      </div>
                      <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                        <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                          Rejected / Conflicts
                        </p>
                        <p className="mt-1 text-lg font-bold tabular-nums text-rose-300">
                          {detail.evidence.rejected_records_count} / {detail.evidence.conflict_events_count}
                        </p>
                      </div>
                      <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                        <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                          Module 6 Findings
                        </p>
                        <p className="mt-1 text-2xl font-bold tabular-nums text-amber-300">
                          {detail.detection_findings.length}
                        </p>
                      </div>
                      <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                        <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                          Module 7 Links
                        </p>
                        <p className="mt-1 text-2xl font-bold tabular-nums text-indigo-300">
                          {detail.correlation_links_total}
                        </p>
                      </div>
                    </div>

                    <div className="rounded-xl border border-navy-700 bg-navy-850 p-5">
                      <dl className="grid gap-3 text-xs sm:grid-cols-2">
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">Evidence ID</dt>
                          <dd className="mt-1 flex items-center gap-1 font-mono text-slate-200 break-all">
                            {detail.evidence.id}
                            <CopyButton value={detail.evidence.id} label="evidence ID" />
                          </dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">File Size</dt>
                          <dd className="mt-1 font-mono text-slate-200">
                            {formatBytes(detail.evidence.file_size)} ({detail.evidence.file_size} bytes)
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">
                            Recorded SHA-256 Digest (Upload Baseline)
                          </dt>
                          <dd className="mt-1 flex items-center justify-between gap-2 rounded border border-navy-700 bg-navy-950 px-3 py-2 font-mono text-[11px] text-cyan-300 break-all">
                            <span>{detail.evidence.sha256_hash}</span>
                            <CopyButton value={detail.evidence.sha256_hash} label="recorded SHA-256" />
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">
                            Logical Vault Reference (No OS Path Exposed)
                          </dt>
                          <dd className="mt-1 font-mono text-slate-300 break-all">
                            {detail.evidence.storage_reference}
                          </dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">Uploaded At</dt>
                          <dd className="mt-1 font-mono text-slate-300">
                            {formatTimestamp(detail.evidence.uploaded_at, preferences.timestampDisplay)}
                          </dd>
                        </div>
                        <div>
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">
                            Last Explicit Verification
                          </dt>
                          <dd className="mt-1 font-mono text-slate-300">
                            {formatTimestamp(detail.evidence.last_verified_at, preferences.timestampDisplay)}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="font-semibold uppercase tracking-wide text-slate-400">
                            Timeline Span (Active Runs)
                          </dt>
                          <dd className="mt-1 font-mono text-slate-300">
                            {detail.timeline_summary.earliest_timestamp_utc &&
                            detail.timeline_summary.latest_timestamp_utc
                              ? `${formatTimestamp(detail.timeline_summary.earliest_timestamp_utc, 'utc')} → ${formatTimestamp(detail.timeline_summary.latest_timestamp_utc, 'utc')} (${detail.timeline_summary.auth_events} auth, ${detail.timeline_summary.non_auth_events} non-auth)`
                              : 'No normalized timeline events recorded yet.'}
                          </dd>
                        </div>
                      </dl>
                      <p className="mt-3 text-[11px] text-slate-400">{detail.hash_context_note}</p>
                    </div>
                  </div>
                )}

                {/* TAB: Bounded Read-Only File Preview */}
                {activeTab === 'preview' && (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-navy-700 bg-navy-850 px-4 py-3 text-xs">
                      <span className="text-slate-300">
                        Read-only preview (no raw file download exposed) · Max 128 KB raw / 50 CSV rows / 25 JSON items per page
                      </span>
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setPreviewMode('auto');
                            setPreviewPage(1);
                          }}
                          className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 font-medium ${
                            previewMode === 'auto'
                              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                              : 'border-navy-600 bg-navy-900 text-slate-300'
                          }`}
                        >
                          <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
                          Structured
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setPreviewMode('raw');
                            setPreviewPage(1);
                          }}
                          className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 font-medium ${
                            previewMode === 'raw'
                              ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                              : 'border-navy-600 bg-navy-900 text-slate-300'
                          }`}
                        >
                          <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Raw Text
                        </button>
                      </div>
                    </div>

                    {loadingPreview && <LoadingState label="Reading vault bytes read-only..." />}

                    {!loadingPreview && preview && (
                      <div className="space-y-3">
                        {/* Passive In-Memory Hash Comparison Banner */}
                        <div
                          role={preview.file_state === 'available' ? 'status' : 'alert'}
                          className={`rounded-xl border p-4 text-xs ${
                            preview.file_state === 'available'
                              ? 'border-emerald-500/35 bg-emerald-950/25 text-emerald-100'
                              : preview.file_state === 'mismatch'
                              ? 'border-rose-500/50 bg-rose-950/40 text-rose-100'
                              : 'border-amber-500/45 bg-amber-950/30 text-amber-100'
                          }`}
                        >
                          <p className="font-semibold">{preview.hash_comparison_note}</p>
                          <div className="mt-2 space-y-1 font-mono text-[11px]">
                            <p className="break-all">Recorded DB baseline: {preview.recorded_sha256}</p>
                            <p className="break-all">
                              Observed preview bytes: {preview.observed_bytes_sha256 || 'Unavailable'}
                            </p>
                            <p>
                              DB integrity_status (unchanged): <strong>{preview.db_integrity_status}</strong>
                            </p>
                          </div>
                        </div>

                        {preview.parse_warning && (
                          <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-950/20 px-4 py-2.5 text-xs text-amber-100">
                            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                            <span>{preview.parse_warning}</span>
                          </div>
                        )}

                        {preview.json_structure_note && (
                          <p className="text-xs text-slate-400">{preview.json_structure_note}</p>
                        )}

                        {preview.truncated && (
                          <p className="text-xs text-cyan-200">
                            Preview truncated/paginated for safety (raw excerpt: {formatBytes(preview.raw_excerpt_bytes)} / {formatBytes(preview.max_raw_bytes)} cap).
                          </p>
                        )}

                        {preview.preview_mode === 'csv_table' && (
                          <div
                            tabIndex={0}
                            role="region"
                            aria-label="Read-only CSV preview table"
                            className="responsive-table-wrapper rounded-xl border border-navy-700 bg-navy-900"
                          >
                            <table className="responsive-table text-left text-xs">
                              <thead className="bg-navy-950 text-slate-400">
                                <tr>
                                  {preview.columns.map((col, idx) => (
                                    <th key={idx} scope="col" className="border-b border-navy-700 px-3 py-2 font-mono">
                                      {col || `(col ${idx + 1})`}
                                    </th>
                                  ))}
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-navy-800">
                                {preview.rows.map((row, rIdx) => (
                                  <tr key={rIdx} className="hover:bg-navy-800/40">
                                    {row.map((cell, cIdx) => (
                                      <td key={cIdx} className="max-w-[16rem] truncate px-3 py-1.5 font-mono text-slate-200">
                                        {cell}
                                      </td>
                                    ))}
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}

                        {(preview.preview_mode === 'json_records' || preview.preview_mode === 'json_object') && (
                          <div className="space-y-2" role="region" aria-label="Read-only JSON preview">
                            {preview.json_items.map((item, idx) => (
                              <pre
                                key={idx}
                                className="overflow-x-auto rounded-lg border border-navy-700 bg-navy-950 p-3 font-mono text-[11px] text-slate-200"
                              >
                                {typeof item === 'string' ? item : JSON.stringify(item, null, 2)}
                              </pre>
                            ))}
                          </div>
                        )}

                        {preview.preview_mode === 'raw_text' && preview.file_state !== 'missing' && preview.file_state !== 'inaccessible' && (
                          <pre
                            role="region"
                            aria-label="Read-only raw text excerpt"
                            className="max-h-[28rem] overflow-auto rounded-xl border border-navy-700 bg-navy-950 p-4 font-mono text-[11px] leading-relaxed text-slate-200"
                          >
                            {preview.raw_excerpt || '(empty file)'}
                          </pre>
                        )}

                        {preview.total_pages > 1 && preview.preview_mode !== 'raw_text' && (
                          <nav
                            aria-label="Preview pagination"
                            className="flex items-center justify-between rounded-lg border border-navy-700 bg-navy-900 px-4 py-2 text-xs text-slate-300"
                          >
                            <span>
                              Page {preview.page} of {preview.total_pages} ({preview.total_rows_or_items} total rows/items)
                            </span>
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                disabled={preview.page <= 1}
                                onClick={() => setPreviewPage((p) => Math.max(1, p - 1))}
                                className="rounded border border-navy-600 px-2.5 py-1 disabled:opacity-40"
                              >
                                Previous
                              </button>
                              <button
                                type="button"
                                disabled={preview.page >= preview.total_pages}
                                onClick={() => setPreviewPage((p) => Math.min(preview.total_pages, p + 1))}
                                className="rounded border border-navy-600 px-2.5 py-1 disabled:opacity-40"
                              >
                                Next
                              </button>
                            </div>
                          </nav>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* TAB: Integrity & Activity History */}
                {activeTab === 'history' && (
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-100">
                        <History className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                        Integrity Verification History ({detail.integrity_history_total})
                      </h3>
                      {detail.integrity_history.length === 0 ? (
                        <p className="text-xs text-slate-400">No explicit integrity checks recorded yet.</p>
                      ) : (
                        <ul className="divide-y divide-navy-700/70 text-xs">
                          {detail.integrity_history.map((h) => (
                            <li key={h.id} className="py-2.5 first:pt-0 last:pb-0">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-cyan-300">
                                  {h.check_outcome}
                                </span>
                                <span className="font-mono text-[11px] text-slate-400">
                                  {formatTimestamp(h.checked_at, preferences.timestampDisplay)}
                                </span>
                              </div>
                              <p className="mt-0.5 text-slate-300">{h.details}</p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-100">
                        <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                        Artifact Activity Log ({detail.recent_activities.length})
                      </h3>
                      {detail.recent_activities.length === 0 ? (
                        <p className="text-xs text-slate-400">No artifact-scoped activity logs recorded.</p>
                      ) : (
                        <ul className="divide-y divide-navy-700/70 text-xs">
                          {detail.recent_activities.map((a) => (
                            <li key={a.id} className="py-2.5 first:pt-0 last:pb-0">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-blue-300">
                                  {formatActionLabel(a.action)}
                                </span>
                                <span className="font-mono text-[11px] text-slate-400">
                                  {formatTimestamp(a.created_at, preferences.timestampDisplay)}
                                </span>
                              </div>
                              <p className="mt-0.5 text-slate-300">{a.details}</p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB: Derived Findings & Correlations */}
                {activeTab === 'analysis' && (
                  <div className="space-y-4">
                    <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                      <h3 className="mb-3 text-sm font-semibold text-slate-100">
                        Module 6 Suspicious Activity Findings ({detail.detection_findings.length})
                      </h3>
                      {detail.detection_findings.length === 0 ? (
                        <p className="text-xs text-slate-400">
                          No Module 6 detection findings currently cite this artifact.
                        </p>
                      ) : (
                        <ul className="space-y-2 text-xs">
                          {detail.detection_findings.map((f) => (
                            <li key={f.finding_id} className="rounded-lg border border-navy-700 bg-navy-900/70 p-3">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-amber-300">
                                  {f.rule_id} · {f.severity.toUpperCase()}
                                </span>
                                <Link
                                  to={`/detections?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                                  className="text-cyan-300 hover:underline"
                                >
                                  Open in Detections
                                </Link>
                              </div>
                              <p className="mt-1 text-slate-200">{f.title}</p>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="rounded-xl border border-navy-700 bg-navy-850 p-4">
                      <h3 className="mb-3 text-sm font-semibold text-slate-100">
                        Module 7 Candidate Groups &amp; Links ({detail.correlation_groups.length} group(s), {detail.correlation_links_total} link(s))
                      </h3>
                      {detail.correlation_groups.length === 0 && detail.correlation_links.length === 0 ? (
                        <p className="text-xs text-slate-400">
                          No Module 7 correlation groups or links currently cite this artifact.
                        </p>
                      ) : (
                        <div className="space-y-2 text-xs">
                          {detail.correlation_groups.map((g) => (
                            <div key={g.group_id} className="rounded-lg border border-indigo-500/35 bg-indigo-950/20 p-3">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono text-indigo-200">{g.group_id}</span>
                                <Link
                                  to={`/correlations?caseId=${encodeURIComponent(detail.case.id)}&evidenceId=${encodeURIComponent(detail.evidence.id)}`}
                                  className="text-cyan-300 hover:underline"
                                >
                                  Open in Correlations
                                </Link>
                              </div>
                              <p className="mt-1 text-slate-200">{g.title}</p>
                            </div>
                          ))}
                          {detail.correlation_links.slice(0, 10).map((l) => (
                            <div key={l.correlation_id} className="rounded-lg border border-navy-700 bg-navy-900/70 p-2.5">
                              <span className="font-mono text-cyan-300">{l.rule_id}</span>{' '}
                              <span className="text-slate-400">({l.confidence_tier})</span> —{' '}
                              <span className="text-slate-200">{l.title}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      </div>
    </AppLayout>
  );
}
