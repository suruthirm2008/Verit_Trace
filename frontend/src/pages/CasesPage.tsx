import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Archive,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Eye,
  FolderKanban,
  FolderPlus,
  HelpCircle,
  Pencil,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  CaseSortBy,
  CaseUpdatePayload,
  InvestigationCase,
  SortOrder,
} from '../types/api';
import { CaseStatusBadge } from '../components/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { ConfirmArchiveDialog } from '../components/ConfirmArchiveDialog';
import { EditCaseDialog } from '../components/EditCaseDialog';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatActionLabel, formatTimestamp, shortId } from '../utils/format';

const PAGE_SIZE_OPTIONS = [10, 25, 50] as const;

function CaseIntegritySummaryCell({ item }: { item: InvestigationCase }) {
  const summary = item.evidence_summary;
  const total = summary?.total ?? item.evidence_count;

  if (total === 0) {
    return <span className="text-xs text-slate-500">No evidence</span>;
  }

  const flagged = (summary?.mismatch ?? 0) + (summary?.missing ?? 0);
  const verified = summary?.verified ?? 0;
  const unverified = summary?.unverified ?? 0;

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {flagged > 0 && (
        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
          <ShieldAlert className="h-3 w-3" aria-hidden="true" />
          {flagged} Flagged
        </span>
      )}
      {verified > 0 && (
        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
          {verified} Verified
        </span>
      )}
      {unverified > 0 && (
        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
          <HelpCircle className="h-3 w-3" aria-hidden="true" />
          {unverified} Unverified
        </span>
      )}
    </div>
  );
}

export function CasesPage() {
  usePageTitle('Case Management');
  const { notify } = useToast();
  const { preferences } = usePreferences();

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>(preferences.defaultCaseFilter);
  const [sortBy, setSortBy] = useState<CaseSortBy>('updated_at');
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(10);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editingCase, setEditingCase] = useState<InvestigationCase | null>(null);
  const [archivingCase, setArchivingCase] = useState<InvestigationCase | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadCases = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.listCases({
        search: search.trim(),
        status: statusFilter,
        sort_by: sortBy,
        sort_order: sortOrder,
        page,
        page_size: pageSize,
      });
      setCases(data.items);
      setTotal(data.total);
      const computedPages =
        data.total_pages ?? (data.total > 0 ? Math.ceil(data.total / pageSize) : 0);
      setTotalPages(computedPages);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load investigation cases.');
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, sortBy, sortOrder, page, pageSize]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadCases(), 180);
    return () => window.clearTimeout(timer);
  }, [loadCases]);

  const handleSearchChange = (value: string) => {
    setSearch(value);
    setPage(1);
  };

  const handleStatusChange = (value: string) => {
    setStatusFilter(value);
    setPage(1);
  };

  const handleSortByChange = (value: CaseSortBy) => {
    setSortBy(value);
    setPage(1);
  };

  const toggleSortOrder = () => {
    setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    setPage(1);
  };

  const handlePageSizeChange = (size: number) => {
    setPageSize(size);
    setPage(1);
  };

  const handleResetFilters = () => {
    setSearch('');
    setStatusFilter('all');
    setSortBy('updated_at');
    setSortOrder('desc');
    setPage(1);
  };

  const handleEditSave = async (caseId: string, payload: CaseUpdatePayload) => {
    setSubmitting(true);
    try {
      const updated = await api.updateCase(caseId, payload);
      setEditingCase(null);
      notify('success', 'Case updated', `Saved changes to "${updated.title}".`);
      await loadCases();
    } catch (err) {
      notify('error', 'Update failed', err instanceof Error ? err.message : 'Could not update case.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleArchiveConfirm = async () => {
    if (!archivingCase) return;
    setSubmitting(true);
    try {
      const archived = await api.archiveCase(archivingCase.id);
      setArchivingCase(null);
      notify(
        'success',
        'Case archived',
        `"${archived.title}" archived with ${archived.evidence_count} evidence record(s) preserved.`
      );
      await loadCases();
    } catch (err) {
      notify('error', 'Archive failed', err instanceof Error ? err.message : 'Could not archive case.');
    } finally {
      setSubmitting(false);
    }
  };

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3.5';
  const hasFilters = Boolean(search.trim()) || statusFilter !== 'all';
  const rangeStart = total === 0 || cases.length === 0 ? 0 : (page - 1) * pageSize + 1;
  const rangeEnd = total === 0 || cases.length === 0 ? 0 : rangeStart + cases.length - 1;

  return (
    <AppLayout
      title="Case Management"
      description="Create, search, sort, inspect, update, and safely archive digital forensic investigation cases. Archiving preserves all linked evidence records."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Cases' }]}
      actions={
        <Link
          to="/cases/new"
          className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-sm font-semibold text-white transition hover:bg-blue-500"
        >
          <FolderPlus className="h-4 w-4" aria-hidden="true" />
          Create Case
        </Link>
      }
    >
      {/* Search, Filter, Sort & Page Size Toolbar */}
      <search className="mb-5 rounded-xl border border-navy-700 bg-navy-850 p-4">
        <div className="grid gap-3 md:grid-cols-12 md:items-end">
          <div className="md:col-span-5">
            <label
              htmlFor="case-search"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
            >
              Search cases
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="case-search"
                type="search"
                value={search}
                onChange={(e) => handleSearchChange(e.target.value)}
                placeholder="Title, scope, source, or case ID..."
                className="forensic-input pl-9"
              />
            </div>
          </div>

          <div className="md:col-span-2">
            <label
              htmlFor="case-status-filter"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
            >
              Status
            </label>
            <select
              id="case-status-filter"
              value={statusFilter}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="forensic-input"
            >
              <option value="all">All statuses</option>
              <option value="active">Active</option>
              <option value="closed">Closed</option>
              <option value="archived">Archived</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <label
              htmlFor="case-sort-by"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
            >
              Sort by
            </label>
            <div className="flex gap-2">
              <select
                id="case-sort-by"
                value={sortBy}
                onChange={(e) => handleSortByChange(e.target.value as CaseSortBy)}
                className="forensic-input"
              >
                <option value="updated_at">Last updated</option>
                <option value="created_at">Date created</option>
                <option value="title">Title</option>
                <option value="status">Status</option>
                <option value="evidence_count">Evidence count</option>
              </select>
              <button
                type="button"
                onClick={toggleSortOrder}
                className="inline-flex shrink-0 items-center justify-center rounded-lg border border-navy-600 bg-navy-900 px-3 text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-200"
                aria-label={`Sort order: ${sortOrder === 'desc' ? 'Descending' : 'Ascending'}. Click to switch.`}
                title={sortOrder === 'desc' ? 'Descending' : 'Ascending'}
              >
                {sortOrder === 'desc' ? (
                  <ArrowDown className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <ArrowUp className="h-4 w-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <div className="md:col-span-2">
            <label
              htmlFor="case-page-size"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400"
            >
              Per page
            </label>
            <select
              id="case-page-size"
              value={pageSize}
              onChange={(e) => handlePageSizeChange(Number(e.target.value))}
              className="forensic-input"
            >
              {PAGE_SIZE_OPTIONS.map((size) => (
                <option key={size} value={size}>
                  {size} cases
                </option>
              ))}
            </select>
          </div>
        </div>
      </search>

      {loading && <LoadingState label="Loading investigation cases..." />}

      {!loading && error && (
        <ErrorBanner title="Failed to load cases" message={error} onRetry={() => void loadCases()} />
      )}

      {!loading && !error && cases.length === 0 && (
        <EmptyState
          icon={<FolderKanban className="h-6 w-6" aria-hidden="true" />}
          title={
            total > 0 && page > 1
              ? 'No cases on this page'
              : hasFilters
              ? 'No matching cases found'
              : 'No investigation cases yet'
          }
          description={
            total > 0 && page > 1
              ? `There are ${total} matching case(s), but page ${page} is beyond the available range.`
              : hasFilters
              ? 'Adjust your search query or status filter to view more cases.'
              : 'Create your first investigation case to start managing evidence artifacts.'
          }
          action={
            total > 0 && page > 1 ? (
              <button
                type="button"
                onClick={() => setPage(1)}
                className="rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-navy-700"
              >
                Go to first page
              </button>
            ) : hasFilters ? (
              <button
                type="button"
                onClick={handleResetFilters}
                className="rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-navy-700"
              >
                Clear filters
              </button>
            ) : (
              <Link
                to="/cases/new"
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
              >
                <FolderPlus className="h-4 w-4" aria-hidden="true" />
                Create Case
              </Link>
            )
          }
        />
      )}

      {!loading && !error && cases.length > 0 && (
        <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-navy-700 px-4 py-3 text-xs text-slate-400">
            <span id="cases-table-caption">
              Showing <strong className="text-slate-200">{rangeStart}–{rangeEnd}</strong> of{' '}
              <strong className="text-slate-200">{total}</strong> investigation case(s)
            </span>
            <span className="font-mono text-[11px] text-slate-500">
              Sorted by {sortBy.replace('_', ' ')} ({sortOrder})
            </span>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="cases-table-caption"
            className="responsive-table-wrapper"
          >
            <table className="responsive-table stack-mobile text-left text-sm">
              <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Case</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Status</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Evidence</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Integrity</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Latest Activity</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700 text-right`}>Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-700/70">
                {cases.map((c) => {
                  const summary = c.evidence_summary;
                  const totalEv = summary?.total ?? c.evidence_count;
                  return (
                    <tr key={c.id} className="transition hover:bg-navy-800/50">
                      <th scope="row" className={`${cellPad} font-normal`}>
                        <Link
                          to={`/cases/${c.id}`}
                          className="font-semibold text-slate-100 hover:text-cyan-300"
                        >
                          {c.title}
                        </Link>
                        <p className="mt-0.5 font-mono text-xs text-slate-400">
                          {shortId(c.id)} · <span className="font-sans">{c.source_information}</span>
                        </p>
                      </th>
                      <td data-label="Status" className={cellPad}>
                        <CaseStatusBadge status={c.status} />
                      </td>
                      <td data-label="Evidence" className={`${cellPad} whitespace-nowrap`}>
                        <p className="text-xs font-semibold tabular-nums text-slate-100">
                          {totalEv} file{totalEv === 1 ? '' : 's'}
                        </p>
                        {summary && totalEv > 0 && (
                          <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                            {summary.csv} CSV · {summary.json} JSON
                          </p>
                        )}
                      </td>
                      <td data-label="Integrity" className={cellPad}>
                        <CaseIntegritySummaryCell item={c} />
                      </td>
                      <td data-label="Latest Activity" className={`${cellPad} max-w-[14rem]`}>
                        {c.latest_activity ? (
                          <div>
                            <p className="text-xs font-medium text-cyan-300">
                              {formatActionLabel(c.latest_activity.action)}
                            </p>
                            <p className="mt-0.5 whitespace-nowrap font-mono text-[11px] text-slate-400">
                              {formatTimestamp(c.latest_activity.created_at, preferences.timestampDisplay)}
                            </p>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-500">—</span>
                        )}
                      </td>
                      <td data-label="Actions" className={`${cellPad} whitespace-nowrap sm:text-right`}>
                        <div className="inline-flex items-center gap-1.5">
                          <Link
                            to={`/cases/${c.id}`}
                            className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-200"
                            aria-label={`View details for ${c.title}`}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            View
                          </Link>
                          <button
                            type="button"
                            onClick={() => setEditingCase(c)}
                            className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-blue-500/50 hover:text-blue-200"
                            aria-label={`Edit ${c.title}`}
                          >
                            <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </button>
                          {c.status !== 'archived' && (
                            <button
                              type="button"
                              onClick={() => setArchivingCase(c)}
                              className="inline-flex items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/20"
                              aria-label={`Archive ${c.title}`}
                            >
                              <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                              Archive
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <nav
            aria-label="Case list pagination"
            className="flex flex-wrap items-center justify-between gap-3 border-t border-navy-700 bg-navy-900/60 px-4 py-3 text-xs text-slate-300"
          >
            <span>
              Page <strong className="text-slate-100">{page}</strong> of{' '}
              <strong className="text-slate-100">{Math.max(1, totalPages)}</strong>
            </span>
            <div className="inline-flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 transition hover:bg-navy-700 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Previous
              </button>
              <button
                type="button"
                onClick={() => setPage((p) => (totalPages > 0 ? Math.min(totalPages, p + 1) : p))}
                disabled={totalPages === 0 || page >= totalPages}
                className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-800 px-3 py-1.5 font-medium text-slate-200 transition hover:bg-navy-700 disabled:cursor-not-allowed disabled:opacity-45"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </nav>
        </div>
      )}

      <EditCaseDialog
        targetCase={editingCase}
        submitting={submitting}
        onClose={() => setEditingCase(null)}
        onSave={handleEditSave}
      />

      <ConfirmArchiveDialog
        targetCase={archivingCase}
        submitting={submitting}
        onCancel={() => setArchivingCase(null)}
        onConfirm={() => void handleArchiveConfirm()}
      />
    </AppLayout>
  );
}
