import { useCallback, useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Eye,
  FileUp,
  FolderSearch,
  HardDriveUpload,
  Layers,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api } from '../services/api';
import type {
  BatchEvidenceUploadResponse,
  EvidenceRecord,
  EvidenceVerificationResult,
  HealthResponse,
  InvestigationCase,
} from '../types/api';
import { FileTypeBadge, IntegrityBadge } from '../components/StatusBadge';
import { EmptyState, ErrorBanner, LoadingState } from '../components/StatePanels';
import { EvidenceDetailDialog } from '../components/EvidenceDetailDialog';
import { BatchUploadResultsPanel } from '../components/BatchUploadResultsPanel';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePreferences } from '../hooks/usePreferences';
import { formatBytes, formatTimestamp, shortId } from '../utils/format';

const MAX_BATCH_FILES = 20;

export function EvidenceVaultPage() {
  usePageTitle('Evidence Vault');
  const [searchParams] = useSearchParams();
  const { notify } = useToast();
  const { preferences } = usePreferences();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const initialCaseId = searchParams.get('caseId') || '';

  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [total, setTotal] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Multi-file upload queue state
  const [uploadCaseId, setUploadCaseId] = useState(initialCaseId);
  const [queuedFiles, setQueuedFiles] = useState<File[]>([]);
  const [dragActive, setDragActive] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [batchResult, setBatchResult] = useState<BatchEvidenceUploadResponse | null>(null);

  // Filter state
  const [search, setSearch] = useState('');
  const [filterCaseId, setFilterCaseId] = useState(initialCaseId);
  const [filterType, setFilterType] = useState('all');
  const [filterIntegrity, setFilterIntegrity] = useState('all');

  // Inspect / verify state
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceRecord | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [latestVerification, setLatestVerification] = useState<EvidenceVerificationResult | null>(null);

  const activeUploadCases = cases.filter((c) => c.status !== 'archived');
  const maxUploadMb = health?.storage.max_upload_size_mb ?? 10;

  const loadMetadata = useCallback(async () => {
    try {
      const [caseList, healthRes] = await Promise.all([
        api.listCases({ limit: 500 }),
        api.health(),
      ]);
      setCases(caseList.items);
      setHealth(healthRes);
      if (!uploadCaseId && initialCaseId) {
        setUploadCaseId(initialCaseId);
      }
    } catch {
      // Evidence fetch surfaces connectivity errors
    }
  }, [initialCaseId, uploadCaseId]);

  const loadEvidence = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listEvidence({
        case_id: filterCaseId || undefined,
        file_type: filterType,
        integrity_status: filterIntegrity,
        search: search.trim(),
        limit: 200,
      });
      setEvidence(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load evidence vault records.');
    } finally {
      setLoading(false);
    }
  }, [filterCaseId, filterIntegrity, filterType, search]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadEvidence(), 180);
    return () => window.clearTimeout(timer);
  }, [loadEvidence]);

  const addFilesToQueue = (incoming: FileList | File[] | null) => {
    setUploadError(null);
    if (!incoming || incoming.length === 0) return;

    const picked = Array.from(incoming);
    const rejectedMessages: string[] = [];
    const validAdditions: File[] = [];

    for (const file of picked) {
      const lower = file.name.toLowerCase();
      if (!lower.endsWith('.csv') && !lower.endsWith('.json')) {
        rejectedMessages.push(
          `"${file.name}": unsupported format (only .csv and .json are accepted).`
        );
        continue;
      }
      if (file.size === 0) {
        rejectedMessages.push(`"${file.name}": file is empty (0 bytes).`);
        continue;
      }
      if (file.size > maxUploadMb * 1024 * 1024) {
        rejectedMessages.push(`"${file.name}": exceeds maximum size of ${maxUploadMb} MB.`);
        continue;
      }
      validAdditions.push(file);
    }

    setQueuedFiles((prev) => {
      const existingKeys = new Set(prev.map((f) => `${f.name}::${f.size}::${f.lastModified}`));
      const next = [...prev];
      for (const file of validAdditions) {
        const key = `${file.name}::${file.size}::${file.lastModified}`;
        if (existingKeys.has(key)) continue;
        if (next.length >= MAX_BATCH_FILES) {
          rejectedMessages.push(
            `"${file.name}": skipped because each batch supports up to ${MAX_BATCH_FILES} files.`
          );
          continue;
        }
        existingKeys.add(key);
        next.push(file);
      }
      return next;
    });

    if (rejectedMessages.length > 0) {
      setUploadError(rejectedMessages.join(' '));
    }
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const removeQueuedFile = (index: number) => {
    setQueuedFiles((prev) => prev.filter((_, idx) => idx !== index));
    setUploadError(null);
  };

  const clearQueue = () => {
    setQueuedFiles([]);
    setUploadError(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleDrag = (e: DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') setDragActive(true);
    else if (e.type === 'dragleave') setDragActive(false);
  };

  const handleDrop = (e: DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    addFilesToQueue(e.dataTransfer.files);
  };

  const handleUploadSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setUploadError(null);

    if (!uploadCaseId) {
      setUploadError('Select an investigation case before uploading evidence.');
      return;
    }
    if (queuedFiles.length === 0) {
      setUploadError('Select one or more CSV (.csv) or JSON (.json) files to upload.');
      return;
    }

    setUploading(true);
    try {
      if (queuedFiles.length === 1) {
        const record = await api.uploadEvidence(uploadCaseId, queuedFiles[0]);
        setBatchResult(null);
        notify(
          'success',
          'Evidence preserved & hashed',
          `${record.original_filename} stored with SHA-256 ${shortId(record.sha256_hash, 12)}…`
        );
        clearQueue();
        setSelectedEvidence(record);
        setLatestVerification(null);
        await loadEvidence();
      } else {
        const summary = await api.uploadEvidenceBatch(uploadCaseId, queuedFiles);
        setBatchResult(summary);
        clearQueue();
        if (summary.uploaded_count > 0 && summary.failed_count === 0 && summary.duplicate_count === 0) {
          notify(
            'success',
            'Batch upload complete',
            `Stored ${summary.uploaded_count} evidence file(s) with SHA-256 verification.`
          );
        } else if (summary.uploaded_count > 0) {
          notify(
            'info',
            'Batch upload finished with mixed results',
            `${summary.uploaded_count} uploaded, ${summary.duplicate_count} duplicate, ${summary.failed_count} failed/rejected.`
          );
        } else {
          notify(
            'error',
            'No new files stored',
            `${summary.duplicate_count} duplicate, ${summary.failed_count} failed/rejected.`
          );
        }
        await loadEvidence();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to upload evidence file.';
      setUploadError(msg);
      notify('error', 'Upload rejected', msg);
    } finally {
      setUploading(false);
    }
  };

  const handleVerify = async (evidenceId: string) => {
    setVerifyingId(evidenceId);
    try {
      const result = await api.verifyEvidence(evidenceId);
      setLatestVerification(result);
      notify(
        result.matches ? 'success' : 'error',
        result.matches ? 'Integrity verified' : 'Integrity failure detected',
        result.message
      );
      await loadEvidence();
      if (selectedEvidence?.id === evidenceId) {
        const refreshed = await api.getEvidence(evidenceId);
        setSelectedEvidence(refreshed);
      }
    } catch (err) {
      notify('error', 'Verification failed', err instanceof Error ? err.message : 'Request failed.');
    } finally {
      setVerifyingId(null);
    }
  };

  const cellPad = preferences.tableDensity === 'compact' ? 'px-3 py-2' : 'px-4 py-3.5';

  return (
    <AppLayout
      title="Evidence Vault"
      description="Ingest single or multi-file CSV and JSON evidence artifacts with structural validation, within-case SHA-256 duplicate detection, isolated vault storage, and integrity verification."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Evidence Vault' }]}
      actions={
        <Link
          to={filterCaseId ? `/integrity?caseId=${encodeURIComponent(filterCaseId)}` : '/integrity'}
          className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-sm font-medium text-emerald-200 transition hover:bg-emerald-500/20"
        >
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          Integrity &amp; Manifests
        </Link>
      }
    >
      {/* Important integrity disclaimer */}
      <div className="mb-6 flex items-start gap-3 rounded-xl border border-cyan-500/25 bg-cyan-950/20 px-4 py-3 text-xs leading-relaxed text-cyan-100/90">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
        <span>
          <strong>Integrity vs. Encryption:</strong> Stage 0 &amp; Phase 1 calculate a SHA-256 hash
          of each original file to detect duplicates within a case and verify integrity. SHA-256 is
          an <strong>integrity check, not encryption</strong>. Uploaded files are stored byte-for-byte
          outside the frontend public root with generated filenames and are never executed.
        </span>
      </div>

      {/* Upload Panel */}
      <section className="mb-6 rounded-xl border border-navy-700 bg-navy-850 p-6" aria-labelledby="upload-heading">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="upload-heading" className="text-base font-semibold text-slate-100">
              Upload Evidence Artifact(s)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Accepted formats: CSV (.csv), JSON (.json) · Max {maxUploadMb} MB per file · Up to{' '}
              {MAX_BATCH_FILES} files per batch
            </p>
          </div>
        </div>

        {activeUploadCases.length === 0 && !loading ? (
          <EmptyState
            icon={<HardDriveUpload className="h-6 w-6" aria-hidden="true" />}
            title="Create an active case first"
            description="Every uploaded evidence file must be linked to a non-archived investigation case."
            action={
              <Link
                to="/cases/new"
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
              >
                Create Investigation Case
              </Link>
            }
          />
        ) : (
          <form onSubmit={handleUploadSubmit} className="space-y-4" noValidate>
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="upload-case-select" className="mb-1.5 block text-sm font-medium text-slate-200">
                  Target investigation case <span aria-hidden="true" className="text-rose-400">*</span>
                </label>
                <select
                  id="upload-case-select"
                  value={uploadCaseId}
                  onChange={(e) => {
                    setUploadCaseId(e.target.value);
                    if (uploadError) setUploadError(null);
                  }}
                  className="forensic-input"
                  required
                >
                  <option value="">Select an investigation case...</option>
                  {activeUploadCases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.title} ({shortId(c.id)})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="evidence-file-input" className="mb-1.5 block text-sm font-medium text-slate-200">
                  Evidence files (.csv or .json) <span aria-hidden="true" className="text-rose-400">*</span>
                </label>
                <div
                  onDragEnter={handleDrag}
                  onDragOver={handleDrag}
                  onDragLeave={handleDrag}
                  onDrop={handleDrop}
                  className={`flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-4 py-4 text-center transition ${
                    dragActive
                      ? 'border-cyan-400 bg-cyan-500/10'
                      : 'border-navy-600 bg-navy-900/70 hover:border-navy-500'
                  }`}
                >
                  <FileUp className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                  <p className="mt-1.5 text-xs text-slate-300">
                    {queuedFiles.length > 0 ? (
                      <span className="font-medium text-cyan-200">
                        {queuedFiles.length} file{queuedFiles.length === 1 ? '' : 's'} queued for
                        upload
                      </span>
                    ) : (
                      'Drag & drop CSV or JSON files here, or choose multiple below'
                    )}
                  </p>
                  <input
                    ref={fileInputRef}
                    id="evidence-file-input"
                    type="file"
                    multiple
                    accept=".csv,.json,text/csv,application/json"
                    onChange={(e) => addFilesToQueue(e.target.files)}
                    className="mt-2.5 block w-full max-w-xs cursor-pointer text-xs text-slate-300 file:mr-3 file:cursor-pointer file:rounded-md file:border file:border-navy-600 file:bg-navy-800 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-100 hover:file:bg-navy-700"
                  />
                </div>
              </div>
            </div>

            {queuedFiles.length > 0 && (
              <div className="rounded-lg border border-navy-700 bg-navy-900/75 p-3.5">
                <div className="mb-2 flex items-center justify-between text-xs text-slate-300">
                  <span className="font-semibold">
                    Queued Files ({queuedFiles.length}/{MAX_BATCH_FILES})
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {formatBytes(queuedFiles.reduce((sum, f) => sum + f.size, 0))} total
                  </span>
                </div>
                <ul className="divide-y divide-navy-800" aria-label="Queued evidence files">
                  {queuedFiles.map((file, idx) => (
                    <li
                      key={`${file.name}-${file.size}-${file.lastModified}-${idx}`}
                      className="flex items-center justify-between gap-3 py-2 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <span className="truncate font-medium text-slate-100">{file.name}</span>
                        <span className="ml-2 font-mono text-[11px] text-slate-400">
                          ({formatBytes(file.size)})
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => removeQueuedFile(idx)}
                        className="inline-flex items-center gap-1 rounded border border-navy-700 bg-navy-800 px-2 py-1 text-[11px] text-slate-300 hover:border-rose-500/40 hover:text-rose-200"
                        aria-label={`Remove ${file.name} from upload queue`}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {uploadError && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-lg border border-rose-500/45 bg-rose-950/35 px-4 py-3 text-xs text-rose-100"
              >
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                <span>{uploadError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
              {queuedFiles.length > 0 && (
                <button
                  type="button"
                  onClick={clearQueue}
                  className="rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-navy-700"
                >
                  Clear queue
                </button>
              )}
              <button
                type="submit"
                disabled={uploading}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
              >
                {uploading ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Upload className="h-4 w-4" aria-hidden="true" />
                )}
                {queuedFiles.length > 1
                  ? `Upload ${queuedFiles.length} Files & Compute SHA-256`
                  : 'Upload & Compute SHA-256'}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Per-file Batch Upload Results */}
      {batchResult && (
        <BatchUploadResultsPanel
          result={batchResult}
          onDismiss={() => setBatchResult(null)}
          onInspectEvidence={(record) => {
            setSelectedEvidence(record);
            setLatestVerification(null);
          }}
        />
      )}

      {/* Latest verification banner */}
      {latestVerification && (
        <div
          role={latestVerification.matches ? 'status' : 'alert'}
          className={`mb-5 flex flex-col gap-2 rounded-xl border px-5 py-4 sm:flex-row sm:items-center sm:justify-between ${
            latestVerification.matches
              ? 'border-emerald-500/40 bg-emerald-950/25 text-emerald-100'
              : 'border-rose-500/50 bg-rose-950/35 text-rose-100'
          }`}
        >
          <div className="flex items-start gap-3">
            {latestVerification.matches ? (
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
            ) : (
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
            )}
            <div className="min-w-0">
              <p className="text-sm font-semibold">
                {latestVerification.original_filename}: {latestVerification.message}
              </p>
              <p className="mt-0.5 font-mono text-xs opacity-85 break-all">
                Recorded: {latestVerification.recorded_sha256}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setLatestVerification(null)}
            className="shrink-0 self-start rounded border border-current/25 px-2.5 py-1 text-xs font-medium hover:bg-white/5 sm:self-center"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Search & Filters */}
      <search className="mb-5 rounded-xl border border-navy-700 bg-navy-850 p-4">
        <div className="grid gap-3 md:grid-cols-4">
          <div className="md:col-span-2">
            <label htmlFor="ev-search" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
              Search evidence
            </label>
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="ev-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filename, SHA-256 hash, evidence ID..."
                className="forensic-input pl-9"
              />
            </div>
          </div>
          <div>
            <label htmlFor="ev-filter-case" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
              Case
            </label>
            <select
              id="ev-filter-case"
              value={filterCaseId}
              onChange={(e) => setFilterCaseId(e.target.value)}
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
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="ev-filter-type" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
                Format
              </label>
              <select
                id="ev-filter-type"
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="forensic-input"
              >
                <option value="all">All</option>
                <option value="csv">CSV</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <div>
              <label htmlFor="ev-filter-status" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-400">
                Integrity
              </label>
              <select
                id="ev-filter-status"
                value={filterIntegrity}
                onChange={(e) => setFilterIntegrity(e.target.value)}
                className="forensic-input"
              >
                <option value="all">All</option>
                <option value="verified">Verified</option>
                <option value="unverified">Unverified</option>
                <option value="mismatch">Mismatch</option>
                <option value="missing">Missing</option>
              </select>
            </div>
          </div>
        </div>
      </search>

      {/* Evidence Table */}
      {loading && <LoadingState label="Loading evidence metadata..." />}
      {!loading && error && (
        <ErrorBanner title="Evidence vault unavailable" message={error} onRetry={() => void loadEvidence()} />
      )}
      {!loading && !error && evidence.length === 0 && (
        <EmptyState
          icon={<HardDriveUpload className="h-6 w-6" aria-hidden="true" />}
          title="No evidence files found"
          description={
            search || filterCaseId || filterType !== 'all' || filterIntegrity !== 'all'
              ? 'No evidence matches your current filters.'
              : 'Upload CSV or JSON files above to store original bytes and record their SHA-256 hashes.'
          }
        />
      )}

      {!loading && !error && evidence.length > 0 && (
        <div className="overflow-hidden rounded-xl border border-navy-700 bg-navy-850">
          <div className="flex items-center justify-between border-b border-navy-700 px-4 py-3 text-xs text-slate-400">
            <span id="evidence-table-caption">
              Showing <strong className="text-slate-200">{evidence.length}</strong> of{' '}
              <strong className="text-slate-200">{total}</strong> evidence record(s)
            </span>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="evidence-table-caption"
            className="responsive-table-wrapper"
          >
            <table className="responsive-table stack-mobile text-left text-sm">
              <thead className="bg-navy-900 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Filename</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Case</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Type</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Size</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>SHA-256</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Integrity</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700`}>Uploaded</th>
                  <th scope="col" className={`${cellPad} border-b border-navy-700 text-right`}>Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-700/70">
                {evidence.map((ev) => (
                  <tr key={ev.id} className="transition hover:bg-navy-800/45">
                    <th scope="row" className={`${cellPad} font-medium text-slate-100`}>
                      <div className="max-w-[14rem] truncate">{ev.original_filename}</div>
                      <div className="mt-0.5 font-mono text-[11px] font-normal text-slate-400">
                        {shortId(ev.id)}
                      </div>
                    </th>
                    <td data-label="Case" className={`${cellPad} max-w-[12rem] truncate`}>
                      <Link
                        to={`/cases/${ev.case_id}`}
                        className="text-xs text-blue-300 hover:text-cyan-300"
                      >
                        {ev.case_title || shortId(ev.case_id)}
                      </Link>
                    </td>
                    <td data-label="Type" className={cellPad}>
                      <FileTypeBadge fileType={ev.file_type} />
                    </td>
                    <td data-label="Size" className={`${cellPad} whitespace-nowrap font-mono text-xs text-slate-300`}>
                      {formatBytes(ev.file_size)}
                    </td>
                    <td data-label="SHA-256" className={`${cellPad} whitespace-nowrap font-mono text-xs text-cyan-300`}>
                      {shortId(ev.sha256_hash, 12)}…
                    </td>
                    <td data-label="Integrity" className={cellPad}>
                      <IntegrityBadge status={ev.integrity_status} />
                    </td>
                    <td data-label="Uploaded" className={`${cellPad} whitespace-nowrap text-xs text-slate-400`}>
                      {formatTimestamp(ev.uploaded_at, preferences.timestampDisplay)}
                    </td>
                    <td data-label="Actions" className={`${cellPad} whitespace-nowrap sm:text-right`}>
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setSelectedEvidence(ev)}
                          className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                          aria-label={`Inspect ${ev.original_filename}`}
                        >
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                          Inspect
                        </button>
                        <Link
                          to={`/explorer/${encodeURIComponent(ev.id)}?caseId=${encodeURIComponent(ev.case_id)}`}
                          className="inline-flex items-center gap-1 rounded-md border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-500/20"
                          aria-label={`Explore ${ev.original_filename}`}
                        >
                          <FolderSearch className="h-3.5 w-3.5" aria-hidden="true" />
                          Explore
                        </Link>
                        <Link
                          to={`/logs?caseId=${encodeURIComponent(ev.case_id)}&evidenceId=${encodeURIComponent(ev.id)}`}
                          className="inline-flex items-center gap-1 rounded-md border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:border-cyan-500/50"
                          aria-label={`Process or view logs for ${ev.original_filename}`}
                        >
                          <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                          Logs
                        </Link>
                        <button
                          type="button"
                          onClick={() => void handleVerify(ev.id)}
                          disabled={verifyingId === ev.id}
                          className="inline-flex items-center gap-1 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
                          aria-label={`Verify integrity of ${ev.original_filename}`}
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
        </div>
      )}

      <EvidenceDetailDialog
        record={selectedEvidence}
        verificationResult={latestVerification}
        verifying={selectedEvidence ? verifyingId === selectedEvidence.id : false}
        timestampMode={preferences.timestampDisplay}
        onClose={() => setSelectedEvidence(null)}
        onVerify={(id) => void handleVerify(id)}
      />
    </AppLayout>
  );
}
