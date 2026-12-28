import { Link } from 'react-router-dom';
import { CheckCircle2, Copy, Eye, Layers, ShieldAlert, X, XCircle } from 'lucide-react';
import type { BatchEvidenceUploadResponse, EvidenceRecord } from '../types/api';
import { formatBytes, shortId } from '../utils/format';

interface BatchUploadResultsPanelProps {
  result: BatchEvidenceUploadResponse;
  onDismiss: () => void;
  onInspectEvidence: (record: EvidenceRecord) => void;
}

export function BatchUploadResultsPanel({
  result,
  onDismiss,
  onInspectEvidence,
}: BatchUploadResultsPanelProps) {
  return (
    <section
      aria-label="Batch upload results"
      className="mb-6 rounded-xl border border-navy-600 bg-navy-850 p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-navy-700 pb-3.5">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Batch Upload Summary ({result.total_files} file{result.total_files === 1 ? '' : 's'})
          </h2>
          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs">
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 font-medium text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              {result.uploaded_count} Uploaded
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 font-medium text-amber-300">
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              {result.duplicate_count} Duplicate
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 font-medium text-rose-200">
              <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
              {result.failed_count} Rejected / Failed
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="inline-flex items-center gap-1 rounded-lg border border-navy-600 bg-navy-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-navy-800 hover:text-slate-100"
          aria-label="Dismiss batch upload summary"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
          Dismiss
        </button>
      </div>

      <ul className="mt-3 divide-y divide-navy-700/70">
        {result.results.map((item, idx) => {
          const isUploaded = item.status === 'uploaded';
          const isDup = item.status === 'duplicate';

          return (
            <li
              key={`${item.original_filename}-${idx}`}
              className="flex flex-col gap-2 py-3 first:pt-1 last:pb-1 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  {isUploaded ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                  ) : isDup ? (
                    <Copy className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
                  )}
                  <span className="truncate text-sm font-medium text-slate-100">
                    {item.original_filename}
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${
                      isUploaded
                        ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                        : isDup
                        ? 'border-amber-500/35 bg-amber-500/10 text-amber-300'
                        : 'border-rose-500/45 bg-rose-500/15 text-rose-200'
                    }`}
                  >
                    {item.status}
                  </span>
                  {item.file_size > 0 && (
                    <span className="font-mono text-xs text-slate-400">
                      {formatBytes(item.file_size)}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-slate-300">{item.message}</p>
                {item.sha256_hash && (
                  <p className="mt-0.5 font-mono text-[11px] text-cyan-300">
                    SHA-256: {shortId(item.sha256_hash, 16)}…
                  </p>
                )}
              </div>

              {item.evidence && (
                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => onInspectEvidence(item.evidence!)}
                    className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    Inspect
                  </button>
                  <Link
                    to={`/logs?caseId=${encodeURIComponent(item.evidence.case_id)}&evidenceId=${encodeURIComponent(item.evidence.id)}`}
                    className="inline-flex items-center gap-1 rounded border border-navy-600 bg-navy-900 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:border-cyan-500/50"
                  >
                    <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                    Logs
                  </Link>
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
