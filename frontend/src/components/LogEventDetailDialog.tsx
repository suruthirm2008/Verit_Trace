import { AlertTriangle, GitBranch, ShieldCheck } from 'lucide-react';
import { ModalDialog } from './ModalDialog';
import { CopyButton } from './StatePanels';
import { formatTimestamp } from '../utils/format';
import type { NormalizedEvent } from '../types/api';

interface LogEventDetailDialogProps {
  event: NormalizedEvent | null;
  timestampMode: 'utc' | 'local_with_utc';
  onClose: () => void;
}

export function LogEventDetailDialog({
  event,
  timestampMode,
  onClose,
}: LogEventDetailDialogProps) {
  return (
    <ModalDialog
      open={Boolean(event)}
      onClose={onClose}
      title="Normalized Event Provenance"
      subtitle={event ? `${event.event_id} · ${event.source_row_or_index}` : undefined}
    >
      {event && (
        <div className="space-y-4">
          {event.conflict_details && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-rose-500/50 bg-rose-950/35 p-3.5 text-xs text-rose-100"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              <div>
                <p className="font-semibold">Conflicting Event Detected (Not Merged)</p>
                <p className="mt-0.5 leading-relaxed">{event.conflict_details}</p>
              </div>
            </div>
          )}

          {event.warnings.length > 0 && (
            <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 p-3.5 text-xs text-amber-100">
              <p className="font-semibold">Normalization Warnings</p>
              <ul className="mt-1.5 space-y-1">
                {event.warnings.map((w, idx) => (
                  <li key={`${w.code}-${idx}`}>
                    <span className="font-mono text-amber-300">[{w.code}]</span> {w.message}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <dl className="grid gap-3 rounded-lg border border-navy-700 bg-navy-900/70 p-4 text-xs sm:grid-cols-2">
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Event ID</dt>
              <dd className="mt-1 font-mono text-cyan-300">{event.event_id}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Category &amp; Duplicate Status</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {event.event_category} · {event.duplicate_status}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Timestamp (UTC)</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {formatTimestamp(event.timestamp_utc, timestampMode)}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Raw Timestamp</dt>
              <dd className="mt-1 font-mono text-slate-300">{event.raw_timestamp}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Account / Host</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {event.account} @ {event.host}
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Source IP</dt>
              <dd className="mt-1 font-mono text-slate-200">{event.source_ip || '—'}</dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Action / Outcome</dt>
              <dd className="mt-1 font-mono text-slate-200">
                {event.action} ({event.outcome})
              </dd>
            </div>
            <div>
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Resource</dt>
              <dd className="mt-1 font-mono text-slate-200 break-all">{event.resource || '—'}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="font-semibold uppercase tracking-wide text-slate-400">Details</dt>
              <dd className="mt-1 text-slate-200">{event.details || '—'}</dd>
            </div>
          </dl>

          {/* Evidence Traceability Block */}
          <div className="rounded-lg border border-cyan-500/25 bg-navy-950/70 p-4">
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-cyan-300">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Evidence Traceability &amp; Provenance
            </div>
            <dl className="grid gap-2.5 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-slate-400">Database Case ID</dt>
                <dd className="mt-0.5 font-mono text-slate-200 break-all">{event.case_id}</dd>
              </div>
              <div>
                <dt className="text-slate-400">External Case Ref</dt>
                <dd className="mt-0.5 font-mono text-slate-200">{event.external_case_id || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Original Filename</dt>
                <dd className="mt-0.5 font-mono text-slate-200">{event.original_filename}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Source Row / Index</dt>
                <dd className="mt-0.5 font-mono text-cyan-300">{event.source_row_or_index}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Record Origin</dt>
                <dd className="mt-0.5 font-mono text-slate-200">{event.record_origin}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Source Reference</dt>
                <dd className="mt-0.5 font-mono text-slate-200 break-all">{event.source_reference}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-slate-400">Evidence SHA-256</dt>
                <dd className="mt-1 flex items-center justify-between gap-2 rounded border border-navy-700 bg-navy-900 px-2.5 py-1.5 font-mono text-[11px] text-cyan-300 break-all">
                  <span>{event.evidence_sha256}</span>
                  <CopyButton value={event.evidence_sha256} label="evidence SHA-256" />
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="flex items-center gap-1.5 text-slate-400">
                  <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                  Canonical Fingerprint (SHA-256)
                </dt>
                <dd className="mt-1 font-mono text-[11px] text-slate-300 break-all">
                  {event.canonical_fingerprint}
                </dd>
              </div>
            </dl>
          </div>

          <div className="flex justify-end border-t border-navy-700 pt-3">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-navy-600 bg-navy-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </ModalDialog>
  );
}
