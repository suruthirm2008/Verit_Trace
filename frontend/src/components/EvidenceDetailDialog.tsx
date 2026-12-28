import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  CircleOff,
  History,
  Layers,
  Loader2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ModalDialog } from './ModalDialog';
import { FileTypeBadge, IntegrityBadge } from './StatusBadge';
import { CopyButton } from './StatePanels';
import { api } from '../services/api';
import { formatBytes, formatTimestamp, shortId } from '../utils/format';
import type {
  EvidenceRecord,
  EvidenceVerificationResult,
  IntegrityCheckOutcome,
  IntegrityHistoryItem,
} from '../types/api';

interface EvidenceDetailDialogProps {
  record: EvidenceRecord | null;
  verificationResult: EvidenceVerificationResult | null;
  verifying: boolean;
  timestampMode: 'utc' | 'local_with_utc';
  onClose: () => void;
  onVerify: (evidenceId: string) => void;
}

function HistoryOutcomeBadge({ outcome }: { outcome: IntegrityCheckOutcome }) {
  if (outcome === 'verified') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
        Verified
      </span>
    );
  }
  if (outcome === 'mismatch') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
        Mismatch
      </span>
    );
  }
  if (outcome === 'missing') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
        <CircleOff className="h-3 w-3" aria-hidden="true" />
        Missing
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-200">
      <AlertTriangle className="h-3 w-3" aria-hidden="true" />
      Inaccessible
    </span>
  );
}

export function EvidenceDetailDialog({
  record,
  verificationResult,
  verifying,
  timestampMode,
  onClose,
  onVerify,
}: EvidenceDetailDialogProps) {
  const [history, setHistory] = useState<IntegrityHistoryItem[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const recordId = record?.id;
  const lastCheckMarker =
    verificationResult && verificationResult.evidence_id === recordId
      ? `${verificationResult.check_id ?? verificationResult.checked_at}`
      : record?.last_verified_at ?? '';

  useEffect(() => {
    if (!recordId) {
      setHistory([]);
      setHistoryTotal(0);
      return;
    }
    let active = true;
    setLoadingHistory(true);
    api
      .listEvidenceIntegrityHistory(recordId, { page: 1, page_size: 5 })
      .then((res) => {
        if (!active) return;
        setHistory(res.items);
        setHistoryTotal(res.total);
      })
      .catch(() => {
        if (!active) return;
        setHistory([]);
        setHistoryTotal(0);
      })
      .finally(() => {
        if (active) setLoadingHistory(false);
      });
    return () => {
      active = false;
    };
  }, [recordId, lastCheckMarker]);

  return (
    <ModalDialog
      open={Boolean(record)}
      onClose={onClose}
      title="Evidence artifact details"
      subtitle={record?.original_filename}
    >
      {record && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-2.5">
            <FileTypeBadge fileType={record.file_type} />
            <IntegrityBadge status={record.integrity_status} />
            <span className="rounded border border-navy-700 bg-navy-900 px-2.5 py-0.5 font-mono text-xs text-slate-300">
              {formatBytes(record.file_size)}
            </span>
          </div>

          {verificationResult && verificationResult.evidence_id === record.id && (
            <div
              role={verificationResult.matches ? 'status' : 'alert'}
              className={`rounded-lg border p-4 ${
                verificationResult.matches
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
                  : 'border-rose-500/50 bg-rose-950/40 text-rose-100'
              }`}
            >
              <div className="flex items-start gap-2.5">
                {verificationResult.matches ? (
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
                )}
                <div className="min-w-0 flex-1 space-y-2">
                  <p className="text-sm font-semibold">{verificationResult.message}</p>
                  <div className="space-y-1 font-mono text-xs">
                    <p className="break-all text-slate-300">
                      <span className="text-slate-400">Recorded: </span>
                      {verificationResult.recorded_sha256}
                    </p>
                    <p className="break-all text-slate-300">
                      <span className="text-slate-400">Computed: </span>
                      {verificationResult.computed_sha256 ||
                        (verificationResult.check_outcome === 'inaccessible'
                          ? 'File inaccessible during read'
                          : 'File missing from vault')}
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          <dl className="grid gap-3 rounded-lg border border-navy-700 bg-navy-900/70 p-4 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Evidence ID
              </dt>
              <dd className="mt-1 flex items-center gap-2 font-mono text-xs text-slate-100 break-all">
                <span>{record.id}</span>
                <CopyButton value={record.id} label="evidence ID" />
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Case ID
              </dt>
              <dd className="mt-1 font-mono text-xs text-slate-100 break-all">{record.case_id}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Recorded SHA-256 Digest (Upload Baseline)
              </dt>
              <dd className="mt-1 flex flex-wrap items-center justify-between gap-2 rounded border border-navy-700 bg-navy-950 px-3 py-2 font-mono text-xs text-cyan-300 break-all">
                <span>{record.sha256_hash}</span>
                <CopyButton value={record.sha256_hash} label="SHA-256 hash" />
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Vault Storage Reference
              </dt>
              <dd className="mt-1 font-mono text-xs text-slate-300 break-all">
                {record.storage_reference}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Uploaded At
              </dt>
              <dd className="mt-1 text-xs text-slate-200">
                {formatTimestamp(record.uploaded_at, timestampMode)}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium uppercase tracking-wide text-slate-400">
                Last Verified At
              </dt>
              <dd className="mt-1 text-xs text-slate-200">
                {formatTimestamp(record.last_verified_at, timestampMode)}
              </dd>
            </div>
          </dl>

          {/* Preserved Verification History */}
          <div className="rounded-lg border border-navy-700 bg-navy-950/70 p-4">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                <History className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <span>Previous Verification History ({historyTotal})</span>
              </div>
              <Link
                to={`/integrity?caseId=${encodeURIComponent(record.case_id)}&evidenceId=${encodeURIComponent(record.id)}`}
                onClick={onClose}
                className="text-xs font-medium text-cyan-300 hover:text-cyan-200"
              >
                Full Integrity View
              </Link>
            </div>

            {loadingHistory ? (
              <p className="text-xs text-slate-400">Loading verification history...</p>
            ) : history.length === 0 ? (
              <p className="text-xs text-slate-400">
                No explicit verification checks recorded yet. Click &quot;Re-verify integrity&quot;
                below to create an audit entry.
              </p>
            ) : (
              <ul className="divide-y divide-navy-800 text-xs" aria-label="Evidence verification history">
                {history.map((item) => (
                  <li key={item.id} className="py-2 first:pt-0 last:pb-0">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <HistoryOutcomeBadge outcome={item.check_outcome} />
                        <span className="font-mono text-[11px] text-slate-400">
                          {item.trigger_source === 'case_batch_verify' ? 'Case Batch' : 'Single'}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        {formatTimestamp(item.checked_at, timestampMode)}
                      </span>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-300">
                      Computed:{' '}
                      {item.computed_sha256 ? `${shortId(item.computed_sha256, 16)}…` : 'None'}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <p className="text-xs leading-relaxed text-slate-400">
            Note: SHA-256 hashing verifies file integrity against the recorded digest; it does not
            encrypt evidence contents. Raw filesystem paths are intentionally withheld from the API.
          </p>

          <div className="flex flex-wrap items-center justify-end gap-3 border-t border-navy-700 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-navy-600 bg-navy-800 px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-navy-700"
            >
              Close
            </button>
            <Link
              to={`/logs?caseId=${encodeURIComponent(record.case_id)}&evidenceId=${encodeURIComponent(record.id)}`}
              onClick={onClose}
              className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-200 transition hover:bg-cyan-500/20"
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              Process / View Logs
            </Link>
            <button
              type="button"
              onClick={() => onVerify(record.id)}
              disabled={verifying}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
            >
              {verifying ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              )}
              Re-verify integrity
            </button>
          </div>
        </div>
      )}
    </ModalDialog>
  );
}
