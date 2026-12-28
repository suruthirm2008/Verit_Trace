import { Archive, Loader2, ShieldCheck } from 'lucide-react';
import { ModalDialog } from './ModalDialog';
import type { InvestigationCase } from '../types/api';

interface ConfirmArchiveDialogProps {
  targetCase: InvestigationCase | null;
  submitting: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmArchiveDialog({
  targetCase,
  submitting,
  onCancel,
  onConfirm,
}: ConfirmArchiveDialogProps) {
  return (
    <ModalDialog
      open={Boolean(targetCase)}
      onClose={onCancel}
      title="Archive investigation case?"
      subtitle={targetCase ? `Case ID: ${targetCase.id}` : undefined}
      maxWidthClass="max-w-lg"
    >
      {targetCase && (
        <div className="space-y-4">
          <p className="text-sm leading-relaxed text-slate-300">
            You are about to archive{' '}
            <span className="font-semibold text-slate-100">{targetCase.title}</span>. Archived
            cases are marked read-only for new uploads and log processing runs.
          </p>
          <div className="flex items-start gap-3 rounded-lg border border-cyan-500/30 bg-cyan-950/30 p-3.5 text-xs leading-relaxed text-cyan-100">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
            <span>
              <strong>Evidence preservation guarantee:</strong> Archiving never deletes stored
              evidence files or database relationships. All{' '}
              <strong>{targetCase.evidence_count}</strong> linked evidence record(s) remain
              available for integrity verification.
            </span>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onCancel}
              autoFocus
              disabled={submitting}
              className="rounded-lg border border-navy-600 bg-navy-800 px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-navy-700 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={onConfirm}
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-600/90 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-amber-500 disabled:opacity-60"
            >
              {submitting ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Archive className="h-4 w-4" aria-hidden="true" />
              )}
              Archive case
            </button>
          </div>
        </div>
      )}
    </ModalDialog>
  );
}
