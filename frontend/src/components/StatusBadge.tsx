import {
  Activity,
  Archive,
  CheckCircle2,
  CircleOff,
  Clock,
  FileJson,
  FileSpreadsheet,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { CaseStatus, EvidenceFileType, IntegrityStatus } from '../types/api';

export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  if (status === 'active') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
        <Activity className="h-3.5 w-3.5" aria-hidden="true" />
        Active
      </span>
    );
  }
  if (status === 'closed') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        Closed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-500/40 bg-slate-500/10 px-2.5 py-0.5 text-xs font-medium text-slate-300">
      <Archive className="h-3.5 w-3.5" aria-hidden="true" />
      Archived
    </span>
  );
}

export function IntegrityBadge({ status }: { status: IntegrityStatus }) {
  if (status === 'verified') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
        Verified
      </span>
    );
  }
  if (status === 'mismatch') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/45 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-200">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        Hash Mismatch
      </span>
    );
  }
  if (status === 'missing') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/45 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-200">
        <CircleOff className="h-3.5 w-3.5" aria-hidden="true" />
        File Missing
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
      <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      Unverified
    </span>
  );
}

export function FileTypeBadge({ fileType }: { fileType: EvidenceFileType }) {
  if (fileType === 'csv') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-xs font-medium uppercase text-cyan-300">
        <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
        CSV
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 font-mono text-xs font-medium uppercase text-blue-300">
      <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
      JSON
    </span>
  );
}

export function ConnectionBadge({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
        ok
          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
          : 'border-rose-500/45 bg-rose-500/15 text-rose-200'
      }`}
    >
      {ok ? (
        <span className="h-2 w-2 rounded-full bg-emerald-400" aria-hidden="true" />
      ) : (
        <Clock className="h-3.5 w-3.5 text-rose-400" aria-hidden="true" />
      )}
      {label}
    </span>
  );
}
