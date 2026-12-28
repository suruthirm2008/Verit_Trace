export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let size = bytes / 1024;
  let unitIdx = 0;
  while (size >= 1024 && unitIdx < units.length - 1) {
    size /= 1024;
    unitIdx += 1;
  }
  return `${size.toFixed(size >= 10 ? 1 : 2)} ${units[unitIdx]}`;
}

export function formatTimestamp(
  isoString: string | null | undefined,
  mode: 'utc' | 'local_with_utc' = 'utc'
): string {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;

  const pad = (n: number) => String(n).padStart(2, '0');
  const utc = `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(
    date.getUTCHours()
  )}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;

  if (mode === 'utc') {
    return utc;
  }

  const local = date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
  return `${local} (${utc})`;
}

export function shortId(id: string | null | undefined, length = 8): string {
  if (!id) return '—';
  return id.length > length ? id.slice(0, length) : id;
}

export function formatActionLabel(action: string): string {
  const labels: Record<string, string> = {
    'case.created': 'Case Created',
    'case.updated': 'Case Updated',
    'case.status_changed': 'Status Changed',
    'case.archived': 'Case Archived',
    'evidence.uploaded': 'Evidence Uploaded',
    'evidence.verified_ok': 'Integrity Verified',
    'evidence.verified_failed': 'Integrity Failed',
    'integrity.case_verified': 'Case Integrity Checked',
    'integrity.manifest_exported': 'Manifest Exported',
    'logs.processed': 'Logs Processed',
    'logs.process_failed': 'Log Processing Failed',
  };
  return labels[action] || action;
}
