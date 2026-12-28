import type { Verdict } from './store';

export function statusRevision(verdict: Verdict | undefined): string | null {
  if (!verdict) return null;
  if (verdict.statusUpdated !== undefined) return verdict.statusUpdated;
  // Older rows record only the last edit. A reviewed status is the evidence of a status write.
  return verdict.status === 'unreviewed' ? null : verdict.updated;
}
