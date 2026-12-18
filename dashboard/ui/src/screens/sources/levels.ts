import { formatDuration } from '../../lib/format';

/**
 * A short note on what a threat level means. Threats are paced by ONE tenant-wide daily
 * budget shared by all running sources (modules/threat_scheduler.py), so the note gives
 * the tenant-wide cadence, not a per-source one.
 */
export function levelNote(level: string, perDay?: Record<string, number> | null): string {
  if (level === 'Benign Traffic Only') return 'no threats';
  if (level === 'Insane') return 'threats nonstop';
  const n = perDay?.[level];
  if (!n) return '';
  return `about 1 every ${formatDuration(86400 / n).replace(/ 0+s$/, '')} across all sources`;
}
