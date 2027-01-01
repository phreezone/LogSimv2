import type { HealthCheck, HealthStatus } from '../../api/types';

export interface HealthGroup {
  group: string;
  worst: HealthStatus;
  checks: HealthCheck[];
  /** The vulnerability scanner this group is about, if it is one. */
  scanner?: string;
  counts: Record<HealthStatus, number>;
}

const RANK: Record<HealthStatus, number> = { error: 3, warn: 2, ok: 1, skip: 0 };

export const STATUS_WORD: Record<HealthStatus, string> = {
  ok: 'OK', warn: 'Warning', error: 'Failed', skip: 'Skipped',
};

export const STATUS_MARK: Record<HealthStatus, string> = { ok: '✓', warn: '!', error: '✗', skip: '–' };

export function worstOf(statuses: HealthStatus[]): HealthStatus {
  return statuses.reduce<HealthStatus>((w, s) => (RANK[s] > RANK[w] ? s : w), 'skip');
}

/** Checks grouped as the API lists them, failing groups first, then warnings. */
export function groupChecks(checks: HealthCheck[]): HealthGroup[] {
  const map = new Map<string, HealthCheck[]>();
  for (const c of checks) {
    const list = map.get(c.group);
    if (list) list.push(c);
    else map.set(c.group, [c]);
  }
  const groups = [...map.entries()].map(([group, list]) => {
    const counts: Record<HealthStatus, number> = { ok: 0, warn: 0, error: 0, skip: 0 };
    for (const c of list) counts[c.status] = (counts[c.status] ?? 0) + 1;
    return { group, checks: list, scanner: list[0].scanner, counts, worst: worstOf(list.map((c) => c.status)) };
  });
  // Stable sort: worst first, otherwise the server's order.
  return groups
    .map((g, i) => ({ g, i }))
    .sort((a, b) => RANK[b.g.worst] - RANK[a.g.worst] || a.i - b.i)
    .map(({ g }) => g);
}

/** The guide that fixes a group's checks. Every path must be in the docs panel's index. */
export function fixDocFor(group: string): string {
  const g = group.toLowerCase();
  if (g.startsWith('rapid7') || g.startsWith('tenable') || g.startsWith('greenbone') || g.startsWith('vulnerability')) return 'modules/vuln-scanner.md';
  if (g.startsWith('cribl') || g.startsWith('transport')) return 'transports.md';
  if (g.includes('wec') || g.includes('windows')) return 'modules/windows.md';
  if (g === 'delivery') return 'setup/5-check-data-is-flowing.md';
  if (
    g.startsWith('syslog') || g.startsWith('aws') || g.startsWith('gcp') || g.startsWith('http') ||
    g.startsWith('xsiam')
  ) {
    return 'setup/4-connect-your-tenant.md';
  }
  if (g.includes('threat intel')) return 'setup/3-create-your-env.md';
  return 'setup/5-check-data-is-flowing.md';
}

export function summarize(groups: HealthGroup[]): string {
  const failed = groups.filter((g) => g.worst === 'error').length;
  const warned = groups.filter((g) => g.worst === 'warn').length;
  if (!failed && !warned) return `All ${groups.length} areas look good.`;
  const parts = [];
  if (failed) parts.push(`${failed} area${failed === 1 ? '' : 's'} failing`);
  if (warned) parts.push(`${warned} with warnings`);
  return `${parts.join(', ')}.`;
}
