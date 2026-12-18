import type { Tactic, TechniqueStat } from '../../api/types';

/** How long a tile takes to fade out after its technique last fired. */
export const FADE_OPTIONS = [
  { label: '1m', seconds: 60 },
  { label: '5m', seconds: 300 },
  { label: '15m', seconds: 900 },
  { label: '1h', seconds: 3600 },
] as const;

/** How far back the event lanes reach. Custom covers anything from 15 minutes to 24 hours. */
export const WINDOW_OPTIONS = [
  { label: '15m', seconds: 900 },
  { label: '1h', seconds: 3600 },
  { label: '4h', seconds: 14_400 },
  { label: '12h', seconds: 43_200 },
  { label: '24h', seconds: 86_400 },
] as const;

export const MIN_WINDOW_S = 900;
export const MAX_WINDOW_S = 86_400;

export type Freshness = 'just' | 'recent' | 'stale' | 'faded' | 'never';

/** Where a tile is in its fade: just fired (first tenth), recent, going stale, faded. */
export function freshness(lastSeen: number | null, now: number, fadeS: number): Freshness {
  if (lastSeen == null) return 'never';
  const age = Math.max(0, now - lastSeen);
  if (age <= fadeS * 0.1) return 'just';
  if (age <= fadeS * 0.5) return 'recent';
  if (age <= fadeS) return 'stale';
  return 'faded';
}

/** Tile opacity: 1 when just fired, falling to 0.5 at the fade time, 0.38 once faded. */
export function tileOpacity(lastSeen: number | null, now: number, fadeS: number): number {
  if (lastSeen == null) return FADED_OPACITY;
  const age = Math.max(0, now - lastSeen);
  if (age >= fadeS) return FADED_OPACITY;
  return 1 - 0.5 * (age / fadeS);
}

export const FADED_OPACITY = 0.38;

/** "now", "12s ago", "4m ago", "2h ago", "never" */
export function formatAge(lastSeen: number | null, now: number): string {
  if (lastSeen == null) return 'not in 24h';
  const age = Math.max(0, Math.floor(now - lastSeen));
  if (age < 2) return 'now';
  if (age < 60) return `${age}s ago`;
  if (age < 3600) return `${Math.floor(age / 60)}m ago`;
  return `${Math.floor(age / 3600)}h ago`;
}

/** "15m", "1h", "1h 30m", "24h" */
export function formatWindow(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.round((seconds % 3600) / 60);
  if (!h) return `${m}m`;
  return m ? `${h}h ${m}m` : `${h}h`;
}

/** Hours typed in the Custom box, clamped to 15 minutes to 24 hours, as seconds. */
export function customWindow(hours: number): number {
  if (!Number.isFinite(hours)) return 3600;
  return Math.round(Math.min(MAX_WINDOW_S, Math.max(MIN_WINDOW_S, hours * 3600)));
}

export interface TacticColumn {
  tactic: Tactic;
  techniques: TechniqueStat[];
}

/**
 * Techniques in tactic columns, kill-chain order. `showAll` false keeps only techniques
 * seen in the last 24 hours. Within a column the most recent first, then the most frequent.
 * Columns with nothing to show are dropped. "unmapped" is returned apart.
 */
export function groupByTactic(
  tactics: Tactic[],
  techniques: TechniqueStat[],
  showAll: boolean,
): { columns: TacticColumn[]; unmapped: TechniqueStat | undefined } {
  const unmapped = techniques.find((t) => t.id === 'unmapped');
  const visible = techniques.filter((t) => t.id !== 'unmapped' && (showAll || t.count > 0));
  const columns = tactics
    .map((tactic) => ({
      tactic,
      techniques: visible
        .filter((t) => t.tactic_id === tactic.id)
        .sort(
          (a, b) =>
            (b.last_seen ?? 0) - (a.last_seen ?? 0) || b.count - a.count || a.id.localeCompare(b.id),
        ),
    }))
    .filter((c) => c.techniques.length > 0);
  return { columns, unmapped };
}

/** The most frequent techniques over 24 hours, unmapped excluded. */
export function topTechniques(techniques: TechniqueStat[], n = 5): TechniqueStat[] {
  return techniques
    .filter((t) => t.id !== 'unmapped' && t.count > 0)
    .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id))
    .slice(0, n);
}

/** Short name for a tile: the sub-technique part of "Parent: Sub". */
export function shortName(name: string): string {
  const i = name.indexOf(': ');
  return i >= 0 ? name.slice(i + 2) : name;
}

/** Bucket label for the fires chart, e.g. "-55m" for the oldest of twelve 5-minute slices. */
export function bucketLabels(buckets: number, bucketSeconds: number): string[] {
  return Array.from({ length: buckets }, (_, i) => {
    const minsAgo = Math.round(((buckets - i) * bucketSeconds) / 60);
    return `-${minsAgo}m`;
  });
}
