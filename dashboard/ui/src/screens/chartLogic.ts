import type { Timeline } from '../api/types';

/** Seconds per timeline bucket (the server's /api/v1/timeline uses 2). */
export const BUCKET_SEC = 2;

/** At most this many sources get their own line; the rest fold into "Other". */
export const MAX_LINES = 7;

/**
 * Series colours in fixed slot order (dataviz reference palette, first seven slots).
 * Validated on this app's surfaces: dark #111821 passes every check; on light #ffffff
 * slots 2–5 are under 3:1, which the per-source table under the chart relieves.
 */
export const SERIES_LIGHT = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2'];
export const SERIES_DARK = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef'];

export interface Series {
  name: string;
  /** Colour slot, or null for the folded "Other" line. */
  slot: number | null;
  /** Events per second in each bucket. */
  rate: number[];
  threats: number[];
  threatNames: string[][];
}

export interface ChartModel {
  series: Series[];
  /** Events per second across every source, per bucket. */
  total: number[];
  /** Colour slot per source; pass back in next time so a source keeps its colour. */
  slots: Map<string, number>;
  buckets: number;
}

const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);

/**
 * Turn the timeline into chart lines. Only sources that sent something in the window
 * get a line. A source keeps its colour while it stays on the chart (colour follows the
 * source, never its rank). When more than MAX_LINES are sending, the sources already
 * holding a colour keep it, free colours go to the busiest newcomers, and the rest
 * fold into one "Other" line.
 */
export function buildChart(tl: Timeline, previous: Map<string, number> = new Map()): ChartModel {
  const names = Object.keys(tl.modules);
  const buckets = names.length ? tl.modules[names[0]].benign.length : tl.labels.length;
  const counts = new Map<string, number[]>();
  for (const name of names) {
    const m = tl.modules[name];
    counts.set(name, m.benign.map((b, i) => b + (m.threats[i] ?? 0)));
  }
  const volume = (n: string) => sum(counts.get(n) ?? []);
  const active = names.filter((n) => volume(n) > 0);
  const byVolume = [...active].sort((a, b) => volume(b) - volume(a) || a.localeCompare(b));

  const slots = new Map<string, number>();
  for (const n of active) {
    const s = previous.get(n);
    if (s !== undefined && s < MAX_LINES) slots.set(n, s);
  }
  const taken = () => new Set(slots.values());
  for (const n of byVolume) {
    if (slots.has(n)) continue;
    const used = taken();
    const free = [...Array(MAX_LINES).keys()].find((i) => !used.has(i));
    if (free === undefined) break;
    slots.set(n, free);
  }

  const toSeries = (name: string, slot: number | null, members: string[]): Series => ({
    name,
    slot,
    rate: [...Array(buckets).keys()].map((i) => sum(members.map((n) => counts.get(n)?.[i] ?? 0)) / BUCKET_SEC),
    threats: [...Array(buckets).keys()].map((i) => sum(members.map((n) => tl.modules[n].threats[i] ?? 0))),
    threatNames: [...Array(buckets).keys()].map((i) => [
      ...new Set(members.flatMap((n) => tl.modules[n].threat_names?.[i] ?? [])),
    ]),
  });

  const series = [...slots.entries()]
    .sort((a, b) => a[1] - b[1])
    .map(([n, s]) => toSeries(n, s, [n]));
  const rest = byVolume.filter((n) => !slots.has(n)).sort((a, b) => a.localeCompare(b));
  if (rest.length) series.push(toSeries(`Other (${rest.length} sources)`, null, rest));

  const total = [...Array(buckets).keys()].map((i) => sum(active.map((n) => counts.get(n)?.[i] ?? 0)) / BUCKET_SEC);
  return { series, total, slots, buckets };
}

/** "-120s" … "now" for each bucket, oldest first. */
export function bucketLabels(buckets: number): string[] {
  return [...Array(buckets).keys()].map((i) => {
    const ago = (buckets - 1 - i) * BUCKET_SEC;
    return ago === 0 ? 'now' : `-${ago}s`;
  });
}
