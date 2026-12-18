// The start sheet's rules, kept apart from the component so they can be tested.
import type { BatchRequest, ModuleMetrics } from '../../api/types';
import { formatClock, rateOf } from '../../lib/format';

export const MAX_RATE = 10_000; // the API's floor of 0.0001 s between calls
export const MIN_RATE = 0.01;

export type RunFor =
  | { kind: 'forever' }
  | { kind: 'duration'; seconds: number }
  | { kind: 'until'; at: number };

export type StartWhen = { kind: 'now' } | { kind: 'at'; at: number };

export interface SheetState {
  /** 'keep' leaves each source's level as it is. */
  level: string;
  rateMode: 'keep' | 'set';
  /** Per second, used when rateMode is 'set'. */
  rate: number;
  runFor: RunFor;
  when: StartWhen;
}

export const DEFAULT_SHEET: SheetState = {
  level: 'keep',
  rateMode: 'keep',
  rate: 1,
  runFor: { kind: 'forever' },
  when: { kind: 'now' },
};

export const DURATIONS: { label: string; seconds: number }[] = [
  { label: '30 minutes', seconds: 1800 },
  { label: '1 hour', seconds: 3600 },
  { label: '2 hours', seconds: 7200 },
  { label: '4 hours', seconds: 14400 },
  { label: '8 hours', seconds: 28800 },
  { label: '24 hours', seconds: 86400 },
];

const running = (m: ModuleMetrics) => m.status !== 'stopped';

/** Why the sheet can't be submitted yet, or null. */
export function validate(s: SheetState, nowSec: number): string | null {
  if (s.rateMode === 'set' && !(s.rate >= MIN_RATE && s.rate <= MAX_RATE)) {
    return `Rate must be between ${MIN_RATE} and ${MAX_RATE.toLocaleString('en')} per second.`;
  }
  const startAt = s.when.kind === 'at' ? s.when.at : nowSec;
  if (s.when.kind === 'at' && s.when.at <= nowSec) return 'The start time is in the past.';
  if (s.runFor.kind === 'until' && s.runFor.at <= startAt) return 'The stop time must be after the start.';
  return null;
}

export function buildStartRequest(names: string[], s: SheetState): BatchRequest {
  const req: BatchRequest = { names, action: 'start' };
  if (s.level !== 'keep') req.threat_level = s.level;
  if (s.rateMode === 'set') req.event_interval = 1 / s.rate;
  if (s.when.kind === 'at') {
    req.start_at = s.when.at;
    // A scheduled start carries its run time as a length, counted from when it starts.
    if (s.runFor.kind === 'duration') req.stop_after = s.runFor.seconds;
    if (s.runFor.kind === 'until') req.stop_after = s.runFor.at - s.when.at;
  } else {
    if (s.runFor.kind === 'duration') req.stop_after = s.runFor.seconds;
    if (s.runFor.kind === 'until') req.stop_at = s.runFor.at;
  }
  return req;
}

/** Do the already-running sources change? */
export function changesRunning(s: SheetState): boolean {
  return s.level !== 'keep' || s.rateMode === 'set' || s.runFor.kind !== 'forever';
}

/** "Start 1 · update 2", "Start 3", "Update 2", "Schedule 3 for 08:00" */
export function submitLabel(modules: ModuleMetrics[], s: SheetState): string {
  if (s.when.kind === 'at') return `Schedule ${modules.length} for ${formatClock(s.when.at)}`;
  const toStart = modules.filter((m) => !running(m)).length;
  const toUpdate = changesRunning(s) ? modules.filter(running).length : 0;
  const parts = [];
  if (toStart) parts.push(`Start ${toStart}`);
  if (toUpdate) parts.push(toStart ? `update ${toUpdate}` : `Update ${toUpdate}`);
  return parts.join(' · ') || 'Nothing to change';
}

/** Length of the run in seconds, or null when it runs until stopped. */
export function runSeconds(s: SheetState, nowSec: number): number | null {
  if (s.runFor.kind === 'duration') return s.runFor.seconds;
  if (s.runFor.kind === 'until') return s.runFor.at - (s.when.kind === 'at' ? s.when.at : nowSec);
  return null;
}

/** Generator calls over the run (or per hour when it runs until stopped). */
export function estimateCalls(modules: ModuleMetrics[], s: SheetState, nowSec: number) {
  const perSec = modules.reduce(
    (sum, m) => sum + (s.rateMode === 'set' ? s.rate : rateOf(m.event_interval)),
    0,
  );
  const seconds = runSeconds(s, nowSec);
  return { perSec, total: Math.round(perSec * (seconds ?? 3600)), perHour: seconds === null };
}
