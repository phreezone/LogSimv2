import type { NewJob, Repeat, Scenario } from '../../api/types';
import { MAX_RATE, MIN_RATE } from '../sources/sheetLogic';
import { displayName } from '../sources/catalog';

export type JobKind = 'module_start' | 'module_stop' | 'global_start' | 'global_stop' | 'rate_change' | 'scenario';

export const JOB_KINDS: { kind: JobKind; label: string }[] = [
  { kind: 'module_start', label: 'Start a source' },
  { kind: 'module_stop', label: 'Stop a source' },
  { kind: 'global_start', label: 'Start every source' },
  { kind: 'global_stop', label: 'Stop every source' },
  { kind: 'rate_change', label: 'Change a rate' },
  { kind: 'scenario', label: 'Run a scenario' },
];

export type JobWhen = { kind: 'in'; minutes: string } | { kind: 'at'; local: string };
export type JobRepeat = 'once' | 'daily' | 'weekdays';

export interface JobDraft {
  kind: JobKind;
  source: string;
  /** '' keeps each source's own level. */
  level: string;
  /** '' keeps each source's own rate; per second otherwise. */
  rate: string;
  scenario: string;
  when: JobWhen;
  repeat: JobRepeat;
}

export const EMPTY_JOB: JobDraft = {
  kind: 'module_start', source: '', level: '', rate: '', scenario: '',
  when: { kind: 'in', minutes: '5' }, repeat: 'once',
};

const needsSource = (k: JobKind) => k === 'module_start' || k === 'module_stop';
export const usesSource = (k: JobKind) => needsSource(k) || k === 'rate_change';
export const usesLevel = (k: JobKind) => k === 'module_start' || k === 'global_start';
export const usesRate = (k: JobKind) => k === 'module_start' || k === 'global_start' || k === 'rate_change';

/** Unix seconds the job first runs, or null when the time is not usable. */
export function jobRunAt(d: JobDraft, nowSec: number): number | null {
  if (d.when.kind === 'in') {
    const m = Number(d.when.minutes);
    return Number.isFinite(m) && m >= 0 ? nowSec + m * 60 : null;
  }
  const t = new Date(d.when.local).getTime();
  return Number.isFinite(t) ? t / 1000 : null;
}

export function validateJob(d: JobDraft, nowSec: number): string | null {
  if (needsSource(d.kind) && !d.source) return 'Pick a source.';
  if (d.kind === 'scenario' && !d.scenario) return 'Pick a scenario.';
  if (usesRate(d.kind) && (d.rate !== '' || d.kind === 'rate_change')) {
    const r = Number(d.rate);
    if (!Number.isFinite(r) || r < MIN_RATE || r > MAX_RATE) return `Rate must be ${MIN_RATE} to ${MAX_RATE} per second.`;
  }
  const at = jobRunAt(d, nowSec);
  if (at === null) return d.when.kind === 'in' ? 'Minutes must be 0 or more.' : 'Pick a date and time.';
  if (d.repeat === 'once' && at < nowSec - 60) return 'That time has passed.';
  return null;
}

function repeatOf(d: JobDraft, at: number): Repeat | 'daily' | 'weekdays' | null {
  if (d.repeat === 'once') return null;
  const t = new Date(at * 1000);
  const time = `${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}`;
  return { days: d.repeat === 'daily' ? [0, 1, 2, 3, 4, 5, 6] : [0, 1, 2, 3, 4], time };
}

/** The words a job shows in Up next, for example "Change Okta to 5/s". */
export function jobLabel(d: JobDraft, scenarios: Scenario[]): string {
  const src = d.source ? displayName(d.source) : '';
  const rate = d.rate ? `${Number(d.rate)}/s` : '';
  const extras = [d.level, rate].filter(Boolean).join(', ');
  switch (d.kind) {
    case 'module_start': return `Start ${src}${extras ? ` (${extras})` : ''}`;
    case 'module_stop': return `Stop ${src}`;
    case 'global_start': return `Start every source${extras ? ` (${extras})` : ''}`;
    case 'global_stop': return 'Stop every source';
    case 'rate_change': return `Change ${src || 'every source'} to ${rate}`;
    case 'scenario': return `Run scenario: ${scenarios.find((s) => s.id === d.scenario)?.name ?? d.scenario}`;
  }
}

export function buildJob(d: JobDraft, nowSec: number, scenarios: Scenario[]): NewJob {
  const at = jobRunAt(d, nowSec) ?? nowSec;
  const params: NewJob['params'] = {};
  if (usesSource(d.kind) && d.source) params.name = d.source;
  if (usesLevel(d.kind) && d.level) params.threat_level = d.level;
  if (usesRate(d.kind) && d.rate) params.event_interval = 1 / Number(d.rate);
  if (d.kind === 'scenario') params.scenario_id = d.scenario;
  const repeat = repeatOf(d, at);
  return {
    type: d.kind,
    params,
    label: jobLabel(d, scenarios),
    run_at: at,
    ...(repeat ? { repeat: repeat as Repeat } : {}),
  };
}
