import type {
  ActivePlan, LaunchResult, LaunchRow, Plan, PlanBody, PlanMode, Repeat, UpcomingItem,
} from '../../api/types';
import { formatRate, rateOf } from '../../lib/format';

export const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
export const WEEKDAYS = [0, 1, 2, 3, 4];
export const DAILY = [0, 1, 2, 3, 4, 5, 6];
export const WEEK_S = 7 * 86400;

export const RUN_FOR_OPTIONS: { label: string; seconds: number }[] = [
  { label: '30 minutes', seconds: 1800 },
  { label: '1 hour', seconds: 3600 },
  { label: '2 hours', seconds: 7200 },
  { label: '4 hours', seconds: 14400 },
  { label: '9 hours (a working day)', seconds: 32400 },
  { label: '24 hours', seconds: 86400 },
];

/** The plan editor's form. */
export interface PlanDraft {
  name: string;
  description: string;
  allSources: boolean;
  sources: string[];
  level: string | 'keep';
  rateMode: 'keep' | 'set';
  rate: number;
  runFor: number | null;
  mode: PlanMode;
  confirm: boolean;
  scheduleKind: 'manual' | 'repeat';
  days: number[];
  time: string;
}

export const EMPTY_DRAFT: PlanDraft = {
  name: '', description: '', allSources: false, sources: [], level: 'Realistic', rateMode: 'keep',
  rate: 1, runFor: null, mode: 'layer', confirm: false, scheduleKind: 'manual', days: WEEKDAYS,
  time: '08:00',
};

export function planToDraft(plan: Plan): PlanDraft {
  const repeat = plan.schedule.find((s) => s.repeat)?.repeat ?? null;
  return {
    name: plan.name,
    description: plan.description,
    allSources: plan.all_sources,
    sources: plan.sources.map((s) => s.name),
    level: plan.threat_level ?? 'keep',
    rateMode: plan.event_interval ? 'set' : 'keep',
    rate: plan.event_interval ? rateOf(plan.event_interval) : 1,
    runFor: plan.run_for,
    mode: plan.mode,
    confirm: plan.confirm,
    scheduleKind: repeat ? 'repeat' : 'manual',
    days: repeat?.days ?? WEEKDAYS,
    time: repeat?.time ?? '08:00',
  };
}

/** Why the draft can't be saved yet, or null. */
export function validateDraft(d: PlanDraft): string | null {
  if (!d.name.trim()) return 'Give the plan a name.';
  if (d.name.trim().length > 80) return 'Keep the name to 80 characters.';
  if (!d.allSources && d.sources.length === 0) return 'Pick at least one source.';
  if (d.rateMode === 'set' && !(d.rate > 0 && d.rate <= 10000)) return 'The rate must be between 0 and 10,000 per second.';
  if (d.scheduleKind === 'repeat') {
    if (d.days.length === 0) return 'Pick at least one day.';
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(d.time)) return 'Pick a start time.';
  }
  return null;
}

/** The body for POST/PUT /plans. Per-source settings from an earlier save are kept. */
export function draftToBody(d: PlanDraft, previous?: Plan): PlanBody {
  const old = new Map((previous?.sources ?? []).map((s) => [s.name, s]));
  return {
    name: d.name.trim(),
    description: d.description.trim(),
    all_sources: d.allSources,
    sources: d.allSources
      ? []
      : d.sources.map((name) => old.get(name) ?? { name, threat_level: null, event_interval: null }),
    threat_level: d.level === 'keep' ? null : d.level,
    event_interval: d.rateMode === 'set' ? 1 / d.rate : null,
    run_for: d.runFor,
    mode: d.mode,
    confirm: d.confirm,
  };
}

export function draftRepeat(d: PlanDraft): Repeat | null {
  return d.scheduleKind === 'repeat' ? { days: [...d.days].sort((a, b) => a - b), time: d.time } : null;
}

export function sameRepeat(a: Repeat | null | undefined, b: Repeat | null | undefined): boolean {
  if (!a || !b) return !a && !b;
  return a.time === b.time && a.days.join() === b.days.join();
}

/** "Weekdays 08:00", "Mon, Wed 09:30", "Manual". */
export function describeRepeat(r: Repeat | null | undefined): string {
  if (!r) return 'Manual';
  const days = r.days.join();
  const when = days === DAILY.join() ? 'Daily' : days === WEEKDAYS.join() ? 'Weekdays'
    : days === '5,6' ? 'Weekends' : r.days.map((d) => DAY_NAMES[d]).join(', ');
  return `${when} ${r.time}`;
}

/** "2h", "1h 30m", "45m", "2d". */
export function shortDuration(seconds: number): string {
  const s = Math.round(seconds);
  if (s >= 86400 && s % 86400 === 0) return `${s / 86400}d`;
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  if (h) return m ? `${h}h ${m}m` : `${h}h`;
  return `${Math.max(1, m)}m`;
}

// ── Launch preview ────────────────────────────────────────────────────────────────

export interface PreviewLine {
  sym: '+' | '~' | '=' | '−' | '!';
  kind: 'start' | 'change' | 'leave' | 'stop' | 'conflict';
  text: string;
  names: string[];
}

const listNames = (names: string[], short: (n: string) => string, max = 4) =>
  names.length <= max ? names.map(short).join(', ')
    : `${names.slice(0, max).map(short).join(', ')} and ${names.length - max} more`;

function changeWords(rows: LaunchRow[]): string {
  const levels = new Set(rows.map((r) => `${r.before.threat_level} → ${r.after.threat_level}`)
    .filter((_x, i) => rows[i].before.threat_level !== rows[i].after.threat_level));
  const rates = rows.some((r) => r.before.event_interval !== r.after.event_interval);
  const parts: string[] = [];
  if (levels.size === 1) parts.push([...levels][0]);
  else if (levels.size > 1) parts.push('levels change');
  parts.push(rates ? 'rates change' : 'rates kept');
  return parts.join(', ');
}

/** The "What will change" lines of the launch sheet. */
export function previewLines(pv: LaunchResult, short: (n: string) => string = (n) => n): PreviewLine[] {
  const by = (a: LaunchRow['action']) => pv.rows.filter((r) => r.action === a && !r.kept);
  const lines: PreviewLine[] = [];
  const start = by('start');
  const change = by('change');
  const stop = by('stop');
  // Only running sources are worth a line: stopped ones outside the plan simply stay stopped.
  const leave = pv.rows.filter((r) => r.action === 'leave' && r.before.running);
  if (start.length) {
    lines.push({ sym: '+', kind: 'start', names: start.map((r) => r.name),
      text: `Start ${start.length}: ${listNames(start.map((r) => r.name), short)}` });
  }
  if (change.length) {
    lines.push({ sym: '~', kind: 'change', names: change.map((r) => r.name),
      text: `Change ${change.length}: ${changeWords(change)}` });
  }
  if (stop.length) {
    lines.push({ sym: '−', kind: 'stop', names: stop.map((r) => r.name),
      text: `Stop ${stop.length} not in the plan: ${listNames(stop.map((r) => r.name), short)}` });
  }
  if (leave.length) {
    lines.push({ sym: '=', kind: 'leave', names: leave.map((r) => r.name),
      text: `Leave ${leave.length} running ${leave.length === 1 ? 'source as it is' : 'sources as they are'}` });
  }
  return lines;
}

/** Running sources the plan would turn down: the "Keep your setting?" questions. */
export function conflictRows(pv: LaunchResult): LaunchRow[] {
  return pv.rows.filter((r) => r.conflict);
}

export function rateText(eventInterval: number): string {
  return `${formatRate(rateOf(eventInterval))}/s`;
}

// ── Week view ─────────────────────────────────────────────────────────────────────

/** Monday 00:00 (local) of the week holding `now`, in unix seconds. */
export function weekStart(nowSec: number): number {
  const d = new Date(nowSec * 1000);
  const back = (d.getDay() + 6) % 7; // Mon=0
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - back);
  return d.getTime() / 1000;
}

/** The seven days of the week from `start`: label and start time (DST-safe). */
export function weekDays(start: number): { label: string; date: number; at: number }[] {
  return DAY_NAMES.map((label, i) => {
    const d = new Date(start * 1000);
    d.setDate(d.getDate() + i);
    return { label, date: d.getDate(), at: d.getTime() / 1000 };
  });
}

export interface WeekBar {
  key: string;
  from: number; // fraction of the week, 0-1
  to: number;
  kind: 'running' | 'window' | 'open' | 'point';
  skipped: boolean;
  title: string;
}

export interface WeekRow {
  key: string;
  label: string;
  planId: string | null;
  bars: WeekBar[];
}

const clamp01 = (x: number) => Math.min(1, Math.max(0, x));

/**
 * One row per plan (plans with nothing this week included, so the view lists every plan)
 * and one row for other jobs. Bars are fractions of the week from `start`.
 */
export function weekRows(start: number, plans: Plan[], items: UpcomingItem[], active: ActivePlan[],
                         clock: (t: number) => string = String): WeekRow[] {
  const end = start + WEEK_S;
  const frac = (t: number) => clamp01((t - start) / WEEK_S);
  const rows = new Map<string, WeekRow>();
  for (const p of plans) rows.set(p.id, { key: p.id, label: p.name, planId: p.id, bars: [] });
  const other: WeekRow = { key: 'other', label: 'Other jobs', planId: null, bars: [] };

  for (const a of active) {
    const row = rows.get(a.plan_id);
    if (!row) continue;
    row.bars.push({
      key: `active-${a.plan_id}`, from: frac(a.started), to: frac(a.ends_at ?? end),
      kind: a.ends_at ? 'running' : 'open', skipped: false,
      title: `${a.name}: running${a.ends_at ? ` until ${clock(a.ends_at)}` : ', until stopped'}`,
    });
  }
  for (const it of items) {
    if (it.at >= end || it.type === 'plan_end') continue;
    const row = it.plan_id ? rows.get(it.plan_id) : undefined;
    if (row && it.type === 'plan_launch') {
      row.bars.push({
        key: `${it.job_id}-${it.at}`, from: frac(it.at), to: frac(it.ends_at ?? end),
        kind: it.ends_at ? 'window' : 'open', skipped: it.skipped,
        title: `${it.label} ${clock(it.at)}${it.ends_at ? `–${clock(it.ends_at)}` : ', until stopped'}${it.skipped ? ' (skipped)' : ''}`,
      });
    } else {
      other.bars.push({
        key: `${it.job_id}-${it.at}`, from: frac(it.at), to: frac(it.at), kind: 'point',
        skipped: it.skipped, title: `${it.label} ${clock(it.at)}${it.skipped ? ' (skipped)' : ''}`,
      });
    }
  }
  const out = [...rows.values()];
  if (other.bars.length) out.push(other);
  return out;
}

/** Up next: the soonest runs, with what each will do. plan_end rows read "… ends". */
export function upNext(items: UpcomingItem[], limit = 6): UpcomingItem[] {
  const seen = new Set<string>();
  const out: UpcomingItem[] = [];
  for (const it of items) {
    // One row per job: its next run. A repeating job shows again only after that.
    if (seen.has(it.job_id)) continue;
    seen.add(it.job_id);
    out.push(it);
    if (out.length >= limit) break;
  }
  return out;
}
