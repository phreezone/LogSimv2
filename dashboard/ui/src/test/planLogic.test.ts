import { describe, expect, it } from 'vitest';
import type { LaunchResult, Plan, UpcomingItem } from '../api/types';
import {
  describeRepeat, draftRepeat, draftToBody, EMPTY_DRAFT, planToDraft, previewLines, sameRepeat, shortDuration,
  upNext, validateDraft, WEEK_S, weekDays, weekRows, weekStart,
} from '../screens/plans/planLogic';

const plan = (over: Partial<Plan> = {}): Plan => ({
  id: 'p1', name: 'Demo day', description: '', all_sources: false,
  sources: [{ name: 'Okta SSO', threat_level: 'High', event_interval: null }, { name: 'Cisco Duo', threat_level: null, event_interval: null }],
  threat_level: 'Realistic', event_interval: null, run_for: 7200, mode: 'layer', confirm: false,
  created: 1, updated: 1, summary: '', active: null, schedule: [], ...over,
});

describe('plan editor', () => {
  it('round-trips a plan, keeping per-source settings', () => {
    const p = plan({ schedule: [{ job_id: 'j', run_at: 0, repeat: { days: [0, 1, 2, 3, 4], time: '08:00' }, repeat_label: '', skip_next: false }] });
    const d = planToDraft(p);
    expect(d.scheduleKind).toBe('repeat');
    expect(d.rateMode).toBe('keep');
    const body = draftToBody({ ...d, sources: [...d.sources, 'Zscaler Web Gateway'] }, p);
    expect(body.sources[0]).toEqual({ name: 'Okta SSO', threat_level: 'High', event_interval: null });
    expect(body.sources[2]).toEqual({ name: 'Zscaler Web Gateway', threat_level: null, event_interval: null });
    expect(body.event_interval).toBeNull();
    expect(draftRepeat(d)).toEqual({ days: [0, 1, 2, 3, 4], time: '08:00' });
  });

  it('turns a set rate into an interval, and keep-level into null', () => {
    const body = draftToBody({ ...EMPTY_DRAFT, name: ' x ', allSources: true, level: 'keep', rateMode: 'set', rate: 4 });
    expect(body).toMatchObject({ name: 'x', all_sources: true, sources: [], threat_level: null, event_interval: 0.25 });
  });

  it('says what is missing', () => {
    expect(validateDraft(EMPTY_DRAFT)).toMatch(/name/);
    expect(validateDraft({ ...EMPTY_DRAFT, name: 'x' })).toMatch(/source/);
    expect(validateDraft({ ...EMPTY_DRAFT, name: 'x', allSources: true, scheduleKind: 'repeat', days: [] })).toMatch(/day/);
    expect(validateDraft({ ...EMPTY_DRAFT, name: 'x', allSources: true, rateMode: 'set', rate: 0 })).toMatch(/rate/);
    expect(validateDraft({ ...EMPTY_DRAFT, name: 'x', sources: ['Okta SSO'] })).toBeNull();
  });

  it('labels repeats and durations', () => {
    expect(describeRepeat({ days: [0, 1, 2, 3, 4], time: '08:00' })).toBe('Weekdays 08:00');
    expect(describeRepeat({ days: [0, 1, 2, 3, 4, 5, 6], time: '06:30' })).toBe('Daily 06:30');
    expect(describeRepeat({ days: [0, 2], time: '09:00' })).toBe('Mon, Wed 09:00');
    expect(describeRepeat(null)).toBe('Manual');
    expect(sameRepeat({ days: [0], time: '08:00' }, { days: [0], time: '08:00' })).toBe(true);
    expect(sameRepeat(null, { days: [0], time: '08:00' })).toBe(false);
    expect(shortDuration(7200)).toBe('2h');
    expect(shortDuration(5400)).toBe('1h 30m');
    expect(shortDuration(172800)).toBe('2d');
  });
});

describe('launch preview', () => {
  const s = (running: boolean, level: string, iv = 1) => ({ running, threat_level: level, event_interval: iv });
  const pv: LaunchResult = {
    plan_id: 'p1', plan: 'Demo day', mode: 'replace', ends_at: null, running_plans: [], conflicts: ['Windows Event Log'],
    counts: { start: 2, change: 2, leave: 1, stop: 1 },
    rows: [
      { name: 'Okta SSO', action: 'start', before: s(false, 'Realistic'), after: s(true, 'Realistic'), conflict: false },
      { name: 'aws', action: 'start', before: s(false, 'Realistic'), after: s(true, 'Realistic'), conflict: false },
      { name: 'Cisco Duo', action: 'change', before: s(true, 'Benign Traffic Only'), after: s(true, 'Realistic'), conflict: false },
      { name: 'Windows Event Log', action: 'change', before: s(true, 'Extreme'), after: s(true, 'Realistic'), conflict: true },
      { name: 'Linux Auth', action: 'leave', before: s(true, 'Realistic'), after: s(true, 'Realistic'), conflict: false },
      { name: 'Zscaler Web Gateway', action: 'stop', before: s(true, 'Realistic'), after: s(false, 'Realistic'), conflict: false },
    ],
  };

  it('writes the + ~ − = lines', () => {
    const lines = previewLines(pv, (n) => (n === 'aws' ? 'AWS CloudTrail' : n));
    expect(lines.map((l) => l.sym)).toEqual(['+', '~', '−', '=']);
    expect(lines[0].text).toBe('Start 2: Okta SSO, AWS CloudTrail');
    expect(lines[1].text).toBe('Change 2: levels change, rates kept');
    expect(lines[2].text).toBe('Stop 1 not in the plan: Zscaler Web Gateway');
    expect(lines[3].text).toBe('Leave 1 running source as it is');
  });

  it('names a single level change', () => {
    const one = { ...pv, rows: pv.rows.filter((r) => r.name === 'Cisco Duo') };
    expect(previewLines(one)[0].text).toBe('Change 1: Benign Traffic Only → Realistic, rates kept');
  });
});

describe('week view', () => {
  // Thursday 17 Dec 2026, 13:00 local
  const now = new Date(2026, 11, 17, 13, 0).getTime() / 1000;
  const start = weekStart(now);

  it('starts on Monday 00:00 and lists seven days', () => {
    expect(new Date(start * 1000)).toEqual(new Date(2026, 11, 14, 0, 0));
    const days = weekDays(start);
    expect(days.map((d) => d.label)).toEqual(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']);
    expect(days[3].date).toBe(17);
  });

  it('draws plan windows, running plans and other jobs', () => {
    const at = new Date(2026, 11, 18, 8, 0).getTime() / 1000;
    const items: UpcomingItem[] = [
      { job_id: 'j1', at, label: 'Launch "Demo day"', type: 'plan_launch', repeat_label: 'Weekdays 08:00', repeating: true,
        skipped: true, plan_id: 'p1', plan_name: 'Demo day', ends_at: at + 7200 },
      { job_id: 'j2', at: at + 3600, label: 'Run scenario', type: 'scenario', repeat_label: 'Once', repeating: false,
        skipped: false, plan_id: null, plan_name: null, ends_at: null },
      { job_id: 'j3', at: at + WEEK_S, label: 'next week', type: 'scenario', repeat_label: 'Once', repeating: false,
        skipped: false, plan_id: null, plan_name: null, ends_at: null },
    ];
    const rows = weekRows(start, [plan(), plan({ id: 'p2', name: 'Baseline' })], items,
      [{ plan_id: 'p2', name: 'Baseline', started: start - 86400, ends_at: null, mode: 'layer', modules: [] }]);
    expect(rows.map((r) => r.label)).toEqual(['Demo day', 'Baseline', 'Other jobs']);
    const bar = rows[0].bars[0];
    expect(bar.kind).toBe('window');
    expect(bar.skipped).toBe(true);
    expect(bar.from).toBeCloseTo((at - start) / WEEK_S);
    expect(bar.to - bar.from).toBeCloseTo(7200 / WEEK_S);
    expect(rows[1].bars[0]).toMatchObject({ kind: 'open', from: 0, to: 1 });
    expect(rows[2].bars).toHaveLength(1);
  });

  it('lists each job once in Up next', () => {
    const it = (job_id: string, at: number): UpcomingItem => ({ job_id, at, label: job_id, type: 'plan_launch',
      repeat_label: '', repeating: true, skipped: false, plan_id: null, plan_name: null, ends_at: null });
    expect(upNext([it('a', 1), it('a', 2), it('b', 3)]).map((x) => x.job_id)).toEqual(['a', 'b']);
  });
});
