import { describe, expect, it } from 'vitest';
import type { ModuleMetrics } from '../api/types';
import {
  buildStartRequest, DEFAULT_SHEET, estimateCalls, submitLabel, validate, type SheetState,
} from '../screens/sources/sheetLogic';

const mod = (name: string, status: ModuleMetrics['status'], event_interval = 1): ModuleMetrics => ({
  name, description: '', status, error: null, threat_level: 'Realistic', total_logs: 0, total_threats: 0,
  rate_per_sec: 0, last_threat: null, event_interval, stop_at: null, threat_breakdown: {}, on_demand_threats: 0,
});
const NOW = 1_800_000_000;

describe('start sheet', () => {
  const mods = [mod('A', 'stopped'), mod('B', 'running', 0.5), mod('C', 'running', 2)];

  it('keeps everything by default and only starts the stopped ones', () => {
    expect(buildStartRequest(['A', 'B'], DEFAULT_SHEET)).toEqual({ names: ['A', 'B'], action: 'start' });
    expect(submitLabel(mods, DEFAULT_SHEET)).toBe('Start 1');
  });

  it('counts running sources as updates once something changes', () => {
    const s: SheetState = { ...DEFAULT_SHEET, level: 'Elevated' };
    expect(submitLabel(mods, s)).toBe('Start 1 · update 2');
    expect(submitLabel(mods.slice(1), s)).toBe('Update 2');
    expect(submitLabel(mods.slice(1), DEFAULT_SHEET)).toBe('Nothing to change');
  });

  it('turns a set rate into an interval and a duration into stop_after', () => {
    const s: SheetState = { ...DEFAULT_SHEET, rateMode: 'set', rate: 4, runFor: { kind: 'duration', seconds: 7200 } };
    expect(buildStartRequest(['A'], s)).toEqual({ names: ['A'], action: 'start', event_interval: 0.25, stop_after: 7200 });
  });

  it('sends stop_at for "until a time" when starting now', () => {
    const s: SheetState = { ...DEFAULT_SHEET, runFor: { kind: 'until', at: NOW + 3600 } };
    expect(buildStartRequest(['A'], s)).toMatchObject({ stop_at: NOW + 3600 });
  });

  it('counts a scheduled run time from the scheduled start', () => {
    const s: SheetState = { ...DEFAULT_SHEET, when: { kind: 'at', at: NOW + 600 }, runFor: { kind: 'until', at: NOW + 4200 } };
    expect(buildStartRequest(['A'], s)).toEqual({ names: ['A'], action: 'start', start_at: NOW + 600, stop_after: 3600 });
    expect(submitLabel(mods, s)).toMatch(/^Schedule 3 for /);
  });

  it('rejects times in the past and impossible rates', () => {
    expect(validate({ ...DEFAULT_SHEET, when: { kind: 'at', at: NOW - 1 } }, NOW)).toMatch(/past/);
    expect(validate({ ...DEFAULT_SHEET, runFor: { kind: 'until', at: NOW - 5 } }, NOW)).toMatch(/after the start/);
    expect(validate({ ...DEFAULT_SHEET, rateMode: 'set', rate: 0 }, NOW)).toMatch(/Rate/);
    expect(validate({ ...DEFAULT_SHEET, rateMode: 'set', rate: 20_000 }, NOW)).toMatch(/Rate/);
    expect(validate(DEFAULT_SHEET, NOW)).toBeNull();
  });

  it('estimates calls from each rate, or the set rate', () => {
    expect(estimateCalls(mods, DEFAULT_SHEET, NOW)).toEqual({ perSec: 3.5, total: 12600, perHour: true });
    const s: SheetState = { ...DEFAULT_SHEET, rateMode: 'set', rate: 1, runFor: { kind: 'duration', seconds: 60 } };
    expect(estimateCalls(mods, s, NOW)).toEqual({ perSec: 3, total: 180, perHour: false });
  });
});
