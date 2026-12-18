import { describe, expect, it } from 'vitest';
import type { Timeline, TimelineSource } from '../api/types';
import { bucketLabels, buildChart, MAX_LINES } from '../screens/chartLogic';

const src = (benign: number[], threats = benign.map(() => 0), names: string[][] = benign.map(() => [])): TimelineSource => ({
  benign, threats, threat_names: names,
});
const tl = (modules: Record<string, TimelineSource>): Timeline => ({ labels: ['', '', ''], modules });

describe('buildChart', () => {
  it('draws one line per sending source, in events per second', () => {
    const m = buildChart(tl({ okta: src([2, 4, 6]), aws: src([0, 0, 0]), asa: src([10, 0, 0], [2, 0, 0], [['vpn_brute'], [], []]) }));
    expect(m.series.map((s) => s.name)).toEqual(['asa', 'okta']);
    expect(m.series[0].rate).toEqual([6, 0, 0]); // (10 benign + 2 threats) / 2 s
    expect(m.series[0].threatNames[0]).toEqual(['vpn_brute']);
    expect(m.series[1].rate).toEqual([1, 2, 3]);
    expect(m.total).toEqual([7, 2, 3]);
  });

  it('keeps a source on its colour when others start or stop', () => {
    const first = buildChart(tl({ okta: src([1, 1, 1]), asa: src([9, 9, 9]) }));
    const oktaSlot = first.slots.get('okta');
    const second = buildChart(tl({ okta: src([1, 1, 1]), asa: src([0, 0, 0]), zscaler: src([50, 50, 50]) }), first.slots);
    expect(second.slots.get('okta')).toBe(oktaSlot);
    expect(second.slots.has('asa')).toBe(false);
    expect(second.slots.get('zscaler')).toBe(first.slots.get('asa')); // the freed colour is reused
  });

  it('folds sources past the colour limit into Other', () => {
    const mods: Record<string, TimelineSource> = {};
    for (let i = 0; i < MAX_LINES + 2; i++) mods[`s${i}`] = src([i + 1, 0, 0]);
    const m = buildChart(tl(mods));
    expect(m.series).toHaveLength(MAX_LINES + 1);
    const other = m.series[m.series.length - 1];
    expect(other.slot).toBeNull();
    expect(other.name).toBe('Other (2 sources)');
    expect(other.rate[0]).toBe((1 + 2) / 2); // the two quietest
  });

  it('shows nothing when no source sent anything', () => {
    expect(buildChart(tl({ okta: src([0, 0, 0]) })).series).toEqual([]);
  });
});

describe('bucketLabels', () => {
  it('counts back from now in 2-second steps', () => {
    expect(bucketLabels(3)).toEqual(['-4s', '-2s', 'now']);
  });
});
