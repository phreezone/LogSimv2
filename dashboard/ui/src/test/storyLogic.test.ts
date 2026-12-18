import { describe, expect, it } from 'vitest';
import type { TechniqueStat } from '../api/types';
import {
  bucketLabels, customWindow, formatAge, formatWindow, freshness, groupByTactic, shortName,
  tileOpacity, topTechniques,
} from '../screens/storyboard/storyLogic';

const tech = (id: string, tactic_id: string, count: number, last_seen: number | null): TechniqueStat => ({
  id, name: `Parent: ${id} name`, tactic: '', tactic_id, url: null, count, count_window: 0, last_seen,
  seen_sources: [], seen_threats: [], sources: [], fireable: 1,
});

describe('fading', () => {
  it('moves from just fired to faded over the fade time', () => {
    expect(freshness(1000, 1010, 300)).toBe('just');
    expect(freshness(1000, 1100, 300)).toBe('recent');
    expect(freshness(1000, 1250, 300)).toBe('stale');
    expect(freshness(1000, 1400, 300)).toBe('faded');
    expect(freshness(null, 1400, 300)).toBe('never');
  });

  it('dims tiles with age and floors them once faded', () => {
    expect(tileOpacity(1000, 1000, 300)).toBe(1);
    expect(tileOpacity(1000, 1150, 300)).toBeCloseTo(0.75);
    expect(tileOpacity(1000, 2000, 300)).toBe(0.38);
    expect(tileOpacity(null, 2000, 300)).toBe(0.38);
  });

  it('says how long ago', () => {
    expect(formatAge(1000, 1001)).toBe('now');
    expect(formatAge(1000, 1042)).toBe('42s ago');
    expect(formatAge(1000, 1000 + 7 * 60)).toBe('7m ago');
    expect(formatAge(1000, 1000 + 3 * 3600)).toBe('3h ago');
    expect(formatAge(null, 1000)).toBe('not in 24h');
  });
});

describe('lane window', () => {
  it('clamps a custom window to 15 minutes to 24 hours', () => {
    expect(customWindow(0.1)).toBe(900);
    expect(customWindow(2.5)).toBe(9000);
    expect(customWindow(30)).toBe(86400);
    expect(customWindow(Number.NaN)).toBe(3600);
  });

  it('labels windows and chart buckets', () => {
    expect(formatWindow(900)).toBe('15m');
    expect(formatWindow(5400)).toBe('1h 30m');
    expect(formatWindow(86400)).toBe('24h');
    expect(bucketLabels(12, 300)[0]).toBe('-60m');
    expect(bucketLabels(12, 300)[11]).toBe('-5m');
  });
});

describe('grouping', () => {
  const tactics = [{ id: 'TA0001', name: 'Initial Access' }, { id: 'TA0006', name: 'Credential Access' }];
  const all = [
    tech('T1078.004', 'TA0001', 3, 100),
    tech('T1110.003', 'TA0006', 9, 50),
    tech('T1110.001', 'TA0006', 2, 200),
    tech('T1558.003', 'TA0006', 0, null),
    tech('unmapped', '', 4, 300),
  ];

  it('puts seen techniques in kill-chain columns, most recent first', () => {
    const { columns, unmapped } = groupByTactic(tactics, all, false);
    expect(columns.map((c) => c.tactic.name)).toEqual(['Initial Access', 'Credential Access']);
    expect(columns[1].techniques.map((t) => t.id)).toEqual(['T1110.001', 'T1110.003']);
    expect(unmapped?.count).toBe(4);
  });

  it('shows unfired techniques only when asked, and drops empty columns', () => {
    expect(groupByTactic(tactics, all, true).columns[1].techniques).toHaveLength(3);
    expect(groupByTactic(tactics, [tech('T1558.003', 'TA0006', 0, null)], false).columns).toEqual([]);
  });

  it('ranks the most frequent, unmapped left out', () => {
    expect(topTechniques(all, 2).map((t) => t.id)).toEqual(['T1110.003', 'T1078.004']);
  });

  it('shortens sub-technique names', () => {
    expect(shortName('Brute Force: Password Spraying')).toBe('Password Spraying');
    expect(shortName('Network Sniffing')).toBe('Network Sniffing');
  });
});
