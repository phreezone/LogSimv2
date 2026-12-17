import { describe, expect, it } from 'vitest';
import { formatDuration, formatRate } from '../lib/format';

describe('format', () => {
  it('formats durations', () => {
    expect(formatDuration(12)).toBe('12s');
    expect(formatDuration(245)).toBe('4m 05s');
    expect(formatDuration(3 * 3600 + 12 * 60)).toBe('3h 12m');
  });

  it('formats rates with sensible precision', () => {
    expect(formatRate(0.5)).toBe('0.50');
    expect(formatRate(12.34)).toBe('12.3');
    expect(formatRate(1234.4)).toBe('1,234');
  });
});
