import { describe, expect, it } from 'vitest';
import { initialTheme } from '../lib/theme';

describe('initialTheme', () => {
  it('uses a saved choice first', () => {
    expect(initialTheme('light', false)).toBe('light');
    expect(initialTheme('dark', true)).toBe('dark');
  });

  it('otherwise follows the system setting', () => {
    expect(initialTheme(null, true)).toBe('light');
    expect(initialTheme('garbage', false)).toBe('dark');
  });
});
