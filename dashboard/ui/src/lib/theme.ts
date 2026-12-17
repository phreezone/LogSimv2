export type Theme = 'dark' | 'light';

export const THEME_STORAGE_KEY = 'logsim-theme';

/** A saved choice wins; otherwise follow the system setting. */
export function initialTheme(stored: string | null, prefersLight: boolean): Theme {
  if (stored === 'dark' || stored === 'light') return stored;
  return prefersLight ? 'light' : 'dark';
}

export function readCssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
