import { useTheme } from '../lib/ThemeProvider';
import { MoonIcon, SunIcon } from './Icons';

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  return (
    <div className="theme-toggle" role="group" aria-label="Theme">
      <button type="button" aria-pressed={theme === 'light'} onClick={() => setTheme('light')}>
        <SunIcon /> Light
      </button>
      <button type="button" aria-pressed={theme === 'dark'} onClick={() => setTheme('dark')}>
        <MoonIcon /> Dark
      </button>
    </div>
  );
}
