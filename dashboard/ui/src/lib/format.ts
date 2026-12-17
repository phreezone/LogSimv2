const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
const whole = new Intl.NumberFormat('en');

export function formatCount(n: number): string {
  return n >= 100_000 ? compact.format(n) : whole.format(n);
}

export function formatRate(perSec: number): string {
  if (perSec >= 100) return whole.format(Math.round(perSec));
  if (perSec >= 10) return perSec.toFixed(1);
  return perSec.toFixed(2);
}

/** "3h 12m", "4m 05s", "12s" */
export function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${String(sec).padStart(2, '0')}s`;
  return `${sec}s`;
}
