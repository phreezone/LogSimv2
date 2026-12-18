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

/** Rate in calls per second for an event_interval (seconds between calls). */
export function rateOf(eventInterval: number): number {
  return eventInterval > 0 ? 1 / eventInterval : 0;
}

/** "14:05" today, "Thu 08:00" on another day. */
export function formatClock(unixSeconds: number, now: Date = new Date()): string {
  const d = new Date(unixSeconds * 1000);
  const hm = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  return d.toDateString() === now.toDateString()
    ? hm
    : `${d.toLocaleDateString('en-GB', { weekday: 'short' })} ${hm}`;
}

/** "1h 12m left", "45s left" */
export function formatLeft(seconds: number): string {
  return `${formatDuration(Math.max(0, seconds))} left`;
}
