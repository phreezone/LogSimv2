import type { HealthAlert, ModuleMetrics } from '../api/types';

export interface AppAlert {
  id: string;
  tone: 'warn' | 'error';
  title: string;
  body: string;
  /** Where "Open" goes. */
  to: string;
}

export function healthAlertToApp(a: HealthAlert, n: number): AppAlert {
  const error = a.to === 'error';
  return {
    id: `health-${a.group}-${a.check}-${n}`,
    tone: error ? 'error' : 'warn',
    title: `${error ? 'Health check failed' : 'Health warning'}: ${a.group}`,
    body: a.detail ? `${a.check}: ${a.detail}` : a.check,
    to: '/health',
  };
}

/**
 * Sources that went into error since the last look. The first look only records
 * statuses, so a page load does not alert on errors that were already there.
 */
export function newModuleErrors(prev: Map<string, string> | null, modules: ModuleMetrics[]): ModuleMetrics[] {
  if (!prev) return [];
  return modules.filter((m) => m.status === 'error' && prev.get(m.name) !== undefined && prev.get(m.name) !== 'error');
}

export const MAX_ALERTS = 4;

export function pushAlerts(list: AppAlert[], add: AppAlert[]): AppAlert[] {
  return [...add.reverse(), ...list].slice(0, MAX_ALERTS);
}
