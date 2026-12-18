import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import { useMetrics } from '../live/LiveProvider';
import { displayName } from '../screens/sources/catalog';
import { healthAlertToApp, newModuleErrors, pushAlerts, type AppAlert } from './alertLogic';
import { CloseIcon } from './Icons';

function desktop(a: AppAlert) {
  if (typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  try {
    new Notification(a.title, { body: a.body });
  } catch {
    // some browsers only allow notifications from a service worker
  }
}

/** Health checks that got worse, and sources that fell into error, as in-app alerts. */
export function Alerts() {
  const [alerts, setAlerts] = useState<AppAlert[]>([]);
  const seen = useRef(0);
  const prev = useRef<Map<string, string> | null>(null);
  const metrics = useMetrics();

  const health = useQuery({ queryKey: ['health-alerts'], queryFn: api.healthAlerts, refetchInterval: 10_000, gcTime: 0 });
  useEffect(() => {
    const list = health.data?.alerts ?? [];
    if (!list.length) return;
    const add = list.map((a) => healthAlertToApp(a, ++seen.current));
    add.forEach(desktop);
    setAlerts((cur) => pushAlerts(cur, add));
  }, [health.data]);

  useEffect(() => {
    const mods = metrics.data?.per_module;
    if (!mods) return;
    const failed = newModuleErrors(prev.current, mods);
    prev.current = new Map(mods.map((m) => [m.name, m.status]));
    if (!failed.length) return;
    const add: AppAlert[] = failed.map((m) => ({
      id: `module-${m.name}-${++seen.current}`,
      tone: 'error',
      title: `${displayName(m.name)} stopped with an error`,
      body: m.error || 'The source hit an error.',
      to: '/sources',
    }));
    add.forEach(desktop);
    setAlerts((cur) => pushAlerts(cur, add));
  }, [metrics.data]);

  if (!alerts.length) return null;
  const dismiss = (id: string) => setAlerts((cur) => cur.filter((a) => a.id !== id));
  return (
    <div className="alerts" role="status" aria-live="polite">
      {alerts.map((a) => (
        <div key={a.id} className={`alert alert-${a.tone}`}>
          <div className="alert-text">
            <strong>{a.title}</strong>
            <span className="small">{a.body}</span>
          </div>
          <Link to={a.to} className="link-btn small" onClick={() => dismiss(a.id)}>Open</Link>
          <button type="button" className="icon-btn" aria-label="Dismiss" onClick={() => dismiss(a.id)}>
            <CloseIcon />
          </button>
        </div>
      ))}
    </div>
  );
}
