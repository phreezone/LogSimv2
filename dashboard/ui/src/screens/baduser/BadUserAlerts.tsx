import { useQuery } from '@tanstack/react-query';
import { Fragment, useState } from 'react';
import { api } from '../../api/client';
import { formatClock } from '../../lib/format';

/** XSIAM alerts naming the user of the current or last Bad User run. */
export function BadUserAlerts() {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const toggle = (url: string) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (!next.delete(url)) next.add(url);
      return next;
    });
  const { data } = useQuery({ queryKey: ['baduser-alerts'], queryFn: api.badUserAlerts, refetchInterval: 10_000 });
  if (!data?.run) return null;
  const { run, alerts } = data;

  return (
    <section className="card" aria-label="Bad User alerts">
      <div className="card-head">
        <h2>Alerts for {run.display_name}</h2>
        <span className="muted small">
          since {formatClock(run.started_at)}{run.ended_at ? ` · run ended ${formatClock(run.ended_at)}` : ''}
        </span>
      </div>
      <p className="muted small">
        XSIAM alerts that name this user or their computer. Normal background activity for the same user
        can raise some of them. Checked every minute; alerts can arrive well after the run.
      </p>
      {!data.configured && <p className="notice">Set XSIAM_API_* in .env to look up alerts.</p>}
      {data.error && <p className="error-text" role="alert">The last alert lookup failed: {data.error}</p>}
      {data.configured && alerts === null && <p className="muted">Looking for alerts…</p>}
      {alerts && alerts.length === 0 && <p className="muted">No alert names this user yet.</p>}
      {alerts && alerts.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Alert time</th>
                <th scope="col">Alert</th>
                <th scope="col">Severity</th>
                <th scope="col">Detected by</th>
                <th scope="col">Matched on</th>
                <th scope="col">Logs</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <Fragment key={a.url}>
                <tr>
                  <td className="mono small">{new Date(a.t * 1000).toLocaleDateString()} {formatClock(a.t)}</td>
                  <td><a href={a.url} target="_blank" rel="noopener noreferrer">{a.name}</a></td>
                  <td>{a.severity.replace(/^SEV_\d+_/, '')}</td>
                  <td>{a.source}</td>
                  <td>{a.matched.join(', ')}</td>
                  <td>
                    {a.logs.length ? (
                      <button type="button" className="link-btn small" aria-expanded={open.has(a.url)} onClick={() => toggle(a.url)}>
                        {open.has(a.url) ? 'Hide' : 'Show'} {a.log_count}
                      </button>
                    ) : (
                      <span className="muted">none</span>
                    )}
                  </td>
                </tr>
                {open.has(a.url) && (
                  <tr>
                    <td colSpan={6}>
                      <div className="small muted">
                        Events XSIAM attached to this alert
                        {a.log_count > a.logs.length ? ` (first ${a.logs.length} of ${a.log_count})` : ''}
                      </div>
                      {a.logs.map((log, i) => (
                        <pre className="sample" key={i}>{JSON.stringify(log, null, 2)}</pre>
                      ))}
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
