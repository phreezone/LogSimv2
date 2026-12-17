import type { ModuleMetrics } from '../api/types';
import { DocHint } from '../docs/DocHint';
import { formatCount, formatDuration, formatRate } from '../lib/format';
import { useLive, useMetrics } from '../live/LiveProvider';
import { RateChart } from './RateChart';

const STATUS_ORDER: Record<ModuleMetrics['status'], number> = { error: 0, running: 1, stopped: 2 };

export function Overview() {
  const { data, isPending, isError, error } = useMetrics();
  const { history } = useLive();

  if (isPending) return <p className="muted">Loading…</p>;
  if (isError) return <p className="error-text">Could not reach the dashboard API: {error.message}</p>;

  const modules = [...data.per_module].sort(
    (a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || a.name.localeCompare(b.name),
  );
  const runningFor = data.session_start === null ? null : Date.now() / 1000 - data.session_start;

  return (
    <div className="stack">
      <section className="tiles" aria-label="Totals">
        <Tile label="Events per second" value={formatRate(data.total_rate_per_sec)} />
        <Tile label="Sources running" value={`${data.modules_running} of ${data.modules_total}`} />
        <Tile label="Threats sent" value={formatCount(data.total_threats)} />
        <Tile label="Logs sent" value={formatCount(data.total_logs)} sub={runningFor === null ? undefined : `in ${formatDuration(runningFor)}`} />
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Events per second</h2>
          <span className="muted small">last 3 minutes</span>
        </div>
        <RateChart history={history} />
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Sources</h2>
          <DocHint path="using/2-run-modules.md">How starting and pacing works</DocHint>
        </div>
        {data.modules_running === 0 && (
          <p className="notice">
            Nothing is running. Until the Sources screen arrives, start sources from the{' '}
            <a href="/classic">classic dashboard</a>.
          </p>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col">Status</th>
                <th scope="col">Threat level</th>
                <th scope="col" className="num">Events/s</th>
                <th scope="col" className="num">Logs</th>
                <th scope="col" className="num">Threats</th>
                <th scope="col">Last threat</th>
              </tr>
            </thead>
            <tbody>
              {modules.map((m) => (
                <tr key={m.name}>
                  <th scope="row">
                    <div>{m.name}</div>
                    {m.status === 'error' && m.error && <div className="error-text small">{m.error}</div>}
                  </th>
                  <td>
                    <span className={`pill pill-${m.status}`}>{m.status}</span>
                  </td>
                  <td>{m.threat_level}</td>
                  <td className="num mono">{m.status === 'running' ? formatRate(m.rate_per_sec) : '–'}</td>
                  <td className="num mono">{formatCount(m.total_logs)}</td>
                  <td className="num mono">{formatCount(m.total_threats)}</td>
                  <td className="mono small">{m.last_threat || '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      {sub && <div className="tile-sub">{sub}</div>}
    </div>
  );
}
