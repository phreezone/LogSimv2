import { Fragment, type ReactNode, useState } from 'react';
import { Link } from 'react-router-dom';
import type { ModuleMetrics } from '../api/types';
import { DocHint } from '../docs/DocHint';
import { formatCount, formatDuration, formatRate } from '../lib/format';
import { useMetrics } from '../live/LiveProvider';
import { RateChart } from './RateChart';

const STATUS_ORDER: Record<ModuleMetrics['status'], number> = { error: 0, running: 1, stopped: 2 };

export function Overview() {
  const { data, isPending, isError, error } = useMetrics();
  const [open, setOpen] = useState<string | null>(null);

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
        <Tile
          label="Threats sent"
          value={formatCount(data.total_threats)}
        />
        <Tile label="Logs sent" value={formatCount(data.total_logs)} sub={runningFor === null ? undefined : `in ${formatDuration(runningFor)}`} />
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Events per second by source</h2>
          <span className="muted small">last 2 minutes · dots mark threats</span>
        </div>
        <RateChart />
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Sources</h2>
          <DocHint path="using/2-run-modules.md">How starting and pacing works</DocHint>
        </div>
        {data.modules_running === 0 && (
          <p className="notice">
            Nothing is running. Start sources on the <Link to="/sources">Sources</Link> screen.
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
                <Fragment key={m.name}>
                <tr>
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
                  <td className="num mono">
                    {Object.keys(m.threat_breakdown ?? {}).length > 0 ? (
                      <button
                        type="button"
                        className="link-btn mono"
                        aria-expanded={open === m.name}
                        aria-label={`${formatCount(m.total_threats)} threats from ${m.name}: ${open === m.name ? 'hide' : 'show'} by type`}
                        onClick={() => setOpen(open === m.name ? null : m.name)}
                      >
                        {formatCount(m.total_threats)}
                      </button>
                    ) : (
                      formatCount(m.total_threats)
                    )}
                  </td>
                  <td className="mono small">
                    {m.last_threat && m.last_threat_url ? (
                      <a href={m.last_threat_url} target="_blank" rel="noopener noreferrer">
                        {m.last_threat}
                      </a>
                    ) : (
                      m.last_threat || '–'
                    )}
                  </td>
                </tr>
                {open === m.name && (
                  <tr className="breakdown-row">
                    <td colSpan={7}>
                      <ThreatBreakdown breakdown={m.threat_breakdown} />
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/** Threats sent by one source, by type, largest first (the classic card's breakdown bars). */
export function ThreatBreakdown({ breakdown }: { breakdown: Record<string, number> }) {
  const entries = Object.entries(breakdown).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const max = entries[0]?.[1] ?? 1;
  return (
    <ul className="bars" aria-label="Threats by type">
      {entries.map(([name, count]) => (
        <li key={name}>
          <span className="bar-name mono small" title={name}>{name}</span>
          <span className="bar-track" aria-hidden="true">
            <span className="bar-fill" style={{ width: `${((count / max) * 100).toFixed(1)}%` }} />
          </span>
          <span className="num mono small">{formatCount(count)}</span>
        </li>
      ))}
    </ul>
  );
}

function Tile({ label, value, sub }: { label: string; value: ReactNode; sub?: string }) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      {sub && <div className="tile-sub">{sub}</div>}
    </div>
  );
}
