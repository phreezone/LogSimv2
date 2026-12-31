import type { TechniqueStat } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatClock, formatCount } from '../../lib/format';
import { displayName } from '../sources/catalog';
import { formatAge } from './storyLogic';
import { useAlert, useSample } from './useStoryboard';

interface Props {
  technique: TechniqueStat | undefined;
  now: number;
  firing: boolean;
  onFire: (id: string) => void;
}

/** The selected technique: where it comes from, the last raw event, and a Fire button. */
export function TechniqueDetail({ technique: t, now, firing, onFire }: Props) {
  const sample = useSample(t?.id ?? null, t?.last_seen);
  const alert = useAlert(t?.id ?? null, t?.last_seen).data;

  if (!t) {
    return (
      <section className="card detail" aria-label="Selected technique">
        <div className="card-head">
          <h2>Selected technique</h2>
        </div>
        <p className="muted pad">
          Select a tile to see which sources produce it, the last event LogSim sent for it, and
          to fire it now.
        </p>
      </section>
    );
  }

  const unmapped = t.id === 'unmapped';
  return (
    <section className="card detail" aria-label="Selected technique">
      <div className="card-head">
        <h2>Selected technique</h2>
      </div>
      <div className="pad stack">
        <div>
          <div className="mono accent-text">{unmapped ? 'Unmapped' : t.id}</div>
          <div className="detail-name">{unmapped ? 'Threats with no single technique' : t.name}</div>
          {t.tactic && <div className="small muted">{t.tactic}</div>}
        </div>
        <dl className="facts">
          <div>
            <dt>Fired, last 24h</dt>
            <dd className="mono">{formatCount(t.count)}</dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd>{t.last_seen ? `${formatAge(t.last_seen, now)} (${formatClock(t.last_seen)})` : 'Not in 24 hours'}</dd>
            {t.last_seen && alert && (
              <dd className="small">
                {alert.url ? (
                  <>
                    <a href={alert.url} target="_blank" rel="noopener noreferrer">
                      Last alert in XSIAM ({formatClock(alert.t)}) ↗
                    </a>
                    <div className="muted">
                      {alert.name}
                      {alert.by === 'technique' && ` · matched by technique ${t.id} only, so it may not be from LogSim`}
                    </div>
                  </>
                ) : (
                  <span className="muted">
                    {alert.configured ? 'No XSIAM alert found yet' : 'Set XSIAM_API_* in .env to link alerts'}
                  </span>
                )}
              </dd>
            )}
          </div>
        </dl>
        {t.seen_sources.length > 0 && (
          <div>
            <div className="small muted">Fired by</div>
            <div className="chips">
              {t.seen_sources.map((s) => (
                <span className="chip" key={s.module}>
                  {displayName(s.module)} <span className="muted">×{formatCount(s.count)}</span>
                </span>
              ))}
            </div>
          </div>
        )}
        {!unmapped && (
          <div>
            <div className="small muted">Produced by</div>
            <div className="small">{t.sources.map(displayName).join(', ') || 'No installed source'}</div>
          </div>
        )}
        {!unmapped && (
          <button
            type="button"
            className="btn btn-primary"
            disabled={firing || t.fireable === 0}
            onClick={() => onFire(t.id)}
            title={t.fireable === 0 ? 'Its threats run only in long-running sessions' : undefined}
          >
            {firing ? 'Firing…' : 'Fire this technique now'}
          </button>
        )}
        {!unmapped && t.fireable === 0 && (
          <p className="small muted">None of its threats can be fired on demand; they run in long-running sessions.</p>
        )}
        <div>
          <div className="small muted">Sample event</div>
          {sample.data ? (
            <>
              <div className="small">
                {displayName(sample.data.module)} · <span className="mono">{sample.data.threat}</span> ·{' '}
                {formatClock(sample.data.t)}
              </div>
              <pre className="sample">{sample.data.text}</pre>
              <p className="small muted">The last log line LogSim sent for it. Values change with every event.</p>
            </>
          ) : (
            <p className="small muted">{t.last_seen ? 'Loading…' : 'Nothing sent for it yet.'}</p>
          )}
        </div>
        <div className="row small">
          {t.url && (
            <a href={t.url} target="_blank" rel="noreferrer">
              View on attack.mitre.org ↗
            </a>
          )}
          <span className="grow" />
          <DocHint path="using/3-threats-and-scenarios.md">Threats guide</DocHint>
        </div>
      </div>
    </section>
  );
}
