import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import type { FireResult } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatCount } from '../../lib/format';
import { useLive } from '../../live/LiveProvider';
import { displayName } from '../sources/catalog';
import { EventLanes } from './EventLanes';
import { FiresChart } from './FiresChart';
import {
  customWindow, FADE_OPTIONS, formatAge, formatWindow, groupByTactic, shortName, topTechniques,
  WINDOW_OPTIONS,
} from './storyLogic';
import { TechniqueDetail } from './TechniqueDetail';
import { TechniqueTile } from './TechniqueTile';
import { useFire, useHourBuckets, useLaneEvents, useNow, useTechniques } from './useStoryboard';

const FADE_KEY = 'logsim.storyboard.fade';
const WINDOW_KEY = 'logsim.storyboard.window';

function stored(key: string, fallback: number): number {
  const v = Number(localStorage.getItem(key));
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

/** Live ATT&CK storyboard: techniques light up when they fire and fade as time passes. */
export function Storyboard() {
  const { status } = useLive();
  const now = useNow();
  const [fadeS, setFadeS] = useState(() => stored(FADE_KEY, 300));
  const [windowS, setWindowS] = useState(() => stored(WINDOW_KEY, 900));
  const [customHours, setCustomHours] = useState('');
  const [showAll, setShowAll] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const techniques = useTechniques();
  const lanes = useLaneEvents(windowS);
  const hour = useHourBuckets();
  const fire = useFire(
    (r: FireResult) =>
      setNotice(
        r.fired
          ? {
              kind: 'ok',
              text: `Fired ${r.event} on ${displayName(r.module ?? '')}${r.alert ? `. Expect: ${r.alert}` : ''}. ${r.log_count ?? 0} log line${r.log_count === 1 ? '' : 's'} sent.`,
            }
          : { kind: 'error', text: `Nothing fired: ${r.reason ?? 'the source returned no event'}.` },
      ),
    (msg) => setNotice({ kind: 'error', text: msg }),
  );

  const data = techniques.data;
  const { columns, unmapped } = useMemo(
    () => groupByTactic(data?.tactics ?? [], data?.techniques ?? [], showAll),
    [data, showAll],
  );
  const top = useMemo(() => topTechniques(data?.techniques ?? []), [data]);
  const current = data?.techniques.find((t) => t.id === selected);
  const seen = (data?.techniques ?? []).filter((t) => t.id !== 'unmapped' && t.count > 0).length;
  const presetWindow = WINDOW_OPTIONS.some((w) => w.seconds === windowS);

  const chooseFade = (s: number) => {
    setFadeS(s);
    localStorage.setItem(FADE_KEY, String(s));
  };
  const chooseWindow = (s: number) => {
    setWindowS(s);
    localStorage.setItem(WINDOW_KEY, String(s));
  };
  const select = (id: string) => setSelected((cur) => (cur === id ? null : id));
  // In the one-column layout the detail sits under the board: bring it into view on a pick.
  const sideRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = sideRef.current;
    if (!selected || !el) return;
    const top = el.getBoundingClientRect().top;
    if (top <= window.innerHeight - 120) return;
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView?.({ behavior: still ? 'auto' : 'smooth', block: 'start' });
  }, [selected]);
  const fireNow = (technique?: string) => {
    setNotice(null);
    fire.mutate({ technique });
  };

  return (
    <div className="storyboard stack">
      <div className="toolbar">
        <span className="small muted">
          {status === 'live' ? 'Live' : status === 'polling' ? 'Updating every few seconds' : 'Connecting…'} ·{' '}
          {seen} technique{seen === 1 ? '' : 's'} seen in 24h
          {data && ` · ATT&CK ${data.attack_version}`}
        </span>
        <span className="grow" />
        <span className="small muted">Fade after</span>
        <div className="segmented compact" role="group" aria-label="Fade after">
          {FADE_OPTIONS.map((f) => (
            <button
              key={f.seconds}
              type="button"
              aria-pressed={fadeS === f.seconds}
              onClick={() => chooseFade(f.seconds)}
            >
              {f.label}
            </button>
          ))}
        </div>
        <button type="button" className="btn" disabled={fire.isPending} onClick={() => fireNow()}>
          {fire.isPending ? 'Firing…' : 'Fire random threat'}
        </button>
      </div>

      {notice && (
        <div className={`banner${notice.kind === 'error' ? ' banner-error' : ''}`} role="status">
          <span>{notice.text}</span>
          <span className="grow" />
          <button type="button" className="link-btn" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </div>
      )}
      {techniques.isError && (
        <div className="banner banner-error" role="alert">
          Can't load techniques: {techniques.error.message}
        </div>
      )}

      <div className="story-grid">
          <section className="card story-board" aria-label="Techniques">
            <div className="card-head">
              <h2>Techniques {showAll ? 'LogSim can produce' : 'seen'}</h2>
              <span className="legend small muted" aria-hidden="true">
                <span className="legend-swatch fresh-just" /> Just fired
                <span className="legend-swatch fresh-recent" /> Recent
                <span className="legend-swatch fresh-stale" /> Going stale
              </span>
              <span className="grow" />
              <div className="segmented compact" role="group" aria-label="Which techniques">
                <button type="button" aria-pressed={!showAll} onClick={() => setShowAll(false)}>
                  Seen in 24h
                </button>
                <button type="button" aria-pressed={showAll} onClick={() => setShowAll(true)}>
                  All
                </button>
              </div>
            </div>
            {data && columns.length === 0 ? (
              <div className="pad notice">
                No technique has fired in the last 24 hours. <Link to="/sources">Start sources</Link>, fire one
                with <strong>Fire random threat</strong>, or switch to <strong>All</strong> to pick one.
              </div>
            ) : (
              <div className="tactics" role="list">
                {columns.map((col) => (
                  <div className="tactic" role="listitem" key={col.tactic.id}>
                    <h3 className="tactic-name small">
                      {col.tactic.name} <span className="muted">{col.techniques.length}</span>
                    </h3>
                    <div className="tactic-tiles">
                      {col.techniques.map((t) => (
                        <TechniqueTile
                          key={t.id}
                          technique={t}
                          now={now}
                          fadeS={fadeS}
                          selected={selected === t.id}
                          onSelect={select}
                        />
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
            {unmapped && unmapped.count > 0 && (
              <div className="pad-x small muted unmapped-row">
                <button
                  type="button"
                  className={`link-btn${selected === 'unmapped' ? ' accent-text' : ''}`}
                  onClick={() => select('unmapped')}
                >
                  Unmapped ×{formatCount(unmapped.count)}
                </button>{' '}
                threats with no single technique (an IPS hit, a blocked URL, a risk score), last{' '}
                {formatAge(unmapped.last_seen, now)}.
              </div>
            )}
          </section>

          <section className="card story-lanes" aria-label="Event lanes">
            <div className="card-head">
              <h2>Event lanes · last {formatWindow(windowS)}</h2>
              <span className="grow" />
              <div className="segmented compact" role="group" aria-label="Event lane window">
                {WINDOW_OPTIONS.map((w) => (
                  <button
                    key={w.seconds}
                    type="button"
                    aria-pressed={windowS === w.seconds}
                    onClick={() => chooseWindow(w.seconds)}
                  >
                    {w.label}
                  </button>
                ))}
              </div>
              <form
                className="inline-field small"
                onSubmit={(e) => {
                  e.preventDefault();
                  const h = Number(customHours);
                  if (customHours && Number.isFinite(h)) chooseWindow(customWindow(h));
                }}
              >
                <label htmlFor="lane-hours" className={presetWindow ? 'muted' : 'accent-text'}>
                  Custom
                </label>
                <input
                  id="lane-hours"
                  className="rate-input"
                  type="number"
                  min={0.25}
                  max={24}
                  step={0.25}
                  placeholder="hours"
                  value={customHours}
                  onChange={(e) => setCustomHours(e.target.value)}
                  aria-label="Custom window in hours, 0.25 to 24"
                />
              </form>
            </div>
            <EventLanes data={lanes.data} highlight={selected} onSelectTechnique={(id) => setSelected(id)} />
          </section>

          <div className="story-bottom">
            <section className="card" aria-label="Fires per 5 minutes">
              <div className="card-head">
                <h2>Technique fires per 5 minutes · last hour</h2>
                <span className="grow" />
                <span className="small muted">{formatCount(hour.data?.total ?? 0)} total</span>
              </div>
              <div className="pad">
                <FiresChart data={hour.data} />
              </div>
            </section>
            <section className="card" aria-label="Most frequent">
              <div className="card-head">
                <h2>Most frequent · 24h</h2>
              </div>
              {top.length ? (
                <ol className="top-list">
                  {top.map((t) => (
                    <li key={t.id}>
                      <button type="button" className="link-btn" onClick={() => setSelected(t.id)}>
                        <span className="mono">{t.id}</span> {shortName(t.name)}
                      </button>
                      <span className="mono muted">{formatCount(t.count)}</span>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="muted pad small">Nothing yet.</p>
              )}
            </section>
          </div>

        <div className="stack story-side" ref={sideRef}>
          <TechniqueDetail
            technique={current}
            now={now}
            firing={fire.isPending}
            onFire={(id) => fireNow(id)}
          />
          <section className="card pad small">
            <strong>Reading the storyboard.</strong> Each tile is a MITRE ATT&amp;CK technique a LogSim
            threat represents. It lights up when that threat fires and fades as time passes, so what is
            bright is happening now. Firing sends real events to your tenant.{' '}
            <DocHint path="using/3-threats-and-scenarios.md">Threats and scenarios</DocHint>
          </section>
        </div>
      </div>
    </div>
  );
}
