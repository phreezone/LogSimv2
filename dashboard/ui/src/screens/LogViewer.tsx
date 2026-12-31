import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { LogLine } from '../api/types';
import { formatClock, formatCount, formatUtcOffset } from '../lib/format';

export const MAX_LINES = 20_000;
const ROW = 20;        // px; every log is one row, so only the rows in view are drawn
const HEIGHT = 560;
const OVERSCAN = 40;   // rows drawn beyond the view, so a moving view never shows a gap
const TICK_MS = 100;   // a poll's lines are let in a few at a time, over about a second

/** The logs being sent, live. Nothing is stored: at most MAX_LINES are held in the page. */
export function LogViewer() {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState('');
  const [skipped, setSkipped] = useState(0);
  const [error, setError] = useState('');
  const [scroll, setScroll] = useState(0);
  const last = useRef(0);
  const [following, setFollowing] = useState(true);   // roll with the newest line
  const follow = useRef(true);
  const box = useRef<HTMLDivElement>(null);
  const pending = useRef<LogLine[]>([]);               // received, not yet on screen
  const before = useRef({ length: 0, newest: 0 });

  const setFollow = (on: boolean) => {
    follow.current = on;
    setFollowing(on);
  };

  useEffect(() => {
    if (paused) return;
    let stopped = false;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const res = await api.logs(last.current);
        if (stopped) return;
        const restarted = res.last < last.current;
        last.current = res.last;
        setError('');
        if (res.skipped) setSkipped((n) => n + res.skipped);
        if (restarted) {
          pending.current = [];
          setLines(res.lines);
        } else if (res.lines.length) {
          pending.current = pending.current.concat(res.lines).slice(-MAX_LINES);
        }
      } catch (e) {
        if (!stopped) setError((e as Error).message);
      }
      if (!stopped) timer = window.setTimeout(poll, 1000);
    };
    void poll();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [paused]);

  useEffect(() => {
    if (paused) return;
    const id = window.setInterval(() => {
      const waiting = pending.current;
      if (!waiting.length) return;
      // The first batch fills the page at once; after that the lines roll in, oldest first.
      const take = before.current.length === 0 ? waiting.length : Math.ceil(waiting.length / 10);
      const next = waiting.splice(0, take);
      setLines((cur) => cur.concat(next).slice(-MAX_LINES));
    }, TICK_MS);
    return () => window.clearInterval(id);
  }, [paused]);

  const shown = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const found = q ? lines.filter((l) => [l.source, l.dataset ?? '', l.log].some((v) => v.toLowerCase().includes(q))) : lines;
    return [...found].reverse();   // newest on top
  }, [lines, filter]);

  // Newest first. Lines arrive above the ones on screen: push the view down by their height,
  // so it stays on the same rows (when the user has scrolled away) or can glide up to them.
  useLayoutEffect(() => {
    const el = box.current;
    const prev = before.current;
    let added = 0;
    while (added < shown.length && shown[added].n > prev.newest) added += 1;
    if (el && prev.length && added > 0) el.scrollTop += added * ROW;
    before.current = { length: shown.length, newest: shown.length ? shown[0].n : 0 };
  }, [shown]);

  // Glide up to the newest line a little each frame, so the page rolls down.
  useEffect(() => {
    let frame = 0;
    const roll = () => {
      const el = box.current;
      if (el && follow.current && el.scrollTop > 0) {
        if (el.scrollTop > HEIGHT) el.scrollTop = 0;                    // far behind: jump
        else el.scrollTop -= Math.max(1, Math.ceil(el.scrollTop * 0.08));
      }
      frame = window.requestAnimationFrame(roll);
    };
    frame = window.requestAnimationFrame(roll);
    return () => window.cancelAnimationFrame(frame);
  }, []);

  const rows = Math.ceil(HEIGHT / ROW);
  // While following, draw the top: the view is always within OVERSCAN rows of it.
  const first = following ? 0 : Math.max(0, Math.min(Math.floor(scroll / ROW), shown.length - 1) - OVERSCAN);
  const visible = shown.slice(first, first + rows + 2 * OVERSCAN);

  return (
    <div className="stack">
      <div className="toolbar">
        <input
          className="filter"
          type="search"
          placeholder="Filter by source, dataset or text"
          aria-label="Filter logs"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <button type="button" className="btn" onClick={() => setPaused(!paused)}>
          {paused ? 'Resume' : 'Pause'}
        </button>
        <button type="button" className="btn" onClick={() => { pending.current = []; setLines([]); setSkipped(0); setFollow(true); }}>
          Clear
        </button>
        {!following && (
          <button type="button" className="btn" onClick={() => setFollow(true)}>
            Jump to newest
          </button>
        )}
        <span className="muted small">
          {formatCount(shown.length)} lines · newest {formatCount(MAX_LINES)} kept
          {skipped > 0 && ` · ${formatCount(skipped)} skipped (arrived too fast)`}
        </span>
      </div>
      {error && <p className="error-text" role="alert">Could not read the logs: {error}</p>}
      <div className="card flush">
        <div className="log-row log-head">
          <span className="log-fixed">
            <span>Count</span>
            <span>Time</span>
            <span>Log source</span>
            <span>Target dataset</span>
          </span>
          <span className="log-text">Log</span>
        </div>
        <div
          ref={box}
          className="log-box"
          style={{ height: HEIGHT }}
          role="log"
          aria-label="Logs being sent"
          aria-live="off"
          // Only the user's own scrolling stops the rolling; the glide also fires onScroll.
          onWheel={(e) => { if (e.deltaY > 0) setFollow(false); }}
          onPointerDown={() => setFollow(false)}
          onTouchStart={() => setFollow(false)}
          onKeyDown={(e) => { if (['ArrowDown', 'PageDown', 'End'].includes(e.key)) setFollow(false); }}
          tabIndex={0}
          onScroll={(e) => {
            const el = e.currentTarget;
            setScroll(el.scrollTop);
            if (!follow.current && el.scrollTop < ROW) setFollow(true);
          }}
        >
          {shown.length === 0 && <p className="muted pad">Waiting for logs. Start a source to see them here.</p>}
          <div style={{ height: shown.length * ROW, position: 'relative' }}>
            <div style={{ position: 'absolute', top: first * ROW, minWidth: '100%' }}>
              {visible.map((l) => (
                <div className={`log-row mono small${l.malicious ? ' malicious' : ''}`} key={l.n} style={{ height: ROW }}>
                  <span className="log-fixed">
                    <span className="log-count">{formatCount(l.n)}</span>
                    <span>{formatClock(l.t)} {formatUtcOffset(l.t)}</span>
                    <span className="log-source" title={l.source}>{l.source}</span>
                    <span className="log-source" title={l.dataset}>{l.dataset}</span>
                  </span>
                  <span className="log-text">{l.log}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
