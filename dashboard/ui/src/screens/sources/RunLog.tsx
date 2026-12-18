import type { RunOrigin } from '../../api/types';
import { formatClock } from '../../lib/format';
import type { RunControl } from './useRunControl';
import { useRunLog } from './useRunControl';

const ORIGIN: Record<RunOrigin, string> = {
  dashboard: 'Dashboard',
  classic: 'Classic',
  mcp: 'MCP',
  api: 'API',
  schedule: 'Schedule',
};

export function RunLog({ control }: { control: RunControl }) {
  const { data, isPending, isError } = useRunLog();
  return (
    <section className="card">
      <div className="card-head">
        <h2>Run log</h2>
        <span className="muted small">Every start, stop and change, with undo</span>
      </div>
      {isPending && <p className="muted">Loading…</p>}
      {isError && <p className="error-text">Could not load the run log.</p>}
      {data && data.length === 0 && <p className="muted">Nothing yet. Starts, stops and changes appear here.</p>}
      {data && data.length > 0 && (
        <ol className="runlog">
          {data.map((e) => (
            <li key={e.id} className={e.undone ? 'undone' : undefined}>
              <time className="mono muted" dateTime={new Date(e.ts * 1000).toISOString()}>
                {formatClock(e.ts)}
              </time>
              <span className="origin">{ORIGIN[e.origin] ?? e.origin}</span>
              <span className="runlog-text">
                {e.summary}
                {e.undone && <span className="muted"> (undone)</span>}
              </span>
              {e.can_undo ? (
                <button
                  type="button"
                  className="link-btn"
                  disabled={control.undo.isPending}
                  onClick={() => control.undo.mutate(e.id)}
                >
                  Undo
                </button>
              ) : (
                <span />
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
