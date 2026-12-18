import type { EventsResponse, StoryEvent } from '../../api/types';
import { formatClock } from '../../lib/format';
import { displayName } from '../sources/catalog';
import { formatWindow } from './storyLogic';

interface Props {
  data: EventsResponse | undefined;
  /** Technique to highlight; other events dim. */
  highlight: string | null;
  onSelectTechnique: (id: string) => void;
}

const MAX_LANES = 12;

function eventLabel(e: StoryEvent): string {
  const tech = e.techniques.length ? e.techniques.join(', ') : 'unmapped';
  return `${formatClock(e.t)} · ${displayName(e.module)} · ${e.threat} · ${tech}`;
}

/**
 * One lane per source over the chosen window. Each fired threat is a dot placed by time;
 * when the window holds more events than the server returns, lanes show a bar per time
 * slice instead, its height the number of fires.
 */
export function EventLanes({ data, highlight, onSelectTechnique }: Props) {
  if (!data) return <p className="muted pad">Loading events…</p>;
  if (!data.total) {
    return (
      <p className="muted pad">
        No threats fired in the last {formatWindow(data.window)}. Start sources, or fire a
        technique from the board above.
      </p>
    );
  }
  const lanes = data.lanes.slice(0, MAX_LANES);
  const hidden = data.lanes.length - lanes.length;
  const span = data.now - data.start;
  const byModule = new Map<string, StoryEvent[]>();
  if (!data.truncated) {
    for (const e of data.events) {
      const list = byModule.get(e.module) ?? [];
      list.push(e);
      byModule.set(e.module, list);
    }
  }
  return (
    <div className="lanes">
      {lanes.map((lane) => {
        const max = Math.max(...lane.counts, 1);
        return (
          <div className="lane" key={lane.module}>
            <div className="lane-label small" title={lane.module}>
              {displayName(lane.module)}
              <span className="muted"> {lane.total}</span>
            </div>
            <div className="lane-track" role="list" aria-label={`${lane.module} events`}>
              {data.truncated
                ? lane.counts.map((n, i) =>
                    n ? (
                      <span
                        key={i}
                        role="listitem"
                        className="lane-bar"
                        style={{
                          left: `${(i / data.buckets) * 100}%`,
                          width: `${100 / data.buckets}%`,
                          height: `${20 + 80 * (n / max)}%`,
                        }}
                        title={`${n} fired around ${formatClock(data.start + (i + 0.5) * data.bucket_seconds)}`}
                      />
                    ) : null,
                  )
                : (byModule.get(lane.module) ?? []).map((e, i) => {
                    const dim = highlight != null && !(e.techniques.length ? e.techniques : ['unmapped']).includes(highlight);
                    return (
                      <button
                        key={`${e.t}-${i}`}
                        type="button"
                        role="listitem"
                        className={`lane-dot${dim ? ' dim' : ''}`}
                        style={{ left: `${Math.min(100, Math.max(0, ((e.t - data.start) / span) * 100))}%` }}
                        title={eventLabel(e)}
                        aria-label={eventLabel(e)}
                        onClick={() => onSelectTechnique(e.techniques[0] ?? 'unmapped')}
                      />
                    );
                  })}
            </div>
          </div>
        );
      })}
      <div className="lane lane-axis small muted" aria-hidden="true">
        <div className="lane-label" />
        <div className="lane-ticks">
          <span>{formatClock(data.start)}</span>
          <span>{formatClock(data.start + span / 2)}</span>
          <span>now</span>
        </div>
      </div>
      {(hidden > 0 || data.truncated) && (
        <p className="small muted lane-note">
          {hidden > 0 && `${hidden} quieter source${hidden === 1 ? '' : 's'} not shown. `}
          {data.truncated && 'Too many events to draw one by one: bars show how many fired in each slice.'}
        </p>
      )}
    </div>
  );
}
