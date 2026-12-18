import type { UpcomingItem } from '../../api/types';
import { formatClock } from '../../lib/format';

interface Props {
  items: UpcomingItem[];
  busy: boolean;
  onCancel: (item: UpcomingItem) => void;
  onSkip: (item: UpcomingItem, skip: boolean) => void;
}

/** The next runs. Repeating jobs can skip one run; one-off jobs can be cancelled. */
export function UpNext({ items, busy, onCancel, onSkip }: Props) {
  if (items.length === 0) {
    return <p className="muted small pad">Nothing scheduled. Give a plan a schedule in Edit, or launch one now.</p>;
  }
  return (
    <ol className="up-next">
      {items.map((it) => (
        <li key={`${it.job_id}-${it.at}`} className={it.skipped ? 'skipped' : undefined}>
          <time className="mono" dateTime={new Date(it.at * 1000).toISOString()}>{formatClock(it.at)}</time>
          <span className="up-next-text">
            {it.label}
            {it.ends_at ? <span className="muted"> until {formatClock(it.ends_at)}</span> : null}
            <span className="muted small"> · {it.repeating ? it.repeat_label : it.type === 'plan_end' ? 'the plan’s end' : 'once'}</span>
            {it.skipped && <span className="muted small"> · skipped</span>}
          </span>
          {it.repeating ? (
            <button type="button" className="link-btn" disabled={busy} onClick={() => onSkip(it, !it.skipped)}>
              {it.skipped ? 'Unskip' : 'Skip'}
            </button>
          ) : (
            <button type="button" className="link-btn" disabled={busy} onClick={() => onCancel(it)}
              title={it.type === 'plan_end' ? 'The plan then runs until you stop it' : undefined}>
              {it.type === 'plan_end' ? 'Keep running' : 'Cancel'}
            </button>
          )}
        </li>
      ))}
    </ol>
  );
}
