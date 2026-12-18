import type { WeekRow } from './planLogic';

interface Props {
  days: { label: string; date: number; at: number }[];
  rows: WeekRow[];
  nowFrac: number;
  todayIndex: number;
}

/** The week: one row per plan, bars for when it runs, a line at now. */
export function WeekView({ days, rows, nowFrac, todayIndex }: Props) {
  return (
    <div className="week" role="table" aria-label="This week">
      <div className="week-row week-head" role="row">
        <span role="columnheader" className="week-label" />
        <div className="week-days">
          {days.map((d, i) => (
            <span key={d.label} role="columnheader" className={i === todayIndex ? 'today' : undefined}
              aria-current={i === todayIndex ? 'date' : undefined} title={i === todayIndex ? 'Today' : undefined}>
              {d.label} {d.date}
            </span>
          ))}
        </div>
      </div>
      {rows.map((row) => (
        <div key={row.key} className="week-row" role="row">
          <span role="rowheader" className="week-label" title={row.label}>{row.label}</span>
          <div className="week-track" role="cell">
            {row.bars.length === 0 && <span className="week-empty muted small">Not scheduled this week</span>}
            {row.bars.map((b) => (
              <span
                key={b.key}
                className={`week-bar ${b.kind}${b.skipped ? ' skipped' : ''}`}
                style={{ left: `${b.from * 100}%`, width: b.kind === 'point' ? undefined : `${Math.max(0.4, (b.to - b.from) * 100)}%` }}
                title={b.title}
                aria-label={b.title}
                role="img"
              />
            ))}
            <span className="week-now" style={{ left: `${nowFrac * 100}%` }} aria-hidden="true" />
          </div>
        </div>
      ))}
      <div className="week-legend muted small">
        <span><i className="week-key running" /> Running now</span>
        <span><i className="week-key window" /> Plan window</span>
        <span><i className="week-key open" /> Runs until stopped</span>
        <span><i className="week-key point" /> One-off job</span>
        <span><i className="week-key skipped" /> Skipped</span>
      </div>
    </div>
  );
}
