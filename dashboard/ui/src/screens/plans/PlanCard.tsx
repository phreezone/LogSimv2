import type { Plan } from '../../api/types';
import { formatClock } from '../../lib/format';
import { describeRepeat } from './planLogic';

interface Props {
  plan: Plan;
  busy: boolean;
  onLaunch: (plan: Plan) => void;
  onStop: (plan: Plan) => void;
  onEdit: (plan: Plan) => void;
}

export function PlanCard({ plan, busy, onLaunch, onStop, onEdit }: Props) {
  const repeat = plan.schedule.find((s) => s.repeat);
  const next = plan.schedule[0];
  const active = plan.active;
  return (
    <article className={`plan-card${active ? ' running' : ''}`} aria-label={`Plan ${plan.name}`}>
      <div className="plan-card-top">
        <h3>{plan.name}</h3>
        {active ? (
          <span className="status-pill on">
            <span className="dot" aria-hidden="true" /> Running
            {active.ends_at ? ` until ${formatClock(active.ends_at)}` : ''}
          </span>
        ) : (
          <span className="status-pill">{repeat ? describeRepeat(repeat.repeat) : 'Manual'}</span>
        )}
      </div>
      <p className="plan-summary small">{plan.summary}</p>
      {plan.description && <p className="muted small">{plan.description}</p>}
      <p className="muted small plan-meta">
        {plan.mode === 'replace' ? 'Replaces what is running' : 'Layers on top of what is running'}
        {plan.confirm ? ' · Asks to confirm' : ''}
        {next && !active ? ` · Next ${formatClock(next.run_at)}${next.skip_next ? ' (skipped)' : ''}` : ''}
      </p>
      <div className="row plan-actions">
        {active ? (
          <button type="button" className="btn" disabled={busy} onClick={() => onStop(plan)}>
            Stop
          </button>
        ) : (
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onLaunch(plan)}>
            Launch…
          </button>
        )}
        <button type="button" className="btn" onClick={() => onEdit(plan)}>
          Edit
        </button>
      </div>
    </article>
  );
}
