import type { HealthCheck } from '../../api/types';
import { STATUS_MARK, STATUS_WORD } from './healthLogic';

export function CheckList({ checks }: { checks: HealthCheck[] }) {
  return (
    <ul className="health-checks">
      {checks.map((c, i) => (
        <li key={`${c.check}-${i}`} className={`health-${c.status}`}>
          <span className="health-mark small" aria-label={STATUS_WORD[c.status]}>{STATUS_MARK[c.status]}</span>
          <span className="health-check">{c.check}</span>
          <span className="muted small health-detail">{c.detail}</span>
        </li>
      ))}
    </ul>
  );
}
