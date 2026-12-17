import { NavLink } from 'react-router-dom';
import { useLive } from '../live/LiveProvider';
import { ExternalIcon } from './Icons';
import { GROUPS, SCREENS } from './screens';
import { ThemeToggle } from './ThemeToggle';

const STATUS_TEXT = { connecting: 'Connecting…', live: 'Live', polling: 'Polling every 2 s' } as const;

export function Sidebar() {
  const { status } = useLive();
  return (
    <nav className="sidebar" aria-label="Screens">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true" />
        LogSim
      </div>
      {GROUPS.map((group) => (
        <div className="nav-group" key={group}>
          <div className="nav-group-label">{group}</div>
          {SCREENS.filter((s) => s.group === group).map((s) => (
            <NavLink key={s.id} to={s.path} end className="nav-item">
              <span>{s.label}</span>
              {s.phase && <span className="badge" title={`Arrives in phase ${s.phase}`}>soon</span>}
            </NavLink>
          ))}
        </div>
      ))}
      <div className="sidebar-foot">
        <div className={`conn conn-${status}`} role="status">
          <span className="dot" aria-hidden="true" />
          {STATUS_TEXT[status]}
        </div>
        <a className="nav-item classic-link" href="/classic">
          <span>Classic dashboard</span>
          <ExternalIcon />
        </a>
        <ThemeToggle />
      </div>
    </nav>
  );
}
