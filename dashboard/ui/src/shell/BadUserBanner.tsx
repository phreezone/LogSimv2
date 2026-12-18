import { Link, useLocation } from 'react-router-dom';
import { formatTimer } from '../screens/baduser/badUserLogic';
import { useBadUserStatus } from '../screens/baduser/useBadUser';

/** Shown on every screen while Bad User is on, so nobody forgets it is running. */
export function BadUserBanner() {
  const { data } = useBadUserStatus();
  const { pathname } = useLocation();
  if (!data?.active) return null;
  return (
    <div className="baduser-banner" role="status">
      <span className="status-dot status-running" aria-hidden="true" />
      <span>
        Bad User is on: <strong>{data.display_name}</strong> ({data.username}), {data.department},{' '}
        {formatTimer(data.remaining_seconds ?? 0)} left
      </span>
      {pathname !== '/bad-user' && (
        <Link to="/bad-user" className="link-btn">Open</Link>
      )}
    </div>
  );
}
