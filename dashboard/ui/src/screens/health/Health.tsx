import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../../api/client';
import { DocHint } from '../../docs/DocHint';
import { useDocs } from '../../docs/DocsContext';
import { formatClock } from '../../lib/format';
import { ScannerSetup } from './ScannerSetup';
import { fixDocFor, groupChecks, STATUS_MARK, STATUS_WORD, summarize } from './healthLogic';

export function Health() {
  const qc = useQueryClient();
  const { openDoc } = useDocs();
  const [running, setRunning] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  // The first load shows the last result the server kept; "Check again" runs every check.
  const report = useQuery({
    queryKey: ['health'],
    queryFn: () => api.health(false),
    staleTime: 60_000,
    // Costs nothing: the server answers from its last run, with the scanners' rows brought up to date.
    refetchInterval: 15_000,
    refetchOnMount: 'always',
  });

  const recheck = async () => {
    setRunning(true);
    setFailure(null);
    try {
      const r = await api.health(true);
      qc.setQueryData(['health'], r);
      setCheckedAt(Date.now() / 1000);
    } catch (e) {
      setFailure((e as Error).message);
    } finally {
      setRunning(false);
    }
  };

  const groups = report.data ? groupChecks(report.data.checks) : [];
  const overall = report.data?.overall;

  return (
    <div className="stack health">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          Checks each connection LogSim sends through: settings in .env, the tenant&apos;s collectors and
          the delivery queue. A failing area links to the guide that fixes it.
        </span>
        <DocHint path="setup/5-check-data-is-flowing.md">Check data is flowing</DocHint>
        <DesktopAlerts />
        <button type="button" className="btn btn-primary" disabled={running} onClick={() => void recheck()}>
          {running ? 'Checking…' : 'Check again'}
        </button>
      </div>

      {report.isPending && <p className="muted">Running checks…</p>}
      {report.isError && <div className="banner banner-error" role="alert">Could not run the checks: {report.error.message}</div>}
      {failure && <div className="banner banner-error" role="alert">Could not run the checks: {failure}</div>}

      {report.data && overall && (
        <section className={`card pad health-overall health-${overall}`} aria-live="polite">
          <span className="health-mark" aria-hidden="true">{STATUS_MARK[overall]}</span>
          <div>
            <h2>Overall: {STATUS_WORD[overall]}</h2>
            <p className="muted small">
              {summarize(groups)}
              {checkedAt
                ? ` Checked at ${formatClock(checkedAt)}.`
                : ' This is the last result the server kept; Check again runs every check now.'}
            </p>
          </div>
        </section>
      )}

      <div className="health-groups">
        {groups.map((g) => (
          <section key={g.group} className={`card health-group health-${g.worst}`} aria-labelledby={`hg-${g.group}`}>
            <div className="health-head">
              <span className="health-mark" aria-hidden="true">{STATUS_MARK[g.worst]}</span>
              <h3 id={`hg-${g.group}`}>{g.group}</h3>
              <span className="grow" />
              {(g.worst === 'error' || g.worst === 'warn') && (
                <button type="button" className="link-btn small" onClick={() => openDoc(fixDocFor(g.group))}>
                  How to fix →
                </button>
              )}
            </div>
            <ul className="health-checks">
              {g.checks.map((c, i) => (
                <li key={`${c.check}-${i}`} className={`health-${c.status}`}>
                  <span className="health-mark small" aria-label={STATUS_WORD[c.status]}>{STATUS_MARK[c.status]}</span>
                  <span className="health-check">{c.check}</span>
                  <span className="muted small health-detail">{c.detail}</span>
                </li>
              ))}
            </ul>
            {g.scanner && <ScannerSetup id={g.scanner} />}
          </section>
        ))}
      </div>
    </div>
  );
}

/** Desktop notifications for health alerts and source errors, if the browser allows them. */
function DesktopAlerts() {
  const supported = typeof Notification !== 'undefined';
  const [perm, setPerm] = useState(supported ? Notification.permission : 'denied');
  if (!supported) return null;
  if (perm === 'granted') return <span className="muted small">Desktop alerts on</span>;
  if (perm === 'denied') return <span className="muted small" title="Allow notifications for this site in the browser settings">Desktop alerts blocked</span>;
  return (
    <button type="button" className="btn" onClick={() => void Notification.requestPermission().then(setPerm)}>
      Turn on desktop alerts
    </button>
  );
}
