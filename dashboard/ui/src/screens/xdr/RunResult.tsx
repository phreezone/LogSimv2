import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState, type ReactNode } from 'react';
import { api } from '../../api/client';
import type { XdrAlertRef, XdrRunView, XdrScorecard } from '../../api/types';
import { caseVerdict, consoleUrl, isFinished, runStatus, scoreLine, WATCH_LIMIT_MS } from './xdrLogic';

export interface StartedRun {
  run_id: string;
  agent_id: string;
  label: string;
  started: number;
}

/** One agent's run: polled every 3 s until it ends, then re-scorable. */
export function RunResult({ run }: { run: StartedRun }) {
  const qc = useQueryClient();
  const [now, setNow] = useState(Date.now());
  const gaveUp = now - run.started > WATCH_LIMIT_MS;
  const view = useQuery({
    queryKey: ['xdr-run', run.run_id],
    queryFn: () => api.xdrRunResult(run.run_id),
    refetchInterval: (q) => (isFinished(q.state.data) || Date.now() - run.started > WATCH_LIMIT_MS ? false : 3000),
    retry: 10,
  });
  const done = isFinished(view.data);
  useEffect(() => {
    if (done) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [done]);
  const [rescoredAt, setRescoredAt] = useState<number | null>(null);
  const rescore = useMutation({
    mutationFn: () => api.xdrRescore(run.run_id),
    onSuccess: (r) => {
      qc.setQueryData<XdrRunView>(['xdr-run', run.run_id], (v) =>
        v ? { ...v, attack: { ...(v.attack ?? {}), scorecard: r.scorecard } } : v,
      );
      setRescoredAt(Date.now());
    },
  });

  const v = view.data;
  const a = v?.attack ?? null;
  const elapsed = ((done && v?.finished_at ? v.finished_at * 1000 : now) - run.started) / 1000;
  const status = runStatus(v, Math.max(0, elapsed), gaveUp);
  const canRescore = done && !a?.aborted && !!a?.identity;

  return (
    <section className="card pad stack xdr-result" aria-label={`Run on ${run.label}`}>
      <div className="card-head">
        <h2>Run on {run.label}</h2>
        <span className="row">
          {canRescore && (
            <button
              type="button"
              className="btn"
              disabled={rescore.isPending}
              title="Pull this run's alerts and cases again without firing anything. Detectors can take about 10 minutes."
              onClick={() => rescore.mutate()}
            >
              {rescore.isPending ? 'Scoring…' : 'Re-score'}
            </button>
          )}
          <span className={`tone-${status.tone} strong`} role="status">{status.label}</span>
        </span>
      </div>
      {view.isError && <p className="error-text small">Could not read the run: {view.error.message}</p>}
      {rescore.isError && <p className="error-text small" role="alert">Re-score failed: {rescore.error.message}</p>}
      {gaveUp && !done && <p className="muted small">Run id {run.run_id}</p>}
      {a && (
        <div className="xdr-body small">
          {a.aborted && <p className="tone-error">{a.aborted}</p>}
          {a.network_vendors && (
            <p className="muted">
              Network logs sent: {a.network_vendors.length ? a.network_vendors.join(', ') : 'none'}
              {skippedCount(a.vendors_skipped) > 0 &&
                ` (${skippedCount(a.vendors_skipped)} events from unticked vendors skipped)`}
            </p>
          )}
          {a.run_domains && Object.keys(a.run_domains).length > 0 && (
            <p className="muted">
              C2 domains this run:{' '}
              {Object.entries(a.run_domains).map(([o, n], i) => (
                <span key={o}>
                  {i > 0 && ', '}
                  {o === n ? n : <>{o} → <span className="text">{n}</span></>}
                </span>
              ))}
            </p>
          )}
          {(a.validation ?? []).map((p, i) => (
            <p key={i} className={p.level === 'error' ? 'tone-error' : 'tone-warn'}>
              {p.level === 'error' ? '✗' : '!'} {p.step ? `Step ${p.step}: ` : ''}{p.message}
            </p>
          ))}
          {a.identity && (
            <p className="muted mono">
              user={a.identity.username} host={a.identity.hostname} ip={a.identity.ip}
            </p>
          )}
          {(a.results ?? []).filter((r) => r.action === 'execute').length > 0 && (
            <>
              <h3 className="subhead">Techniques</h3>
              <ul className="plain-list">
                {(a.results ?? []).filter((r) => r.action === 'execute').map((r, i) => (
                  <li key={i}>
                    <span className={r.ok ? 'tone-ok strong' : 'tone-error strong'}>{r.ok ? '✓' : '✗'} {r.technique_id}</span>{' '}
                    <span className="muted">{r.detail}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          <p className="muted">Synthetic network events sent: <strong>{a.emitted ?? '–'}</strong></p>
          {a.prevention && (
            <p className={a.prevention.prevention_active ? 'tone-error' : 'tone-ok'}>
              Prevention probe: {a.prevention.prevention_active ? 'PREVENT' : 'OK'}{' '}
              <span className="muted">{a.prevention.detail}</span>
            </p>
          )}
          {!a.scorecard && done && !a.aborted && (
            <p className="muted">
              No scorecard was asked for. Re-score pulls this run&apos;s alerts now; detectors take about 10 minutes.
            </p>
          )}
          {a.scorecard && <Scorecard s={a.scorecard} rescoredAt={rescoredAt} />}
        </div>
      )}
    </section>
  );
}

function skippedCount(sk: Record<string, number> | undefined): number {
  return Object.values(sk ?? {}).reduce((x, y) => x + y, 0);
}

function Ext({ href, children }: { href: string | null; children: ReactNode }) {
  return href ? (
    <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>
  ) : (
    <>{children}</>
  );
}

function Scorecard({ s, rescoredAt }: { s: XdrScorecard; rescoredAt: number | null }) {
  if (!s.available) {
    return <p className="muted"><strong>Scorecard</strong>: unavailable. {s.reason}</p>;
  }
  const verdict = caseVerdict(s);
  const caseLink = (c: string | number) => <Ext href={consoleUrl(s, 'case', c)}>{String(c)}</Ext>;
  const issueLink = (al: XdrAlertRef | undefined, text: string) => <Ext href={consoleUrl(s, 'issue', al?.id)}>{text}</Ext>;
  const caseOf = (c: string | number | null | undefined) => (c ? <>case {caseLink(c)}</> : 'no case');
  const stepOf = (step: number, tid?: string) => `step ${step}${tid ? `, ${tid}` : ''}`;
  const tag = (src?: string) => <span className="muted xdr-tag">[{src || '?'}]</span>;
  const ac = s.alert_cases;

  return (
    <div className="stack-tight">
      <h3 className="subhead">Scorecard</h3>
      <p>
        <strong>{scoreLine(s)}</strong>; {s.observed_alert_count ?? 0} alerts observed
        {s.run_alert_count !== undefined && ` (${s.run_alert_count} tied to this run)`}; cases{' '}
        <span className={`tone-${verdict.tone}`}>({verdict.text})</span>
        {rescoredAt && <span className="muted"> · re-scored {new Date(rescoredAt).toLocaleTimeString()}</span>}
      </p>
      {s.truncated && (
        <p className="tone-warn">
          ! The alert fetch hit its {s.fetch_limit}-alert cap, so the run&apos;s first steps may be missing and early misses
          are not reliable.
        </p>
      )}
      {ac !== undefined && (
        <p className="muted">
          Cases from the run&apos;s alerts:{' '}
          {ac.length ? (
            <>
              {ac.map((c, i) => <span key={String(c)}>{i > 0 && ', '}{caseLink(c)}</span>)}{' '}
              <span className={ac.length === 1 ? 'tone-ok' : 'tone-warn'}>({ac.length === 1 ? 'one case' : 'split'})</span>
            </>
          ) : (
            'none yet; no attributed alert has a case_id'
          )}
        </p>
      )}
      {(s.uncased ?? []).length > 0 && (
        <p className="muted">Detected but not grouped into any case: {(s.uncased ?? []).join(', ')}</p>
      )}
      <ul className="plain-list">
        {(s.matched ?? []).map((m, i) => (
          <li key={`m${i}`} className="tone-ok">
            ✓ {tag(m.source)} {m.label || m.needle}{' '}
            <span className="muted">
              → {issueLink(m.alert, m.alert?.name ?? '')} ({stepOf(m.step, m.technique_id)};{' '}
              {m.matched_by === 'mitre' && `by MITRE ${m.needle ?? ''}; `}
              {m.via && `tied by ${m.via}; `}
              {caseOf(m.alert?.case_id)})
            </span>
          </li>
        ))}
        {(s.missing ?? []).map((m, i) => (
          <li key={`x${i}`} className="tone-warn">
            ○ {tag(m.source)} {m.label || m.needle}{' '}
            <span className="muted">
              ({stepOf(m.step, m.technique_id)};{' '}
              {m.source === 'network'
                ? `sent (${(m.emitted ?? []).join(', ')}), detector didn't fire`
                : "endpoint only, no synthetic signal; the agent didn't alert"}
              )
            </span>
            {(m.needles ?? []).length > 1 && <span className="muted"> looked for: {(m.needles ?? []).join(' | ')}</span>}
            {m.unattributed && (
              <div className="muted xdr-indent">
                A “{issueLink(m.unattributed, m.unattributed.name ?? '')}” alert did fire, but not for this run&apos;s
                user, host, IP or domain, so it isn&apos;t counted.
              </div>
            )}
          </li>
        ))}
      </ul>
      {(s.untracked ?? []).length > 0 && (
        <p className="muted">Sent with no detection mapped (not scored): {(s.untracked ?? []).map((u) => u.emitted).join(', ')}</p>
      )}
      {(s.unexpected ?? []).length > 0 ? (
        <>
          <h3 className="subhead">Also fired for this run (not expected)</h3>
          <ul className="plain-list">
            {(s.unexpected ?? []).map((u, i) => {
              const ids = u.alert_ids ?? [];
              return (
                <li key={`u${i}`}>
                  • <Ext href={consoleUrl(s, 'issue', ids[0])}>{u.name}</Ext>
                  {u.count > 1 && ` ×${u.count}`}
                  {s.console && ids.length > 1 && (
                    <span className="xdr-tag">
                      {' '}
                      {ids.map((id, j) => (
                        <span key={String(id)}>
                          <Ext href={consoleUrl(s, 'issue', id)}>#{j + 1}</Ext>{' '}
                        </span>
                      ))}
                    </span>
                  )}{' '}
                  <span className="muted">
                    ({u.severity || '?'}, {u.source || '?'}; {(u.mitre ?? []).length ? `${(u.mitre ?? []).join(', ')}; ` : ''}
                    matched on {u.via || '?'};{' '}
                    {(u.case_ids ?? []).length
                      ? (u.case_ids ?? []).map((c, j) => <span key={String(c)}>{j > 0 && ', '}{caseOf(c)}</span>)
                      : 'no case'}
                    )
                  </span>
                </li>
              );
            })}
          </ul>
        </>
      ) : (
        s.unexpected !== undefined && <p className="muted">Nothing unexpected fired for this run&apos;s user, host, IPs or domains.</p>
      )}
      {(s.observed_sample ?? []).length > 0 ? (
        <p className="muted">Tenant alerts in the window (sample, any source): {(s.observed_sample ?? []).join(', ')}</p>
      ) : (
        s.observed_alert_count === 0 && (
          <p className="muted">No analytics alerts in the window yet. Detectors can take about 10 minutes; Re-score shortly.</p>
        )
      )}
    </div>
  );
}
