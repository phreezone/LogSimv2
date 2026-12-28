import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BadUserAlerts } from './BadUserAlerts';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import type { BadUserCandidate, BadUserStatus } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatCount } from '../../lib/format';
import { useMetrics } from '../../live/LiveProvider';
import { displayName } from '../sources/catalog';
import { RateInput } from '../sources/RateInput';
import { useLevels } from '../sources/useRunControl';
import {
  formatTimer, moduleGap, playbookProgress, STEP_MARK, stepNote, stepSkip, userGaps,
} from './badUserLogic';
import { useBadUserStatus } from './useBadUser';

export function BadUser() {
  const status = useBadUserStatus();
  if (status.isPending) return <p className="muted">Loading…</p>;
  if (status.isError) return <p className="error-text">Could not reach the dashboard API: {status.error.message}</p>;
  return (
    <div className="stack">
      {status.data.active ? <ActiveRun data={status.data} /> : <SetupForm />}
      <BadUserAlerts />
    </div>
  );
}

/** "Windows · AWS · GCP": the user's computer and cloud accounts, for the picker. */
function userLabels(u: BadUserCandidate): string {
  return [u.primary_os || 'Unknown OS', u.has_aws && 'AWS', u.has_gcp && 'GCP'].filter(Boolean).join(' · ');
}

function SetupForm() {
  const qc = useQueryClient();
  const metrics = useMetrics();
  const { levels } = useLevels();
  const users = useQuery({ queryKey: ['baduser-users'], queryFn: api.badUserUsers, staleTime: Infinity });
  const playbooks = useQuery({ queryKey: ['baduser-playbooks'], queryFn: api.badUserPlaybooks, staleTime: Infinity });
  const modules = useMemo(
    () => (metrics.data?.per_module ?? []).map((m) => m.name).sort((a, b) => displayName(a).localeCompare(displayName(b))),
    [metrics.data],
  );

  const [dept, setDept] = useState('');
  const [username, setUsername] = useState('');
  const [pbKey, setPbKey] = useState('');
  const [minutes, setMinutes] = useState('15');
  const [level, setLevel] = useState('Extreme');
  const [rate, setRate] = useState(2);
  const [picked, setPicked] = useState<Set<string> | null>(null);
  // Sources with missing configuration cannot be ticked.
  const blocked = useMemo(
    () => new Map((metrics.data?.per_module ?? []).filter((m) => m.blocked).map((m) => [m.name, m.blocked as string])),
    [metrics.data],
  );
  const ready = useMemo(() => modules.filter((m) => !blocked.has(m)), [modules, blocked]);
  // Every source starts ticked, once the list arrives.
  useEffect(() => {
    if (picked === null && modules.length) setPicked(new Set(modules));
  }, [modules, picked]);
  const selected = new Set([...(picked ?? [])].filter((m) => !blocked.has(m)));

  const deptUsers = dept ? users.data?.[dept] ?? [] : [];
  const user: BadUserCandidate | null = deptUsers.find((u) => u.username === username) ?? null;
  const gaps = userGaps(user);
  const pb = playbooks.data?.find((p) => p.key === pbKey) ?? null;
  const skips = pb ? pb.steps.map((s) => stepSkip(s, user, selected)) : [];
  const skipped = skips.filter(Boolean).length;
  // A use case needs every source its steps use (steps this user can never have excepted).
  const missing = [...new Set(
    (pb?.steps ?? []).filter((s) => blocked.has(s.module) && !moduleGap(s.module, user)).map((s) => s.module),
  )];
  const mins = Number(minutes);
  const minutesOk = Number.isFinite(mins) && mins >= 1 && mins <= 480;

  const start = useMutation({
    mutationFn: () =>
      api.startBadUser({
        username,
        duration_minutes: mins,
        threat_level: level,
        event_interval: 1 / rate,
        selected_modules: [...selected],
        playbook: pbKey || null,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['baduser-status'] }),
  });

  const problem = !username
    ? 'Pick a department and a user.'
    : selected.size === 0
      ? 'Tick at least one source.'
      : missing.length
        ? `This use case needs sources that are not configured: ${missing.map(displayName).join(', ')}.`
        : !minutesOk
        ? 'Duration must be 1 to 480 minutes.'
        : null;

  const toggle = (name: string, on: boolean) =>
    setPicked((cur) => {
      const next = new Set(cur ?? []);
      if (on) next.add(name);
      else next.delete(name);
      return next;
    });

  return (
    <div className="stack baduser">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          Focus suspicious activity on one user for a set time, so they climb to the top of UEBA risk
          scoring. Keep normal sources running: the user stands out against everyone else&apos;s baseline.
        </span>
        <DocHint path="using/4-bad-user.md">How Bad User works</DocHint>
      </div>

      <div className="port-grid">
        <section className="card pad stack" aria-labelledby="bu-who">
          <div className="card-head"><h2 id="bu-who">Who and what</h2></div>
          <label className="field">
            <span className="field-label">Department</span>
            <select
              value={dept}
              onChange={(e) => {
                setDept(e.target.value);
                setUsername('');
              }}
            >
              <option value="">{users.isPending ? 'Loading…' : 'Choose a department'}</option>
              {Object.entries(users.data ?? {}).map(([d, list]) => (
                <option key={d} value={d}>{d} ({list.length})</option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">User</span>
            <select value={username} disabled={!dept} onChange={(e) => setUsername(e.target.value)}>
              <option value="">{dept ? 'Choose a user' : 'Choose a department first'}</option>
              {deptUsers.map((u) => (
                <option key={u.username} value={u.username}>
                  {`${u.display_name} (${u.username}) — ${userLabels(u)}`}
                </option>
              ))}
            </select>
          </label>
          {gaps.length > 0 && (
            <p className="warn-text small" role="note">
              {gaps.join(' ')} Pick a Windows user for the fullest case.
            </p>
          )}
          <label className="field">
            <span className="field-label">Use case</span>
            <select value={pbKey} onChange={(e) => setPbKey(e.target.value)}>
              <option value="">Random mix of threats</option>
              {(playbooks.data ?? []).map((p) => (
                <option key={p.key} value={p.key}>{p.name} ({p.steps.length} steps)</option>
              ))}
            </select>
          </label>
          {pb && (
            <div className="playbook-preview small">
              <p className="muted">
                {pb.summary} The steps run in this order, as this user, paced to fit the duration;
                normal activity continues underneath.
                {skipped > 0 && <span className="warn-text"> {skipped} of {pb.steps.length} will be skipped.</span>}
              </p>
              <ol className="steps">
                {pb.steps.map((s, i) => (
                  <li key={s.index} className={skips[i] ? 'step-skip' : undefined}>
                    <span className="step-tactic">{s.tactic}</span>
                    <span>
                      {s.label}
                      <span className={skips[i] ? 'warn-text step-where' : 'muted step-where'}>
                        {skips[i] ? `Skipped: ${skips[i]}` : displayName(s.module)}
                      </span>
                    </span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </section>

        <section className="card pad stack" aria-labelledby="bu-how">
          <div className="card-head"><h2 id="bu-how">How hard and how long</h2></div>
          <label className="field">
            <span className="field-label">Duration, minutes (1 to 480)</span>
            <input type="number" min={1} max={480} step={1} value={minutes} onChange={(e) => setMinutes(e.target.value)} className="num-input" />
          </label>
          <label className="field">
            <span className="field-label">Threat level</span>
            <select value={level} onChange={(e) => setLevel(e.target.value)}>
              {(levels.length ? levels : [level]).map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
          </label>
          <div className="field">
            <span className="field-label">Events per second</span>
            <span className="inline-field">
              <RateInput value={rate} label="Bad User events per second" onCommit={setRate} />
            </span>
          </div>
          <fieldset className="field">
            <legend>Sources</legend>
            <div className="row small">
              <button type="button" className="link-btn" onClick={() => setPicked(new Set(ready))}>All</button>
              <button type="button" className="link-btn" onClick={() => setPicked(new Set())}>None</button>
              <span className="muted">{selected.size} of {modules.length} ticked</span>
            </div>
            <div className="pick-list">
              {modules.map((m) => {
                const gap = moduleGap(m, user);
                return (
                  <label key={m} className="pick">
                    <input type="checkbox" checked={selected.has(m)} disabled={blocked.has(m)} onChange={(e) => toggle(m, e.target.checked)} />
                    <span className={gap ? 'muted' : undefined}>{displayName(m)}</span>
                    {gap && <span className="warn-text small">{gap}</span>}
                    {blocked.has(m) && <span className="warn-text small">{blocked.get(m)}</span>}
                  </label>
                );
              })}
            </div>
          </fieldset>
          {start.isError && <div className="banner banner-error" role="alert">{start.error.message}</div>}
          <div className="row">
            <button
              type="button"
              className="btn btn-danger"
              disabled={!!problem || start.isPending}
              onClick={() => start.mutate()}
            >
              {start.isPending ? 'Starting…' : 'Start Bad User'}
            </button>
            {problem && <span className="muted small">{problem}</span>}
          </div>
        </section>
      </div>
    </div>
  );
}

function ActiveRun({ data }: { data: BadUserStatus }) {
  const qc = useQueryClient();
  const stop = useMutation({
    mutationFn: api.stopBadUser,
    onSettled: () => qc.invalidateQueries({ queryKey: ['baduser-status'] }),
  });
  // Count down between polls so the timer ticks every second.
  const [tick, setTick] = useState(0);
  useEffect(() => {
    setTick(0);
    const t = window.setInterval(() => setTick((n) => n + 1), 1000);
    return () => window.clearInterval(t);
  }, [data.remaining_seconds]);
  const remaining = Math.max(0, (data.remaining_seconds ?? 0) - tick);
  const total = data.duration_seconds ?? 0;
  const pct = total > 0 ? Math.min(100, ((total - remaining) / total) * 100) : 0;
  const rows = Object.entries(data.per_module ?? {}).sort((a, b) => b[1].logs - a[1].logs);
  const pb = data.playbook;

  return (
    <div className="stack baduser">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          Every source below is sending activity as this user, from their own computer and address.
        </span>
        <DocHint path="using/4-bad-user.md">Reading the case in XSIAM</DocHint>
      </div>
      <section className="card pad stack baduser-active" aria-labelledby="bu-active">
        <div className="card-head">
          <h2 id="bu-active">
            <span className="status-dot status-running" aria-hidden="true" />
            {data.display_name} <span className="muted">({data.username}) · {data.department}</span>
          </h2>
          <button type="button" className="btn btn-danger" disabled={stop.isPending} onClick={() => stop.mutate()}>
            {stop.isPending ? 'Stopping…' : 'Stop Bad User'}
          </button>
        </div>
        <div className="tiles">
          <div className="tile">
            <div className="tile-label">Time left</div>
            <div className="tile-value mono">{formatTimer(remaining)}</div>
            <div className="progress" role="progressbar" aria-label="Time used" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
              <span style={{ width: `${pct}%` }} />
            </div>
          </div>
          <div className="tile">
            <div className="tile-label">Logs sent</div>
            <div className="tile-value">{formatCount(data.total_logs ?? 0)}</div>
          </div>
          <div className="tile">
            <div className="tile-label">Threats</div>
            <div className="tile-value warn-text">{formatCount(data.total_threats ?? 0)}</div>
          </div>
          <div className="tile">
            <div className="tile-label">Threat level</div>
            <div className="tile-value">{data.threat_level}</div>
            {data.egress_ip && <div className="tile-sub mono">egress {data.egress_ip}</div>}
          </div>
        </div>
        {stop.isError && <div className="banner banner-error" role="alert">{stop.error.message}</div>}
      </section>

      {pb && (
        <section className="card pad stack" aria-labelledby="bu-pb">
          <div className="card-head">
            <h2 id="bu-pb">Use case: {pb.name}</h2>
          </div>
          <p className="muted small">{playbookProgress(pb.steps, !!pb.finished_at, pb.span_seconds)}</p>
          <ol className="steps live-steps small">
            {pb.steps.map((s) => (
              <li key={s.index} className={`step-${s.state}`}>
                <span className="step-mark" aria-label={s.state}>{STEP_MARK[s.state]}</span>
                <span className="step-tactic">{s.tactic}</span>
                <span>
                  {s.label} <span className="muted">({displayName(s.module)})</span>
                </span>
                <span className="muted">{stepNote(s, data.started_at ?? 0)}</span>
              </li>
            ))}
          </ol>
        </section>
      )}

      <section className="card flush" aria-label="By source">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col" className="num">Logs</th>
                <th scope="col" className="num">Threats</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 && (
                <tr><td colSpan={3} className="muted">Waiting for the first events…</td></tr>
              )}
              {rows.map(([name, m]) => (
                <tr key={name}>
                  <th scope="row">{displayName(name)}</th>
                  <td className="num">{formatCount(m.logs)}</td>
                  <td className="num warn-text">{formatCount(m.threats)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
