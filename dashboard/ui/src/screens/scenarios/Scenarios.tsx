import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { api } from '../../api/client';
import type { ScenarioRun } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatClock } from '../../lib/format';
import { useMetrics } from '../../live/LiveProvider';
import { displayName } from '../sources/catalog';
import {
  describeCampaigns, describeEmitted, describeFire, groupThreats, matchesFilter, runStatusLabel,
} from './scenarioLogic';

export function Scenarios() {
  return (
    <div className="stack scenarios">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          Fire one threat on demand, or run a multi-source attack scenario. Everything here sends to
          your tenant straight away.
        </span>
        <DocHint path="using/3-threats-and-scenarios.md">Threats and scenarios</DocHint>
      </div>
      <div className="port-grid">
        <FireThreat />
        <Campaigns />
      </div>
      <ScenarioList />
    </div>
  );
}

/** Pick a source and one of its threats, grouped by the alert it is built to raise. */
function FireThreat() {
  const metrics = useMetrics();
  const modules = useMemo(
    () => (metrics.data?.per_module ?? []).map((m) => m.name).sort((a, b) => displayName(a).localeCompare(displayName(b))),
    [metrics.data],
  );
  const [module, setModule] = useState('');
  const [event, setEvent] = useState('');
  const threats = useQuery({
    queryKey: ['module-threats', module],
    queryFn: () => api.moduleThreats(module),
    enabled: !!module,
    staleTime: 5 * 60_000,
  });
  const groups = useMemo(() => groupThreats(threats.data?.options ?? []), [threats.data]);
  const fire = useMutation({ mutationFn: () => api.fireThreat(module, event) });
  const result = fire.data ? describeFire(fire.data) : null;

  return (
    <section className="card pad stack" aria-labelledby="fire-head">
      <div className="card-head">
        <h2 id="fire-head">Fire one threat</h2>
      </div>
      <label className="field">
        <span className="field-label">Source</span>
        <select
          value={module}
          onChange={(e) => {
            setModule(e.target.value);
            setEvent('');
            fire.reset();
          }}
        >
          <option value="">Choose a source</option>
          {modules.map((m) => (
            <option key={m} value={m}>{displayName(m)}</option>
          ))}
        </select>
      </label>
      <label className="field">
        <span className="field-label">Threat, grouped by the alert it raises</span>
        <select
          value={event}
          disabled={!module || threats.isPending}
          onChange={(e) => {
            setEvent(e.target.value);
            fire.reset();
          }}
        >
          <option value="">
            {!module ? 'Choose a source first' : threats.isPending ? 'Loading…' : groups.length ? 'Choose a threat' : 'No threats for this source'}
          </option>
          {groups.map((g) => (
            <optgroup key={g.alert} label={g.kind === 'correlation' ? `${g.alert} (correlation rule)` : g.alert}>
              {g.events.map((ev) => (
                <option key={ev} value={ev}>{ev}</option>
              ))}
            </optgroup>
          ))}
        </select>
      </label>
      {threats.isError && <p className="error-text small">Could not load threats: {threats.error.message}</p>}
      <div className="row">
        <button
          type="button"
          className="btn btn-primary"
          disabled={!module || !event || fire.isPending}
          onClick={() => fire.mutate()}
        >
          {fire.isPending ? 'Firing…' : 'Fire'}
        </button>
        <span className="muted small">Only threats built to raise an alert are listed.</span>
      </div>
      {result && (
        <p className={result.ok ? 'ok-text small' : 'warn-text small'} role="status">{result.text}</p>
      )}
      {fire.isError && <p className="error-text small" role="alert">{fire.error.message}</p>}
    </section>
  );
}

function Campaigns() {
  const qc = useQueryClient();
  const state = useQuery({ queryKey: ['campaigns'], queryFn: api.randomCampaigns, refetchInterval: 30_000 });
  const toggle = useMutation({
    mutationFn: api.setRandomCampaigns,
    onSuccess: (v) => qc.setQueryData(['campaigns'], v),
  });
  const v = state.data;
  const lines = v ? describeCampaigns(v, (t) => formatClock(t)) : [];

  return (
    <section className="card pad stack" aria-labelledby="campaigns-head">
      <div className="card-head">
        <h2 id="campaigns-head">Random identity campaigns</h2>
        {v && <span className={`pill ${v.enabled ? 'pill-running' : ''}`}>{v.enabled ? 'On' : 'Off'}</span>}
      </div>
      <p className="muted small">
        While on, LogSim launches one of the cross-source identity campaigns at random times, so
        multi-stage cases turn up without anyone pressing Run.
      </p>
      {state.isError && <p className="error-text small">Could not load the campaign setting.</p>}
      {lines.length > 0 && (
        <ul className="plain-list small">
          {lines.map((l) => <li key={l}>{l}</li>)}
        </ul>
      )}
      <div className="row">
        <button
          type="button"
          className={v?.enabled ? 'btn' : 'btn btn-primary'}
          disabled={!v || toggle.isPending}
          onClick={() => v && toggle.mutate(!v.enabled)}
        >
          {v?.enabled ? 'Turn off' : 'Turn on'}
        </button>
      </div>
      {toggle.isError && <p className="error-text small" role="alert">{toggle.error.message}</p>}
    </section>
  );
}

function ScenarioList() {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['scenarios'], queryFn: api.scenarios, staleTime: Infinity });
  const runs = useQuery({
    queryKey: ['scenario-runs'],
    queryFn: api.scenarioRuns,
    // Poll quickly while something is running, slowly otherwise.
    refetchInterval: (q) => ((q.state.data ?? []).some((r) => r.status === 'queued' || r.status === 'running') ? 2000 : 15_000),
  });
  const run = useMutation({
    mutationFn: api.runScenario,
    onSettled: () => qc.invalidateQueries({ queryKey: ['scenario-runs'] }),
  });
  const [filter, setFilter] = useState('');
  const shown = (list.data ?? []).filter((s) => matchesFilter(s.name, filter));
  const latest = useMemo(() => {
    const out = new Map<string, ScenarioRun>();
    for (const r of runs.data ?? []) {
      const cur = out.get(r.scenario_id);
      if (!cur || r.created_at > cur.created_at) out.set(r.scenario_id, r);
    }
    return out;
  }, [runs.data]);
  const recent = (runs.data ?? []).filter((r) => !r.scenario_id.startsWith('attack:')).slice(0, 8);

  return (
    <section className="card pad stack" aria-labelledby="scenarios-head">
      <div className="card-head">
        <h2 id="scenarios-head">Attack scenarios</h2>
        <span className="muted small">{list.data ? `${list.data.length} scenarios` : ''}</span>
      </div>
      <p className="muted small">
        A scenario plays one attack across several sources in order, as the same user and hosts.
        It runs in the background; its progress shows here.
      </p>
      <input
        className="filter"
        type="search"
        placeholder="Filter scenarios"
        aria-label="Filter scenarios"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      {list.isError && <p className="error-text">Could not load scenarios: {list.error.message}</p>}
      {list.data && list.data.length === 0 && <p className="muted">No scenarios are available.</p>}
      {run.isError && <div className="banner banner-error" role="alert">{run.error.message}</div>}
      <ul className="scenario-list">
        {shown.map((s) => {
          const last = latest.get(s.id);
          const busy = last && (last.status === 'queued' || last.status === 'running');
          return (
            <li key={s.id}>
              <span className="scenario-name">
                {s.name}
                {s.blocked && <div className="warn-text small">{s.blocked}</div>}
              </span>
              <span className="muted small scenario-last">
                {last ? `${runStatusLabel(last)} · ${formatClock(last.created_at)}` : ''}
              </span>
              <button
                type="button"
                className="btn"
                disabled={!!s.blocked || !!busy || (run.isPending && run.variables === s.id)}
                aria-label={`Run ${s.name}`}
                onClick={() => run.mutate(s.id)}
              >
                {busy ? 'Running…' : 'Run'}
              </button>
            </li>
          );
        })}
      </ul>
      {list.data && shown.length === 0 && list.data.length > 0 && <p className="muted">No scenarios match.</p>}

      {recent.length > 0 && (
        <>
          <h3 className="subhead">Recent runs</h3>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Started</th>
                  <th scope="col">Scenario</th>
                  <th scope="col">Status</th>
                  <th scope="col">Sent</th>
                </tr>
              </thead>
              <tbody>
                {recent.map((r) => (
                  <tr key={r.run_id}>
                    <td className="mono small">{formatClock(r.created_at)}</td>
                    <th scope="row">{r.scenario_name}</th>
                    <td className={r.status === 'error' ? 'warn-text' : undefined}>{runStatusLabel(r)}</td>
                    <td className="muted small">{describeEmitted(r) ?? '–'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
