import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import type { XdrAgent, XdrTiming } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { RunResult, type StartedRun } from './RunResult';
import { DEFAULT_VENDORS, parseSteps, TIMINGS, VENDORS } from './xdrLogic';

interface StartedBatch {
  story: string;
  runs: StartedRun[];
  errors: { agent_id?: string; error: string }[];
}

const STARTED_KEY = ['xdr-started'];

export function XdrAttack() {
  const agents = useQuery({ queryKey: ['xdr-agents'], queryFn: api.xdrAgents, staleTime: 60_000 });
  const list: XdrAgent[] = agents.data?.agents ?? [];
  const multi = list.length > 1;
  const [preflightAgent, setPreflightAgent] = useState('');
  const download = useMutation({
    mutationFn: async () => {
      const blob = await api.xdrKickstarter();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'logsim-kickstarter.ps1';
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
    },
  });

  return (
    <div className="stack xdr">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          Runs real Atomic techniques on a workstation with the Cortex agent, plus network logs that carry
          the same user, host and IP, so XSIAM builds one case from both.
        </span>
        <DocHint path="using/7-xdr-attack.md">How XDR Attack works</DocHint>
        <button type="button" className="btn" disabled={download.isPending} onClick={() => download.mutate()}>
          {download.isPending ? 'Preparing…' : 'Workstation installer'}
        </button>
      </div>
      {download.isError && <div className="banner banner-error" role="alert">Installer download failed: {download.error.message}</div>}
      {agents.data?.error && <div className="banner banner-error" role="alert">{agents.data.error}</div>}
      <Preflight agents={list} agent={preflightAgent} onAgent={setPreflightAgent} />
      <RunForm agents={list} multi={multi} />
      <Results />
    </div>
  );
}

function Preflight({ agents, agent, onAgent }: { agents: XdrAgent[]; agent: string; onAgent: (id: string) => void }) {
  const pre = useQuery({
    queryKey: ['xdr-preflight', agent],
    queryFn: () => api.xdrPreflight(agent || undefined),
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });
  const r = pre.data;
  const tone = pre.isFetching ? 'muted' : r?.ok ? 'ok' : 'error';
  const verdict = pre.isFetching ? 'Checking…' : r ? (r.ok ? 'Ready to fire' : 'Will refuse to fire') : pre.isError ? 'Error' : '';

  return (
    <section className="card pad stack" aria-labelledby="xdr-pre">
      <div className="card-head">
        <h2 id="xdr-pre">Preflight</h2>
        <span className="row">
          {agents.length > 1 && (
            <select aria-label="Box to check" value={agent} onChange={(e) => onAgent(e.target.value)} className="plain-select">
              {agents.map((a) => (
                <option key={a.id} value={a.index === 1 ? '' : a.id}>
                  {a.label}{a.host ? ` (${a.host})` : ''}
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn" disabled={pre.isFetching} onClick={() => void pre.refetch()}>
            Check again
          </button>
          <span className={`tone-${tone} strong`} role="status">{verdict}</span>
        </span>
      </div>
      {pre.isError && <p className="error-text small">{pre.error.message}</p>}
      {r && (
        <>
          <ul className="plain-list small">
            {r.checks.map((c, i) => (
              <li key={`${c.name}-${i}`}>
                <span className={`strong tone-${c.status === 'PASS' ? 'ok' : c.status === 'FAIL' ? 'error' : 'muted'}`}>
                  {c.status === 'PASS' ? '✓' : c.status === 'FAIL' ? '✗' : '–'} {c.name}
                </span>{' '}
                <span className="muted">{c.detail || c.status}</span>
              </li>
            ))}
          </ul>
          {(r.agent || r.identity) && (
            <p className="small muted">
              {r.agent && <>Box: <strong className="text">{r.agent.label || r.agent.id}</strong>{r.agent.host && ` (${r.agent.host})`}. </>}
              {r.identity && (
                <>
                  Network logs will carry{' '}
                  <span className="mono text">
                    user={r.identity.username} host={r.identity.hostname} ip={r.identity.ip}
                    {r.identity.egress_ip && ` egress=${r.identity.egress_ip}`}
                  </span>
                </>
              )}
            </p>
          )}
        </>
      )}
    </section>
  );
}

function RunForm({ agents, multi }: { agents: XdrAgent[]; multi: boolean }) {
  const qc = useQueryClient();
  const stories = useQuery({ queryKey: ['xdr-stories'], queryFn: api.xdrStories, staleTime: Infinity });
  const [storyId, setStoryId] = useState('');
  useEffect(() => {
    if (!storyId && stories.data?.length) setStoryId(stories.data[0].id);
  }, [stories.data, storyId]);
  const story = stories.data?.find((s) => s.id === storyId);

  const [dryRun, setDryRun] = useState(false);
  const [cleanup, setCleanup] = useState(false);
  const [timing, setTiming] = useState<XdrTiming>('normal');
  const [domain, setDomain] = useState('');
  const [fresh, setFresh] = useState(true);
  const [skip, setSkip] = useState('');
  const [prevention, setPrevention] = useState(false);
  const [scorecard, setScorecard] = useState(true);
  const [vendors, setVendors] = useState<Set<string>>(new Set(DEFAULT_VENDORS));
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const chosenAgents = useMemo(
    () => picked ?? new Set(agents.length ? [agents[0].id] : []),
    [picked, agents],
  );
  const flip = (set: Set<string>, v: string, on: boolean) => {
    const next = new Set(set);
    if (on) next.add(v);
    else next.delete(v);
    return next;
  };

  const run = useMutation({
    mutationFn: () => {
      const skipSteps = parseSteps(skip);
      return api.xdrRun({
        story_id: storyId,
        dry_run: dryRun,
        cleanup_prior_incidents: cleanup,
        timing_profile: timing,
        prevention_probe: prevention,
        scorecard,
        domain_override: domain.trim() || null,
        fresh_domains: fresh,
        network_vendors: [...vendors],
        skip_steps: skipSteps.length ? skipSteps : null,
        agents: multi ? [...chosenAgents] : null,
      });
    },
    onSuccess: (r) => {
      const started = Date.now();
      qc.setQueryData<StartedBatch>(STARTED_KEY, {
        story: r.story,
        runs: r.runs.map((x) => ({ ...x, started })),
        errors: r.errors ?? [],
      });
    },
  });

  const targets = multi ? agents.filter((a) => chosenAgents.has(a.id)) : agents.slice(0, 1);
  const where = targets.map((a) => a.host || a.label).join(', ') || 'the configured box';
  const problem = !storyId ? 'Pick a story.' : multi && chosenAgents.size === 0 ? 'Tick at least one box.' : null;

  return (
    <section className="card pad stack" aria-labelledby="xdr-run">
      <div className="card-head"><h2 id="xdr-run">Run a story</h2></div>
      <label className="field">
        <span className="field-label">Story</span>
        <select value={storyId} onChange={(e) => setStoryId(e.target.value)} disabled={!stories.data}>
          {!stories.data && <option value="">{stories.isError ? 'Could not load stories' : 'Loading…'}</option>}
          {(stories.data ?? []).map((s) => (
            <option key={s.id} value={s.id}>{s.name} ({s.steps} steps)</option>
          ))}
        </select>
      </label>
      {story && (
        <div className="small muted stack-tight story-facts">
          {story.tactics.length > 0 && <p>Tactics: {story.tactics.join(' → ')}</p>}
          <p className="mono">Techniques: {story.techniques.join(', ')}</p>
          {story.problems.map((p, i) => (
            <p key={i} className="tone-warn">! Story check: {p.step ? `step ${p.step}: ` : ''}{p.message}</p>
          ))}
        </div>
      )}

      {multi && (
        <fieldset className="field">
          <legend>Boxes (each ticked box runs the same story at the same time)</legend>
          <div className="check-row">
            {agents.map((a) => (
              <label key={a.id} className="check">
                <input type="checkbox" checked={chosenAgents.has(a.id)} onChange={(e) => setPicked(flip(chosenAgents, a.id, e.target.checked))} />
                {a.label}{a.host && <span className="muted"> ({a.host})</span>}
                {!a.configured && <span className="warn-text" title="Not fully set up in .env"> !</span>}
              </label>
            ))}
          </div>
        </fieldset>
      )}

      <fieldset className="field">
        <legend>Network logs sent with the techniques</legend>
        <div className="check-row">
          {VENDORS.map((v) => (
            <label key={v.value} className="check">
              <input type="checkbox" checked={vendors.has(v.value)} onChange={(e) => setVendors(flip(vendors, v.value, e.target.checked))} />
              {v.label}
            </label>
          ))}
        </div>
      </fieldset>

      <div className="xdr-options">
        <label className="field">
          <span className="field-label">Timing</span>
          <select value={timing} onChange={(e) => setTiming(e.target.value as XdrTiming)}>
            {TIMINGS.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Domain override</span>
          <input type="text" placeholder="for example my-c2.example.net" value={domain} onChange={(e) => setDomain(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-label">Skip steps</span>
          <input type="text" placeholder="for example 1, 2" value={skip} onChange={(e) => setSkip(e.target.value)} />
        </label>
      </div>
      <div className="check-col">
        <label className="check">
          <input type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} />
          Dry run: fire no techniques, send the synthetic network logs only
        </label>
        <label className="check" title="Adds a run-unique suffix to each story domain so the C2 rules' one-hour suppression can't silence a repeat run. Ignored with a domain override.">
          <input type="checkbox" checked={fresh} onChange={(e) => setFresh(e.target.checked)} />
          Fresh C2 domain each run
        </label>
        <label className="check">
          <input type="checkbox" checked={prevention} onChange={(e) => setPrevention(e.target.checked)} />
          Prevention probe: try a harmless canary first
        </label>
        <label className="check">
          <input type="checkbox" checked={scorecard} onChange={(e) => setScorecard(e.target.checked)} />
          Scorecard: pull the run&apos;s alerts when it ends
        </label>
        <label className="check">
          <input type="checkbox" checked={cleanup} onChange={(e) => setCleanup(e.target.checked)} />
          Resolve this box&apos;s open cases first, so the run lands in one fresh case
          <span className="warn-text"> (closes cases on the tenant)</span>
        </label>
      </div>
      {run.isError && <div className="banner banner-error" role="alert">{run.error.message}</div>}
      <div className="row">
        <button type="button" className="btn btn-danger" disabled={!!problem || run.isPending} onClick={() => run.mutate()}>
          {run.isPending ? 'Starting…' : dryRun ? 'Run dry run' : 'Run story'}
        </button>
        <span className="muted small">
          {problem ?? (dryRun ? 'Sends synthetic network logs only.' : `Fires real techniques on ${where}.`)}
        </span>
      </div>
    </section>
  );
}

function Results() {
  const batch = useQuery<StartedBatch | null>({
    queryKey: STARTED_KEY,
    queryFn: () => null,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const b = batch.data;
  if (!b) return null;
  return (
    <div className="stack">
      {b.errors.map((e, i) => (
        <div key={i} className="banner banner-error" role="alert">
          {e.agent_id ? `${e.agent_id}: ` : ''}{e.error || 'Could not start'}
        </div>
      ))}
      {b.runs.map((r) => <RunResult key={r.run_id} run={r} />)}
    </div>
  );
}
