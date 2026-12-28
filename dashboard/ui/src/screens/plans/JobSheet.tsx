import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../../api/client';
import type { ModuleMetrics } from '../../api/types';
import { displayName } from '../sources/catalog';
import {
  buildJob, EMPTY_JOB, JOB_KINDS, usesLevel, usesRate, usesSource, validateJob, type JobDraft, type JobRepeat,
} from './jobLogic';
import { Sheet } from './Sheet';

interface Props {
  modules: ModuleMetrics[];
  levels: string[];
  onClose: () => void;
  onAdded: (label: string) => void;
}

/** Schedule one action that is not a plan: start, stop, change a rate or run a scenario. */
export function JobSheet({ modules, levels, onClose, onAdded }: Props) {
  const qc = useQueryClient();
  const scenarios = useQuery({ queryKey: ['scenarios'], queryFn: api.scenarios, staleTime: Infinity });
  const [d, setD] = useState<JobDraft>(EMPTY_JOB);
  const set = (patch: Partial<JobDraft>) => setD((cur) => ({ ...cur, ...patch }));
  const now = Date.now() / 1000;
  const problem = validateJob(d, now);
  const add = useMutation({
    mutationFn: () => api.addJob(buildJob(d, Date.now() / 1000, scenarios.data ?? [])),
    onSuccess: (job) => {
      void qc.invalidateQueries({ queryKey: ['upcoming'] });
      void qc.invalidateQueries({ queryKey: ['schedule'] });
      onAdded(job.label);
    },
  });
  const sorted = [...modules].sort((a, b) => displayName(a.name).localeCompare(displayName(b.name)));

  return (
    <Sheet
      title="Schedule a job"
      onClose={onClose}
      footer={
        <>
          {add.isError && <p className="error-text small" role="alert">{add.error.message}</p>}
          {problem && <p className="muted small">{problem}</p>}
          <div className="row">
            <button type="button" className="btn btn-primary" disabled={!!problem || add.isPending} onClick={() => add.mutate()}>
              {add.isPending ? 'Adding…' : 'Add to schedule'}
            </button>
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
          </div>
        </>
      }
    >
      <label className="field">
        <span className="field-label">Job</span>
        <select value={d.kind} onChange={(e) => set({ kind: e.target.value as JobDraft['kind'] })}>
          {JOB_KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
        </select>
      </label>

      {usesSource(d.kind) && (
        <label className="field">
          <span className="field-label">Source</span>
          <select value={d.source} onChange={(e) => set({ source: e.target.value })}>
            <option value="">{d.kind === 'rate_change' ? 'Every source' : 'Choose a source'}</option>
            {sorted.map((m) => <option key={m.name} value={m.name}>{displayName(m.name)}</option>)}
          </select>
        </label>
      )}
      {usesLevel(d.kind) && (
        <label className="field">
          <span className="field-label">Threat level</span>
          <select value={d.level} onChange={(e) => set({ level: e.target.value })}>
            <option value="">Keep each source&apos;s own</option>
            {levels.map((l) => <option key={l} value={l}>{l}</option>)}
          </select>
        </label>
      )}
      {usesRate(d.kind) && (
        <label className="field">
          <span className="field-label">Events per second{d.kind === 'rate_change' ? '' : ' (blank keeps each source’s own)'}</span>
          <input type="number" min={0.01} step="any" value={d.rate} onChange={(e) => set({ rate: e.target.value })} />
        </label>
      )}
      {d.kind === 'scenario' && (
        <label className="field">
          <span className="field-label">Scenario</span>
          <select value={d.scenario} onChange={(e) => set({ scenario: e.target.value })}>
            <option value="">{scenarios.isPending ? 'Loading…' : 'Choose a scenario'}</option>
            {(scenarios.data ?? []).map((s) => <option key={s.id} value={s.id} disabled={!!s.blocked} title={s.blocked}>{s.name}</option>)}
          </select>
        </label>
      )}

      <fieldset className="field">
        <legend>When</legend>
        <label className="check">
          <input type="radio" name="job-when" checked={d.when.kind === 'in'} onChange={() => set({ when: { kind: 'in', minutes: '5' } })} />
          In
          <input
            type="number" min={0} step={1} aria-label="Minutes from now" className="small-num"
            value={d.when.kind === 'in' ? d.when.minutes : ''}
            disabled={d.when.kind !== 'in'}
            onChange={(e) => set({ when: { kind: 'in', minutes: e.target.value } })}
          />
          minutes
        </label>
        <label className="check">
          <input type="radio" name="job-when" checked={d.when.kind === 'at'} onChange={() => set({ when: { kind: 'at', local: '' } })} />
          At
          <input
            type="datetime-local" aria-label="Date and time"
            value={d.when.kind === 'at' ? d.when.local : ''}
            disabled={d.when.kind !== 'at'}
            onChange={(e) => set({ when: { kind: 'at', local: e.target.value } })}
          />
        </label>
      </fieldset>
      <label className="field">
        <span className="field-label">Repeat</span>
        <select value={d.repeat} onChange={(e) => set({ repeat: e.target.value as JobRepeat })}>
          <option value="once">Once</option>
          <option value="daily">Every day at that time</option>
          <option value="weekdays">Weekdays at that time</option>
        </select>
      </label>
      <p className="muted small">Jobs are saved and survive a restart. A one-off job that is missed while LogSim is off does not run late.</p>
    </Sheet>
  );
}
