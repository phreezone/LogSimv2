import { useState } from 'react';
import type { Plan, PlanMode } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatClock } from '../../lib/format';
import { displayName } from '../sources/catalog';
import { conflictRows, previewLines } from './planLogic';
import { Sheet } from './Sheet';
import { useLaunchPreview } from './usePlans';

interface Props {
  plan: Plan;
  busy: boolean;
  onClose: () => void;
  onLaunch: (mode: PlanMode, keep: string[]) => void;
}

/** "Launch <plan>": layer or replace, what will change, when it ends (board G). */
export function LaunchSheet({ plan, busy, onClose, onLaunch }: Props) {
  const [mode, setMode] = useState<PlanMode>(plan.mode);
  const [keep, setKeep] = useState<string[]>([]);
  const [sure, setSure] = useState(false);
  const pv = useLaunchPreview(plan.id, mode, keep);
  const data = pv.data;
  const lines = data ? previewLines(data, displayName) : [];
  // Conflicts come from the preview without "keep", so a kept source still shows its question.
  const conflicts = data ? conflictRows(data) : [];
  const running = data?.running_plans.filter((n) => n !== plan.name) ?? [];
  const nothing = data && data.counts.start + data.counts.change + data.counts.stop === 0;
  const needsSure = plan.confirm && !sure;

  return (
    <Sheet
      title={`Launch "${plan.name}"`}
      onClose={onClose}
      footer={
        <>
          {plan.confirm && (
            <label className="pick small">
              <input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />
              <span>This plan asks to confirm: I&rsquo;m sure I want to launch it now.</span>
            </label>
          )}
          <div className="row">
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
            <button type="button" className="btn btn-primary grow"
              disabled={busy || !data || needsSure || data.already_running}
              onClick={() => onLaunch(mode, keep)}>
              {busy ? 'Launching…' : data?.already_running ? 'Already running' : nothing ? `Mark "${plan.name}" running` : `Launch ${plan.name}`}
            </button>
          </div>
        </>
      }
    >
      <p className="muted small">
        {running.length
          ? `${running.join(', ')} ${running.length === 1 ? 'is' : 'are'} running. Pick how this plan fits with ${running.length === 1 ? 'it' : 'them'}.`
          : 'Pick how this plan fits with what is running.'}
      </p>
      <div className="mode-cards" role="radiogroup" aria-label="How to launch">
        <button type="button" role="radio" aria-checked={mode === 'layer'} className="mode-card" onClick={() => setMode('layer')}>
          <strong>Layer on top</strong>
          <span className="small muted">
            Plan sources take the plan&rsquo;s settings. Others keep running. When the plan ends they go
            back to what they were.
          </span>
        </button>
        <button type="button" role="radio" aria-checked={mode === 'replace'} className="mode-card" onClick={() => setMode('replace')}>
          <strong>Replace</strong>
          <span className="small muted">Stop everything not in the plan, then start the plan.</span>
        </button>
      </div>

      <section aria-label="What will change" className="field">
        <h3 className="field-title">What will change</h3>
        {pv.isError && <p className="error-text small">Could not preview: {(pv.error as Error).message}</p>}
        {!data && !pv.isError && <p className="muted small">Working out the change…</p>}
        {data && (
          <ul className="change-list">
            {lines.map((l) => (
              <li key={l.kind} className={`change ${l.kind}`}>
                <span className="change-sym mono" aria-hidden="true">{l.sym}</span>
                <span>{l.text}</span>
              </li>
            ))}
            {conflicts.map((r) => (
              <li key={`c-${r.name}`} className="change conflict">
                <span className="change-sym mono" aria-hidden="true">!</span>
                <span>
                  {displayName(r.name)} is set to {r.before.threat_level}; the plan would turn it down to{' '}
                  {r.after.threat_level}.
                  <label className="pick small">
                    <input type="checkbox" checked={keep.includes(r.name)}
                      onChange={(e) => setKeep((k) => (e.target.checked ? [...k, r.name] : k.filter((n) => n !== r.name)))} />
                    <span>Keep the current setting</span>
                  </label>
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <dl className="facts">
        <div>
          <dt>Ends at</dt>
          <dd>{data?.ends_at ? formatClock(data.ends_at) : 'When you stop it'}</dd>
        </div>
        <div>
          <dt>Undo</dt>
          <dd className="small">One entry in the run log</dd>
        </div>
      </dl>
      <p className="muted small">
        Plans and schedules are saved on the server, so they survive a restart.{' '}
        <DocHint path="using/6-schedule.md">How plans work</DocHint>
      </p>
    </Sheet>
  );
}
