import { useMemo, useState } from 'react';
import type { ModuleMetrics, Plan, PlanBody, Repeat } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { displayName, GROUP_ORDER, groupOf } from '../sources/catalog';
import {
  DAY_NAMES, DAILY, draftRepeat, draftToBody, EMPTY_DRAFT, planToDraft, RUN_FOR_OPTIONS, validateDraft,
  WEEKDAYS, type PlanDraft,
} from './planLogic';
import { Sheet } from './Sheet';

interface Props {
  plan: Plan | null;
  modules: ModuleMetrics[];
  levels: string[];
  busy: boolean;
  onClose: () => void;
  onSave: (body: PlanBody, repeat: Repeat | null) => void;
  onDelete: (plan: Plan) => void;
}

/** New plan / Edit plan side sheet. */
export function PlanEditor({ plan, modules, levels, busy, onClose, onSave, onDelete }: Props) {
  const [d, setD] = useState<PlanDraft>(() => (plan ? planToDraft(plan) : {
    ...EMPTY_DRAFT,
    // A new plan starts from what is running now, if anything is.
    sources: modules.filter((m) => m.status !== 'stopped').map((m) => m.name),
  }));
  const [filter, setFilter] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const set = (patch: Partial<PlanDraft>) => setD((p) => ({ ...p, ...patch }));
  const problem = validateDraft(d);

  const grouped = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const shown = modules.filter((m) => !f || displayName(m.name).toLowerCase().includes(f));
    return GROUP_ORDER.map((g) => ({ group: g, mods: shown.filter((m) => groupOf(m.name) === g) }))
      .filter((g) => g.mods.length);
  }, [modules, filter]);
  const picked = new Set(d.sources);
  const toggle = (name: string) =>
    set({ sources: picked.has(name) ? d.sources.filter((n) => n !== name) : [...d.sources, name] });
  const toggleDay = (day: number) =>
    set({ days: d.days.includes(day) ? d.days.filter((x) => x !== day) : [...d.days, day] });

  return (
    <Sheet
      title={plan ? `Edit "${plan.name}"` : 'New plan'}
      onClose={onClose}
      footer={
        <>
          {problem && <p className="error-text small" role="alert">{problem}</p>}
          {confirmDelete && plan && (
            <div className="banner banner-error small" role="alert">
              Delete &ldquo;{plan.name}&rdquo; and its schedule?
              <button type="button" className="btn" onClick={() => onDelete(plan)} disabled={busy}>Delete</button>
              <button type="button" className="link-btn" onClick={() => setConfirmDelete(false)}>Keep it</button>
            </div>
          )}
          <div className="row">
            {plan && (
              <button type="button" className="btn" disabled={busy || !!plan.active}
                title={plan.active ? 'Stop the plan before deleting it' : undefined}
                onClick={() => setConfirmDelete(true)}>
                Delete
              </button>
            )}
            <span className="grow" />
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
            <button type="button" className="btn btn-primary" disabled={busy || !!problem}
              onClick={() => onSave(draftToBody(d, plan ?? undefined), draftRepeat(d))}>
              {busy ? 'Saving…' : plan ? 'Save plan' : 'Create plan'}
            </button>
          </div>
        </>
      }
    >
      <label className="field">
        <span className="field-label">Name</span>
        <input type="text" value={d.name} maxLength={80} placeholder="Demo day"
          onChange={(e) => set({ name: e.target.value })} />
      </label>
      <label className="field">
        <span className="field-label">Note <span className="muted">(optional)</span></span>
        <input type="text" value={d.description} maxLength={400} placeholder="What this plan is for"
          onChange={(e) => set({ description: e.target.value })} />
      </label>

      <fieldset className="field">
        <legend>Sources</legend>
        <div className="segmented" role="radiogroup" aria-label="Sources">
          <button type="button" role="radio" aria-checked={!d.allSources} onClick={() => set({ allSources: false })}>
            Pick sources
          </button>
          <button type="button" role="radio" aria-checked={d.allSources} onClick={() => set({ allSources: true })}>
            All sources
          </button>
        </div>
        {d.allSources ? (
          <p className="muted small">All {modules.length} sources, and any added later.</p>
        ) : (
          <>
            <div className="row">
              <input type="search" className="grow" placeholder="Filter sources" aria-label="Filter sources"
                value={filter} onChange={(e) => setFilter(e.target.value)} />
              <span className="muted small">{d.sources.length} picked</span>
            </div>
            <div className="pick-list">
              {grouped.map(({ group, mods }) => (
                <div key={group} role="group" aria-label={group}>
                  <div className="pick-group muted small">{group}</div>
                  {mods.map((m) => (
                    <label key={m.name} className="pick">
                      <input type="checkbox" checked={picked.has(m.name)} onChange={() => toggle(m.name)} />
                      <span>{displayName(m.name)}</span>
                      {m.status !== 'stopped' && <span className="muted small">running</span>}
                    </label>
                  ))}
                </div>
              ))}
            </div>
          </>
        )}
      </fieldset>

      <fieldset className="field">
        <legend>Threat level</legend>
        <select aria-label="Threat level" value={d.level} onChange={(e) => set({ level: e.target.value })}>
          <option value="keep">Keep each source&rsquo;s level</option>
          {levels.map((l) => <option key={l} value={l}>{l}</option>)}
        </select>
      </fieldset>

      <fieldset className="field">
        <legend>Rate</legend>
        <div className="segmented" role="radiogroup" aria-label="Rate">
          <button type="button" role="radio" aria-checked={d.rateMode === 'keep'} onClick={() => set({ rateMode: 'keep' })}>
            Keep each rate
          </button>
          <button type="button" role="radio" aria-checked={d.rateMode === 'set'} onClick={() => set({ rateMode: 'set' })}>
            Set all to
          </button>
        </div>
        {d.rateMode === 'set' && (
          <label className="inline-field">
            <input type="number" min={0.01} max={10000} step="any" aria-label="Rate per second for each source"
              value={Number.isFinite(d.rate) ? d.rate : ''} onChange={(e) => set({ rate: Number(e.target.value) })} />
            <span className="muted">per second, each source</span>
          </label>
        )}
      </fieldset>

      <fieldset className="field">
        <legend>Runs for</legend>
        <select aria-label="Runs for" value={d.runFor ?? ''}
          onChange={(e) => set({ runFor: e.target.value ? Number(e.target.value) : null })}>
          <option value="">Until stopped</option>
          {RUN_FOR_OPTIONS.map((o) => <option key={o.seconds} value={o.seconds}>{o.label}</option>)}
          {d.runFor && !RUN_FOR_OPTIONS.some((o) => o.seconds === d.runFor) && (
            <option value={d.runFor}>{Math.round(d.runFor / 60)} minutes</option>
          )}
        </select>
        <p className="muted small">When it ends, its sources go back to the settings they had before.</p>
      </fieldset>

      <fieldset className="field">
        <legend>When it launches</legend>
        <div className="segmented" role="radiogroup" aria-label="When it launches">
          <button type="button" role="radio" aria-checked={d.scheduleKind === 'manual'} onClick={() => set({ scheduleKind: 'manual' })}>
            When I launch it
          </button>
          <button type="button" role="radio" aria-checked={d.scheduleKind === 'repeat'} onClick={() => set({ scheduleKind: 'repeat' })}>
            On a schedule
          </button>
        </div>
        {d.scheduleKind === 'repeat' && (
          <>
            <div className="day-picks" role="group" aria-label="Days">
              {DAY_NAMES.map((name, i) => (
                <button key={name} type="button" className="day-pick" aria-pressed={d.days.includes(i)} onClick={() => toggleDay(i)}>
                  {name}
                </button>
              ))}
              <button type="button" className="link-btn small" onClick={() => set({ days: WEEKDAYS })}>Weekdays</button>
              <button type="button" className="link-btn small" onClick={() => set({ days: DAILY })}>Every day</button>
            </div>
            <label className="inline-field">
              <span className="muted">at</span>
              <input type="time" aria-label="Start time" value={d.time} onChange={(e) => set({ time: e.target.value })} />
              <span className="muted small">LogSim&rsquo;s local time</span>
            </label>
            <p className="muted small">
              A scheduled launch layers the plan on top, and keeps any source someone turned up higher
              than the plan. Schedules are saved, so a restart keeps them.
            </p>
          </>
        )}
      </fieldset>

      <fieldset className="field">
        <legend>Launch</legend>
        <div className="segmented" role="radiogroup" aria-label="Default launch">
          <button type="button" role="radio" aria-checked={d.mode === 'layer'} onClick={() => set({ mode: 'layer' })}>
            Layer on top
          </button>
          <button type="button" role="radio" aria-checked={d.mode === 'replace'} onClick={() => set({ mode: 'replace' })}>
            Replace
          </button>
        </div>
        <label className="pick">
          <input type="checkbox" checked={d.confirm} onChange={(e) => set({ confirm: e.target.checked })} />
          <span>Ask before launching (for heavy plans)</span>
        </label>
        <DocHint path="using/6-schedule.md">How plans work</DocHint>
      </fieldset>
    </Sheet>
  );
}
