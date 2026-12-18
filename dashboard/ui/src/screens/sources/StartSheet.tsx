import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { BatchRequest, ModuleMetrics } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatCount, formatRate } from '../../lib/format';
import { CloseIcon } from '../../shell/Icons';
import { displayName } from './catalog';
import { levelNote } from './levels';
import {
  buildStartRequest, changesRunning, DEFAULT_SHEET, DURATIONS, estimateCalls, MAX_RATE, MIN_RATE,
  submitLabel, validate, type SheetState,
} from './sheetLogic';

interface Props {
  modules: ModuleMetrics[];
  levels: string[];
  perDay: Record<string, number> | null;
  busy: boolean;
  onClose: () => void;
  onSubmit: (req: BatchRequest) => void;
}

const nowSec = () => Date.now() / 1000;

/** datetime-local value for a unix time, in local time. */
function toLocalInput(sec: number): string {
  const d = new Date(sec * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fromLocalInput(v: string): number {
  const t = new Date(v).getTime();
  return Number.isFinite(t) ? t / 1000 : NaN;
}

function nextHour(offsetHours = 1): number {
  const d = new Date();
  d.setMinutes(0, 0, 0);
  d.setHours(d.getHours() + offsetHours);
  return d.getTime() / 1000;
}

/** The "Start N sources" side sheet (board F). */
export function StartSheet({ modules, levels, perDay, busy, onClose, onSubmit }: Props) {
  const [s, setS] = useState<SheetState>(DEFAULT_SHEET);
  const titleId = useId();
  const closeBtn = useRef<HTMLButtonElement>(null);
  const set = (patch: Partial<SheetState>) => setS((prev) => ({ ...prev, ...patch }));

  useEffect(() => {
    closeBtn.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const running = modules.filter((m) => m.status !== 'stopped');
  const problem = validate(s, nowSec());
  const estimate = useMemo(() => estimateCalls(modules, s, nowSec()), [modules, s]);
  const label = submitLabel(modules, s);
  const nothing = label === 'Nothing to change';
  const level = s.level === 'keep' ? null : s.level;

  return (
    <div className="sheet-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="sheet" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="sheet-head">
          <h2 id={titleId}>
            Start {modules.length} source{modules.length === 1 ? '' : 's'}
          </h2>
          <button ref={closeBtn} type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <div className="sheet-body">
          <div className="chips">
            {modules.map((m) => (
              <span key={m.name} className="chip">
                {displayName(m.name)}
              </span>
            ))}
          </div>
          {running.length > 0 && (
            <p className="muted small">
              {running.length === modules.length ? 'All' : running.length} {running.length === 1 ? 'is' : 'are'} already
              running.{' '}
              {changesRunning(s)
                ? 'Their changes apply live, with no restart.'
                : 'They stay as they are unless you change something below.'}
            </p>
          )}

          <fieldset className="field">
            <legend>Threat level</legend>
            <label className={`option ${s.level === 'keep' ? 'on' : ''}`}>
              <input type="radio" name="lvl" checked={s.level === 'keep'} onChange={() => set({ level: 'keep' })} />
              <span>Keep each source&rsquo;s level</span>
            </label>
            {levels.map((l) => (
              <label key={l} className={`option ${s.level === l ? 'on' : ''}`}>
                <input type="radio" name="lvl" checked={s.level === l} onChange={() => set({ level: l })} />
                <span>{l}</span>
                <span className="muted small">{levelNote(l, perDay)}</span>
              </label>
            ))}
          </fieldset>

          <fieldset className="field">
            <legend>Rate</legend>
            <div className="segmented" role="radiogroup" aria-label="Rate">
              <button type="button" role="radio" aria-checked={s.rateMode === 'keep'} onClick={() => set({ rateMode: 'keep' })}>
                Keep each rate
              </button>
              <button type="button" role="radio" aria-checked={s.rateMode === 'set'} onClick={() => set({ rateMode: 'set' })}>
                Set all to
              </button>
            </div>
            {s.rateMode === 'set' && (
              <label className="inline-field">
                <input
                  type="number"
                  min={MIN_RATE}
                  max={MAX_RATE}
                  step="any"
                  value={Number.isFinite(s.rate) ? s.rate : ''}
                  onChange={(e) => set({ rate: Number(e.target.value) })}
                  aria-label="Rate per second for every source"
                />
                <span className="muted">per second, each source</span>
              </label>
            )}
          </fieldset>

          <fieldset className="field">
            <legend>Run for</legend>
            <div className="segmented" role="radiogroup" aria-label="Run for">
              <button type="button" role="radio" aria-checked={s.runFor.kind === 'forever'} onClick={() => set({ runFor: { kind: 'forever' } })}>
                Until I stop it
              </button>
              <button type="button" role="radio" aria-checked={s.runFor.kind === 'duration'} onClick={() => set({ runFor: { kind: 'duration', seconds: 7200 } })}>
                A set time
              </button>
              <button type="button" role="radio" aria-checked={s.runFor.kind === 'until'} onClick={() => set({ runFor: { kind: 'until', at: nextHour(2) } })}>
                Until a time
              </button>
            </div>
            {s.runFor.kind === 'duration' && (
              <select
                aria-label="How long to run"
                value={s.runFor.seconds}
                onChange={(e) => set({ runFor: { kind: 'duration', seconds: Number(e.target.value) } })}
              >
                {DURATIONS.map((d) => (
                  <option key={d.seconds} value={d.seconds}>
                    {d.label}
                  </option>
                ))}
              </select>
            )}
            {s.runFor.kind === 'until' && (
              <input
                type="datetime-local"
                aria-label="Stop at"
                value={toLocalInput(s.runFor.at)}
                onChange={(e) => set({ runFor: { kind: 'until', at: fromLocalInput(e.target.value) } })}
              />
            )}
          </fieldset>

          <fieldset className="field">
            <legend>Start</legend>
            <div className="segmented" role="radiogroup" aria-label="Start">
              <button type="button" role="radio" aria-checked={s.when.kind === 'now'} onClick={() => set({ when: { kind: 'now' } })}>
                Now
              </button>
              <button type="button" role="radio" aria-checked={s.when.kind === 'at'} onClick={() => set({ when: { kind: 'at', at: nextHour(1) } })}>
                At a time
              </button>
            </div>
            {s.when.kind === 'at' && (
              <>
                <input
                  type="datetime-local"
                  aria-label="Start at"
                  value={toLocalInput(s.when.at)}
                  onChange={(e) => set({ when: { kind: 'at', at: fromLocalInput(e.target.value) } })}
                />
                <p className="muted small">
                  Scheduled starts are saved, so a restart of LogSim keeps them. If LogSim is not
                  running at that time, the start is marked missed and does not run late.
                </p>
              </>
            )}
          </fieldset>

          <div className="estimate">
            <div>
              <div className="muted small">{estimate.perHour ? 'Generator calls per hour' : 'Generator calls in this run'}</div>
              <div className="estimate-value mono">{formatCount(estimate.total)}</div>
            </div>
            <div>
              <div className="muted small">Combined rate</div>
              <div className="estimate-value mono">{formatRate(estimate.perSec)}/s</div>
            </div>
          </div>
          <p className="muted small">
            {level && level !== 'Benign Traffic Only'
              ? `Threats at ${level}: ${levelNote(level, perDay) || 'see the guide'}. The budget is shared by every running source.`
              : 'Threats follow one budget for the whole tenant, shared by every running source.'}{' '}
            <DocHint path="using/2-run-modules.md">How levels work</DocHint>
          </p>
        </div>

        <div className="sheet-foot">
          {problem && (
            <p className="error-text small" role="alert">
              {problem}
            </p>
          )}
          <div className="row">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary grow"
              disabled={busy || !!problem || nothing}
              onClick={() => onSubmit(buildStartRequest(modules.map((m) => m.name), s))}
            >
              {busy ? 'Working…' : label}
            </button>
          </div>
        </div>
      </aside>
    </div>
  );
}
