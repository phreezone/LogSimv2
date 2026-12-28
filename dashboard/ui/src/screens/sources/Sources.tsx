import { useEffect, useMemo, useRef, useState } from 'react';
import type { ModuleMetrics, ScheduleJob } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { useDocs } from '../../docs/DocsContext';
import { formatClock, formatCount, formatLeft, formatRate, rateOf } from '../../lib/format';
import { useMetrics } from '../../live/LiveProvider';
import { CloseIcon } from '../../shell/Icons';
import { displayName, docOf, GROUP_ORDER, groupOf } from './catalog';
import { levelNote } from './levels';
import { RateInput } from './RateInput';
import { RunLog } from './RunLog';
import { SelectionBar } from './SelectionBar';
import { StartSheet } from './StartSheet';
import { Switch } from './Switch';
import { useLevels, useRunControl, useSchedule, type RunControl } from './useRunControl';

type View = 'all' | 'running' | 'attention';

const isRunning = (m: ModuleMetrics) => m.status !== 'stopped';

export function Sources() {
  const { data, isPending, isError, error } = useMetrics();
  const control = useRunControl();
  const { levels, perDay } = useLevels();
  const schedule = useSchedule();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState('');
  const [view, setView] = useState<View>('all');
  const [sheetOpen, setSheetOpen] = useState(false);
  const [confirmStopAll, setConfirmStopAll] = useState(false);

  // Pending scheduled starts, by module: shown as "Starts 08:00" in the table.
  const scheduled = useMemo(() => {
    const out = new Map<string, ScheduleJob>();
    for (const j of schedule.data ?? []) {
      if (j.type !== 'module_start' || j.status !== 'pending' || !j.params.name) continue;
      const cur = out.get(j.params.name);
      if (!cur || j.run_at < cur.run_at) out.set(j.params.name, j);
    }
    return out;
  }, [schedule.data]);

  if (isPending) return <p className="muted">Loading…</p>;
  if (isError) return <p className="error-text">Could not reach the dashboard API: {error.message}</p>;

  const modules = data.per_module;
  const running = modules.filter(isRunning);
  const attention = modules.filter((m) => m.status === 'error');
  const paused = running.filter((m) => m.paused_at).length;
  const q = filter.trim().toLowerCase();
  const shown = modules.filter(
    (m) =>
      (!q || displayName(m.name).toLowerCase().includes(q) || m.name.toLowerCase().includes(q)) &&
      (view === 'all' || (view === 'running' ? isRunning(m) : m.status === 'error')),
  );
  const groups = GROUP_ORDER.map((g) => ({
    group: g,
    all: modules.filter((m) => groupOf(m.name) === g),
    rows: shown.filter((m) => groupOf(m.name) === g).sort((a, b) => a.name.localeCompare(b.name)),
  })).filter((g) => g.rows.length);
  const picked = modules.filter((m) => selected.has(m.name));
  // A blocked source cannot be started, so the start sheet leaves it out.
  const startable = picked.filter((m) => !m.blocked || isRunning(m));

  const toggle = (names: string[], on: boolean) =>
    setSelected((cur) => {
      const next = new Set(cur);
      for (const n of names) {
        if (on) next.add(n);
        else next.delete(n);
      }
      return next;
    });

  return (
    <div className="stack sources">
      <div className="row">
        <span className="muted">
          {running.length} running{paused > 0 && ` (${paused} paused)`} · {formatRate(data.total_rate_per_sec)} events/s
          {attention.length > 0 && <span className="warn-text"> · {attention.length} need attention</span>}
        </span>
        <span className="grow" />
        <DocHint path="using/2-run-modules.md">How starting and pacing works</DocHint>
        {running.length > paused && (
          <button
            type="button"
            className="btn"
            disabled={control.batch.isPending}
            onClick={() => control.batch.mutate({ names: running.filter((m) => !m.paused_at).map((m) => m.name), action: 'pause' })}
          >
            Pause all
          </button>
        )}
        {paused > 0 && (
          <button
            type="button"
            className="btn"
            disabled={control.batch.isPending}
            onClick={() => control.batch.mutate({ names: running.filter((m) => m.paused_at).map((m) => m.name), action: 'resume' })}
          >
            Resume all
          </button>
        )}
        {confirmStopAll ? (
          <span className="confirm" role="group" aria-label="Confirm stop all">
            Stop all {running.length} running?
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => {
                control.stopAll.mutate();
                setConfirmStopAll(false);
              }}
            >
              Stop all
            </button>
            <button type="button" className="btn" onClick={() => setConfirmStopAll(false)}>
              Cancel
            </button>
          </span>
        ) : (
          <button type="button" className="btn" disabled={running.length === 0} onClick={() => setConfirmStopAll(true)}>
            Stop all…
          </button>
        )}
      </div>

      {control.error && (
        <div className="banner banner-error" role="alert">
          <span>{control.error}</span>
          <button type="button" className="icon-btn" aria-label="Dismiss" onClick={control.clearError}>
            <CloseIcon />
          </button>
        </div>
      )}

      <div className="toolbar">
        <input
          className="filter"
          type="search"
          placeholder="Filter sources"
          aria-label="Filter sources"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <div className="chips-row" role="radiogroup" aria-label="Show">
          {(
            [
              ['all', `All ${modules.length}`],
              ['running', `Running ${running.length}`],
              ['attention', `Needs attention ${attention.length}`],
            ] as [View, string][]
          ).map(([v, label]) => (
            <button key={v} type="button" role="radio" aria-checked={view === v} className="filter-chip" onClick={() => setView(v)}>
              {label}
            </button>
          ))}
        </div>
        <span className="grow" />
        <span className="scale">
        <span className="muted small">Scale running rates</span>
        <div className="segmented compact" role="group" aria-label="Scale all running rates">
          {(
            [
              ['×½', 0.5],
              ['×2', 2],
              ['×10', 10],
            ] as [string, number][]
          ).map(([label, factor]) => (
            <button
              key={label}
              type="button"
              disabled={running.length === 0 || control.batch.isPending}
              aria-label={`Scale running rates ${label}`}
              onClick={() => control.batch.mutate({ names: running.map((m) => m.name), action: 'scale', factor })}
            >
              {label}
            </button>
          ))}
        </div>
        </span>
      </div>

      <div className="card flush">
        <div className="table-wrap">
          <table className="table sources-table">
            <thead>
              <tr>
                <th scope="col" className="sel">
                  <GroupCheck names={shown.map((m) => m.name)} selected={selected} onChange={toggle} label="Select all shown" />
                </th>
                <th scope="col">Source</th>
                <th scope="col">Run</th>
                <th scope="col">Threat level</th>
                <th scope="col">Rate</th>
                <th scope="col">Runs for</th>
                <th scope="col" className="num">Sent · threats</th>
              </tr>
            </thead>
            {groups.map(({ group, all, rows }) => (
              <tbody key={group}>
                <tr className="group-row">
                  <th scope="rowgroup" colSpan={7}>
                    <span className="group-check">
                      <GroupCheck names={rows.map((m) => m.name)} selected={selected} onChange={toggle} label={`Select ${group}`} />
                    </span>
                    {group}
                    <span className="muted">
                      {' '}
                      · {all.filter(isRunning).length} of {all.length} running
                    </span>
                  </th>
                </tr>
                {rows.map((m) => (
                  <SourceRow
                    key={m.name}
                    m={m}
                    levels={levels}
                    perDay={perDay}
                    checked={selected.has(m.name)}
                    onCheck={(on) => toggle([m.name], on)}
                    control={control}
                    job={scheduled.get(m.name)}
                  />
                ))}
              </tbody>
            ))}
          </table>
          {groups.length === 0 && <p className="muted pad">No sources match.</p>}
        </div>
      </div>

      {picked.length > 0 && (
        <SelectionBar
          modules={picked}
          levels={levels}
          perDay={perDay}
          control={control}
          onStart={() => setSheetOpen(true)}
          onClear={() => setSelected(new Set())}
        />
      )}

      <RunLog control={control} />

      {sheetOpen && startable.length > 0 && (
        <StartSheet
          modules={startable}
          levels={levels}
          perDay={perDay}
          busy={control.batch.isPending}
          onClose={() => setSheetOpen(false)}
          onSubmit={(req) => control.batch.mutate(req, { onSuccess: () => setSheetOpen(false) })}
        />
      )}
    </div>
  );
}

function GroupCheck({
  names,
  selected,
  onChange,
  label,
}: {
  names: string[];
  selected: Set<string>;
  onChange: (names: string[], on: boolean) => void;
  label: string;
}) {
  const ref = useRef<HTMLInputElement>(null);
  const count = names.filter((n) => selected.has(n)).length;
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = count > 0 && count < names.length;
  }, [count, names.length]);
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      checked={names.length > 0 && count === names.length}
      onChange={(e) => onChange(names, e.target.checked)}
    />
  );
}

interface RowProps {
  m: ModuleMetrics;
  levels: string[];
  perDay: Record<string, number> | null;
  checked: boolean;
  onCheck: (on: boolean) => void;
  control: RunControl;
  job: ScheduleJob | undefined;
}

function SourceRow({ m, levels, perDay, checked, onCheck, control, job }: RowProps) {
  const { openDoc } = useDocs();
  const name = displayName(m.name);
  const pending = control.pending[m.name];
  const on = isRunning(m);
  const update = (patch: { threat_level?: string; event_interval?: number }) =>
    control.batch.mutate({ names: [m.name], action: 'update', ...patch });

  return (
    <tr className={`${checked ? 'selected' : ''} ${m.status === 'error' ? 'attention' : ''}`}>
      <td className="sel">
        <input type="checkbox" aria-label={`Select ${name}`} checked={checked} onChange={(e) => onCheck(e.target.checked)} />
      </td>
      <th scope="row">
        <span className={`status-dot status-${pending ? 'pending' : m.paused_at ? 'paused' : m.status}`} aria-hidden="true" />
        {name}
        {m.blocked && <div className="warn-text small">{m.blocked}</div>}
        {m.status === 'error' && (
          <div className="row-error">
            <span className="warn-text small">{m.error || 'Error'}</span>{' '}
            <button type="button" className="link-btn small" onClick={() => openDoc(docOf(m.name))}>
              Fix it →
            </button>
          </div>
        )}
      </th>
      <td>
        {pending ? (
          <span className="muted small">{pending === 'start' ? 'Starting…' : 'Stopping…'}</span>
        ) : (
          <Switch
            checked={on}
            label={`${on ? 'Stop' : 'Start'} ${name}`}
            disabled={!on && !!m.blocked}
            onChange={(next) => control.batch.mutate({ names: [m.name], action: next ? 'start' : 'stop' })}
          />
        )}
      </td>
      <td>
        <select
          className="cell-select"
          aria-label={`Threat level for ${name}`}
          value={m.threat_level}
          title={levelNote(m.threat_level, perDay)}
          onChange={(e) => update({ threat_level: e.target.value })}
        >
          {(levels.length ? levels : [m.threat_level]).map((l) => (
            <option key={l} value={l}>
              {l}
            </option>
          ))}
        </select>
      </td>
      <td>
        <RateInput
          value={rateOf(m.event_interval)}
          label={`Rate for ${name}`}
          onCommit={(r) => update({ event_interval: 1 / r })}
        />
        {on && <div className="muted small">{m.paused_at ? 'Paused' : `now ${formatRate(m.rate_per_sec)}/s`}</div>}
      </td>
      <td>
        <RunsFor m={m} job={job} control={control} />
      </td>
      <td className="num mono">
        {formatCount(m.total_logs)} · <span className={m.total_threats ? 'warn-text' : undefined}>{formatCount(m.total_threats)}</span>
      </td>
    </tr>
  );
}

function RunsFor({ m, job, control }: { m: ModuleMetrics; job: ScheduleJob | undefined; control: RunControl }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!m.stop_at || m.paused_at) return;
    const t = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(t);
  }, [m.stop_at, m.paused_at]);

  if (isRunning(m) && m.stop_at) {
    return (
      <span className="runs-for">
        <span title={m.paused_at ? 'The countdown is held while paused' : `Stops at ${formatClock(m.stop_at)}`}>
          {formatLeft(m.stop_at - (m.paused_at ?? now))}
        </span>
        <button
          type="button"
          className="link-btn small"
          aria-label={`Keep ${displayName(m.name)} running until stopped`}
          onClick={() => control.batch.mutate({ names: [m.name], action: 'update', clear_stop: true })}
        >
          clear
        </button>
      </span>
    );
  }
  if (isRunning(m)) return <span className="muted">Until stopped</span>;
  if (job) {
    return (
      <span className="runs-for">
        <span className="accent-text">Starts {formatClock(job.run_at)}</span>
        <button
          type="button"
          className="link-btn small"
          aria-label={`Cancel the scheduled start of ${displayName(m.name)}`}
          onClick={() => control.cancelJob.mutate(job.id)}
        >
          cancel
        </button>
      </span>
    );
  }
  return <span className="muted">–</span>;
}
