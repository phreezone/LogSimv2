import { useEffect, useRef, useState } from 'react';
import type { ModuleMetrics } from '../../api/types';
import { CloseIcon } from '../../shell/Icons';
import { levelNote } from './levels';
import { RateInput } from './RateInput';
import { DURATIONS } from './sheetLogic';
import type { RunControl } from './useRunControl';

interface Props {
  modules: ModuleMetrics[];
  levels: string[];
  perDay: Record<string, number> | null;
  control: RunControl;
  onStart: () => void;
  onClear: () => void;
}

type Menu = 'level' | 'rate' | 'runfor' | null;

/** Actions for the ticked sources (board F). */
export function SelectionBar({ modules, levels, perDay, control, onStart, onClear }: Props) {
  const [menu, setMenu] = useState<Menu>(null);
  const bar = useRef<HTMLDivElement>(null);
  const names = modules.map((m) => m.name);
  const running = modules.filter((m) => m.status !== 'stopped');
  const busy = control.batch.isPending;

  useEffect(() => {
    if (!menu) return;
    const onDown = (e: MouseEvent) => {
      if (bar.current && !bar.current.contains(e.target as Node)) setMenu(null);
    };
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMenu(null);
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [menu]);

  const apply = (req: Parameters<RunControl['batch']['mutate']>[0]) => {
    control.batch.mutate(req);
    setMenu(null);
  };
  const toggle = (m: Menu) => setMenu((cur) => (cur === m ? null : m));

  return (
    <div className="selection-bar" ref={bar} role="toolbar" aria-label={`${modules.length} selected`}>
      <b>{modules.length} selected</b>
      <span className="grow" />
      <button type="button" className="btn btn-primary" disabled={busy} onClick={onStart}>
        Start…
      </button>
      <button
        type="button"
        className="bar-btn"
        disabled={busy || running.length === 0}
        onClick={() => apply({ names: running.map((m) => m.name), action: 'stop' })}
      >
        Stop
      </button>
      <div className="menu-anchor">
        <button type="button" className="bar-btn" aria-expanded={menu === 'level'} disabled={busy} onClick={() => toggle('level')}>
          Set level
        </button>
        {menu === 'level' && (
          <div className="menu" role="menu">
            {levels.map((l) => (
              <button key={l} type="button" role="menuitem" onClick={() => apply({ names, action: 'update', threat_level: l })}>
                <span>{l}</span>
                <span className="muted small">{levelNote(l, perDay)}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="menu-anchor">
        <button type="button" className="bar-btn" aria-expanded={menu === 'rate'} disabled={busy} onClick={() => toggle('rate')}>
          Set rate
        </button>
        {menu === 'rate' && (
          <div className="menu menu-pad">
            <label className="small muted">Rate for each selected source</label>
            <RateInput value={1} label="Rate per second" onCommit={(r) => apply({ names, action: 'update', event_interval: 1 / r })} />
            <span className="small muted">Enter to apply</span>
          </div>
        )}
      </div>
      <div className="menu-anchor">
        <button
          type="button"
          className="bar-btn"
          aria-expanded={menu === 'runfor'}
          disabled={busy || running.length === 0}
          title={running.length === 0 ? 'Only running sources have a run time. Use Start… for stopped ones.' : undefined}
          onClick={() => toggle('runfor')}
        >
          Run for…
        </button>
        {menu === 'runfor' && (
          <div className="menu" role="menu">
            <button type="button" role="menuitem" onClick={() => apply({ names: running.map((m) => m.name), action: 'update', clear_stop: true })}>
              Until I stop it
            </button>
            {DURATIONS.map((d) => (
              <button
                key={d.seconds}
                type="button"
                role="menuitem"
                onClick={() => apply({ names: running.map((m) => m.name), action: 'update', stop_after: d.seconds })}
              >
                {d.label} from now
              </button>
            ))}
          </div>
        )}
      </div>
      <button
        type="button"
        className="bar-btn"
        disabled={control.resetCounters.isPending}
        title="Set the sent and threat counts of the ticked sources back to zero"
        onClick={() => control.resetCounters.mutate(names)}
      >
        Reset counters
      </button>
      <button type="button" className="icon-btn bar-icon" aria-label="Clear selection" onClick={onClear}>
        <CloseIcon />
      </button>
    </div>
  );
}
