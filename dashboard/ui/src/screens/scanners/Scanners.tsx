import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../../api/client';
import type { Scanner, ScannerMode } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { CheckList } from '../health/CheckList';
import { worstOf } from '../health/healthLogic';
import { SCANNER_MODULE } from '../sources/catalog';
import { Switch } from '../sources/Switch';
import { useRunControl } from '../sources/useRunControl';
import { ScannerSetup } from './ScannerSetup';

const MODE_LABEL: Record<ScannerMode, string> = {
  off: 'Off', on: 'On', preview: 'Preview only', live: 'Send to XSIAM',
};

/** Which vulnerability scanners LogSim plays, whether each works, and how to connect it. */
export function Scanners() {
  const qc = useQueryClient();
  const control = useRunControl();
  const list = useQuery({ queryKey: ['scanners'], queryFn: api.scanners, refetchInterval: 10_000 });
  const refreshRest = () => {
    for (const key of ['health', 'metrics', 'runlog']) void qc.invalidateQueries({ queryKey: [key] });
  };
  const choose = useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: ScannerMode }) => api.chooseScanner(id, mode),
    onMutate: () => qc.cancelQueries({ queryKey: ['scanners'] }),
    onSuccess: (data) => qc.setQueryData(['scanners'], data),
    onSettled: refreshRest,
  });

  if (list.isPending) return <p className="muted">Loading…</p>;
  if (!list.data) return <p className="error-text" role="alert">Could not load the scanners: {list.error?.message}</p>;

  const { running, scanners } = list.data;
  const on = scanners.filter((s) => s.mode !== 'off').length;
  const busy = choose.isPending || control.batch.isPending;
  const error = choose.error?.message ?? control.error;
  const setRunning = (start: boolean) =>
    control.batch.mutate(
      { names: [SCANNER_MODULE], action: start ? 'start' : 'stop' },
      { onSettled: () => void qc.invalidateQueries({ queryKey: ['scanners'] }) },
    );

  return (
    <div className="stack scanners">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          LogSim scans its simulated devices for real, current CVEs and reports them as the scanners you
          switch on. Each device is scanned once a week.
        </span>
        <DocHint path="modules/vuln-scanner.md">How vulnerability scanning works</DocHint>
        {on > 0 && running && (
          <button type="button" className="btn" disabled={busy} onClick={() => setRunning(false)}>Pause scanning</button>
        )}
      </div>

      {error && <div className="banner banner-error" role="alert">{error}</div>}
      {on > 0 && !running && (
        <div className="banner" role="status">
          <span>Scanning is paused: the scanners that are on do nothing until you resume.</span>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => setRunning(true)}>Resume scanning</button>
        </div>
      )}

      <div className="health-groups">
        {scanners.map((s) => (
          <ScannerCard key={s.id} s={s} busy={busy} onChoose={(mode) => choose.mutate({ id: s.id, mode })} />
        ))}
      </div>
    </div>
  );
}

function ScannerCard({ s, busy, onChoose }: { s: Scanner; busy: boolean; onChoose: (mode: ScannerMode) => void }) {
  const [confirm, setConfirm] = useState(false);
  const pick = (mode: ScannerMode) => {
    setConfirm(mode === 'live');
    if (mode !== 'live') onChoose(mode);
  };
  return (
    <section className={`card health-group health-${worstOf(s.checks.map((c) => c.status))}`} aria-labelledby={`scanner-${s.id}`}>
      <div className="health-head">
        <div>
          <h3 id={`scanner-${s.id}`}>{s.name}</h3>
          <div className="muted small">{s.how}</div>
        </div>
        <span className="grow" />
        {s.modes.length > 2 ? (
          <select
            className="cell-select"
            aria-label={`What ${s.name} does`}
            value={confirm ? 'live' : s.mode}
            disabled={busy}
            onChange={(e) => pick(e.target.value as ScannerMode)}
          >
            {s.modes.map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}
          </select>
        ) : (
          <Switch
            checked={s.mode === 'on'}
            label={`Send vulnerability data as ${s.name}`}
            disabled={busy}
            onChange={(next) => pick(next ? 'on' : 'off')}
          />
        )}
      </div>
      {confirm && (
        <div className="confirm scanner-confirm" role="group" aria-label={`Confirm sending as ${s.name}`}>
          Scans go to your tenant. Uploaded findings cannot be deleted.
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setConfirm(false);
              onChoose('live');
            }}
          >
            Send
          </button>
          <button type="button" className="btn" onClick={() => setConfirm(false)}>Cancel</button>
        </div>
      )}
      <CheckList checks={s.checks} />
      <ScannerSetup id={s.id} startOpen={s.mode !== 'off'} />
    </section>
  );
}
