import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../../api/client';
import type { Scanner, ScannerMode } from '../../api/types';
import { Switch } from './Switch';

export const SCANNER_MODULE = 'Vulnerability Scanner';

const MODE_LABEL: Record<ScannerMode, string> = {
  off: 'Off', on: 'On', preview: 'Preview only', live: 'Send to XSIAM',
};

/** Under the Vulnerability Scanner source: which scanners LogSim plays. */
export function ScannerRows({ running }: { running: boolean }) {
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState(false);
  const list = useQuery({ queryKey: ['scanners'], queryFn: api.scanners });
  const choose = useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: ScannerMode }) => api.chooseScanner(id, mode),
    onSuccess: (data) => qc.setQueryData(['scanners'], data),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['health'] }),
  });
  const scanners = list.data?.scanners ?? [];
  const anyOn = scanners.some((s) => s.mode !== 'off');
  const error = choose.error ?? list.error;

  const pick = (s: Scanner, mode: ScannerMode) => {
    setConfirm(mode === 'live');
    if (mode !== 'live') choose.mutate({ id: s.id, mode });
  };

  return (
    <>
      {scanners.map((s) => (
        <tr key={s.id} className="scanner-row">
          <td />
          <th scope="row">{s.name}</th>
          <td>
            {s.modes.length === 2 && (
              <Switch
                checked={s.mode === 'on'}
                label={`Send vulnerability data as ${s.name}`}
                disabled={choose.isPending}
                onChange={(on) => pick(s, on ? 'on' : 'off')}
              />
            )}
          </td>
          <td colSpan={3} className="muted small">
            {s.modes.length > 2 && (
              <select
                className="cell-select"
                aria-label={`What ${s.name} does`}
                value={confirm ? 'live' : s.mode}
                disabled={choose.isPending}
                onChange={(e) => pick(s, e.target.value as ScannerMode)}
              >
                {s.modes.map((m) => <option key={m} value={m}>{MODE_LABEL[m]}</option>)}
              </select>
            )}{' '}
            {s.how}
            {s.modes.length > 2 && confirm && (
              <div className="confirm scanner-confirm" role="group" aria-label={`Confirm sending as ${s.name}`}>
                Scans go to your tenant{running ? '' : ' once the source runs'}. Uploaded findings cannot be deleted.
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    setConfirm(false);
                    choose.mutate({ id: s.id, mode: 'live' });
                  }}
                >
                  Send
                </button>
                <button type="button" className="btn" onClick={() => setConfirm(false)}>Cancel</button>
              </div>
            )}
          </td>
          <td className="num small">
            <Link className="scanner-link" to={`/health#scanner-${s.id}`} aria-label={`Setup and health of ${s.name}`}>Setup &amp; health →</Link>
          </td>
        </tr>
      ))}
      {(error || (list.data && running !== anyOn)) && (
        <tr className="scanner-row">
          <td />
          <td colSpan={6} className="small">
            {error ? <span className="error-text" role="alert">{error.message}</span>
              : <span className={running ? 'warn-text' : 'muted'}>
                  {running ? 'Running, but no scanner is switched on.' : 'Scanners that are on start working when you run this source.'}
                </span>}
          </td>
        </tr>
      )}
    </>
  );
}
