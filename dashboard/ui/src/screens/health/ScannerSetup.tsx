import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { api } from '../../api/client';
import type { ScannerField } from '../../api/types';

const DOTS = '•'.repeat(16);

/** Under a scanner's health checks: what to enter in XSIAM. Secrets are fetched only when asked for. */
export function ScannerSetup({ id }: { id: string }) {
  const { hash } = useLocation();
  const linked = hash === `#scanner-${id}`;
  const [open, setOpen] = useState(linked);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (linked) box.current?.closest('section')?.scrollIntoView?.({ block: 'center' });
  }, [linked]);
  const setup = useQuery({ queryKey: ['scanner-setup', id], queryFn: () => api.scannerSetup(id), enabled: open });

  return (
    <div className="scanner-setup" ref={box}>
      <button type="button" className="link-btn small" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? 'Hide setup details' : 'Show setup details'}
      </button>
      {open && setup.isPending && <p className="muted small">Loading…</p>}
      {open && setup.isError && <p className="error-text small" role="alert">{setup.error.message}</p>}
      {open && setup.data && (
        <>
          {setup.data.integration && <p className="small">In XSIAM: <strong>{setup.data.integration}</strong></p>}
          <dl>
            {setup.data.fields.map((f) => <Field key={f.label} id={id} field={f} />)}
            {setup.data.settings.map((s) => (
              <div key={s.label}><dt>{s.label}</dt><dd>{s.value}</dd></div>
            ))}
          </dl>
          <ol className="muted small">{setup.data.steps.map((s) => <li key={s}>{s}</li>)}</ol>
        </>
      )}
    </div>
  );
}

function Field({ id, field }: { id: string; field: ScannerField }) {
  const [shown, setShown] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const value = field.value ?? shown;

  // Kept in this component only, not in the query cache, so it is gone when the box closes.
  const read = async () => {
    if (value !== null) return value;
    const full = await api.scannerSetup(id, true);
    return full.fields.find((f) => f.label === field.label)?.value ?? '';
  };
  const attempt = async (action: () => Promise<void>) => {
    try {
      await action();
    } catch (e) {
      setNote((e as Error).message);
    }
  };
  const copy = () => attempt(async () => {
    const text = await read();
    try {
      await navigator.clipboard.writeText(text);
      setNote('Copied');
      window.setTimeout(() => setNote(''), 2000);
    } catch {
      // Browsers allow copying only on https or localhost: show it, to copy by hand.
      if (field.secret) setShown(text);
      setNote('This browser blocks copying here. Select the text instead.');
    }
  });

  return (
    <div>
      <dt>{field.label}</dt>
      <dd>
        <code>{value ?? DOTS}</code>
        {field.secret && (
          <button
            type="button"
            className="link-btn small"
            aria-label={`${shown === null ? 'Show' : 'Hide'} ${field.label}`}
            onClick={() => (shown === null ? void attempt(async () => setShown(await read())) : setShown(null))}
          >
            {shown === null ? 'Show' : 'Hide'}
          </button>
        )}
        {field.known && (
          <button type="button" className="link-btn small" aria-label={`Copy ${field.label}`} onClick={() => void copy()}>Copy</button>
        )}
        <span className="muted small" role="status">{note}</span>
      </dd>
    </div>
  );
}
