import { useEffect, useState } from 'react';
import { MAX_RATE, MIN_RATE } from './sheetLogic';

interface Props {
  /** Per second. */
  value: number;
  label: string;
  onCommit: (perSecond: number) => void;
  disabled?: boolean;
}

/** A per-second rate field that applies on Enter or when it loses focus. */
export function RateInput({ value, label, onCommit, disabled }: Props) {
  const shown = value >= 100 ? String(Math.round(value)) : String(Number(value.toFixed(2)));
  const [text, setText] = useState(shown);
  useEffect(() => setText(shown), [shown]);

  const commit = () => {
    const n = Number(text);
    if (Number.isFinite(n) && n >= MIN_RATE && n <= MAX_RATE && Math.abs(n - value) > 1e-9) onCommit(n);
    else setText(shown);
  };

  return (
    <span className="rate-input">
      <input
        type="number"
        inputMode="decimal"
        min={MIN_RATE}
        max={MAX_RATE}
        step="any"
        aria-label={label}
        value={text}
        disabled={disabled}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
          if (e.key === 'Escape') {
            setText(shown);
            (e.target as HTMLInputElement).blur();
          }
        }}
      />
      <span className="muted">/s</span>
    </span>
  );
}
