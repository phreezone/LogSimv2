import type { TechniqueStat } from '../../api/types';
import { formatCount } from '../../lib/format';
import { formatAge, freshness, shortName, tileOpacity } from './storyLogic';

interface Props {
  technique: TechniqueStat;
  now: number;
  fadeS: number;
  selected: boolean;
  onSelect: (id: string) => void;
}

/** One ATT&CK technique. Bright when it just fired, fading as time passes. */
export function TechniqueTile({ technique: t, now, fadeS, selected, onSelect }: Props) {
  const fresh = freshness(t.last_seen, now, fadeS);
  const age = formatAge(t.last_seen, now);
  return (
    <button
      type="button"
      className={`technique fresh-${fresh}${selected ? ' selected' : ''}`}
      style={{ opacity: selected ? 1 : tileOpacity(t.last_seen, now, fadeS) }}
      aria-pressed={selected}
      aria-label={`${t.id} ${t.name}, ${t.count ? `${t.count} in 24 hours, last ${age}` : 'not seen in 24 hours'}`}
      onClick={() => onSelect(t.id)}
    >
      <span className="technique-top">
        <span className="technique-id mono">{t.id}</span>
        {t.count > 0 && <span className="technique-count mono">×{formatCount(t.count)}</span>}
      </span>
      <span className="technique-name">{shortName(t.name)}</span>
      <span className="technique-age small">{age}</span>
    </button>
  );
}
