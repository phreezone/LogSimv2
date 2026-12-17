import { useQuery } from '@tanstack/react-query';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { useDocs } from '../docs/DocsContext';
import { SearchIcon } from './Icons';
import { SCREENS } from './screens';

interface Result {
  key: string;
  label: string;
  kind: 'Screen' | 'Doc';
  detail: string;
  go: () => void;
}

/** Find a screen or a doc page. "/" focuses it from anywhere on the page. */
export function Search() {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [focused, setFocused] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const listId = useId();
  const navigate = useNavigate();
  const { openDoc } = useDocs();
  const { data: docs = [] } = useQuery({ queryKey: ['docs-index'], queryFn: api.docsIndex, staleTime: Infinity });

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
      if (e.key === '/' && !typing) {
        e.preventDefault();
        input.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const results = useMemo<Result[]>(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const screens: Result[] = SCREENS.filter((s) => s.label.toLowerCase().includes(q)).map((s) => ({
      key: `s:${s.id}`, label: s.label, kind: 'Screen', detail: s.group, go: () => navigate(s.path),
    }));
    const pages: Result[] = docs
      .filter((d) => d.title.toLowerCase().includes(q) || d.path.toLowerCase().includes(q))
      .map((d) => ({ key: `d:${d.path}`, label: d.title, kind: 'Doc', detail: d.section, go: () => openDoc(d.path) }));
    return [...screens, ...pages].slice(0, 8);
  }, [query, docs, navigate, openDoc]);

  const choose = (r: Result | undefined) => {
    if (!r) return;
    r.go();
    setQuery('');
    input.current?.blur();
  };

  const showList = focused && results.length > 0;

  return (
    <div className="search">
      <SearchIcon />
      <input
        ref={input}
        type="search"
        placeholder="Search screens and docs"
        aria-label="Search screens and docs"
        role="combobox"
        aria-expanded={showList}
        aria-controls={listId}
        aria-activedescendant={showList ? `${listId}-${active}` : undefined}
        value={query}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
        }}
        onFocus={() => setFocused(true)}
        onBlur={() => window.setTimeout(() => setFocused(false), 120)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setActive((a) => Math.min(a + 1, results.length - 1));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setActive((a) => Math.max(a - 1, 0));
          } else if (e.key === 'Enter') {
            choose(results[active]);
          } else if (e.key === 'Escape') {
            setQuery('');
            input.current?.blur();
          }
        }}
      />
      <kbd aria-hidden="true">/</kbd>
      {showList && (
        <ul className="search-results" role="listbox" id={listId}>
          {results.map((r, i) => (
            <li
              key={r.key}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === active}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => choose(r)}
              onMouseEnter={() => setActive(i)}
            >
              <span className="search-kind">{r.kind}</span>
              <span className="search-label">{r.label}</span>
              <span className="search-detail">{r.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
