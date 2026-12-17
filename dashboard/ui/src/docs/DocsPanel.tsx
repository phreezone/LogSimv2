import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, type ReactNode } from 'react';
import Markdown, { type Components } from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { api } from '../api/client';
import type { DocPageInfo } from '../api/types';
import { CloseIcon } from '../shell/Icons';
import { useDocs } from './DocsContext';
import { resolveDocLink } from './links';

/** The docs panel: the guide for the current screen, or any page picked from the list. */
export function DocsPanel() {
  const { open, path, setOpen, openDoc } = useDocs();
  const body = useRef<HTMLDivElement>(null);
  const index = useQuery({ queryKey: ['docs-index'], queryFn: api.docsIndex, staleTime: Infinity });
  const page = useQuery({
    queryKey: ['doc', path],
    queryFn: () => api.docsPage(path),
    staleTime: 5 * 60_000,
    enabled: open,
  });

  useEffect(() => {
    body.current?.scrollTo({ top: 0 });
  }, [path]);

  const known = useMemo(() => new Set((index.data ?? []).map((d) => d.path)), [index.data]);
  const sections = useMemo(() => groupBySection(index.data ?? []), [index.data]);

  const components = useMemo<Components>(
    () => ({
      a: ({ href, children }) => {
        const link = resolveDocLink(path, href);
        if (link.kind === 'external') {
          return (
            <a href={link.href} target="_blank" rel="noreferrer noopener">
              {children}
            </a>
          );
        }
        if (link.kind === 'doc' && known.has(link.path)) {
          return (
            <a
              href={`#doc:${link.path}`}
              onClick={(e) => {
                e.preventDefault();
                openDoc(link.path);
              }}
            >
              {children}
            </a>
          );
        }
        return <span className="doc-link-dead">{children}</span>;
      },
      // Doc images live in the repo, not on the dashboard: show their caption instead.
      img: ({ alt }) => <span className="doc-img">{alt || 'Image'} (see the docs folder)</span>,
    }),
    [path, known, openDoc],
  );

  if (!open) return null;

  let content: ReactNode;
  if (page.isPending) content = <p className="muted">Loading…</p>;
  else if (page.isError) content = <p className="error-text">Could not load this page: {page.error.message}</p>;
  else
    content = (
      <Markdown remarkPlugins={[remarkGfm]} components={components}>
        {page.data.markdown}
      </Markdown>
    );

  return (
    <aside className="docs-panel" aria-label="Documentation">
      <div className="docs-head">
        <select
          aria-label="Doc page"
          value={path}
          onChange={(e) => openDoc(e.target.value)}
          disabled={!index.data}
        >
          {!known.has(path) && <option value={path}>{path}</option>}
          {sections.map(([section, pages]) => (
            <optgroup key={section} label={section}>
              {pages.map((p) => (
                <option key={p.path} value={p.path}>
                  {p.title}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <button type="button" className="icon-btn" aria-label="Close docs" onClick={() => setOpen(false)}>
          <CloseIcon />
        </button>
      </div>
      <div className="docs-body markdown" ref={body}>
        {content}
      </div>
    </aside>
  );
}

function groupBySection(pages: DocPageInfo[]): [string, DocPageInfo[]][] {
  const out = new Map<string, DocPageInfo[]>();
  for (const p of pages) out.set(p.section, [...(out.get(p.section) ?? []), p]);
  return [...out.entries()];
}
