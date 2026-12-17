import type { ReactNode } from 'react';
import { BookIcon } from '../shell/Icons';
import { useDocs } from './DocsContext';

/** An inline call-out that opens a doc page in the docs panel. */
export function DocHint({ path, children }: { path: string; children: ReactNode }) {
  const { openDoc } = useDocs();
  return (
    <button type="button" className="doc-hint" onClick={() => openDoc(path)}>
      <BookIcon />
      {children}
    </button>
  );
}
