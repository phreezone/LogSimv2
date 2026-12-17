import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';

const OPEN_KEY = 'logsim-docs-open';

interface DocsState {
  open: boolean;
  /** Page shown in the panel, relative to docs/. */
  path: string;
  setOpen: (open: boolean) => void;
  /** Open the panel on a page. */
  openDoc: (path: string) => void;
  /** Change the page without opening the panel (used when the screen changes). */
  showDoc: (path: string) => void;
}

const DocsContext = createContext<DocsState | null>(null);

function savedOpen(): boolean {
  try {
    const v = localStorage.getItem(OPEN_KEY);
    if (v !== null) return v === '1';
  } catch {
    // ignore
  }
  return window.innerWidth >= 1280;
}

export function DocsProvider({ children, initialPath }: { children: ReactNode; initialPath: string }) {
  const [open, setOpenState] = useState(savedOpen);
  const [path, setPath] = useState(initialPath);

  const setOpen = useCallback((next: boolean) => {
    setOpenState(next);
    try {
      localStorage.setItem(OPEN_KEY, next ? '1' : '0');
    } catch {
      // ignore
    }
  }, []);

  const openDoc = useCallback(
    (next: string) => {
      setPath(next);
      setOpen(true);
    },
    [setOpen],
  );

  const value = useMemo(
    () => ({ open, path, setOpen, openDoc, showDoc: setPath }),
    [open, path, setOpen, openDoc],
  );
  return <DocsContext.Provider value={value}>{children}</DocsContext.Provider>;
}

export function useDocs(): DocsState {
  const ctx = useContext(DocsContext);
  if (!ctx) throw new Error('useDocs outside DocsProvider');
  return ctx;
}
