import { useDocs } from '../docs/DocsContext';
import { BookIcon } from './Icons';
import { Search } from './Search';
import type { ScreenDef } from './screens';

export function TopBar({ screen }: { screen: ScreenDef }) {
  const { open, setOpen } = useDocs();
  return (
    <header className="topbar">
      <h1>{screen.label}</h1>
      <Search />
      <button type="button" className="btn btn-quiet" aria-pressed={open} onClick={() => setOpen(!open)}>
        <BookIcon /> Docs
      </button>
    </header>
  );
}
