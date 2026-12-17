import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import { useDocs } from './docs/DocsContext';
import { DocsPanel } from './docs/DocsPanel';
import { ComingSoon } from './screens/ComingSoon';
import { Overview } from './screens/Overview';
import { screenForPath, SCREENS } from './shell/screens';
import { Sidebar } from './shell/Sidebar';
import { TopBar } from './shell/TopBar';

export function App() {
  const { pathname } = useLocation();
  const screen = screenForPath(pathname);
  const { showDoc } = useDocs();

  // The docs panel follows the screen; picking another page keeps it until the next move.
  useEffect(() => {
    showDoc(screen.doc);
    document.title = `${screen.label} · LogSim`;
  }, [screen, showDoc]);

  return (
    <div className="app">
      <Sidebar />
      <div className="main">
        <TopBar screen={screen} />
        <main className="content">
          <Routes>
            <Route path="/" element={<Overview />} />
            {SCREENS.filter((s) => s.phase).map((s) => (
              <Route key={s.id} path={s.path} element={<ComingSoon screen={s} />} />
            ))}
            <Route path="*" element={<Overview />} />
          </Routes>
        </main>
      </div>
      <DocsPanel />
    </div>
  );
}
