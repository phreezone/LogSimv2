import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import { useDocs } from './docs/DocsContext';
import { DocsPanel } from './docs/DocsPanel';
import { Overview } from './screens/Overview';
import { Scanners } from './screens/scanners/Scanners';
import { Sources } from './screens/sources/Sources';
import { Plans } from './screens/plans/Plans';
import { Storyboard } from './screens/storyboard/Storyboard';
import { BadUser } from './screens/baduser/BadUser';
import { Health } from './screens/health/Health';
import { Scenarios } from './screens/scenarios/Scenarios';
import { XdrAttack } from './screens/xdr/XdrAttack';
import { Alerts } from './shell/Alerts';
import { BadUserBanner } from './shell/BadUserBanner';
import { screenForPath } from './shell/screens';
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
        <BadUserBanner />
        <main className="content">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/sources" element={<Sources />} />
            <Route path="/storyboard" element={<Storyboard />} />
            <Route path="/plans" element={<Plans />} />
            <Route path="/scenarios" element={<Scenarios />} />
            <Route path="/bad-user" element={<BadUser />} />
            <Route path="/xdr-attack" element={<XdrAttack />} />
            <Route path="/vulnerability-scanning" element={<Scanners />} />
            <Route path="/health" element={<Health />} />
            <Route path="*" element={<Overview />} />
          </Routes>
        </main>
      </div>
      <DocsPanel />
      <Alerts />
    </div>
  );
}
