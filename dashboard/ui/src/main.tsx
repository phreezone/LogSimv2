import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles/tokens.css';
import './styles/app.css';

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { HashRouter } from 'react-router-dom';
import { readApiKey, setApiKey } from './api/client';
import { App } from './App';
import { DocsProvider } from './docs/DocsContext';
import { ThemeProvider } from './lib/ThemeProvider';
import { LiveProvider } from './live/LiveProvider';
import { SCREENS } from './shell/screens';

setApiKey(readApiKey());

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <LiveProvider>
          <HashRouter>
            <DocsProvider initialPath={SCREENS[0].doc}>
              <App />
            </DocsProvider>
          </HashRouter>
        </LiveProvider>
      </QueryClientProvider>
    </ThemeProvider>
  </StrictMode>,
);
