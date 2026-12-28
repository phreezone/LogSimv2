import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { EventsResponse, TechniquesResponse } from '../api/types';
import { DocsProvider } from '../docs/DocsContext';
import { ThemeProvider } from '../lib/ThemeProvider';
import { Storyboard } from '../screens/storyboard/Storyboard';

vi.mock('react-chartjs-2', () => ({ Bar: () => null, Line: () => null }));

const now = Date.now() / 1000;
const TECH: TechniquesResponse = {
  now, window: 3600, attack_version: 'v18',
  tactics: [{ id: 'TA0006', name: 'Credential Access' }, { id: 'TA0007', name: 'Discovery' }],
  techniques: [
    { id: 'T1110.003', name: 'Brute Force: Password Spraying', tactic: 'Credential Access', tactic_id: 'TA0006',
      url: 'https://attack.mitre.org/techniques/T1110/003/', count: 5, count_window: 5, last_seen: now - 5,
      seen_sources: [{ module: 'Okta SSO', count: 5 }], seen_threats: [], sources: ['Okta SSO', 'Cisco Duo'], fireable: 2 },
    { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery', tactic_id: 'TA0007', url: null,
      count: 0, count_window: 0, last_seen: null, seen_sources: [], seen_threats: [], sources: ['Cisco ASA Firewall'], fireable: 1 },
    { id: 'unmapped', name: 'Unmapped', tactic: '', tactic_id: '', url: null, count: 2, count_window: 2,
      last_seen: now - 60, seen_sources: [], seen_threats: [], sources: [], fireable: 0 },
  ],
};
const EVENTS: EventsResponse = {
  window: 900, now, start: now - 900, buckets: 96, bucket_seconds: 900 / 96, total: 1, totals: [],
  lanes: [{ module: 'Okta SSO', counts: [], total: 1 }],
  events: [{ t: now - 5, module: 'Okta SSO', threat: 'password_spray', techniques: ['T1110.003'] }],
  truncated: false,
};

let calls: { url: string; method: string; body: unknown }[] = [];
function respond(url: string): [number, unknown] {
  if (url.includes('/techniques/fire')) return [200, { fired: true, module: 'Okta SSO', event: 'password_spray', alert: 'SSO Password Spray', log_count: 1 }];
  if (url.includes('/alert')) return [200, { configured: true, url: 'https://t.example/issue-view/9', name: 'SSO Password Spray', t: now - 4, by: 'technique' }];
  if (url.includes('/sample')) return [200, { t: now - 5, module: 'Okta SSO', threat: 'password_spray', techniques: ['T1110.003'], text: '{"eventType":"user.session.start"}' }];
  if (url.includes('/techniques')) return [200, TECH];
  if (url.includes('/events')) return [200, EVENTS];
  return [200, {}];
}

function renderBoard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <MemoryRouter>
          <DocsProvider initialPath="using/3-threats-and-scenarios.md">
            <Storyboard />
          </DocsProvider>
        </MemoryRouter>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Storyboard screen', () => {
  beforeEach(() => {
    calls = [];
    localStorage.clear();
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined });
      const [status, body] = respond(url);
      return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('shows seen techniques by tactic, and unfired ones only under All', async () => {
    renderBoard();
    const tile = await screen.findByRole('button', { name: /T1110\.003 Brute Force: Password Spraying/ });
    expect(tile).toHaveClass('fresh-just');
    expect(screen.queryByRole('button', { name: /T1046/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    expect(screen.getByRole('button', { name: /T1046 Network Service Discovery, not seen/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Unmapped ×2/ })).toBeInTheDocument();
  });

  it('selects a technique, shows its sample and fires it', async () => {
    renderBoard();
    fireEvent.click(await screen.findByRole('button', { name: /^T1110\.003 Brute Force/ }));
    const detail = screen.getByRole('region', { name: 'Selected technique' });
    expect(within(detail).getByText('Okta SSO, Cisco Duo')).toBeInTheDocument();
    expect(await within(detail).findByText(/user\.session\.start/)).toBeInTheDocument();
    const link = await within(detail).findByRole('link', { name: /Last alert in XSIAM/ });
    expect(link).toHaveAttribute('href', 'https://t.example/issue-view/9');
    expect(within(detail).getByText(/matched by technique T1110\.003 only/)).toBeInTheDocument();
    fireEvent.click(within(detail).getByRole('button', { name: 'Fire this technique now' }));
    await waitFor(() =>
      expect(calls.find((c) => c.url.includes('/techniques/fire'))?.body).toEqual({ technique: 'T1110.003' }),
    );
    expect(await screen.findByText(/Fired password_spray on Okta SSO\. Expect: SSO Password Spray/)).toBeInTheDocument();
  });

  it('draws events in lanes and remembers the window', async () => {
    renderBoard();
    expect(await screen.findByRole('listitem', { name: /Okta SSO · password_spray · T1110\.003/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '24h' }));
    await waitFor(() => expect(calls.some((c) => c.url.includes('/events?window=86400'))).toBe(true));
    expect(localStorage.getItem('logsim.storyboard.window')).toBe('86400');
  });

  it('fires a random threat', async () => {
    renderBoard();
    fireEvent.click(screen.getByRole('button', { name: 'Fire random threat' }));
    await waitFor(() => expect(calls.find((c) => c.url.includes('/techniques/fire'))?.body).toEqual({}));
  });
});
