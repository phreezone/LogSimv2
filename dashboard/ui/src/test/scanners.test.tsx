import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Scanner } from '../api/types';
import { DocsProvider } from '../docs/DocsContext';
import { Health } from '../screens/health/Health';
import { Scanners } from '../screens/scanners/Scanners';

const SECRET = 'made-up-for-this-test';
let scanners: Scanner[];
let running: boolean;
let calls: { url: string; method: string; body: unknown }[];

const fields = (reveal: boolean) => [
  { label: 'Server URL', value: 'http://192.0.2.5:3780', secret: false, known: true },
  { label: 'Password', value: reveal ? SECRET : null, secret: true, known: true },
];
function respond(url: string, method: string, body: { mode?: Scanner['mode'] }): unknown {
  if (url.includes('/setup')) {
    return { id: 'rapid7', name: 'Rapid7 InsightVM', integration: 'Rapid7 InsightVM', fields: fields(url.includes('reveal=1')),
      settings: [{ label: 'Fetch interval', value: '1 hour' }], steps: ['Press Test in XSIAM.'] };
  }
  if (url.includes('/scanners')) {
    if (method === 'PATCH') scanners = scanners.map((s) => (url.endsWith(s.id) ? { ...s, mode: body.mode! } : s));
    return { running: running && scanners.some((s) => s.mode !== 'off'), scanners };
  }
  if (url.includes('/health')) {
    return { overall: 'warn', checks: [
      { group: 'Syslog', check: 'TCP connectivity', status: 'ok', detail: 'connected' },
      { group: 'Rapid7 InsightVM', check: 'XSIAM signs in', status: 'warn', detail: 'not yet', scanner: 'rapid7' },
    ] };
  }
  return {};
}
const show = (ui: ReactNode) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter><DocsProvider initialPath="modules/vuln-scanner.md">{ui}</DocsProvider></MemoryRouter>
  </QueryClientProvider>,
);
const patches = () => calls.filter((c) => c.method === 'PATCH').map((c) => [c.url, c.body]);

beforeEach(() => {
  calls = [];
  running = true;
  scanners = [
    { id: 'rapid7', name: 'Rapid7 InsightVM', mode: 'off', modes: ['off', 'on'], how: 'XSIAM collects it', checks: [] },
    { id: 'import', name: 'Greenbone OpenVAS', mode: 'off', modes: ['off', 'preview', 'live'], how: 'LogSim uploads it', checks: [] },
  ];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    calls.push({ url, method: init?.method ?? 'GET', body });
    return new Response(JSON.stringify(respond(url, init?.method ?? 'GET', body)), { status: 200 });
  }));
});
afterEach(() => vi.unstubAllGlobals());

describe('Vulnerability scanning screen', () => {
  it('switches one on by itself and then shows its setup details', async () => {
    show(<Scanners />);
    fireEvent.click(await screen.findByRole('switch', { name: /Rapid7/ }));
    await waitFor(() => expect(screen.getByRole('switch', { name: /Rapid7/ })).toBeChecked());
    expect(patches()).toEqual([['/api/v1/scanners/rapid7', { mode: 'on' }]]);
    expect(await screen.findByText('http://192.0.2.5:3780')).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes('reveal'))).toBe(false);
  });

  it('asks before it uploads to the tenant', async () => {
    show(<Scanners />);
    const select = await screen.findByRole('combobox', { name: /Greenbone/ });
    fireEvent.change(select, { target: { value: 'live' } });
    expect(patches()).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(select).toHaveValue('off');
    fireEvent.change(select, { target: { value: 'live' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    await waitFor(() => expect(patches()).toEqual([['/api/v1/scanners/import', { mode: 'live' }]]));
  });

  it('says when scanning is paused and resumes it', async () => {
    scanners[0].mode = 'on';
    running = false;
    show(<Scanners />);
    expect(await screen.findByText(/Scanning is paused/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Resume scanning' }));
    await waitFor(() => expect(calls.find((c) => c.url.includes('/modules/batch'))?.body)
      .toEqual({ names: ['Vulnerability Scanner'], action: 'start' }));
  });
});

describe('setup details on the Health screen', () => {
  it('belong to scanners only and fetch a secret only when asked', async () => {
    show(<Health />);
    expect(await screen.findAllByRole('button', { name: /setup details/ })).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Show setup details' }));
    expect(await screen.findByText('http://192.0.2.5:3780')).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes('reveal'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Show Password' }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Hide Password' }));
    expect(screen.queryByText(SECRET)).toBeNull();
  });

  it('copy a hidden secret without showing it', async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    show(<Health />);
    fireEvent.click(await screen.findByRole('button', { name: 'Show setup details' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Copy Password' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(SECRET));
    expect(screen.queryByText(SECRET)).toBeNull();
  });
});
