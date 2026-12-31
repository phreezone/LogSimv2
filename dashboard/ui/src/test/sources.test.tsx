import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Metrics, ModuleMetrics } from '../api/types';
import { DocsProvider } from '../docs/DocsContext';
import { Sources } from '../screens/sources/Sources';

const mod = (name: string, status: ModuleMetrics['status'], extra: Partial<ModuleMetrics> = {}): ModuleMetrics => ({
  name, description: '', status, error: null, threat_level: 'Realistic', total_logs: 10, total_threats: 1,
  rate_per_sec: status === 'running' ? 1 : 0, last_threat: null, event_interval: 1, stop_at: null,
  threat_breakdown: {}, on_demand_threats: 0, ...extra,
});

const METRICS: Metrics = {
  total_logs: 30, total_threats: 3, total_rate_per_sec: 1, modules_running: 1, modules_total: 3, session_start: 1,
  per_module: [
    mod('Okta SSO', 'running'),
    mod('Cisco Duo', 'stopped'),
    mod('VMware ESXi', 'error', { error: "Can't reach the syslog broker on port 1517" }),
  ],
};

let calls: { url: string; method: string; body: unknown }[] = [];

function respond(url: string): unknown {
  if (url.includes('/metrics')) return METRICS;
  if (url.includes('/threat_levels')) return ['Benign Traffic Only', 'Realistic', 'Elevated'];
  if (url.includes('/threat_scheduler')) return { enabled: true, threats_per_day: { Realistic: 48, Elevated: 144 } };
  if (url.includes('/runlog')) return [];
  if (url.includes('/schedule')) return [];
  if (url.includes('/modules/batch')) return { modules: [], log: null };
  return {};
}

function renderSources(metrics: Metrics = METRICS) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['metrics'], metrics);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DocsProvider initialPath="using/2-run-modules.md">
          <Sources />
        </DocsProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Sources screen', () => {
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify(respond(url)), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  const batches = () => calls.filter((c) => c.url.includes('/modules/batch')).map((c) => c.body);

  it('groups sources and shows the error with a fix link', () => {
    renderSources();
    const header = (name: string) => (_: string, el: Element | null) =>
      el?.tagName === 'TH' && (el.textContent ?? '').startsWith(name);
    expect(screen.getByText(header('Identity'))).toHaveTextContent('Identity · 1 of 2 running');
    expect(screen.getByText(header('Endpoint & servers'))).toBeInTheDocument();
    expect(screen.getByText(/port 1517/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Fix it/ })).toBeInTheDocument();
  });

  it('starts one source from its switch, keeping its settings', async () => {
    renderSources();
    fireEvent.click(screen.getByRole('switch', { name: 'Start Cisco Duo' }));
    await waitFor(() => expect(batches()).toEqual([{ names: ['Cisco Duo'], action: 'start' }]));
  });

  it('pauses and resumes all running sources from the top bar', async () => {
    renderSources({ ...METRICS, per_module: [mod('Okta SSO', 'running'), mod('Cisco Duo', 'running', { paused_at: 1 }), mod('AWS', 'stopped')] });
    fireEvent.click(screen.getByRole('button', { name: 'Pause all' }));
    await waitFor(() => expect(batches()).toEqual([{ names: ['Okta SSO'], action: 'pause' }]));
  });

  it('offers Resume all when something is paused', async () => {
    renderSources({ ...METRICS, per_module: [mod('Cisco Duo', 'running', { paused_at: 1 })] });
    expect(screen.queryByRole('button', { name: 'Pause all' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Resume all' }));
    await waitFor(() => expect(batches()).toEqual([{ names: ['Cisco Duo'], action: 'resume' }]));
  });

  it('disables the switch of a blocked source and says why', () => {
    const blocked = 'Set OKTA_KEY in .env';
    renderSources({ ...METRICS, per_module: [mod('Okta SSO', 'stopped', { blocked })] });
    expect(screen.getByRole('switch', { name: 'Start Okta SSO' })).toBeDisabled();
    expect(screen.getByText(blocked)).toBeInTheDocument();
  });

  it('opens the start sheet for a selection and submits one batch', async () => {
    renderSources();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Okta SSO' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Cisco Duo' }));
    expect(screen.getByRole('toolbar', { name: '2 selected' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Start…' }));

    const sheet = screen.getByRole('dialog', { name: 'Start 2 sources' });
    expect(within(sheet).getByRole('button', { name: 'Start 1' })).toBeEnabled();
    fireEvent.click(await within(sheet).findByRole('radio', { name: /Elevated/ }));
    fireEvent.click(within(sheet).getByRole('button', { name: 'Start 1 · update 1' }));
    await waitFor(() =>
      expect(batches()).toEqual([{ names: ['Okta SSO', 'Cisco Duo'], action: 'start', threat_level: 'Elevated' }]),
    );
  });

  it('asks before stopping everything', async () => {
    renderSources();
    fireEvent.click(screen.getByRole('button', { name: 'Stop all…' }));
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/modules/stop_all') && c.method === 'POST')).toBe(true));
  });

  it('scales the running rates', async () => {
    renderSources();
    fireEvent.click(screen.getByRole('button', { name: 'Scale running rates ×2' }));
    await waitFor(() => expect(batches()).toEqual([{ names: ['Okta SSO', 'VMware ESXi'], action: 'scale', factor: 2 }]));
  });
});
