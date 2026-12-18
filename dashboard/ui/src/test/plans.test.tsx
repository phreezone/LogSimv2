import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { LaunchResult, Metrics, ModuleMetrics, Plan } from '../api/types';
import { DocsProvider } from '../docs/DocsContext';
import { Plans } from '../screens/plans/Plans';

const mod = (name: string, status: ModuleMetrics['status']): ModuleMetrics => ({
  name, description: '', status, error: null, threat_level: 'Realistic', total_logs: 0, total_threats: 0,
  rate_per_sec: 0, last_threat: null, event_interval: 1, stop_at: null, threat_breakdown: {}, on_demand_threats: 0,
});
const METRICS: Metrics = {
  total_logs: 0, total_threats: 0, total_rate_per_sec: 0, modules_running: 1, modules_total: 3, session_start: 1,
  per_module: [mod('Okta SSO', 'running'), mod('Cisco Duo', 'stopped'), mod('Windows Event Log', 'running')],
};
const now = Date.now() / 1000;
const DEMO: Plan = {
  id: 'p1', name: 'Demo day', description: 'Customer demo', all_sources: false,
  sources: [{ name: 'Okta SSO', threat_level: null, event_interval: null }, { name: 'Cisco Duo', threat_level: null, event_interval: null }],
  threat_level: 'Realistic', event_interval: null, run_for: 7200, mode: 'layer', confirm: false, created: 1, updated: 1,
  summary: '2 sources · Realistic · own rates · stops after 2h', active: null,
  schedule: [{ job_id: 'j1', run_at: now + 3600, repeat: { days: [0, 1, 2, 3, 4], time: '08:00' }, repeat_label: 'Weekdays 08:00', skip_next: false }],
};
const BASE: Plan = { ...DEMO, id: 'p2', name: 'Baseline', all_sources: true, sources: [], schedule: [], run_for: null,
  summary: 'All 3 sources · Benign Traffic Only', active: { started: now - 600, ends_at: null, mode: 'layer', modules: [] } };
const PREVIEW: LaunchResult = {
  plan_id: 'p1', plan: 'Demo day', mode: 'layer', ends_at: now + 7200, running_plans: ['Baseline'], conflicts: ['Okta SSO'],
  counts: { start: 1, change: 1, leave: 1, stop: 0 }, dry_run: true, already_running: false,
  rows: [
    { name: 'Cisco Duo', action: 'start', before: { running: false, threat_level: 'Realistic', event_interval: 1 }, after: { running: true, threat_level: 'Realistic', event_interval: 1 }, conflict: false },
    { name: 'Okta SSO', action: 'change', before: { running: true, threat_level: 'Extreme', event_interval: 1 }, after: { running: true, threat_level: 'Realistic', event_interval: 1 }, conflict: true },
    { name: 'Windows Event Log', action: 'leave', before: { running: true, threat_level: 'Realistic', event_interval: 1 }, after: { running: true, threat_level: 'Realistic', event_interval: 1 }, conflict: false },
  ],
};

let calls: { url: string; method: string; body: unknown }[] = [];
let plans: Plan[] = [];
function respond(url: string, method: string): unknown {
  if (url.includes('/metrics')) return METRICS;
  if (url.includes('/threat_levels')) return ['Benign Traffic Only', 'Realistic', 'Elevated', 'Extreme'];
  if (url.includes('/threat_scheduler')) return { enabled: true, threats_per_day: null };
  if (url.includes('/launch')) return { ...PREVIEW, dry_run: undefined, launched: true, summary: 'Plan "Demo day" launched: 1 started' };
  if (url.includes('/plans') && method === 'POST') return { ...DEMO, id: 'p3', name: 'Night shift' };
  if (url.includes('/plans') && method === 'PUT') return DEMO;
  if (url.includes('/plans')) return { plans, sources_total: 3 };
  if (url.includes('/schedule/upcoming')) {
    return { now, end: now + 86400 * 7, active: [{ plan_id: 'p2', name: 'Baseline', started: now - 600, ends_at: null, mode: 'layer', modules: [] }],
      items: [{ job_id: 'j1', at: now + 3600, label: 'Launch "Demo day"', type: 'plan_launch', repeat_label: 'Weekdays 08:00',
        repeating: true, skipped: false, plan_id: 'p1', plan_name: 'Demo day', ends_at: now + 3600 + 7200 },
      { job_id: 'j9', at: now + 7200, label: 'Run scenario', type: 'scenario', repeat_label: 'Once',
        repeating: false, skipped: false, plan_id: null, plan_name: null, ends_at: null }] };
  }
  if (url.includes('/schedule')) return { id: 'jx' };
  return {};
}

function renderPlans() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['metrics'], METRICS);
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DocsProvider initialPath="using/6-schedule.md">
          <Plans />
        </DocsProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Plans & schedule screen', () => {
  beforeEach(() => {
    calls = [];
    plans = [DEMO, BASE];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      // A launch preview is a POST with dry_run.
      const body = url.includes('/launch') && init?.body && JSON.parse(String(init.body)).dry_run ? PREVIEW : respond(url, method);
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('lists plans, the running one with Stop', async () => {
    renderPlans();
    const demo = await screen.findByRole('article', { name: 'Plan Demo day' });
    expect(within(demo).getByText('Weekdays 08:00')).toBeInTheDocument();
    expect(within(demo).getByRole('button', { name: 'Launch…' })).toBeInTheDocument();
    const base = screen.getByRole('article', { name: 'Plan Baseline' });
    expect(within(base).getByText(/Running/)).toBeInTheDocument();
    fireEvent.click(within(base).getByRole('button', { name: 'Stop' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/plans/p2/stop') && c.method === 'POST')).toBe(true));
  });

  it('previews a launch, keeps a conflicting source and launches', async () => {
    renderPlans();
    const demo = await screen.findByRole('article', { name: 'Plan Demo day' });
    fireEvent.click(within(demo).getByRole('button', { name: 'Launch…' }));
    const sheet = await screen.findByRole('dialog', { name: 'Launch "Demo day"' });
    expect(await within(sheet).findByText('Start 1: Cisco Duo')).toBeInTheDocument();
    expect(within(sheet).getByText(/Baseline is running/)).toBeInTheDocument();
    expect(within(sheet).getByText(/Okta SSO is set to Extreme/)).toBeInTheDocument();
    fireEvent.click(within(sheet).getByRole('radio', { name: /Replace/ }));
    await waitFor(() => expect(calls.some((c) => c.url.includes('/launch') && (c.body as { mode: string }).mode === 'replace')).toBe(true));
    fireEvent.click(within(sheet).getByRole('checkbox', { name: 'Keep the current setting' }));
    fireEvent.click(within(sheet).getByRole('button', { name: 'Launch Demo day' }));
    await waitFor(() => {
      const real = calls.find((c) => c.url.includes('/launch') && !(c.body as { dry_run: boolean }).dry_run);
      expect(real?.body).toEqual({ mode: 'replace', dry_run: false, keep: ['Okta SSO'] });
    });
    expect(await screen.findByText(/Plan "Demo day" launched: 1 started/)).toBeInTheDocument();
  });

  it('creates a plan with a weekday schedule', async () => {
    renderPlans();
    fireEvent.click((await screen.findAllByRole('button', { name: 'New plan' }))[0]);
    const sheet = await screen.findByRole('dialog', { name: 'New plan' });
    expect(within(sheet).getByRole('checkbox', { name: /Okta SSO/ })).toBeChecked();
    fireEvent.change(within(sheet).getByPlaceholderText('Demo day'), { target: { value: 'Night shift' } });
    fireEvent.click(within(sheet).getByRole('radio', { name: 'On a schedule' }));
    fireEvent.change(within(sheet).getByLabelText('Start time'), { target: { value: '22:00' } });
    fireEvent.click(within(sheet).getByRole('button', { name: 'Create plan' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/schedule') && c.method === 'POST')).toBe(true));
    const created = calls.find((c) => c.url.endsWith('/plans') && c.method === 'POST');
    expect(created?.body).toMatchObject({ name: 'Night shift', sources: [{ name: 'Okta SSO' }, { name: 'Windows Event Log' }], threat_level: 'Realistic' });
    expect(calls.find((c) => c.url.endsWith('/schedule') && c.method === 'POST')?.body)
      .toEqual({ type: 'plan_launch', params: { plan_id: 'p3' }, repeat: { days: [0, 1, 2, 3, 4], time: '22:00' } });
  });

  it('shows Up next with Skip and Cancel', async () => {
    renderPlans();
    const up = await screen.findByRole('region', { name: 'Up next' });
    expect(await within(up).findByText('Launch "Demo day"')).toBeInTheDocument();
    fireEvent.click(within(up).getByRole('button', { name: 'Skip' }));
    await waitFor(() => expect(calls.find((c) => c.url.endsWith('/schedule/j1/skip'))?.body).toEqual({ skip: true }));
    fireEvent.click(within(up).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/schedule/j9') && c.method === 'DELETE')).toBe(true));
    expect(screen.getByRole('table', { name: 'This week' })).toBeInTheDocument();
  });
});
