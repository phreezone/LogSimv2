import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BadUserStatus, Metrics, ModuleMetrics } from '../api/types';
import { DocsProvider, useDocs } from '../docs/DocsContext';
import { ThemeProvider } from '../lib/ThemeProvider';
import { BadUser } from '../screens/baduser/BadUser';
import { Health } from '../screens/health/Health';
import { Overview } from '../screens/Overview';
import { LogViewer } from '../screens/LogViewer';
import { Plans } from '../screens/plans/Plans';
import { Scenarios } from '../screens/scenarios/Scenarios';
import { XdrAttack } from '../screens/xdr/XdrAttack';
import { BadUserBanner } from '../shell/BadUserBanner';

const mod = (name: string, status: ModuleMetrics['status'] = 'stopped'): ModuleMetrics => ({
  name, description: '', status, error: null, threat_level: 'Realistic', total_logs: 0, total_threats: 0,
  rate_per_sec: 0, last_threat: null, event_interval: 1, stop_at: null, threat_breakdown: {}, on_demand_threats: 0,
});
const METRICS: Metrics = {
  total_logs: 0, total_threats: 0, total_rate_per_sec: 0, modules_running: 0, modules_total: 3, session_start: null,
  per_module: [mod('Okta SSO'), { ...mod('Windows Event Log'), last_threat: 'kerberoast', last_threat_url: 'https://t.example/issue-view/7' }, { ...mod('aws'), total_threats: 5, threat_breakdown: { root_login: 2, iam_change: 3 } }],
};
const ACTIVE: BadUserStatus = {
  active: true, username: 'a.avalos', display_name: 'Aaron Avalos', department: 'Finance', threat_level: 'Extreme',
  event_interval: 0.5, started_at: 1000, duration_seconds: 900, elapsed_seconds: 300, remaining_seconds: 600,
  total_logs: 1200, total_threats: 40, per_module: { 'Okta SSO': { logs: 800, threats: 30 } }, selected_modules: ['Okta SSO'],
  egress_ip: '203.0.113.9',
  playbook: { key: 'k', name: 'Phishing click to data theft', span_seconds: 720, finished_at: null, skipped: 0, steps: [
    { index: 1, module: 'Okta SSO', threat: 'x', tactic: 'Initial Access', label: 'Clicks a link', state: 'fired', offset_s: 0, fired_at: 1010, records: 2 },
    { index: 2, module: 'Okta SSO', threat: 'y', tactic: 'Execution', label: 'Runs a payload', state: 'pending', offset_s: 120 },
  ] },
};

let calls: { url: string; method: string; body: unknown }[] = [];
let badUser: BadUserStatus = { active: false };
function respond(url: string, method: string): unknown {
  if (url.includes('/logs')) {
    return { last: 1, skipped: 0, lines: [{ n: 1, t: 1000, source: 'Okta SSO', log: '{"eventType":"x"}', malicious: true, dataset: 'okta_sso_raw' }] };
  }
  if (url.includes('/metrics')) return METRICS;
  if (url.includes('/timeline')) return { labels: ['', ''], modules: { aws: { benign: [4, 6], threats: [0, 2], threat_names: [[], ['root_login']] } } };
  if (url.includes('/threat_levels')) return ['Benign Traffic Only', 'Realistic', 'Elevated', 'Extreme'];
  if (url.includes('/threat_scheduler')) return { enabled: true, threats_per_day: null };
  if (url.includes('/modules/Okta%20SSO/threats')) {
    return { module: 'Okta SSO', options: [
      { alert: 'A successful SSO sign-in from TOR', event: 'sso_tor', kind: 'analytic' },
      { alert: 'A successful SSO sign-in from TOR', event: 'tor_login', kind: 'analytic' },
    ] };
  }
  if (url.includes('/fire')) return { fired: true, event: 'sso_tor', log_count: 1, alert: 'A successful SSO sign-in from TOR' };
  if (url.includes('/scenarios/runs')) {
    return [{ run_id: 'r1', scenario_id: '2', scenario_name: 'Phishing Kill Chain', status: 'done', created_at: 1000, started_at: 1000,
      finished_at: 1010, error: null, emitted: { total_events: 42, by_module: { a: 40, b: 2 }, by_event: {} } }];
  }
  if (url.includes('/scenarios/') && method === 'POST') return { started: true, scenario: 'AWS Pentest', run_id: 'r2' };
  if (url.includes('/scenarios')) return [{ id: '1', name: 'AWS Pentest & Defense Evasion' }, { id: '2', name: 'Phishing Kill Chain', blocked: 'Okta SSO: OKTA_KEY not set' }];
  if (url.includes('/campaigns/random')) {
    return { enabled: method === 'POST', fired: 0, mean_hours: 12, min_gap_hours: 2, next_ts: null, last_name: null, last_ts: null, last_run_id: null };
  }
  if (url.includes('/baduser/alerts')) {
    return { configured: true, error: '', run: { username: 'a.avalos', display_name: 'Aaron Avalos', started_at: 1000, ended_at: null },
      alerts: [{ url: 'https://t.example/issue-view/8', name: 'Rare sign-in', t: 1100, severity: 'SEV_030_MEDIUM', source: 'XDR Analytics', matched: ['user'], logs: [{ user_name: 'a.avalos' }], log_count: 1 }] };
  }
  if (url.includes('/baduser/users')) {
    return { Finance: [{ username: 'a.avalos', display_name: 'Aaron Avalos', department: 'Finance', primary_os: 'macOS', has_aws: false, has_gcp: true }] };
  }
  if (url.includes('/baduser/playbooks')) return [];
  if (url.includes('/baduser/status')) return badUser;
  if (url.includes('/baduser/start')) return { started: true, username: 'a.avalos' };
  if (url.includes('/v1/health/alerts')) return { alerts: [] };
  if (url.includes('/v1/health')) {
    return { overall: 'error', checks: [
      { group: 'Syslog', check: 'TCP connectivity', status: 'ok', detail: 'connected' },
      { group: 'Cribl', check: 'token', status: 'error', detail: 'HTTP 401: token rejected' },
    ] };
  }
  if (url.includes('/attack/agents')) return { agents: [{ index: 1, id: 'agent1', label: 'agent 1', host: '10.0.0.5', configured: true }] };
  if (url.includes('/attack/stories')) {
    return [{ id: 'xdr_quick', name: 'Quick intrusion', steps: 3, techniques: ['T1059.001', 'T1003.001', 'T1071.001'],
      tactics: ['Execution', 'Credential Access'], expectations: 4, network_vendors: [], problems: [] }];
  }
  if (url.includes('/attack/health')) {
    return { ok: true, checks: [{ name: 'winrm', status: 'PASS', detail: 'reachable' }],
      identity: { username: 'jdoe', hostname: 'WS-01', ip: '10.0.0.5' }, agent: { id: 'agent1', label: 'agent 1', index: 1, host: '10.0.0.5' } };
  }
  if (url.includes('/attack/run') && method === 'POST') {
    return { started: true, story: 'Quick intrusion', runs: [{ run_id: 'x1', agent_id: 'agent1', label: 'agent 1' }], errors: [] };
  }
  if (url.includes('/attack/runs/x1')) {
    return { run_id: 'x1', scenario_id: 'attack:xdr_quick', scenario_name: 'Quick intrusion', status: 'done', created_at: 1, started_at: 1,
      finished_at: 2, error: null, emitted: null, attack: { ok: true, emitted: 12, identity: { username: 'jdoe', hostname: 'WS-01', ip: '10.0.0.5' },
        results: [{ action: 'execute', ok: true, technique_id: 'T1059.001', detail: 'ran' }],
        scorecard: { available: true, score: 0.5, expected_total: 2, matched: [{ step: 1, label: 'PowerShell', alert: { name: 'Suspicious PowerShell' } }],
          missing: [], observed_alert_count: 3, coalesced: true, coalesced_basis: 'alert_cases', alert_cases: [7] } } };
  }
  if (url.includes('/schedule/upcoming')) return { now: 0, end: 1, items: [], active: [] };
  if (url.includes('/plans')) return { plans: [], sources_total: 3 };
  if (url.includes('/schedule') && method === 'POST') return { id: 'j1', label: 'Stop every source', run_at: 0, type: 'global_stop' };
  return {};
}

function DocPath() {
  const { path } = useDocs();
  return <span data-testid="doc-path">{path}</span>;
}

function renderIn(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['metrics'], METRICS);
  return render(
    <ThemeProvider>
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DocsProvider initialPath="using/1-dashboard-tour.md">
          {node}
          <DocPath />
        </DocsProvider>
      </MemoryRouter>
    </QueryClientProvider>
    </ThemeProvider>,
  );
}

const bodyOf = (part: string, method = 'POST') => calls.find((c) => c.url.includes(part) && c.method === method)?.body;

describe('ported screens', () => {
  beforeEach(() => {
    calls = [];
    badUser = { active: false };
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify(respond(url, method)), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('Overview shows a source\'s threats by type', async () => {
    renderIn(<Overview />);
    const toggle = screen.getByRole('button', { name: /5 threats from aws: show by type/ });
    expect(screen.queryByRole('list', { name: 'Threats by type' })).toBeNull();
    fireEvent.click(toggle);
    const bars = screen.getByRole('list', { name: 'Threats by type' });
    expect([...bars.querySelectorAll('.bar-name')].map((n) => n.textContent)).toEqual(['iam_change', 'root_login']);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByRole('img', { name: /Events per second by source.*aws 4\.00\/s/ })).toBeInTheDocument();
  });

  it('Overview links the last threat to its XSIAM alert', () => {
    renderIn(<Overview />);
    const link = screen.getByRole('link', { name: 'kerberoast' });
    expect(link).toHaveAttribute('href', 'https://t.example/issue-view/7');
    expect(link).toHaveAttribute('target', '_blank');
  });

  it('Bad User cannot tick a source that is not configured', async () => {
    METRICS.per_module[0].blocked = 'OKTA_KEY not set';
    try {
      renderIn(<BadUser />);
      expect(await screen.findByRole('checkbox', { name: /Okta SSO/ })).toBeDisabled();
      expect(screen.getByText('OKTA_KEY not set')).toBeInTheDocument();
      expect(screen.getByText('2 of 3 ticked')).toBeInTheDocument();
    } finally {
      delete METRICS.per_module[0].blocked;
    }
  });

  it('Scenarios disables Run for a scenario with missing sources', async () => {
    renderIn(<Scenarios />);
    const run = await screen.findByRole('button', { name: 'Run Phishing Kill Chain' });
    expect(run).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Run AWS Pentest & Defense Evasion' })).toBeEnabled();
  });

  it('Overview shows the threat count without a link', () => {
    renderIn(<Overview />);
    expect(screen.getByText('Threats sent')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /threats sent/i })).not.toBeInTheDocument();
  });

  it('Log Viewer shows each log with its source', async () => {
    renderIn(<LogViewer />);
    expect(await screen.findByText('{"eventType":"x"}')).toBeInTheDocument();
    expect(screen.getByText('Okta SSO')).toBeInTheDocument();
    expect(screen.getByText('Count')).toBeInTheDocument();
    expect(screen.getByText('okta_sso_raw')).toBeInTheDocument();
    expect(screen.getByRole('log')).toHaveTextContent(/\d\d:\d\d \(UTC [+-] \d{4}\)/);
    expect(screen.getByRole('log').querySelector('.log-count')).toHaveTextContent('1');
    expect(screen.getByRole('log').querySelector('.log-row')).toHaveClass('malicious');
  });

  it('Bad User lists the alerts that name the user', async () => {
    renderIn(<BadUser />);
    expect(await screen.findByRole('link', { name: 'Rare sign-in' })).toHaveAttribute('href', 'https://t.example/issue-view/8');
    expect(screen.getByRole('cell', { name: 'MEDIUM' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show 1' }));
    expect(screen.getByText(/"user_name": "a.avalos"/)).toBeInTheDocument();
  });

  it('Bad User labels each user with OS and cloud accounts', async () => {
    renderIn(<BadUser />);
    await screen.findByRole('option', { name: /Finance/ });
    fireEvent.change(screen.getByLabelText('Department'), { target: { value: 'Finance' } });
    expect(screen.getByRole('option', { name: 'Aaron Avalos (a.avalos) — macOS · GCP' })).toBeInTheDocument();
  });

  it('Scenarios fires one threat and runs a scenario', async () => {
    renderIn(<Scenarios />);
    fireEvent.change(screen.getByLabelText('Source'), { target: { value: 'Okta SSO' } });
    const threat = screen.getByLabelText(/Threat, grouped/);
    await waitFor(() => expect(screen.getByRole('option', { name: 'tor_login' })).toBeInTheDocument());
    fireEvent.change(threat, { target: { value: 'sso_tor' } });
    fireEvent.click(screen.getByRole('button', { name: 'Fire' }));
    expect(await screen.findByText(/sso_tor fired: 1 log sent/)).toBeInTheDocument();
    expect(bodyOf('/modules/Okta%20SSO/fire')).toEqual({ event: 'sso_tor' });

    expect(await screen.findByText('42 events from 2 sources')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Run AWS Pentest & Defense Evasion' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/scenarios/1/run') && c.method === 'POST')).toBe(true));

    fireEvent.click(await screen.findByRole('button', { name: 'Turn on' }));
    await waitFor(() => expect(bodyOf('/campaigns/random')).toEqual({ enabled: true }));
  });

  it('Bad User warns about a non-Windows user and sends the chosen settings', async () => {
    renderIn(<BadUser />);
    fireEvent.change(await screen.findByLabelText('Department'), { target: { value: 'Finance' } });
    fireEvent.change(screen.getByLabelText('User'), { target: { value: 'a.avalos' } });
    expect(screen.getByRole('note')).toHaveTextContent(/no Windows or Active Directory events/);
    expect(screen.getByText('no IAM user')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Duration/), { target: { value: '20' } });
    fireEvent.click(screen.getByRole('button', { name: 'Start Bad User' }));
    await waitFor(() => expect(bodyOf('/baduser/start')).toMatchObject({
      username: 'a.avalos', duration_minutes: 20, threat_level: 'Extreme', event_interval: 0.5, playbook: null,
    }));
    expect((bodyOf('/baduser/start') as { selected_modules: string[] }).selected_modules).toHaveLength(3);
  });

  it('Bad User shows a running case, and the banner names the user', async () => {
    badUser = ACTIVE;
    renderIn(<><BadUserBanner /><BadUser /></>);
    expect(await screen.findByText('Use case: Phishing click to data theft')).toBeInTheDocument();
    expect(screen.getByText('10:00')).toBeInTheDocument();
    expect(screen.getByRole('status', { name: '' })).toHaveTextContent(/Bad User is on: Aaron Avalos/);
    fireEvent.click(screen.getByRole('button', { name: 'Stop Bad User' }));
    await waitFor(() => expect(calls.some((c) => c.url.includes('/baduser/stop'))).toBe(true));
  });

  it('Health groups checks, failing first, with a link to the fix', async () => {
    renderIn(<Health />);
    expect(await screen.findByText('Overall: Failed')).toBeInTheDocument();
    const heads = screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent);
    expect(heads).toEqual(['Cribl', 'Syslog']);
    fireEvent.click(screen.getByRole('button', { name: 'How to fix →' }));
    expect(screen.getByTestId('doc-path')).toHaveTextContent('transports.md');
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/health?refresh=1'))).toBe(true));
  });

  it('XDR Attack shows preflight, runs a story and renders the scorecard', async () => {
    renderIn(<XdrAttack />);
    expect(await screen.findByText('Ready to fire')).toBeInTheDocument();
    expect(await screen.findByText(/Techniques: T1059.001/)).toBeInTheDocument();
    expect(screen.getByText(/Fires real techniques on 10.0.0.5/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Skip steps'), { target: { value: '2' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run story' }));
    await waitFor(() => expect(bodyOf('/attack/run')).toMatchObject({
      story_id: 'xdr_quick', dry_run: false, cleanup_prior_incidents: false, skip_steps: [2],
      network_vendors: ['Palo Alto Networks NGFW'], agents: null, scorecard: true, fresh_domains: true,
    }));
    expect(await screen.findByText('Done')).toBeInTheDocument();
    expect(screen.getByText(/Detected 1\/2 \(50%\)/)).toBeInTheDocument();
    expect(screen.getByText(/one case by alert case_id/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-score' })).toBeInTheDocument();
  });

  it('Plans schedules a one-off job', async () => {
    renderIn(<Plans />);
    fireEvent.click(await screen.findByRole('button', { name: 'Schedule a job' }));
    fireEvent.change(screen.getByLabelText('Job'), { target: { value: 'global_stop' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add to schedule' }));
    await waitFor(() => expect(bodyOf('/v1/schedule')).toMatchObject({ type: 'global_stop', params: {}, label: 'Stop every source' }));
    expect(await screen.findByText('Scheduled: Stop every source.')).toBeInTheDocument();
  });
});
