import { describe, expect, it } from 'vitest';
import type { ActivePlaybookStep, BadUserCandidate, ModuleMetrics, ScenarioRun, XdrRunView, XdrScorecard } from '../api/types';
import { formatTimer, moduleGap, playbookProgress, stepNote, stepSkip, userGaps } from '../screens/baduser/badUserLogic';
import { fixDocFor, groupChecks, summarize } from '../screens/health/healthLogic';
import { buildJob, EMPTY_JOB, jobLabel, validateJob } from '../screens/plans/jobLogic';
import { describeCampaigns, describeEmitted, describeFire, groupThreats, matchesFilter, runStatusLabel } from '../screens/scenarios/scenarioLogic';
import { caseVerdict, consoleUrl, parseSteps, runStatus, scoreLine } from '../screens/xdr/xdrLogic';
import { healthAlertToApp, newModuleErrors, pushAlerts } from '../shell/alertLogic';

describe('scenario logic', () => {
  it('groups threats by alert, keeping order', () => {
    const g = groupThreats([
      { alert: 'TOR sign-in', event: 'sso_tor', kind: 'analytic' },
      { alert: 'MFA change', event: 'mfa_reset', kind: 'analytic' },
      { alert: 'TOR sign-in', event: 'tor_login', kind: 'analytic' },
    ]);
    expect(g.map((x) => x.alert)).toEqual(['TOR sign-in', 'MFA change']);
    expect(g[0].events).toEqual(['sso_tor', 'tor_login']);
  });
  it('describes a fire and a miss', () => {
    expect(describeFire({ fired: true, event: 'sso_tor', log_count: 1, alert: 'TOR sign-in' }))
      .toEqual({ ok: true, text: 'sso_tor fired: 1 log sent. Expect “TOR sign-in”.' });
    expect(describeFire({ fired: false, reason: 'module not running' })).toEqual({ ok: false, text: 'module not running' });
  });
  it('describes random campaigns', () => {
    const base = { enabled: false, fired: 0, mean_hours: 12, min_gap_hours: 2, next_ts: null, last_name: null, last_ts: null, last_run_id: null };
    expect(describeCampaigns(base, () => 'x')).toEqual(['Off. When on: about 1 every 12 h, at least 2 h apart']);
    const on = describeCampaigns({ ...base, enabled: true, next_ts: 5, fired: 2, last_name: 'Identity Campaign — Rogue tenant (x)', last_ts: 1, last_status: 'done' }, () => '09:00');
    expect(on).toEqual(['On: about 1 every 12 h, at least 2 h apart', 'Next around 09:00', 'Last: Rogue tenant at 09:00 (done)', '2 launched']);
  });
  it('reads run status and what a run sent', () => {
    const run: ScenarioRun = { run_id: 'r', scenario_id: '1', scenario_name: 'X', status: 'done', created_at: 1, started_at: 1, finished_at: 2, error: null,
      emitted: { total_events: 1204, by_module: { a: 1, b: 2 }, by_event: {} } };
    expect(runStatusLabel(run)).toBe('Done');
    expect(runStatusLabel({ ...run, status: 'error', error: 'boom' })).toBe('Failed: boom');
    expect(describeEmitted(run)).toBe('1,204 events from 2 sources');
    expect(describeEmitted({ ...run, emitted: null })).toBeNull();
  });
  it('filters on every word', () => {
    expect(matchesFilter('Phishing Kill Chain', 'kill phish')).toBe(true);
    expect(matchesFilter('Phishing Kill Chain', 'aws')).toBe(false);
  });
});

describe('Bad User logic', () => {
  const mac: BadUserCandidate = { username: 'a.b', display_name: 'A B', department: 'IT', primary_os: 'macOS', has_aws: false };
  const win: BadUserCandidate = { ...mac, primary_os: 'Windows', has_aws: true };
  it('names the gaps a user leaves', () => {
    expect(userGaps(win)).toEqual([]);
    expect(userGaps(mac)).toHaveLength(2);
    expect(moduleGap('Windows Event Log', mac)).toBe('macOS');
    expect(moduleGap('aws', mac)).toBe('no IAM user');
    expect(moduleGap('Okta SSO', mac)).toBe('');
  });
  it('says why a use-case step is skipped', () => {
    const step = { index: 1, module: 'Windows Event Log', threat: 't', tactic: 'Execution', label: 'x' };
    expect(stepSkip(step, win, new Set(['Windows Event Log']))).toBe('');
    expect(stepSkip(step, win, new Set(['Okta SSO']))).toBe('source not selected');
    expect(stepSkip(step, mac, new Set())).toBe('macOS computer');
  });
  it('formats timers and step notes', () => {
    expect(formatTimer(65)).toBe('1:05');
    expect(formatTimer(3725)).toBe('1:02:05');
    expect(formatTimer(-3)).toBe('0:00');
    const s: ActivePlaybookStep = { index: 1, module: 'm', threat: 't', tactic: 'T', label: 'l', state: 'fired', offset_s: 60, fired_at: 190, records: 3 };
    expect(stepNote(s, 100)).toBe('1:30 · 3 records');
    expect(stepNote({ ...s, state: 'pending' }, 100)).toBe('planned 1:00');
    expect(stepNote({ ...s, state: 'skipped', note: 'no AWS' }, 100)).toBe('skipped: no AWS');
    expect(playbookProgress([s, { ...s, state: 'pending' }, { ...s, state: 'skipped' }], false, 600)).toBe('Step 2 of 2. Paced to finish about 10:00 into the run.');
  });
});

describe('health logic', () => {
  const checks = [
    { group: 'Syslog', check: 'host set', status: 'ok' as const, detail: '' },
    { group: 'AWS S3', check: 'bucket', status: 'warn' as const, detail: '' },
    { group: 'Cribl', check: 'token', status: 'error' as const, detail: '' },
    { group: 'Syslog', check: 'TCP', status: 'ok' as const, detail: '' },
  ];
  it('groups checks, worst first', () => {
    const g = groupChecks(checks);
    expect(g.map((x) => [x.group, x.worst])).toEqual([['Cribl', 'error'], ['AWS S3', 'warn'], ['Syslog', 'ok']]);
    expect(g[2].checks).toHaveLength(2);
    expect(summarize(g)).toBe('1 area failing, 1 with warnings.');
    expect(summarize(groupChecks(checks.filter((c) => c.status === 'ok')))).toBe('All 1 areas look good.');
  });
  it('links each group to its fix', () => {
    expect(fixDocFor('Cribl')).toBe('transports.md');
    expect(fixDocFor('Transport routing')).toBe('transports.md');
    expect(fixDocFor('Windows WEC Workers')).toBe('modules/windows.md');
    expect(fixDocFor('HTTP — Okta')).toBe('setup/4-connect-your-tenant.md');
    expect(fixDocFor('XSIAM tenant')).toBe('setup/4-connect-your-tenant.md');
    expect(fixDocFor('Delivery')).toBe('setup/5-check-data-is-flowing.md');
  });
});

describe('XDR logic', () => {
  it('parses skip steps', () => {
    expect(parseSteps('1, 2 4,x,-1, 2.5')).toEqual([1, 2, 4]);
  });
  it('reads a run status', () => {
    const v = { status: 'done', attack: { ok: true } } as unknown as XdrRunView;
    expect(runStatus(undefined, 65, false)).toEqual({ label: 'Running… 1m 05s', tone: 'muted' });
    expect(runStatus(undefined, 65, true).tone).toBe('warn');
    expect(runStatus(v, 0, false)).toEqual({ label: 'Done', tone: 'ok' });
    expect(runStatus({ ...v, attack: { aborted: 'preflight RED' } }, 0, false).label).toBe('Aborted');
    expect(runStatus({ ...v, attack: { ok: false } }, 0, false).tone).toBe('warn');
  });
  it('scores and links', () => {
    const s: XdrScorecard = {
      available: true, score: 0.714, expected_total: 7, matched: [{ step: 1 }, { step: 2 }, { step: 3 }, { step: 4 }, { step: 5 }],
      by_source: { network: { matched: 3, total: 4 }, endpoint: { matched: 2, total: 3 } },
      coalesced: false, coalesced_basis: 'alert_cases', alert_cases: [11, 12],
      console: { case: 'https://t/cases/{id}', issue: 'https://t/issues/{id}' },
    };
    expect(scoreLine(s)).toBe('Detected 5/7 (71%) [network 3/4, endpoint 2/3]');
    expect(caseVerdict(s)).toEqual({ text: 'split across 2 by alert case_id', tone: 'warn' });
    expect(caseVerdict({ ...s, coalesced: true })).toEqual({ text: 'one case by alert case_id', tone: 'ok' });
    expect(caseVerdict({ ...s, coalesced: null }).text).toBe('none yet');
    expect(consoleUrl(s, 'case', 11)).toBe('https://t/cases/11');
    expect(consoleUrl({ ...s, console: null }, 'case', 11)).toBeNull();
    expect(consoleUrl(s, 'issue', undefined)).toBeNull();
  });
});

describe('scheduled jobs', () => {
  const now = 1_800_000_000;
  it('validates what each job needs', () => {
    expect(validateJob(EMPTY_JOB, now)).toBe('Pick a source.');
    expect(validateJob({ ...EMPTY_JOB, source: 'Okta SSO' }, now)).toBeNull();
    expect(validateJob({ ...EMPTY_JOB, kind: 'scenario' }, now)).toBe('Pick a scenario.');
    expect(validateJob({ ...EMPTY_JOB, kind: 'rate_change' }, now)).toMatch(/^Rate must be/);
    expect(validateJob({ ...EMPTY_JOB, kind: 'global_stop', when: { kind: 'at', local: '' } }, now)).toBe('Pick a date and time.');
    expect(validateJob({ ...EMPTY_JOB, kind: 'global_stop', when: { kind: 'in', minutes: '-1' } }, now)).toBe('Minutes must be 0 or more.');
  });
  it('builds the request', () => {
    const job = buildJob({ ...EMPTY_JOB, source: 'Okta SSO', level: 'Extreme', rate: '4', when: { kind: 'in', minutes: '10' } }, now, []);
    expect(job).toEqual({ type: 'module_start', params: { name: 'Okta SSO', threat_level: 'Extreme', event_interval: 0.25 },
      label: 'Start Okta SSO (Extreme, 4/s)', run_at: now + 600 });
    const daily = buildJob({ ...EMPTY_JOB, kind: 'global_stop', repeat: 'weekdays' }, now, []);
    expect(daily.params).toEqual({});
    expect(daily.repeat?.days).toEqual([0, 1, 2, 3, 4]);
    expect(daily.repeat?.time).toMatch(/^\d\d:\d\d$/);
    expect(jobLabel({ ...EMPTY_JOB, kind: 'scenario', scenario: '2' }, [{ id: '2', name: 'Phishing' }])).toBe('Run scenario: Phishing');
    expect(jobLabel({ ...EMPTY_JOB, kind: 'rate_change', rate: '0.5' }, [])).toBe('Change every source to 0.5/s');
  });
});

describe('alerts', () => {
  const mod = (name: string, status: ModuleMetrics['status']) => ({ name, status }) as ModuleMetrics;
  it('alerts only on a move into error after the first look', () => {
    expect(newModuleErrors(null, [mod('a', 'error')])).toEqual([]);
    const prev = new Map([['a', 'running'], ['b', 'error']]);
    expect(newModuleErrors(prev, [mod('a', 'error'), mod('b', 'error'), mod('c', 'error')]).map((m) => m.name)).toEqual(['a']);
  });
  it('turns health alerts into app alerts and caps the list', () => {
    const a = healthAlertToApp({ group: 'Cribl', check: 'token', from: 'ok', to: 'error', detail: 'HTTP 401' }, 1);
    expect(a).toMatchObject({ tone: 'error', title: 'Health check failed: Cribl', body: 'token: HTTP 401', to: '/health' });
    const many = pushAlerts([], [1, 2, 3, 4, 5].map((n) => ({ ...a, id: String(n) })));
    expect(many.map((x) => x.id)).toEqual(['5', '4', '3', '2']);
  });
});
