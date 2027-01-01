import type {
  BadUserCandidate,
  BadUserStart,
  BadUserStarted,
  BadUserStatus,
  BatchRequest,
  BatchResponse,
  DocPage,
  DocPageInfo,
  EventsResponse,
  FireResult,
  HealthAlert,
  HealthReport,
  LaunchResult,
  Metrics,
  ModuleMetrics,
  ModuleThreats,
  NewJob,
  Plan,
  PlanBody,
  PlanMode,
  PlansResponse,
  Playbook,
  RandomCampaigns,
  RunLogEntry,
  Scenario,
  ScannerMode,
  ScannerSetupInfo,
  ScannersResponse,
  ScenarioRun,
  ScheduleJob,
  TechniqueSample,
  TechniquesResponse,
  ThreatSchedulerStatus,
  Timeline,
  UpcomingResponse,
  XdrAgent,
  XdrPreflight,
  XdrRunRequest,
  XdrRunStarted,
  XdrRunView,
  XdrScorecard,
  XdrStory,
} from './types';

const KEY_PLACEHOLDER = '__LOGSIM_API_KEY__';

/** The API key Flask wrote into the page, or VITE_LOGSIM_API_KEY under `npm run dev`. */
export function readApiKey(doc: Document = document): string {
  const meta = doc.querySelector<HTMLMetaElement>('meta[name="logsim-api-key"]');
  const value = meta?.content ?? '';
  if (value && value !== KEY_PLACEHOLDER) return value;
  return import.meta.env.VITE_LOGSIM_API_KEY ?? '';
}

let apiKey = '';

export function setApiKey(key: string): void {
  apiKey = key;
}

/** Auth headers for every API call. Empty when the dashboard runs without a key. */
export function authHeaders(): Record<string, string> {
  return apiKey ? { 'X-API-Key': apiKey } : {};
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    // X-LogSim-Client lets the run log say a change came from this dashboard.
    headers: {
      Accept: 'application/json',
      'X-LogSim-Client': 'dashboard',
      ...authHeaders(),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let message = res.statusText || `HTTP ${res.status}`;
    try {
      const body: unknown = await res.json();
      if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
        message = body.error;
      }
    } catch {
      // not JSON: keep the status text
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}

export function sendJson<T>(method: string, path: string, body?: unknown): Promise<T> {
  return getJson<T>(path, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export const api = {
  metrics: () => getJson<Metrics>('/api/v1/metrics'),
  timeline: () => getJson<Timeline>('/api/v1/timeline'),
  docsIndex: () => getJson<DocPageInfo[]>('/api/v1/docs'),
  docsPage: (path: string) =>
    getJson<DocPage>(`/api/v1/docs/page?path=${encodeURIComponent(path)}`),
  threatLevels: () => getJson<string[]>('/api/v1/threat_levels'),
  threatScheduler: () => getJson<ThreatSchedulerStatus>('/api/v1/threat_scheduler'),
  batch: (req: BatchRequest) => sendJson<BatchResponse>('POST', '/api/v1/modules/batch', req),
  stopAll: () => sendJson<ModuleMetrics[]>('POST', '/api/v1/modules/stop_all'),
  runlog: () => getJson<RunLogEntry[]>('/api/v1/runlog?limit=50'),
  undo: (id: string) => sendJson<RunLogEntry>('POST', `/api/v1/runlog/${encodeURIComponent(id)}/undo`),
  schedule: () => getJson<ScheduleJob[]>('/api/v1/schedule'),
  cancelJob: (id: string) => sendJson<unknown>('DELETE', `/api/v1/schedule/${encodeURIComponent(id)}`),
  techniques: (windowS: number) => getJson<TechniquesResponse>(`/api/v1/techniques?window=${windowS}`),
  events: (windowS: number, buckets = 96) =>
    getJson<EventsResponse>(`/api/v1/events?window=${windowS}&buckets=${buckets}`),
  techniqueSample: (id: string) =>
    getJson<TechniqueSample>(`/api/v1/techniques/${encodeURIComponent(id)}/sample`),
  fireTechnique: (technique?: string, module?: string) =>
    sendJson<FireResult>('POST', '/api/v1/techniques/fire', { technique, module }),
  plans: () => getJson<PlansResponse>('/api/v1/plans'),
  createPlan: (body: PlanBody) => sendJson<Plan>('POST', '/api/v1/plans', body),
  updatePlan: (id: string, body: PlanBody) =>
    sendJson<Plan>('PUT', `/api/v1/plans/${encodeURIComponent(id)}`, body),
  deletePlan: (id: string) => sendJson<{ deleted: string }>('DELETE', `/api/v1/plans/${encodeURIComponent(id)}`),
  launchPlan: (id: string, mode: PlanMode, opts: { dryRun?: boolean; keep?: string[] } = {}) =>
    sendJson<LaunchResult>('POST', `/api/v1/plans/${encodeURIComponent(id)}/launch`, {
      mode, dry_run: !!opts.dryRun, keep: opts.keep ?? [],
    }),
  stopPlan: (id: string) =>
    sendJson<{ stopped: string; summary: string }>('POST', `/api/v1/plans/${encodeURIComponent(id)}/stop`),
  upcoming: (hours: number) => getJson<UpcomingResponse>(`/api/v1/schedule/upcoming?hours=${Math.round(hours)}`),
  addJob: (job: NewJob) => sendJson<ScheduleJob>('POST', '/api/v1/schedule', job),
  skipJob: (id: string, skip = true) =>
    sendJson<ScheduleJob>('POST', `/api/v1/schedule/${encodeURIComponent(id)}/skip`, { skip }),
  clearPending: () => sendJson<unknown>('DELETE', '/api/v1/schedule'),
  resetCounters: (name?: string) =>
    name
      ? sendJson<unknown>('POST', `/api/v1/modules/${encodeURIComponent(name)}/reset`)
      : sendJson<unknown>('POST', '/api/v1/modules/reset_all'),

  // Scenarios screen
  moduleThreats: (name: string) =>
    getJson<ModuleThreats>(`/api/v1/modules/${encodeURIComponent(name)}/threats`),
  fireThreat: (name: string, event: string) =>
    sendJson<FireResult>('POST', `/api/v1/modules/${encodeURIComponent(name)}/fire`, { event }),
  scenarios: () => getJson<Scenario[]>('/api/v1/scenarios'),
  scenarioRuns: () => getJson<ScenarioRun[]>('/api/v1/scenarios/runs'),
  runScenario: (id: string) =>
    sendJson<{ started: boolean; scenario: string; run_id: string }>(
      'POST', `/api/v1/scenarios/${encodeURIComponent(id)}/run`,
    ),
  randomCampaigns: () => getJson<RandomCampaigns>('/api/v1/campaigns/random'),
  setRandomCampaigns: (enabled: boolean) =>
    sendJson<RandomCampaigns>('POST', '/api/v1/campaigns/random', { enabled }),

  // Bad User screen
  badUserUsers: () => getJson<Record<string, BadUserCandidate[]>>('/api/v1/baduser/users'),
  badUserPlaybooks: () => getJson<Playbook[]>('/api/v1/baduser/playbooks'),
  badUserStatus: () => getJson<BadUserStatus>('/api/v1/baduser/status'),
  startBadUser: (body: BadUserStart) => sendJson<BadUserStarted>('POST', '/api/v1/baduser/start', body),
  stopBadUser: () => sendJson<{ stopped: boolean }>('POST', '/api/v1/baduser/stop'),

  // Health screen: refresh runs every check again; without it the last result comes back.
  /** Reading the alerts clears them on the server. */
  healthAlerts: () => getJson<{ alerts: HealthAlert[] }>('/api/v1/health/alerts'),
  health: (refresh = false) => getJson<HealthReport>(`/api/v1/health${refresh ? '?refresh=1' : ''}`),

  scanners: () => getJson<ScannersResponse>('/api/v1/scanners'),
  chooseScanner: (id: string, mode: ScannerMode) =>
    sendJson<ScannersResponse>('PATCH', `/api/v1/scanners/${encodeURIComponent(id)}`, { mode }),
  scannerSetup: (id: string, reveal = false) =>
    getJson<ScannerSetupInfo>(`/api/v1/scanners/${encodeURIComponent(id)}/setup${reveal ? '?reveal=1' : ''}`),

  // XDR Attack screen
  xdrAgents: () => getJson<{ agents: XdrAgent[]; error?: string }>('/api/v1/attack/agents'),
  xdrStories: () => getJson<XdrStory[]>('/api/v1/attack/stories'),
  xdrPreflight: (agent?: string) =>
    getJson<XdrPreflight>(`/api/v1/attack/health${agent ? `?agent=${encodeURIComponent(agent)}` : ''}`),
  xdrRun: (body: XdrRunRequest) => sendJson<XdrRunStarted>('POST', '/api/v1/attack/run', body),
  xdrRunResult: (id: string) => getJson<XdrRunView>(`/api/v1/attack/runs/${encodeURIComponent(id)}`),
  xdrRescore: (id: string) =>
    sendJson<{ run_id: string; scorecard: XdrScorecard }>(
      'POST', `/api/v1/attack/runs/${encodeURIComponent(id)}/rescore`, {},
    ),
  /** The workstation installer script, as a file to save. */
  xdrKickstarter: async (): Promise<Blob> => {
    const res = await fetch('/api/v1/attack/kickstarter', { headers: { ...authHeaders() } });
    if (!res.ok) throw new ApiError(res.status, res.statusText || `HTTP ${res.status}`);
    return res.blob();
  },
};
