// Shapes of the /api/v1 responses the UI reads. Keep in step with dashboard/app.py and
// integrations/openapi.yaml: a renamed field should fail the type check here first.

export type ModuleStatus = 'stopped' | 'running' | 'error';

export interface ModuleMetrics {
  name: string;
  description: string;
  status: ModuleStatus;
  error: string | null;
  threat_level: string;
  total_logs: number;
  total_threats: number;
  rate_per_sec: number;
  last_threat: string | null;
  /** XSIAM console URL of that threat's alert; "" until the alert is found. */
  last_threat_url?: string;
  /** Seconds between generator calls; the rate is 1 / event_interval per second. */
  event_interval: number;
  /** Unix seconds when "run for" stops this module, or null. */
  stop_at: number | null;
  /** Set while a running source is paused. */
  paused_at?: number | null;
  threat_breakdown: Record<string, number>;
  on_demand_threats: number;
  /** Why the source may not be started (missing .env settings), or "". */
  blocked?: string;
}

export interface Metrics {
  total_logs: number;
  total_threats: number;
  total_rate_per_sec: number;
  modules_running: number;
  modules_total: number;
  /** Unix seconds when a source was first started; null until then, and after Stop All. */
  session_start: number | null;
  per_module: ModuleMetrics[];
}

export interface DocPageInfo {
  /** Relative to docs/, for example "using/2-run-modules.md". */
  path: string;
  title: string;
  section: string;
}

export interface DocPage extends DocPageInfo {
  markdown: string;
}

export type RunOrigin = 'dashboard' | 'classic' | 'mcp' | 'api' | 'schedule';

export interface RunLogEntry {
  id: string;
  ts: number;
  origin: RunOrigin;
  summary: string;
  modules: string[];
  undo_of: string | null;
  undone: boolean;
  can_undo: boolean;
}

export interface ScheduleJob {
  id: string;
  label: string;
  type: string;
  params: { name?: string; stop_after?: number; [key: string]: unknown };
  run_at: number;
  status: 'pending' | 'running' | 'done' | 'error' | 'missed' | 'skipped';
  result: string;
  repeat?: Repeat | null;
  repeat_label?: string;
  skip_next?: boolean;
  last_run?: number;
  plan_name?: string | null;
}

export interface ThreatSchedulerStatus {
  enabled: boolean;
  /** Tenant-wide threats per day for each level, shared by all running sources. */
  threats_per_day: Record<string, number> | null;
}

export type BatchAction = 'start' | 'stop' | 'update' | 'scale' | 'pause' | 'resume';

export interface BatchRequest {
  names: string[];
  action: BatchAction;
  threat_level?: string;
  event_interval?: number;
  stop_after?: number;
  stop_at?: number;
  clear_stop?: boolean;
  start_at?: number;
  factor?: number;
}

export interface BatchResponse {
  modules: ModuleMetrics[];
  log: RunLogEntry | null;
  scheduled?: ScheduleJob[];
}

// ── Storyboard (GET /api/v1/techniques, /events, /techniques/<id>/sample) ──────────────

export interface Tactic {
  id: string;
  name: string;
}

export interface TechniqueStat {
  /** ATT&CK ID such as "T1110.003", or "unmapped". */
  id: string;
  name: string;
  tactic: string;
  tactic_id: string;
  url: string | null;
  /** Fires in the last 24 hours. */
  count: number;
  /** Fires in the requested window. */
  count_window: number;
  /** Unix seconds, null when it has not fired in 24 hours. */
  last_seen: number | null;
  seen_sources: { module: string; count: number }[];
  seen_threats: { module: string; threat: string; count: number }[];
  /** Every source that can produce it. */
  sources: string[];
  /** How many of its threats can be fired on demand. */
  fireable: number;
}

export interface TechniquesResponse {
  now: number;
  window: number;
  attack_version: string;
  tactics: Tactic[];
  techniques: TechniqueStat[];
}

export interface StoryEvent {
  t: number;
  module: string;
  threat: string;
  techniques: string[];
}

export interface EventsResponse {
  window: number;
  now: number;
  start: number;
  buckets: number;
  bucket_seconds: number;
  total: number;
  totals: number[];
  lanes: { module: string; counts: number[]; total: number }[];
  events: StoryEvent[];
  truncated: boolean;
}

export interface TechniqueSample {
  t: number;
  module: string;
  threat: string;
  techniques: string[];
  text: string;
}

export interface TechniqueAlert {
  /** False while XSIAM_API_* is not set in .env, so alerts cannot be looked up. */
  configured: boolean;
  url: string;
  name: string;
  t: number;
  /** "name": an alert LogSim's events should raise. "technique": only tagged with the same technique. */
  by?: 'name' | 'technique';
}

export interface BadUserAlert {
  url: string;
  name: string;
  t: number;
  severity: string;
  source: string;
  /** What in the alert names the user: "user", "host", "address". */
  matched: string[];
  /** The events XSIAM attached to the alert, empty fields left out (the first 50). */
  logs: Record<string, string | number | boolean>[];
  log_count: number;
}

export interface BadUserAlerts {
  configured: boolean;
  run: { username: string; display_name: string; started_at: number; ended_at: number | null } | null;
  alerts: BadUserAlert[] | null;
  error: string;
}

export interface LogLine {
  n: number;
  t: number;
  source: string;
  log: string;
  /** XSIAM dataset the log is bound for, or "" when unknown. */
  dataset?: string;
  /** Part of an attack (a threat or a scenario's attack step). */
  malicious?: boolean;
}

export interface LogsResponse {
  last: number;
  /** Lines that arrived faster than one reply carries. */
  skipped: number;
  lines: LogLine[];
}

export interface FireResult {
  fired: boolean;
  module?: string;
  event?: string;
  alert?: string;
  kind?: 'analytic' | 'correlation';
  log_count?: number;
  techniques?: string[];
  reason?: string;
}

// ── Plans & schedule (GET/POST /api/v1/plans, /plans/<id>/launch, /schedule/upcoming) ─

/** Weekdays 0 (Mon) to 6 (Sun) and a local HH:MM time. */
export interface Repeat {
  days: number[];
  time: string;
}

export type PlanMode = 'layer' | 'replace';

export interface PlanSource {
  name: string;
  threat_level: string | null;
  event_interval: number | null;
}

/** What the dashboard sends to save a plan. */
export interface PlanBody {
  name: string;
  description: string;
  all_sources: boolean;
  sources: PlanSource[];
  threat_level: string | null;
  event_interval: number | null;
  run_for: number | null;
  mode: PlanMode;
  confirm: boolean;
}

export interface PlanScheduleEntry {
  job_id: string;
  run_at: number;
  repeat: Repeat | null;
  repeat_label: string;
  skip_next: boolean;
}

export interface Plan extends PlanBody {
  id: string;
  created: number;
  updated: number;
  summary: string;
  active: { started: number; ends_at: number | null; mode: PlanMode; modules: string[] } | null;
  schedule: PlanScheduleEntry[];
}

export interface PlansResponse {
  plans: Plan[];
  sources_total: number;
}

export interface SourceSettings {
  running: boolean;
  threat_level: string;
  event_interval: number;
}

export interface LaunchRow {
  name: string;
  action: 'start' | 'change' | 'leave' | 'stop';
  before: SourceSettings;
  after: SourceSettings;
  conflict: boolean;
  kept?: boolean;
}

export interface LaunchResult {
  plan_id: string;
  plan: string;
  mode: PlanMode;
  rows: LaunchRow[];
  counts: { start: number; change: number; leave: number; stop: number };
  conflicts: string[];
  ends_at: number | null;
  running_plans: string[];
  dry_run?: boolean;
  already_running?: boolean;
  launched?: boolean;
  summary?: string;
}

export interface UpcomingItem {
  job_id: string;
  at: number;
  label: string;
  type: string;
  repeat_label: string;
  repeating: boolean;
  skipped: boolean;
  plan_id: string | null;
  plan_name: string | null;
  ends_at: number | null;
}

export interface ActivePlan {
  plan_id: string;
  name: string;
  started: number;
  ends_at: number | null;
  mode: PlanMode;
  modules: string[];
}

export interface UpcomingResponse {
  now: number;
  end: number;
  items: UpcomingItem[];
  active: ActivePlan[];
}

export interface NewJob {
  type: ScheduleJobType;
  params: {
    plan_id?: string;
    mode?: PlanMode;
    name?: string;
    threat_level?: string;
    event_interval?: number;
    scenario_id?: string;
  };
  label?: string;
  run_at?: number;
  repeat?: Repeat | null;
}

// ── Scenarios (GET /api/v1/scenarios, /scenarios/runs, /campaigns/random) ──────────

export interface Scenario {
  id: string;
  name: string;
  /** Why it may not be run (a source it needs is not configured), or "". */
  blocked?: string;
}

export interface ScenarioRun {
  run_id: string;
  scenario_id: string;
  scenario_name: string;
  status: 'queued' | 'running' | 'done' | 'error';
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  error: string | null;
  /** What the run sent, once it has finished. */
  emitted: RunManifest | null;
}

export interface RunManifest {
  total_events: number;
  by_module: Record<string, number>;
  by_event: Record<string, number>;
}

export interface RandomCampaigns {
  enabled: boolean;
  fired: number;
  mean_hours: number;
  min_gap_hours: number;
  next_ts: number | null;
  last_name: string | null;
  last_ts: number | null;
  last_status?: string | null;
  last_run_id: string | null;
}

export interface ThreatOption {
  alert: string;
  event: string;
  kind: 'analytic' | 'correlation';
}

export interface ModuleThreats {
  module: string;
  options: ThreatOption[];
}

// ── Bad User (GET /api/v1/baduser/users, /playbooks, /status) ──────────────────────

export interface BadUserCandidate {
  username: string;
  display_name: string;
  department: string;
  primary_os: string;
  has_aws: boolean;
  has_gcp?: boolean;
}

export interface PlaybookStep {
  index: number;
  module: string;
  threat: string;
  tactic: string;
  label: string;
}

export interface Playbook {
  key: string;
  name: string;
  summary: string;
  modules: string[];
  nominal_minutes: number;
  steps: PlaybookStep[];
}

export type StepState = 'pending' | 'running' | 'fired' | 'no_output' | 'error' | 'skipped';

export interface ActivePlaybookStep extends PlaybookStep {
  state: StepState;
  note?: string | null;
  offset_s: number;
  fired_at?: number | null;
  records?: number;
}

export interface ActivePlaybook {
  key: string;
  name: string;
  span_seconds: number;
  finished_at: number | null;
  skipped: number;
  steps: ActivePlaybookStep[];
}

export interface BadUserStatus {
  active: boolean;
  username?: string;
  display_name?: string;
  department?: string;
  threat_level?: string;
  event_interval?: number;
  started_at?: number;
  duration_seconds?: number;
  elapsed_seconds?: number;
  remaining_seconds?: number;
  total_logs?: number;
  total_threats?: number;
  per_module?: Record<string, { logs: number; threats: number }>;
  selected_modules?: string[];
  egress_ip?: string | null;
  playbook?: ActivePlaybook | null;
}

export interface BadUserStart {
  username: string;
  duration_minutes: number;
  threat_level: string;
  event_interval: number;
  selected_modules: string[];
  playbook: string | null;
}

export interface BadUserStarted {
  started: boolean;
  username: string;
  playbook?: { key: string; name: string; steps: number; skipped: number; planned_minutes: number };
}

// ── Health (GET /api/v1/health) ─────────────────────────────────────────────────────

export type HealthStatus = 'ok' | 'warn' | 'error' | 'skip';

export interface HealthCheck {
  group: string;
  check: string;
  status: HealthStatus;
  detail: string;
}

export interface HealthReport {
  overall: HealthStatus;
  checks: HealthCheck[];
}

// ── XDR Attack (GET /api/v1/attack/agents, /stories, /health; POST /attack/run) ─────

export interface XdrAgent {
  index: number;
  id: string;
  label: string;
  host: string | null;
  transport?: string;
  configured: boolean;
}

export interface XdrStory {
  id: string;
  name: string;
  steps: number;
  techniques: string[];
  tactics: string[];
  expectations: number;
  network_vendors: string[];
  problems: { step?: number | null; message: string; level?: string }[];
}

export interface XdrIdentity {
  username: string;
  hostname: string;
  ip: string;
  egress_ip?: string | null;
}

export interface XdrPreflight {
  ok: boolean;
  checks: { name: string; status: 'PASS' | 'FAIL' | 'SKIP' | string; detail: string }[];
  identity: XdrIdentity | null;
  agents?: XdrAgent[];
  agent?: { id: string; label: string; index: number; host: string | null } | null;
  checked_at_iso?: string;
}

export type XdrTiming = 'normal' | 'fast' | 'realistic' | 'slow';

export interface XdrRunRequest {
  story_id: string;
  dry_run: boolean;
  cleanup_prior_incidents: boolean;
  timing_profile: XdrTiming;
  prevention_probe: boolean;
  scorecard: boolean;
  domain_override: string | null;
  fresh_domains: boolean;
  network_vendors: string[];
  skip_steps: number[] | null;
  agents: string[] | null;
}

export interface XdrRunStarted {
  started: boolean;
  story: string;
  runs: { run_id: string; agent_id: string; label: string }[];
  errors: { agent_id?: string; error: string }[];
}

export interface XdrAlertRef {
  id?: string | number;
  name?: string;
  case_id?: string | number | null;
}

export interface XdrMatched {
  source?: string;
  label?: string;
  needle?: string;
  step: number;
  technique_id?: string;
  matched_by?: string;
  via?: string;
  alert?: XdrAlertRef;
}

export interface XdrMissing {
  source?: string;
  label?: string;
  needle?: string;
  needles?: string[];
  step: number;
  technique_id?: string;
  emitted?: string[];
  unattributed?: XdrAlertRef | null;
}

export interface XdrUnexpected {
  name: string;
  count: number;
  severity?: string;
  source?: string;
  mitre?: string[];
  via?: string;
  case_ids?: (string | number)[];
  alert_ids?: (string | number)[];
}

export interface XdrScorecard {
  available: boolean;
  reason?: string;
  score?: number | null;
  expected_total?: number;
  matched?: XdrMatched[];
  missing?: XdrMissing[];
  untracked?: { emitted: string }[];
  unexpected?: XdrUnexpected[];
  observed_alert_count?: number;
  observed_sample?: string[];
  run_alert_count?: number;
  incidents?: unknown[];
  alert_cases?: (string | number)[];
  uncased?: string[];
  coalesced?: boolean | null;
  coalesced_basis?: 'alert_cases' | 'incident_lookup' | string;
  by_source?: Record<string, { matched: number; total: number }>;
  truncated?: boolean;
  fetch_limit?: number;
  console?: Record<string, string> | null;
}

export interface XdrAttackSummary {
  ok?: boolean;
  aborted?: string | null;
  network_vendors?: string[];
  vendors_skipped?: Record<string, number>;
  run_domains?: Record<string, string>;
  validation?: { level: string; step?: number | null; message: string }[];
  identity?: XdrIdentity | null;
  results?: { action: string; ok: boolean; technique_id: string; detail?: string }[];
  emitted?: number | null;
  prevention?: { prevention_active: boolean; detail?: string } | null;
  scorecard?: XdrScorecard | null;
}

export interface XdrRunView extends ScenarioRun {
  attack: XdrAttackSummary | null;
}

export type ScheduleJobType =
  | 'module_start' | 'module_stop' | 'global_start' | 'global_stop' | 'scenario' | 'rate_change' | 'plan_launch';

/** A health check that got worse since the last background run (GET /api/v1/health/alerts). */
export interface HealthAlert {
  group: string;
  check: string;
  from: string;
  to: 'warn' | 'error' | string;
  detail: string;
}

/** /api/v1/timeline: the last 2 minutes per source, in 2-second buckets, oldest first. */
export interface TimelineSource {
  benign: number[];
  threats: number[];
  threat_names: string[][];
}
export interface Timeline {
  labels: string[];
  modules: Record<string, TimelineSource>;
}
