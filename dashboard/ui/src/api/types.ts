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
  event_interval: number;
  threat_breakdown: Record<string, number>;
  on_demand_threats: number;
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
