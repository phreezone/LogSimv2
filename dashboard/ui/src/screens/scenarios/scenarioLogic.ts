import type { FireResult, RandomCampaigns, ScenarioRun, ThreatOption } from '../../api/types';

export interface ThreatGroup {
  alert: string;
  kind: ThreatOption['kind'];
  events: string[];
}

/** Threat events grouped by the XSIAM alert they are built to raise, in the API's order. */
export function groupThreats(options: ThreatOption[]): ThreatGroup[] {
  const groups = new Map<string, ThreatGroup>();
  for (const o of options) {
    const g = groups.get(o.alert);
    if (g) g.events.push(o.event);
    else groups.set(o.alert, { alert: o.alert, kind: o.kind, events: [o.event] });
  }
  return [...groups.values()];
}

/** One line on what a fire did, or why it sent nothing. */
export function describeFire(r: FireResult): { ok: boolean; text: string } {
  if (!r.fired) return { ok: false, text: r.reason || 'Nothing was generated.' };
  const n = r.log_count ?? 0;
  const sent = `${r.event} fired: ${n} log${n === 1 ? '' : 's'} sent`;
  return { ok: true, text: r.alert ? `${sent}. Expect “${r.alert}”.` : `${sent}.` };
}

/** The random campaigns line, for example "On · about 1 every 12 h, at least 2 h apart". */
export function describeCampaigns(v: RandomCampaigns, when: (ts: number) => string): string[] {
  const rate = `about 1 every ${v.mean_hours} h, at least ${v.min_gap_hours} h apart`;
  const out = [v.enabled ? `On: ${rate}` : `Off. When on: ${rate}`];
  if (v.enabled && v.next_ts) out.push(`Next around ${when(v.next_ts)}`);
  if (v.last_name) {
    const short = v.last_name.replace(/^Identity Campaign — /, '').split(' (')[0];
    const status = v.last_status ? ` (${v.last_status})` : '';
    out.push(`Last: ${short}${v.last_ts ? ` at ${when(v.last_ts)}` : ''}${status}`);
  }
  if (v.fired) out.push(`${v.fired} launched`);
  return out;
}

export function runStatusLabel(run: ScenarioRun): string {
  switch (run.status) {
    case 'queued': return 'Queued';
    case 'running': return 'Running';
    case 'done': return 'Done';
    default: return run.error ? `Failed: ${run.error}` : 'Failed';
  }
}

/** "1,204 events from 4 sources", once the run has finished. */
export function describeEmitted(run: ScenarioRun): string | null {
  const e = run.emitted;
  if (!e) return null;
  const sources = Object.keys(e.by_module ?? {}).length;
  const n = e.total_events ?? 0;
  return `${n.toLocaleString()} event${n === 1 ? '' : 's'}${sources ? ` from ${sources} source${sources === 1 ? '' : 's'}` : ''}`;
}

export function matchesFilter(name: string, q: string): boolean {
  const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const n = name.toLowerCase();
  return words.every((w) => n.includes(w));
}
