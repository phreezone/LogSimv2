import type { XdrRunView, XdrScorecard, XdrTiming } from '../../api/types';

/** Network vendors whose synthetic logs a run can send; Palo Alto NGFW is the default. */
export const VENDORS: { value: string; label: string }[] = [
  { value: 'Palo Alto Networks NGFW', label: 'Palo Alto NGFW' },
  { value: 'Infoblox NIOS', label: 'Infoblox DNS' },
  { value: 'Zscaler Web Gateway', label: 'Zscaler' },
  { value: 'Cisco Firepower', label: 'Cisco Firepower' },
  { value: 'Check Point Firewall', label: 'Check Point' },
  { value: 'Fortinet FortiGate', label: 'Fortinet' },
];
export const DEFAULT_VENDORS = ['Palo Alto Networks NGFW'];

export const TIMINGS: { value: XdrTiming; label: string }[] = [
  { value: 'normal', label: 'Normal' },
  { value: 'fast', label: 'Fast (no delays)' },
  { value: 'realistic', label: 'Realistic (jittered)' },
  { value: 'slow', label: 'Slow (2× dwell)' },
];

/** Real techniques are slow (one LSASS dump took 161 s); stop watching a run after this. */
export const WATCH_LIMIT_MS = 45 * 60 * 1000;

/** "1, 2 4" → [1, 2, 4]; anything that is not a whole number is dropped. */
export function parseSteps(text: string): number[] {
  return text
    .split(/[\s,]+/)
    .map((x) => Number(x))
    .filter((n) => Number.isInteger(n) && n > 0);
}

export type Tone = 'ok' | 'warn' | 'error' | 'muted';

export function isFinished(v: XdrRunView | undefined): boolean {
  return !!v && (v.status === 'done' || v.status === 'error');
}

/** The run card's status word and colour. */
export function runStatus(v: XdrRunView | undefined, elapsedS: number, gaveUp: boolean): { label: string; tone: Tone } {
  const time = `${Math.floor(elapsedS / 60)}m ${String(Math.floor(elapsedS % 60)).padStart(2, '0')}s`;
  if (!v || !isFinished(v)) {
    if (gaveUp) return { label: `Still running after ${time}; stopped watching`, tone: 'warn' };
    return { label: `Running… ${time}`, tone: 'muted' };
  }
  const a = v.attack ?? {};
  if (a.aborted) return { label: 'Aborted', tone: 'error' };
  if (v.status === 'error') return { label: 'Error', tone: 'error' };
  if (a.ok === false) return { label: 'Done, with failures', tone: 'warn' };
  return { label: 'Done', tone: 'ok' };
}

/** Where the run's detections landed: no case yet, one case, or split across several. */
export function caseVerdict(s: XdrScorecard): { text: string; tone: Tone } {
  const basis =
    s.coalesced_basis === 'alert_cases' ? ' by alert case_id' : s.coalesced_basis === 'incident_lookup' ? ' by user/host lookup' : '';
  if (s.coalesced === null || s.coalesced === undefined) return { text: 'none yet', tone: 'muted' };
  if (s.coalesced) return { text: `one case${basis}`, tone: 'ok' };
  const n = s.coalesced_basis === 'alert_cases' ? (s.alert_cases ?? []).length : (s.incidents ?? []).length;
  return { text: `split across ${n}${basis}`, tone: 'warn' };
}

/** "detected 5/7 (71%) [network 3/4, endpoint 2/3]". */
export function scoreLine(s: XdrScorecard): string {
  const matched = (s.matched ?? []).length;
  const pct = s.score != null ? `${Math.round(s.score * 100)}%` : 'n/a';
  const bs = s.by_source ?? {};
  const split = ['network', 'endpoint']
    .filter((k) => bs[k]?.total)
    .map((k) => `${k} ${bs[k].matched}/${bs[k].total}`)
    .join(', ');
  return `Detected ${matched}/${s.expected_total ?? 0} (${pct})${split ? ` [${split}]` : ''}`;
}

/** A link into the tenant console, when the scorecard carries the URL templates. */
export function consoleUrl(s: XdrScorecard, kind: 'case' | 'issue', id: string | number | null | undefined): string | null {
  const tpl = s.console?.[kind];
  if (!tpl || id === null || id === undefined || id === '') return null;
  return tpl.replace('{id}', encodeURIComponent(String(id)));
}
