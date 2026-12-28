import type { ActivePlaybookStep, BadUserCandidate, PlaybookStep, StepState } from '../../api/types';

const isWindows = (u: BadUserCandidate) => (u.primary_os || '').toLowerCase() === 'windows';

/** What this user's case will be missing, in words. */
export function userGaps(u: BadUserCandidate | null): string[] {
  if (!u) return [];
  const gaps: string[] = [];
  if (!isWindows(u)) {
    gaps.push(
      `Their main computer runs ${u.primary_os || 'a non-Windows system'}, so the case gets no Windows or ` +
        'Active Directory events (logons, Kerberos, process creation, group changes).',
    );
  }
  if (!u.has_aws) gaps.push('This user is not in AWS user list, so the case gets no AWS events.');
  return gaps;
}

/** Why a source adds nothing for this user, or '' if it works. */
export function moduleGap(module: string, u: BadUserCandidate | null): string {
  if (!u) return '';
  if (module === 'Windows Event Log' && !isWindows(u)) return u.primary_os || 'not Windows';
  if (module === 'aws' && !u.has_aws) return 'no IAM user';
  return '';
}

/** Why a use-case step would be skipped for this user and source choice, or '' if it runs. */
export function stepSkip(step: PlaybookStep, u: BadUserCandidate | null, selected: Set<string>): string {
  if (selected.size && !selected.has(step.module)) return 'source not selected';
  if (u) {
    if (step.module === 'Windows Event Log' && !isWindows(u)) return `${u.primary_os || 'non-Windows'} computer`;
    if (step.module === 'aws' && !u.has_aws) return 'no AWS IAM user';
  }
  return '';
}

/** m:ss, or h:mm:ss past an hour. */
export function formatTimer(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

export const STEP_MARK: Record<StepState, string> = {
  pending: '○', running: '◐', fired: '✓', no_output: '!', error: '✗', skipped: '–',
};

/** The right-hand note on a running use-case step. */
export function stepNote(s: ActivePlaybookStep, startedAt: number): string {
  switch (s.state) {
    case 'skipped': return `skipped: ${s.note || ''}`.trim();
    case 'fired': return `${formatTimer((s.fired_at ?? startedAt) - startedAt)} · ${s.records ?? 0} records`;
    case 'no_output':
    case 'error': return s.note || s.state;
    default: return `planned ${formatTimer(s.offset_s)}`;
  }
}

/** "Step 3 of 7" while the story runs, or the finished line. */
export function playbookProgress(steps: ActivePlaybookStep[], finished: boolean, spanSeconds: number): string {
  const done = steps.filter((s) => s.state === 'fired' || s.state === 'no_output' || s.state === 'error').length;
  const runnable = steps.filter((s) => s.state !== 'skipped').length;
  if (finished) return `Story complete (${done} of ${runnable} steps). Normal activity continues until the timer ends.`;
  return `Step ${Math.min(done + 1, runnable)} of ${runnable}. Paced to finish about ${formatTimer(spanSeconds)} into the run.`;
}
