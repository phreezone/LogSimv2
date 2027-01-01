import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import type { Plan, UpcomingItem } from '../../api/types';
import { DocHint } from '../../docs/DocHint';
import { formatClock } from '../../lib/format';
import { logSources } from '../sources/catalog';
import { useMetrics } from '../../live/LiveProvider';
import { useLevels } from '../sources/useRunControl';
import { JobSheet } from './JobSheet';
import { LaunchSheet } from './LaunchSheet';
import { PlanCard } from './PlanCard';
import { PlanEditor } from './PlanEditor';
import { upNext, WEEK_S, weekDays, weekRows, weekStart } from './planLogic';
import { UpNext } from './UpNext';
import { usePlanActions, usePlans, useUpcoming } from './usePlans';
import { WeekView } from './WeekView';

type Editing = { plan: Plan | null } | null;

function useClock(everyMs: number): number {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now() / 1000), everyMs);
    return () => window.clearInterval(t);
  }, [everyMs]);
  return now;
}

export function Plans() {
  const plans = usePlans();
  const metrics = useMetrics();
  const { levels } = useLevels();
  const actions = usePlanActions();
  const now = useClock(30_000);
  const start = weekStart(now);
  const upcoming = useUpcoming(Math.max(1, (start + WEEK_S - now) / 3600 + 1));
  const [editing, setEditing] = useState<Editing>(null);
  const [launching, setLaunching] = useState<Plan | null>(null);
  const [view, setView] = useState<'week' | 'list'>('week');
  const [addingJob, setAddingJob] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const qc = useQueryClient();
  const clear = useMutation({
    mutationFn: api.clearPending,
    onSuccess: () => actions.setNotice('Every pending job was removed from the schedule.'),
    onError: (e: Error) => actions.setError(e.message),
    onSettled: () => {
      setConfirmClear(false);
      void qc.invalidateQueries({ queryKey: ['upcoming'] });
      void qc.invalidateQueries({ queryKey: ['plans'] });
      void qc.invalidateQueries({ queryKey: ['schedule'] });
    },
  });

  const list = plans.data?.plans ?? [];
  const modules = logSources(metrics.data?.per_module ?? []);
  const days = useMemo(() => weekDays(start), [start]);
  const todayIndex = days.findIndex((d, i) => now >= d.at && (i === 6 || now < days[i + 1].at));
  const rows = useMemo(
    () => weekRows(start, list, upcoming.data?.items ?? [], upcoming.data?.active ?? [], (t) => formatClock(t)),
    [start, list, upcoming.data],
  );
  const next = upNext(upcoming.data?.items ?? [], view === 'list' ? 30 : 6);
  const running = list.filter((p) => p.active);
  const busy = actions.save.isPending || actions.remove.isPending || actions.launch.isPending || actions.stop.isPending;

  const cancel = (it: UpcomingItem) => actions.cancelJob.mutate(it.job_id);
  const skip = (it: UpcomingItem, s: boolean) => actions.skipJob.mutate({ id: it.job_id, skip: s });

  return (
    <div className="stack plans">
      <div className="toolbar">
        <span className="muted small toolbar-text">
          A plan is a saved set of sources with their level, rate and how long they run.
          {running.length > 0 && ` Running now: ${running.map((p) => p.name).join(', ')}.`}
        </span>
        <DocHint path="using/6-schedule.md">How plans work</DocHint>
        <button type="button" className="btn" onClick={() => setAddingJob(true)}>
          Schedule a job
        </button>
        <button type="button" className="btn btn-primary" onClick={() => setEditing({ plan: null })}>
          New plan
        </button>
      </div>

      {actions.notice && (
        <div className="notice notice-row" role="status">
          {actions.notice}
          <button type="button" className="link-btn" onClick={() => actions.setNotice(null)}>Dismiss</button>
        </div>
      )}
      {actions.error && (
        <div className="banner banner-error notice-row" role="alert">
          {actions.error}
          <button type="button" className="link-btn" onClick={() => actions.setError(null)}>Dismiss</button>
        </div>
      )}
      {plans.isError && <div className="banner banner-error" role="alert">Could not load plans.</div>}

      {plans.data && list.length === 0 && (
        <section className="card pad empty-plans">
          <h2>No plans yet</h2>
          <p className="muted">
            Save the sources you run together, such as a quiet baseline, a demo day or a stress test,
            and launch them in one step, now or on a schedule.
          </p>
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={() => setEditing({ plan: null })}>
              New plan
            </button>
            {modules.some((m) => m.status !== 'stopped') && (
              <span className="muted small">It starts with the sources running now.</span>
            )}
          </div>
        </section>
      )}

      {list.length > 0 && (
        <div className="plan-grid">
          {list.map((p) => (
            <PlanCard key={p.id} plan={p} busy={busy}
              onLaunch={setLaunching} onStop={(plan) => actions.stop.mutate(plan)}
              onEdit={(plan) => setEditing({ plan })} />
          ))}
        </div>
      )}

      <div className="plans-bottom">
        <section className="card" aria-label="Schedule">
          <div className="card-head">
            <h2>{view === 'week' ? 'This week' : 'Coming up'}</h2>
            <div className="segmented compact" role="radiogroup" aria-label="Schedule view">
              <button type="button" role="radio" aria-checked={view === 'week'} onClick={() => setView('week')}>Week</button>
              <button type="button" role="radio" aria-checked={view === 'list'} onClick={() => setView('list')}>List</button>
            </div>
          </div>
          {upcoming.isError && <p className="error-text pad">Could not load the schedule.</p>}
          {view === 'week' ? (
            <WeekView days={days} rows={rows} nowFrac={(now - start) / WEEK_S} todayIndex={todayIndex} />
          ) : (
            <UpNext items={next} busy={actions.cancelJob.isPending || actions.skipJob.isPending} onCancel={cancel} onSkip={skip} />
          )}
        </section>

        <section className="card" aria-label="Up next">
          <div className="card-head">
            <h2>Up next</h2>
            {confirmClear ? (
              <span className="confirm small" role="group" aria-label="Confirm clearing the schedule">
                Remove every pending job, repeating plan launches included?
                <button type="button" className="btn btn-danger" disabled={clear.isPending} onClick={() => clear.mutate()}>
                  Clear
                </button>
                <button type="button" className="btn" onClick={() => setConfirmClear(false)}>Cancel</button>
              </span>
            ) : (
              <button type="button" className="link-btn small" disabled={!upcoming.data?.items.length}
                onClick={() => setConfirmClear(true)}>
                Clear schedule…
              </button>
            )}
          </div>
          <UpNext items={upNext(upcoming.data?.items ?? [], 6)} busy={actions.cancelJob.isPending || actions.skipJob.isPending}
            onCancel={cancel} onSkip={skip} />
        </section>
      </div>

      {editing && (
        <PlanEditor
          plan={editing.plan}
          modules={modules}
          levels={levels}
          busy={actions.save.isPending || actions.remove.isPending}
          onClose={() => setEditing(null)}
          onSave={(body, repeat) =>
            actions.save.mutate({ plan: editing.plan ?? undefined, body, repeat }, { onSuccess: () => setEditing(null) })}
          onDelete={(plan) => actions.remove.mutate(plan, { onSuccess: () => setEditing(null) })}
        />
      )}
      {addingJob && (
        <JobSheet
          modules={modules}
          levels={levels}
          onClose={() => setAddingJob(false)}
          onAdded={(label) => {
            setAddingJob(false);
            actions.setNotice(`Scheduled: ${label}.`);
          }}
        />
      )}
      {launching && (
        <LaunchSheet
          plan={launching}
          busy={actions.launch.isPending}
          onClose={() => setLaunching(null)}
          onLaunch={(mode, keep) =>
            actions.launch.mutate({ plan: launching, mode, keep }, { onSuccess: () => setLaunching(null) })}
        />
      )}
    </div>
  );
}
