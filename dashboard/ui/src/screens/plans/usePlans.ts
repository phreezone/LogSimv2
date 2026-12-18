import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../../api/client';
import type { Plan, PlanBody, PlanMode, Repeat } from '../../api/types';
import { sameRepeat } from './planLogic';

export function usePlans() {
  return useQuery({ queryKey: ['plans'], queryFn: api.plans, refetchInterval: 5000 });
}

export function useUpcoming(hours: number) {
  return useQuery({
    queryKey: ['upcoming', Math.round(hours)],
    queryFn: () => api.upcoming(hours),
    refetchInterval: 15000,
  });
}

export function useLaunchPreview(planId: string | null, mode: PlanMode, keep: string[]) {
  return useQuery({
    queryKey: ['launch-preview', planId, mode, [...keep].sort().join('|')],
    queryFn: () => api.launchPlan(planId as string, mode, { dryRun: true, keep }),
    enabled: !!planId,
    refetchInterval: 5000,
    placeholderData: (prev) => prev,
  });
}

/** Every plan and schedule action. Each refreshes plans, the week and the source table. */
export function usePlanActions() {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const refresh = () => {
    for (const key of ['plans', 'upcoming', 'schedule', 'metrics', 'runlog', 'launch-preview']) {
      void qc.invalidateQueries({ queryKey: [key] });
    }
  };
  const fail = (e: Error) => { setNotice(null); setError(e.message); };
  const start = () => setError(null);

  /** Save the plan, then make its repeating launch match the editor. */
  const save = useMutation({
    mutationFn: async ({ plan, body, repeat }: { plan?: Plan; body: PlanBody; repeat: Repeat | null }) => {
      const saved = plan ? await api.updatePlan(plan.id, body) : await api.createPlan(body);
      const current = (plan?.schedule ?? []).filter((s) => s.repeat);
      const keep = current.find((s) => sameRepeat(s.repeat, repeat));
      for (const s of current) if (s !== keep) await api.cancelJob(s.job_id);
      if (repeat && !keep) await api.addJob({ type: 'plan_launch', params: { plan_id: saved.id }, repeat });
      return saved;
    },
    onMutate: start,
    onSuccess: (p, v) => setNotice(v.plan ? `Saved "${p.name}".` : `Plan "${p.name}" created.`),
    onError: fail,
    onSettled: refresh,
  });

  const remove = useMutation({
    mutationFn: (plan: Plan) => api.deletePlan(plan.id),
    onMutate: start,
    onSuccess: (_r, plan) => setNotice(`Deleted "${plan.name}".`),
    onError: fail,
    onSettled: refresh,
  });

  const launch = useMutation({
    mutationFn: ({ plan, mode, keep }: { plan: Plan; mode: PlanMode; keep: string[] }) =>
      api.launchPlan(plan.id, mode, { keep }),
    onMutate: start,
    onSuccess: (r) => setNotice(r.summary ?? `Launched "${r.plan}".`),
    onError: fail,
    onSettled: refresh,
  });

  const stop = useMutation({
    mutationFn: (plan: Plan) => api.stopPlan(plan.id),
    onMutate: start,
    onSuccess: (r) => setNotice(`${r.summary}; its sources went back to their earlier settings.`),
    onError: fail,
    onSettled: refresh,
  });

  const cancelJob = useMutation({
    mutationFn: (id: string) => api.cancelJob(id),
    onMutate: start,
    onError: fail,
    onSettled: refresh,
  });

  const skipJob = useMutation({
    mutationFn: ({ id, skip }: { id: string; skip: boolean }) => api.skipJob(id, skip),
    onMutate: start,
    onError: fail,
    onSettled: refresh,
  });

  return { save, remove, launch, stop, cancelJob, skipJob, error, setError, notice, setNotice };
}

export type PlanActions = ReturnType<typeof usePlanActions>;
