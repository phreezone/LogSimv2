import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../../api/client';
import type { BatchRequest } from '../../api/types';

/**
 * Every run-control action goes through here. Each one refreshes the metrics, the run
 * log and the schedule when it settles, and keeps track of which sources are mid-change
 * so the table can show "Starting…" and "Stopping…".
 */
export function useRunControl() {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<Record<string, 'start' | 'stop'>>({});

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['metrics'] });
    void qc.invalidateQueries({ queryKey: ['runlog'] });
    void qc.invalidateQueries({ queryKey: ['schedule'] });
  };

  const batch = useMutation({
    mutationFn: api.batch,
    onMutate: (req: BatchRequest) => {
      setError(null);
      if (req.action === 'start' || req.action === 'stop') {
        if (req.start_at) return;
        const kind = req.action;
        setPending((p) => ({ ...p, ...Object.fromEntries(req.names.map((n) => [n, kind])) }));
      }
    },
    onError: (e: Error) => setError(e.message),
    onSettled: (_d, _e, req) => {
      setPending((p) => {
        const next = { ...p };
        for (const n of req.names) delete next[n];
        return next;
      });
      refresh();
    },
  });

  const undo = useMutation({
    mutationFn: api.undo,
    onMutate: () => setError(null),
    onError: (e: Error) => setError(e.message),
    onSettled: refresh,
  });

  const cancelJob = useMutation({
    mutationFn: api.cancelJob,
    onError: (e: Error) => setError(e.message),
    onSettled: refresh,
  });

  const stopAll = useMutation({
    mutationFn: api.stopAll,
    onMutate: () => setError(null),
    onError: (e: Error) => setError(e.message),
    onSettled: refresh,
  });

  // Zeroes the sent and threat counters; nothing starts or stops.
  const resetCounters = useMutation({
    mutationFn: async (names: string[]) => {
      for (const n of names) await api.resetCounters(n);
    },
    onMutate: () => setError(null),
    onError: (e: Error) => setError(e.message),
    onSettled: refresh,
  });

  return { batch, undo, cancelJob, stopAll, resetCounters, pending, error, clearError: () => setError(null) };
}

export type RunControl = ReturnType<typeof useRunControl>;

export function useRunLog() {
  // Polled, so changes made from the classic page, MCP tools or the scheduler show up too.
  return useQuery({ queryKey: ['runlog'], queryFn: api.runlog, refetchInterval: 5_000 });
}

export function useSchedule() {
  return useQuery({ queryKey: ['schedule'], queryFn: api.schedule, refetchInterval: 10_000 });
}

export function useLevels() {
  const levels = useQuery({ queryKey: ['threat-levels'], queryFn: api.threatLevels, staleTime: Infinity });
  const budget = useQuery({ queryKey: ['threat-scheduler'], queryFn: api.threatScheduler, staleTime: 60_000 });
  return { levels: levels.data ?? [], perDay: budget.data?.threats_per_day ?? null };
}
