import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { FireResult } from '../../api/types';

/** Techniques with counts: polled every 3 s so tiles light up soon after a fire. */
export function useTechniques() {
  return useQuery({
    queryKey: ['techniques'],
    queryFn: () => api.techniques(3600),
    refetchInterval: 3_000,
  });
}

/** Events for the lanes. Short windows refresh every 5 s, long ones every 30 s. */
export function useLaneEvents(windowS: number) {
  return useQuery({
    queryKey: ['events', windowS],
    queryFn: () => api.events(windowS, 96),
    refetchInterval: windowS <= 3600 ? 5_000 : 30_000,
    placeholderData: (prev) => prev,
  });
}

/** Fires per 5 minutes over the last hour, for the chart. */
export function useHourBuckets() {
  return useQuery({
    queryKey: ['events', 'hour-buckets'],
    queryFn: () => api.events(3600, 12),
    refetchInterval: 10_000,
  });
}

/** The last raw event for a technique; refreshed when the technique fires again. */
export function useSample(id: string | null, lastSeen: number | null | undefined) {
  return useQuery({
    queryKey: ['sample', id, lastSeen ?? 0],
    queryFn: () => api.techniqueSample(id as string),
    enabled: !!id && lastSeen != null,
    retry: false,
    // While a newer sample of the same technique loads, keep showing the last one.
    placeholderData: (prev, prevQuery) => (prevQuery?.queryKey[1] === id ? prev : undefined),
  });
}

/** The newest XSIAM alert for a technique that has fired. */
export function useAlert(id: string | null, lastSeen: number | null | undefined) {
  return useQuery({
    queryKey: ['technique-alert', id],
    queryFn: () => api.techniqueAlert(id as string),
    enabled: !!id && lastSeen != null,
    refetchInterval: 15_000,
    retry: false,
  });
}

export function useFire(onDone: (r: FireResult) => void, onError: (msg: string) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ technique, module }: { technique?: string; module?: string }) =>
      api.fireTechnique(technique, module),
    onSuccess: (r) => {
      onDone(r);
      void qc.invalidateQueries({ queryKey: ['techniques'] });
      void qc.invalidateQueries({ queryKey: ['events'] });
      void qc.invalidateQueries({ queryKey: ['sample'] });
    },
    onError: (e: Error) => onError(e.message),
  });
}

/** Seconds since epoch, ticking once a second, so tiles fade smoothly between polls. */
export function useNow(): number {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(id);
  }, []);
  return now;
}
