import { useQuery, useQueryClient } from '@tanstack/react-query';
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { api, authHeaders } from '../api/client';
import { SseParser } from '../api/sse';
import type { Metrics } from '../api/types';

/**
 * One live connection per tab. It reads /api/v1/stream and writes every frame into the
 * query cache under ['metrics'], so every screen sees the same numbers. After three
 * failed attempts in a row it polls /api/v1/metrics every 2 s, and tries the stream
 * again every minute.
 */

export type LiveStatus = 'connecting' | 'live' | 'polling';

export interface Sample {
  /** ms since epoch */
  t: number;
  rate: number;
}

const HISTORY = 90; // 3 minutes at one sample every 2 s
const POLL_MS = 2_000;
const STREAM_RETRY_MS = 60_000;

interface LiveState {
  status: LiveStatus;
  history: Sample[];
}

const LiveContext = createContext<LiveState>({ status: 'connecting', history: [] });

export function LiveProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<LiveStatus>('connecting');
  const [history, setHistory] = useState<Sample[]>([]);

  useEffect(() => {
    let stopped = false;
    let failures = 0;
    let controller: AbortController | null = null;
    let retryTimer: number | undefined;
    let pollTimer: number | undefined;

    const accept = (m: Metrics) => {
      queryClient.setQueryData(['metrics'], m);
      setHistory((h) => [...h.slice(-(HISTORY - 1)), { t: Date.now(), rate: m.total_rate_per_sec }]);
    };

    const stopPolling = () => {
      window.clearInterval(pollTimer);
      pollTimer = undefined;
    };

    const startPolling = () => {
      if (pollTimer !== undefined) return;
      setStatus('polling');
      const tick = () => api.metrics().then(accept, () => undefined);
      tick();
      pollTimer = window.setInterval(tick, POLL_MS);
    };

    const connect = async () => {
      if (stopped) return;
      controller = new AbortController();
      let frames = 0;
      try {
        const res = await fetch('/api/v1/stream', { headers: authHeaders(), signal: controller.signal });
        if (!res.ok || !res.body) throw new Error(`stream answered ${res.status}`);
        const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
        const parser = new SseParser();
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          for (const ev of parser.push(value)) {
            if (ev.event !== 'metrics') continue;
            frames += 1;
            failures = 0;
            stopPolling();
            setStatus('live');
            accept(JSON.parse(ev.data) as Metrics);
          }
        }
        if (!frames) throw new Error('stream closed without data');
        retryTimer = window.setTimeout(connect, 0); // the server closes streams after 15 min
      } catch {
        if (stopped) return;
        failures += 1;
        if (failures >= 3) {
          startPolling();
          retryTimer = window.setTimeout(connect, STREAM_RETRY_MS);
        } else {
          retryTimer = window.setTimeout(connect, 2_000 * failures);
        }
      }
    };

    void connect();
    return () => {
      stopped = true;
      controller?.abort();
      window.clearTimeout(retryTimer);
      stopPolling();
    };
  }, [queryClient]);

  return <LiveContext.Provider value={{ status, history }}>{children}</LiveContext.Provider>;
}

export function useLive(): LiveState {
  return useContext(LiveContext);
}

/** The latest metrics: fetched once, then kept current by the live connection. */
export function useMetrics() {
  return useQuery({ queryKey: ['metrics'], queryFn: api.metrics, staleTime: Infinity });
}
