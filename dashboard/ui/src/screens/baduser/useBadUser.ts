import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';

/** Bad User state, polled every 2 s while a run is on and every 10 s otherwise. */
export function useBadUserStatus() {
  return useQuery({
    queryKey: ['baduser-status'],
    queryFn: api.badUserStatus,
    refetchInterval: (q) => (q.state.data?.active ? 2000 : 10_000),
  });
}
