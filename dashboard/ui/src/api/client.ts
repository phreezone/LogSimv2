import type { DocPage, DocPageInfo, Metrics } from './types';

const KEY_PLACEHOLDER = '__LOGSIM_API_KEY__';

/** The API key Flask wrote into the page, or VITE_LOGSIM_API_KEY under `npm run dev`. */
export function readApiKey(doc: Document = document): string {
  const meta = doc.querySelector<HTMLMetaElement>('meta[name="logsim-api-key"]');
  const value = meta?.content ?? '';
  if (value && value !== KEY_PLACEHOLDER) return value;
  return import.meta.env.VITE_LOGSIM_API_KEY ?? '';
}

let apiKey = '';

export function setApiKey(key: string): void {
  apiKey = key;
}

/** Auth headers for every API call. Empty when the dashboard runs without a key. */
export function authHeaders(): Record<string, string> {
  return apiKey ? { 'X-API-Key': apiKey } : {};
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { Accept: 'application/json', ...authHeaders(), ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let message = res.statusText || `HTTP ${res.status}`;
    try {
      const body: unknown = await res.json();
      if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
        message = body.error;
      }
    } catch {
      // not JSON: keep the status text
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}

export const api = {
  metrics: () => getJson<Metrics>('/api/v1/metrics'),
  docsIndex: () => getJson<DocPageInfo[]>('/api/v1/docs'),
  docsPage: (path: string) =>
    getJson<DocPage>(`/api/v1/docs/page?path=${encodeURIComponent(path)}`),
};
