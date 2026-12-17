/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** API key for `npm run dev` against a dashboard that has LOGSIM_API_KEY set. */
  readonly VITE_LOGSIM_API_KEY?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
