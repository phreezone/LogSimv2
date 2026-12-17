import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// Built files go to dashboard/static/app/, which Flask serves under /static/app/.
// `npm run dev` proxies the API to a dashboard running on port 5000.
export default defineConfig({
  plugins: [react()],
  base: '/static/app/',
  build: {
    outDir: '../static/app',
    emptyOutDir: true,
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: { '/api': 'http://127.0.0.1:5000' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    css: false,
  },
});
