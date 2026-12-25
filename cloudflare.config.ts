// The calendar page and its API at https://dy.tsou.me/cal/. One Worker serves both:
// src/worker.mjs answers /cal/api/events, and dist/ (web/ + asset/) is served as static assets
// (the directory is set in wrangler.config.ts).
import { defineConfig, triggers } from 'cf/config';

export default defineConfig({
  worker: {
    name: 'cal',
    compatibilityDate: '2026-11-20',
    entrypoint: 'src/worker.mjs',
    workersDev: false,
    assets: {
      // Files stay at the root of dist/ and are served under /cal.
      basePath: '/cal',
      htmlHandling: 'auto-trailing-slash',
      // Only the API runs the Worker; every other /cal path is a static file.
      runWorkerFirst: ['/cal/api/*'],
    },
    // More specific than the dytsou/site front door's dy.tsou.me/*, so these requests come
    // straight to this Worker.
    triggers: [
      triggers.fetch({ pattern: 'dy.tsou.me/cal', zone: 'tsou.me' }),
      triggers.fetch({ pattern: 'dy.tsou.me/cal/*', zone: 'tsou.me' }),
    ],
  },
});
