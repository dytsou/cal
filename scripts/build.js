#!/usr/bin/env node

// Builds the static site into dist/: bundles the page scripts and copies the HTML and CSS from
// web/ and the icons from asset/. The calendar API is the Worker in src/worker.ts;
// cloudflare.config.ts deploys both together. Calendar feeds are Worker secrets, so nothing about
// them is read or written here.
// Plain JavaScript because it is the npm package's bin: Node runs no .ts inside node_modules.

import { cpSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { buildSync } from 'esbuild';

const root = join(import.meta.dirname, '..');
const web = join(root, 'web');
const dist = join(root, 'dist');

rmSync(dist, { recursive: true, force: true });
for (const file of [
  'index.html',
  'api.html',
  'app.css',
  'api.css',
  'calendar.css',
  'time-grid.css',
]) {
  cpSync(join(web, file), join(dist, file));
}
cpSync(join(root, 'asset'), join(dist, 'asset'), { recursive: true });
buildSync({
  entryPoints: [join(web, 'app.tsx'), join(web, 'i18n.ts')],
  outdir: dist,
  bundle: true,
  minify: true,
  target: 'es2023',
  charset: 'utf8',
  jsx: 'transform',
  jsxFactory: 'h',
});
console.log(`✓ Built ${dist} from web/ and asset/`);
