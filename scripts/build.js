#!/usr/bin/env node

// Builds the static site into dist/: the page from web/ and the icons from asset/.
// The calendar API is the Worker in src/worker.mjs; cloudflare.config.ts deploys both together.
// Calendar feeds are Worker secrets, so nothing about them is read or written here.

const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const dist = path.join(root, 'dist');

fs.mkdirSync(dist, { recursive: true });
fs.cpSync(path.join(root, 'web'), dist, { recursive: true });
fs.cpSync(path.join(root, 'asset'), path.join(dist, 'asset'), { recursive: true });
console.log(`✓ Built ${dist} from web/ and asset/`);
