import assert from 'node:assert/strict';
import { globSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const MAX_LINES = 300;

test(`no source file is longer than ${MAX_LINES} lines`, () => {
  const cwd = new URL('..', import.meta.url);
  const files = globSync('{src,web,scripts,test}/**/*.{js,ts,tsx,css,html}', { cwd });
  assert.ok(files.length > 0);
  const long = files.filter(
    file => readFileSync(new URL(file, cwd), 'utf8').trimEnd().split('\n').length > MAX_LINES
  );
  assert.deepEqual(long, []);
});
