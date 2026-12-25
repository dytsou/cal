import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, mock, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import Fernet from 'fernet';
import worker from '../src/worker.ts';

const here = dirname(fileURLToPath(import.meta.url));
const feed = readFileSync(join(here, 'fixtures', 'feed.ics'), 'utf8');
const FEED_URL = 'https://calendar.example.test/private/secret-token/feed.ics';
const QUERY = '?from=2026-12-20T00:00:00.000Z&to=2027-01-03T00:00:00.000Z';
const API = `https://dy.tsou.me/cal/api/events${QUERY}`;
const DAY_MS = 86_400_000;
const FRESH_MS = 10 * 60_000;

let store: Map<string, Response>;
let fetches: string[];
let feedResponse: () => Response;
let now: number;
const realFetch = globalThis.fetch;

beforeEach(() => {
  store = new Map();
  fetches = [];
  feedResponse = () => new Response(feed, { status: 200 });
  now = Date.parse('2026-12-25T00:00:00.000Z');
  mock.method(Date, 'now', () => now);
  const cache = {
    match: async (request: Request) => store.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => {
      store.set(request.url, response);
    },
  };
  Object.defineProperty(globalThis, 'caches', { value: { default: cache }, configurable: true });
  globalThis.fetch = async input => {
    fetches.push(String(input));
    return feedResponse();
  };
});

afterEach(() => {
  mock.restoreAll();
  Reflect.deleteProperty(globalThis, 'caches');
  globalThis.fetch = realFetch;
});

type Env = Parameters<typeof worker.fetch>[1];
const ctx = { waitUntil: () => {} };
const env: Env = { CALENDAR_URL: FEED_URL, USER_EMAILS: 'owner@example.test' };

async function call(path = API, settings = env) {
  return worker.fetch(new Request(path), settings, ctx);
}

test('returns privacy-filtered events and nothing that identifies the source', async () => {
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const body = await res.text();
  const { events } = JSON.parse(body) as { events: Record<string, unknown>[] };

  const review = events.find(event => event.start === '2026-12-28T02:00:00.000Z');
  assert.deepEqual(review, {
    start: '2026-12-28T02:00:00.000Z',
    end: '2026-12-28T03:30:00.000Z',
    allDay: false,
    title: '專案討論',
    location: '會議室 A',
  });
  const busy = events.filter(event => event.busy);
  assert.ok(busy.length > 0);
  for (const event of busy)
    assert.deepEqual(Object.keys(event).sort(), ['allDay', 'busy', 'end', 'start']);

  for (const leaked of [
    '私人看診',
    '某醫院',
    '這段說明',
    '提醒內容',
    'owner@example.test',
    'secret-token',
  ]) {
    assert.equal(body.includes(leaked), false, `response leaked ${leaked}`);
  }
});

test('a second request inside the fresh window is answered from cache', async () => {
  await call();
  now += FRESH_MS - 1000;
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(fetches.length, 1);
});

test('after the fresh window the feed is fetched again', async () => {
  await call();
  now += FRESH_MS + 1000;
  await call();
  assert.equal(fetches.length, 2);
});

test('when the feed fails, a cached answer up to a day old is served', async () => {
  const first = await (await call()).text();
  now += FRESH_MS + 60_000;
  feedResponse = () => new Response('upstream down', { status: 503 });
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(await res.text(), first);
});

test('a feed failure with nothing cached returns a generic 503', async () => {
  feedResponse = () => new Response('upstream down', { status: 503 });
  const res = await call();
  assert.equal(res.status, 503);
  const body = await res.text();
  assert.equal(body, '{"error":"calendar_unavailable"}');
});

test('a cached answer older than a day is not used', async () => {
  await call();
  now += DAY_MS + FRESH_MS;
  feedResponse = () => new Response('upstream down', { status: 500 });
  assert.equal((await call()).status, 503);
});

test('fernet:// feeds are decrypted with ENCRYPTION_KEY before fetching', async () => {
  const key = randomBytes(32).toString('base64url');
  const token = new Fernet.Token({ secret: new Fernet.Secret(key), ttl: 0 }).encode(FEED_URL);
  const res = await call(API, { CALENDAR_URL: `fernet://${token}`, ENCRYPTION_KEY: key });
  assert.equal(res.status, 200);
  assert.deepEqual(fetches, [FEED_URL]);
});

test('a fernet:// token made with another key is rejected', async () => {
  const token = new Fernet.Token({
    secret: new Fernet.Secret(randomBytes(32).toString('base64url')),
    ttl: 0,
  }).encode(FEED_URL);
  const res = await call(API, {
    CALENDAR_URL: `fernet://${token}`,
    ENCRYPTION_KEY: randomBytes(32).toString('base64url'),
  });
  assert.equal(res.status, 503);
  assert.deepEqual(fetches, []);
});

test('a fernet:// feed without ENCRYPTION_KEY fails closed', async () => {
  const res = await call(API, { CALENDAR_URL: 'fernet://abc' });
  assert.equal(res.status, 503);
  assert.deepEqual(fetches, []);
});

test('a feed URL in webcal:// is fetched as https://', async () => {
  await call(API, { CALENDAR_URL: 'webcal://calendar.example.test/feed.ics' });
  assert.deepEqual(fetches, ['https://calendar.example.test/feed.ics']);
});

test('malformed ranges are rejected', async () => {
  assert.equal((await call(`https://dy.tsou.me/cal/api/events?from=nope`)).status, 400);
  const backwards = `https://dy.tsou.me/cal/api/events?from=2027-01-03T00:00:00Z&to=2026-12-20T00:00:00Z`;
  assert.equal((await call(backwards)).status, 400);
  const tooLong = `https://dy.tsou.me/cal/api/events?from=2026-01-01T00:00:00Z&to=2027-06-01T00:00:00Z`;
  assert.equal((await call(tooLong)).status, 400);
});

test('other paths return 404 and non-GET methods return 405', async () => {
  assert.equal((await call('https://dy.tsou.me/cal/nope')).status, 404);
  const post = await worker.fetch(new Request(API, { method: 'POST' }), env, ctx);
  assert.equal(post.status, 405);
});
