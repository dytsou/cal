// Serves the calendar API at /cal/api/events. Everything else under /cal is static and comes
// from dist/ (see cloudflare.config.ts, runWorkerFirst).
import { decryptFernet } from './fernet.ts';
import { expandCalendar } from './ics.ts';
import { toViewEvent } from './privacy.ts';

type Env = {
  CALENDAR_URL?: string;
  ENCRYPTION_KEY?: string;
  USER_EMAILS?: string;
  DEFAULT_TIMEZONE?: string;
};
type Context = { waitUntil(promise: Promise<unknown>): void };
type DayRange = { fromDay: number; toDay: number };

const DAY_MS = 86_400_000;
const FRESH_MS = 10 * 60_000; // answered from cache without asking the feeds
const KEEP_MS = 24 * 3_600_000; // a cached answer older than FRESH_MS is still used if the feeds fail
const FEED_TIMEOUT_MS = 15_000;
const MAX_FEED_CHARS = 10 * 1024 * 1024;
const MAX_RANGE_DAYS = 100;
const CACHE_VERSION = 'v1'; // bump when the response shape changes
const API_PATH = '/cal/api/events';
const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};

export default {
  async fetch(request: Request, env: Env, ctx: Context) {
    const url = new URL(request.url);
    if (url.pathname !== API_PATH) return new Response('Not found', { status: 404 });
    if (request.method !== 'GET') {
      return new Response('Method not allowed', { status: 405, headers: { allow: 'GET' } });
    }
    const range = parseRange(url.searchParams);
    if (!range) return reply(JSON.stringify({ error: 'invalid_range' }), 400);
    return eventsResponse(url, range, env, ctx);
  },
};

function reply(body: string, status = 200) {
  return new Response(body, { status, headers: JSON_HEADERS });
}

// Whole UTC days [fromDay, toDay). Defaults to the next two weeks from today.
function parseRange(params: URLSearchParams): DayRange | null {
  const today = Math.floor(Date.now() / DAY_MS);
  const from = params.get('from');
  const to = params.get('to');
  const fromDay = from === null ? today : Math.floor(Date.parse(from) / DAY_MS);
  const toDay = to === null ? fromDay + 14 : Math.ceil(Date.parse(to) / DAY_MS);
  if (!Number.isFinite(fromDay) || !Number.isFinite(toDay)) return null;
  if (toDay <= fromDay || toDay - fromDay > MAX_RANGE_DAYS) return null;
  return { fromDay, toDay };
}

async function eventsResponse(url: URL, range: DayRange, env: Env, ctx: Context) {
  const cache = caches.default;
  const key = new Request(
    `${url.origin}/__cache/events/${await configDigest(env)}/${range.fromDay}-${range.toDay}`
  );
  const cached = await cache.match(key);
  const now = Date.now();
  const storedAt = Number(cached?.headers.get('x-stored-at') ?? 0);
  if (cached && now - storedAt < FRESH_MS) return reply(await cached.text());

  try {
    const body = JSON.stringify({ events: await loadEvents(env, range) });
    ctx.waitUntil(
      cache.put(
        key,
        new Response(body, {
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': `public, max-age=${KEEP_MS / 1000}`,
            'x-stored-at': String(now),
          },
        })
      )
    );
    return reply(body);
  } catch (error) {
    // Logs carry only our own messages; they never include feed URLs.
    console.error('calendar load failed:', (error as Error).message);
    if (cached && now - storedAt < KEEP_MS) return reply(await cached.text());
    return reply(JSON.stringify({ error: 'calendar_unavailable' }), 503);
  }
}

// Changing any setting changes the cache key, so a new configuration never serves old events.
async function configDigest(env: Env) {
  const settings = [
    CACHE_VERSION,
    env.CALENDAR_URL ?? '',
    env.ENCRYPTION_KEY ?? '',
    env.USER_EMAILS ?? '',
    env.DEFAULT_TIMEZONE ?? '',
  ];
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify(settings))
  );
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function loadEvents(env: Env, { fromDay, toDay }: DayRange) {
  const urls = await feedUrls(env);
  const texts = await Promise.all(urls.map(fetchFeed));
  const userEmails = (env.USER_EMAILS ?? '')
    .split(',')
    .map(email => email.trim())
    .filter(Boolean);
  const from = fromDay * DAY_MS;
  const to = toDay * DAY_MS;
  const events = texts.flatMap(text =>
    expandCalendar(text, { from, to, userEmails, defaultTimeZone: env.DEFAULT_TIMEZONE })
  );
  events.sort((a, b) => Date.parse(a.start) - Date.parse(b.start));
  return events.map(toViewEvent);
}

// CALENDAR_URL holds one or more comma-separated feeds. Each may be a fernet:// token that
// ENCRYPTION_KEY decrypts, so the feed address stays out of the Worker's settings.
async function feedUrls(env: Env) {
  const entries = (env.CALENDAR_URL ?? '')
    .split(',')
    .map(entry => entry.trim())
    .filter(Boolean);
  if (entries.length === 0) throw new Error('CALENDAR_URL is not set');
  return Promise.all(
    entries.map(async entry => {
      let address = entry;
      if (entry.startsWith('fernet://')) {
        if (!env.ENCRYPTION_KEY) throw new Error('ENCRYPTION_KEY is not set');
        address = await decryptFernet(entry.slice('fernet://'.length), env.ENCRYPTION_KEY);
      }
      const url = new URL(address.replace(/^webcal:/i, 'https:'));
      if (url.protocol !== 'https:' && url.protocol !== 'http:') {
        throw new Error('calendar URL must be http or https');
      }
      return url;
    })
  );
}

async function fetchFeed(url: URL) {
  const res = await fetch(url, {
    headers: { accept: 'text/calendar' },
    signal: AbortSignal.timeout(FEED_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`calendar feed returned HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_FEED_CHARS) throw new Error('calendar feed is too large');
  return text;
}
