# Calendar App

A personal calendar page that shows one or more iCalendar (`.ics`) feeds. A single Cloudflare Worker
both reads the feeds and serves the page, so nothing else is needed.

## Features

- Month, week and day views (week starts on Sunday), in a paper-calendar style with a dark theme
- Several feeds merged into one view; recurring events, all-day events and time zones are handled
- Privacy by default: only PUBLIC events show a title and location; everything else is a busy block
- Feed addresses can be stored encrypted (`fernet://`), so they never appear in the Worker's settings in plain text
- Declined and cancelled events are hidden
- URL parameters for view, date, theme and language (Traditional Chinese or English)

## How it works

```
browser ──► /cal/                 static page (dist/, from web/ and asset/)
browser ──► /cal/api/events       src/worker.ts: fetch feeds → expand recurrence → sanitize → JSON
```

`src/worker.ts` answers `/cal/api/events?from=…&to=…` (ISO times, at most 100 days). It fetches the
feeds named in `CALENDAR_URL`, expands them into the requested window and returns only what the
page may show. Answers are cached for 10 minutes; if a refresh fails, a cached answer up to 24 hours
old is served instead, and when nothing is cached the API returns `503`.

### Privacy rules

- An event shows its title and location only if its `CLASS` is `PUBLIC`. Any other event, including one
  with no `CLASS`, is returned as `{ start, end, allDay, busy: true }`.
- Descriptions, attendees, organizers, calendar names and feed addresses are never sent.
- Events with `STATUS:CANCELLED`, and events where an attendee matching one of `USER_EMAILS` has
  `PARTSTAT=DECLINED`, are dropped.
- `.ics` files are never served; the page only receives the JSON above.

### Recurrence and time zones

Supported: `FREQ` DAILY, WEEKLY, MONTHLY and YEARLY, with `INTERVAL`, `COUNT`, `UNTIL`, `BYDAY` (not
combined with YEARLY), `WKST`, plus `EXDATE` and `RECURRENCE-ID` overrides.
Anything else in an `RRULE` (for example `BYSETPOS`, `BYMONTH`, or ordinal `BYDAY` such as `1MO`)
shows only the first occurrence.

Times with `TZID` use that zone; `Z` times use UTC. Floating times (no `Z` and no `TZID`), and
`TZID` values the runtime does not know, use `DEFAULT_TIMEZONE` (default `UTC`). Recurring events keep
their wall-clock time across DST changes.

## Setup

### 1. Set the Worker secrets

The feeds and keys are Worker secrets, not files in this repository. Set them on the `cal` Worker
before the first deploy; without `CALENDAR_URL` the page shows "無法載入行事曆" and the API returns `503`.

```bash
# One or more feeds, comma-separated (https://, webcal:// or fernet://… tokens)
pnpm exec cf workers secrets update CALENDAR_URL --worker cal --type secret_text

# Only if a feed is a fernet:// token. Generate a key with:
#   node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
pnpm exec cf workers secrets update ENCRYPTION_KEY --worker cal --type secret_text

# Your own addresses, comma-separated. Events you declined are hidden.
pnpm exec cf workers secrets update USER_EMAILS --worker cal --type secret_text
```

`DEFAULT_TIMEZONE` is optional; set it in `cloudflare.config.ts` (`env: { DEFAULT_TIMEZONE:
bindings.text('…') }` under `worker`) if your feeds contain floating times, for example `Asia/Taipei`.

To encrypt feed addresses, put `CALENDAR_URL` and `ENCRYPTION_KEY` in `.env` and run
`node scripts/encrypt-urls.ts`. Use the printed `fernet://` tokens as the `CALENDAR_URL` value.

For a Google Calendar, use the "Public URL to iCal format" link from the calendar's settings
(percent-encode the `@` in the address as `%40`).

### 2. Local preview

```bash
pnpm install
cp .dev.vars.example .dev.vars   # fill in CALENDAR_URL, and the others you need
pnpm run preview                 # builds dist/ and runs cf dev on port 8787
```

Open http://localhost:8787/cal/. `.dev.vars` is git-ignored; it holds the same names as the secrets above.

### 3. Deploy

`.github/workflows/deploy.yml` runs `cf deploy` after CI passes on `main`. It needs the
`CLOUDFLARE_API_TOKEN` (Workers Scripts edit on the account, Workers Routes edit on the `tsou.me`
zone) and `CLOUDFLARE_ACCOUNT_ID` repository secrets. The Worker serves the page at
https://dy.tsou.me/cal/ through the routes `dy.tsou.me/cal` and `dy.tsou.me/cal/*`.

Deploy by hand with `pnpm deploy`. That builds `dist/`, then runs `cf deploy`.

## URL parameters

- `mode` - `month`, `week` (default) or `day`
- `date` - `YYYYMMDD`, the day to show (for example `date=20261225`)
- `theme` - `light` or `dark`. Without it, the device's color-scheme preference is used.
- `lang` - `zh-Hant` or `en`. Without it, Chinese devices get Chinese and all others English.

The page has no view, date, theme or language controls; these parameters are the only way to choose them.
`/cal/api.html` explains them. Examples:

- `/cal/?mode=month&date=20261201&theme=dark`
- `/cal/?mode=week&date=20261228`

## Scripts

- `pnpm run build` - Bundles the scripts in `web/` with esbuild and copies the HTML, CSS and `asset/` into `dist/`
- `pnpm run preview` - Build, then `cf dev` on port 8787
- `pnpm deploy` - Build, then deploy the `cal` Worker
- `pnpm test` - Runs the tests in `test/` (`node --test`)
- `pnpm typecheck` - Checks the TypeScript types
- `pnpm lint` - ESLint: at most 50 lines per function. `pnpm test` also limits files to 300 lines
- `pnpm format` / `pnpm format:check` - Prettier

## Project structure

- `src/worker.ts` - The Worker: routing, configuration, caching of the API response
- `src/ics.ts` - Turns `.ics` text into the events of a time window. Its parts are in `src/ics/`:
  `records.ts` (parsing), `recurrence.ts` (`RRULE`) and `time.ts` (time zones)
- `src/fernet.ts` - Decrypts `fernet://` feed addresses with WebCrypto
- `src/privacy.ts` - The only place that decides what the page receives
- `web/` - The pages `index.html` and `api.html`, `app.tsx` (entry), `i18n.ts` (page text) and the styles
- `web/components/` - Month view, week and day view, event chip, event detail
- `web/lib/` - Dates, events, overlap lanes and DOM helpers
- `asset/` - Icons, copied to `dist/asset/`
- `scripts/build.js` - Builds `dist/`
- `scripts/encrypt-urls.ts` - Encrypts feed addresses for `fernet://` use
- `cloudflare.config.ts` - Worker config: routes, static assets, and which requests run the Worker
- `wrangler.config.ts` - Build settings; `cf` uses Wrangler as its bundler
- `test/` - Tests; `test/fixtures/feed.ics` is a synthetic feed with no real data

## Install Package

This package is published to **both registries**:

- **npmjs.com**: https://www.npmjs.com/package/@dytsou/calendar-build
- **GitHub Packages**: https://github.com/dytsou/cal/packages

```bash
npm install -g @dytsou/calendar-build   # or: pnpm install -g @dytsou/calendar-build
calendar-build
```

For GitHub Packages, add this to `.npmrc` (with a token that has `read:packages`):

```ini
@dytsou:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=YOUR_GITHUB_TOKEN
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
