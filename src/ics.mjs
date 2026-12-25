// Reads an iCalendar (RFC 5545) feed and returns the events that overlap a time window.
// Recurrence covers the common subset: FREQ DAILY/WEEKLY/MONTHLY/YEARLY with INTERVAL, COUNT,
// UNTIL, BYDAY and WKST, plus EXDATE and RECURRENCE-ID overrides.
// shortcut: other RRULE parts (BYSETPOS, BYMONTH, ordinal BYDAY, ...) show only DTSTART,
// upgrade when a real feed needs them.

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const WEEKDAYS = { SU: 0, MO: 1, TU: 2, WE: 3, TH: 4, FR: 5, SA: 6 };
const RULE_KEYS = new Set(['FREQ', 'INTERVAL', 'COUNT', 'UNTIL', 'BYDAY', 'WKST']);
const DATE_TIME = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?(Z)?)?$/;
const DURATION = /^[+-]?P(?:\d+[WD])*(?:T(?:\d+[HMS])*)?$/;
const DURATION_UNIT_MS = { W: 7 * DAY_MS, D: DAY_MS, H: 3_600_000, M: MINUTE_MS, S: 1000 };

const zoneNames = new Map();
const formatters = new Map();

/**
 * @param {string} text - the .ics body
 * @param {{from: number, to: number, userEmails?: string[], defaultTimeZone?: string}} options
 *   from/to are UTC instants in ms. Floating times and unknown TZIDs use defaultTimeZone.
 * @returns {Array<{start: string, end: string, allDay: boolean, title: string,
 *   location: string, isPublic: boolean}>} sorted by start. Timed values are ISO instants;
 *   all-day values are YYYY-MM-DD with an exclusive end.
 */
export function expandCalendar(text, { from, to, userEmails = [], defaultTimeZone = 'UTC' }) {
  const zone = isZone(defaultTimeZone) ? defaultTimeZone : 'UTC';
  const emails = userEmails.map(email => email.toLowerCase());
  const records = readEvents(text)
    .map(lines => readRecord(lines, zone, emails))
    .filter(Boolean);
  // Day bounds are padded by a day or two: a timed occurrence's local day can differ from its UTC day.
  const range = {
    from,
    to,
    fromDay: Math.floor(from / DAY_MS),
    toDay: Math.ceil(to / DAY_MS),
    first: Math.floor(from / DAY_MS) - 2,
    last: Math.ceil(to / DAY_MS) + 1,
  };

  const replaced = replacedOccurrences(records);
  const found = [];
  for (const record of records) {
    if (record.hidden) continue;
    if (record.recurrenceId) {
      if (inWindow(record.start, record.length, range)) found.push(describe(record, record.start));
      continue;
    }
    const skip = new Set([...record.exdates, ...(replaced.get(record.uid) ?? [])]);
    for (const moment of occurrences(record, range)) {
      if (!skip.has(keyOf(moment))) found.push(describe(record, moment));
    }
  }
  found.sort((a, b) => a.sortMs - b.sortMs);
  return found.map(({ sortMs, ...event }) => event);
}

// A RECURRENCE-ID override replaces one occurrence of its series, cancelled or not.
function replacedOccurrences(records) {
  const replaced = new Map();
  for (const record of records) {
    if (!record.recurrenceId) continue;
    if (!replaced.has(record.uid)) replaced.set(record.uid, new Set());
    replaced.get(record.uid).add(keyOf(record.recurrenceId));
  }
  return replaced;
}

// ---- lines and components -------------------------------------------------------------------

function readEvents(text) {
  const events = [];
  let current = null;
  let inAlarm = false;
  for (const raw of text.replace(/\r?\n[ \t]/g, '').split(/\r?\n/)) {
    const line = parseLine(raw);
    if (!line) continue;
    switch (`${line.name}:${line.value}`) {
      case 'BEGIN:VEVENT':
        current = [];
        break;
      case 'END:VEVENT':
        if (current) events.push(current);
        current = null;
        break;
      case 'BEGIN:VALARM':
        inAlarm = true;
        break;
      case 'END:VALARM':
        inAlarm = false;
        break;
      default:
        if (current && !inAlarm) current.push(line);
    }
  }
  return events;
}

function parseLine(raw) {
  // The first colon outside a quoted parameter value separates name;params from the value.
  let colon = -1;
  let quoted = false;
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '"') quoted = !quoted;
    else if (raw[i] === ':' && !quoted) {
      colon = i;
      break;
    }
  }
  if (colon < 0) return null;
  const [name, ...rawParams] = raw.slice(0, colon).match(/(?:[^;"]|"[^"]*")+/g) ?? [];
  if (!name) return null;
  const params = {};
  for (const param of rawParams) {
    const eq = param.indexOf('=');
    if (eq > 0)
      params[param.slice(0, eq).toUpperCase()] = param.slice(eq + 1).replace(/^"(.*)"$/, '$1');
  }
  return { name: name.toUpperCase(), params, value: raw.slice(colon + 1) };
}

function unescapeText(value) {
  return value.replace(/\\([\\;,nN])/g, (_, char) => (char === 'n' || char === 'N' ? '\n' : char));
}

// ---- event records --------------------------------------------------------------------------

function readRecord(lines, zone, emails) {
  const get = name => lines.find(line => line.name === name);
  const startLine = get('DTSTART');
  const start = startLine && parseDateTime(startLine.value, startLine.params, zone);
  if (!start) return null;

  const endLine = get('DTEND');
  const end = endLine ? parseDateTime(endLine.value, endLine.params, zone) : null;
  const durationLine = get('DURATION');
  const duration = durationLine ? parseDuration(durationLine.value) : 0;
  const status = (get('STATUS')?.value ?? '').trim().toUpperCase();
  // An attendee line for one of the owner's addresses with PARTSTAT=DECLINED hides the event.
  const declined = lines.some(
    line =>
      line.name === 'ATTENDEE' &&
      (line.params.PARTSTAT ?? '').toUpperCase() === 'DECLINED' &&
      emails.some(email => line.value.toLowerCase().includes(email))
  );
  const recurrenceLine = get('RECURRENCE-ID');
  const exdates = lines
    .filter(line => line.name === 'EXDATE')
    .flatMap(line =>
      line.value
        .split(',')
        .map(value => parseDateTime(value, line.params, zone))
        .filter(Boolean)
        .map(keyOf)
    );

  return {
    uid: get('UID')?.value ?? '',
    start,
    length: lengthOf(start, end, duration),
    rrule: get('RRULE')?.value,
    exdates: new Set(exdates),
    recurrenceId: recurrenceLine
      ? parseDateTime(recurrenceLine.value, recurrenceLine.params, zone)
      : null,
    hidden: status === 'CANCELLED' || status === 'DECLINED' || declined,
    isPublic: (get('CLASS')?.value ?? '').trim().toUpperCase() === 'PUBLIC',
    title: unescapeText(get('SUMMARY')?.value ?? ''),
    location: unescapeText(get('LOCATION')?.value ?? ''),
  };
}

// All-day lengths are in days, timed lengths in ms.
function lengthOf(start, end, duration) {
  if (start.allDay) {
    if (end?.allDay) return Math.max(1, end.day - start.day);
    return duration ? Math.max(1, Math.ceil(duration / DAY_MS)) : 1;
  }
  if (end && !end.allDay) return Math.max(0, end.ms - start.ms);
  return duration;
}

function parseDuration(value) {
  const text = value.trim().toUpperCase();
  if (!DURATION.test(text)) return 0;
  let ms = 0;
  for (const [, amount, unit] of text.matchAll(/(\d+)([WDHMS])/g)) {
    ms += amount * DURATION_UNIT_MS[unit];
  }
  return ms;
}

// Returns {allDay, day, ms, h, mi, s, zone}: day is the local calendar day as days since
// 1970-01-01, ms the UTC instant of a timed value.
function parseDateTime(value, params, zone) {
  const match = DATE_TIME.exec(value.trim());
  if (!match) return null;
  const [, y, mo, d, h, mi, s, z] = match;
  const day = Math.round(Date.UTC(+y, +mo - 1, +d) / DAY_MS);
  if (h === undefined) return { allDay: true, day };
  const localZone = isZone(params.TZID) ? params.TZID : zone;
  const tz = z ? 'UTC' : localZone;
  const sec = s === undefined ? 0 : +s;
  return {
    allDay: false,
    day,
    h: +h,
    mi: +mi,
    s: sec,
    zone: tz,
    ms: wallToUtc(+y, +mo, +d, +h, +mi, sec, tz),
  };
}

function keyOf(moment) {
  return moment.allDay ? `d${moment.day}` : `t${moment.ms}`;
}

// ---- recurrence -----------------------------------------------------------------------------

function parseRule(value) {
  const parts = {};
  for (const pair of value.toUpperCase().split(';')) {
    const eq = pair.indexOf('=');
    if (eq > 0) parts[pair.slice(0, eq)] = pair.slice(eq + 1);
  }
  if (Object.keys(parts).some(key => !RULE_KEYS.has(key))) return null;

  const interval = parts.INTERVAL === undefined ? 1 : Number(parts.INTERVAL);
  const count = parts.COUNT === undefined ? null : Number(parts.COUNT);
  const byday =
    parts.BYDAY === undefined ? null : parts.BYDAY.split(',').map(code => WEEKDAYS[code]);
  const wkst = WEEKDAYS[parts.WKST ?? 'MO'];
  const until = parts.UNTIL === undefined ? null : parseDateTime(parts.UNTIL, {}, 'UTC');

  const valid =
    ['DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY'].includes(parts.FREQ) &&
    Number.isInteger(interval) &&
    interval > 0 &&
    (count === null || (Number.isInteger(count) && count > 0)) &&
    wkst !== undefined &&
    (byday === null || (parts.FREQ !== 'YEARLY' && byday.every(code => code !== undefined))) &&
    (parts.UNTIL === undefined || until !== null);
  return valid ? { freq: parts.FREQ, interval, count, byday, wkst, until } : null;
}

// Yields the occurrences of a record that fall inside the window, in order. Without a usable
// RRULE, only DTSTART is yielded.
function* occurrences(record, window) {
  const rule = record.rrule ? parseRule(record.rrule) : null;
  if (!rule) {
    if (inWindow(record.start, record.length, window)) yield record.start;
    return;
  }
  const last = rule.until ? Math.min(window.last, rule.until.day + 1) : window.last;
  const days = candidateDays(rule, record.start, last).slice(0, rule.count ?? Infinity);
  for (const day of days) {
    if (day < window.first) continue;
    if (day > window.last) break;
    const moment = momentOn(day, record.start);
    if (rule.until && !untilAllows(rule.until, moment)) break;
    if (inWindow(moment, record.length, window)) yield moment;
  }
}

const DAYS_AFTER = {
  DAILY: dailyDays,
  WEEKLY: weeklyDays,
  MONTHLY: monthlyDays,
  YEARLY: yearlyDays,
};

// Ascending day numbers from DTSTART's day through `last`; DTSTART itself is always first.
function candidateDays(rule, start, last) {
  return [start.day, ...DAYS_AFTER[rule.freq](rule, start.day, last)];
}

function dailyDays({ interval, byday }, startDay, last) {
  const days = [];
  for (let n = startDay + interval; n <= last; n += interval) {
    if (!byday || byday.includes(weekdayOf(n))) days.push(n);
  }
  return days;
}

function weeklyDays({ interval, byday, wkst }, startDay, last) {
  const offsets = (byday ?? [weekdayOf(startDay)]).map(code => (code - wkst + 7) % 7);
  offsets.sort((a, b) => a - b);
  const weekStart = startDay - ((weekdayOf(startDay) - wkst + 7) % 7);
  const days = [];
  for (let ws = weekStart; ws <= last; ws += 7 * interval) {
    for (const offset of offsets) {
      const n = ws + offset;
      if (n > startDay && n <= last) days.push(n);
    }
  }
  return days;
}

function monthlyDays({ interval, byday }, startDay, last) {
  const [startYear, startMonth, startDayOfMonth] = civil(startDay);
  const matches = (n, dom) => (byday ? byday.includes(weekdayOf(n)) : dom === startDayOfMonth);
  const days = [];
  for (let k = 0; ; k += interval) {
    const monthStart = Math.round(Date.UTC(startYear, startMonth - 1 + k, 1) / DAY_MS);
    if (monthStart > last) break;
    const dim = daysInMonth(startYear, startMonth - 1 + k);
    for (let dom = 1; dom <= dim; dom++) {
      const n = monthStart + dom - 1;
      if (n > startDay && n <= last && matches(n, dom)) days.push(n);
    }
  }
  return days;
}

function yearlyDays({ interval }, startDay, last) {
  const [startYear, startMonth, startDayOfMonth] = civil(startDay);
  const days = [];
  for (let k = 0; ; k += interval) {
    const ms = Date.UTC(startYear + k, startMonth - 1, startDayOfMonth);
    const n = Math.round(ms / DAY_MS);
    if (n > last) break;
    // Feb 29 in a common year rolls over to March, so it is skipped.
    if (n > startDay && new Date(ms).getUTCDate() === startDayOfMonth) days.push(n);
  }
  return days;
}

function momentOn(day, start) {
  if (start.allDay) return { allDay: true, day };
  const [year, month, dayOfMonth] = civil(day);
  return {
    allDay: false,
    day,
    ms: wallToUtc(year, month, dayOfMonth, start.h, start.mi, start.s, start.zone),
  };
}

function untilAllows(until, moment) {
  return moment.allDay || until.allDay ? moment.day <= until.day : moment.ms <= until.ms;
}

function inWindow(moment, length, window) {
  return moment.allDay
    ? moment.day < window.toDay && moment.day + length > window.fromDay
    : moment.ms < window.to && moment.ms + Math.max(length, 1) > window.from;
}

function describe(record, moment) {
  const common = { isPublic: record.isPublic, title: record.title, location: record.location };
  if (moment.allDay) {
    return {
      ...common,
      sortMs: moment.day * DAY_MS,
      start: isoDay(moment.day),
      end: isoDay(moment.day + record.length),
      allDay: true,
    };
  }
  return {
    ...common,
    sortMs: moment.ms,
    start: new Date(moment.ms).toISOString(),
    end: new Date(moment.ms + record.length).toISOString(),
    allDay: false,
  };
}

// ---- calendar arithmetic and time zones -----------------------------------------------------

function weekdayOf(day) {
  return (((day + 4) % 7) + 7) % 7; // 1970-01-01 was a Thursday
}

function civil(day) {
  const date = new Date(day * DAY_MS);
  return [date.getUTCFullYear(), date.getUTCMonth() + 1, date.getUTCDate()];
}

function daysInMonth(year, monthIndex) {
  return new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
}

function isoDay(day) {
  return new Date(day * DAY_MS).toISOString().slice(0, 10);
}

function isZone(name) {
  if (!name) return false;
  if (!zoneNames.has(name)) {
    let valid = true;
    try {
      new Intl.DateTimeFormat('en-US', { timeZone: name });
    } catch {
      valid = false;
    }
    zoneNames.set(name, valid);
  }
  return zoneNames.get(name);
}

// Offset of `zone` from UTC at the instant utcMs, in ms.
function zoneOffsetMs(utcMs, zone) {
  if (!formatters.has(zone)) {
    formatters.set(
      zone,
      new Intl.DateTimeFormat('en-US', {
        timeZone: zone,
        hourCycle: 'h23',
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: 'numeric',
        second: 'numeric',
      })
    );
  }
  const parts = {};
  for (const { type, value } of formatters.get(zone).formatToParts(new Date(utcMs))) {
    parts[type] = Number(value);
  }
  const wallAsUtc = Date.UTC(
    parts.year,
    parts.month - 1,
    parts.day,
    parts.hour,
    parts.minute,
    parts.second
  );
  return wallAsUtc - Math.floor(utcMs / 1000) * 1000;
}

// UTC instant of a wall-clock time in `zone`. Two passes handle the offset change at DST.
function wallToUtc(year, month, day, hour, minute, second, zone) {
  const wall = Date.UTC(year, month - 1, day, hour, minute, second);
  const first = wall - zoneOffsetMs(wall, zone);
  return wall - zoneOffsetMs(first, zone);
}
