// Expands an RRULE into day numbers and moments.
import type { EventRecord } from './records.ts';
import {
  civil,
  DAY_MS,
  daysInMonth,
  type FeedMoment,
  type Moment,
  parseDateTime,
  wallToUtc,
  weekdayOf,
} from './time.ts';

// from/to are UTC instants, the rest day numbers. first/last are padded beyond fromDay/toDay.
export type TimeWindow = {
  from: number;
  to: number;
  fromDay: number;
  toDay: number;
  first: number;
  last: number;
};
type Rule = NonNullable<ReturnType<typeof parseRule>>;

const WEEKDAYS: Record<string, number> = { SU: 0, MO: 1, TU: 2, WE: 3, TH: 4, FR: 5, SA: 6 };
const RULE_KEYS = new Set(['FREQ', 'INTERVAL', 'COUNT', 'UNTIL', 'BYDAY', 'WKST']);

function parseRule(value: string) {
  const parts: Record<string, string | undefined> = {};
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
    isFrequency(parts.FREQ) &&
    Number.isInteger(interval) &&
    interval > 0 &&
    (count === null || (Number.isInteger(count) && count > 0)) &&
    wkst !== undefined &&
    (byday === null || (parts.FREQ !== 'YEARLY' && byday.every(code => code !== undefined))) &&
    (parts.UNTIL === undefined || until !== null);
  return valid ? { freq: parts.FREQ as Frequency, interval, count, byday, wkst, until } : null;
}

// Yields the occurrences of a record that fall inside the window, in order. Without a usable
// RRULE, only DTSTART is yielded.
export function* occurrences(record: EventRecord, window: TimeWindow): Generator<Moment> {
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
type Frequency = keyof typeof DAYS_AFTER;

function isFrequency(value: string | undefined): value is Frequency {
  return value !== undefined && Object.hasOwn(DAYS_AFTER, value);
}

// Ascending day numbers from DTSTART's day through `last`; DTSTART itself is always first.
function candidateDays(rule: Rule, start: Moment, last: number) {
  return [start.day, ...DAYS_AFTER[rule.freq](rule, start.day, last)];
}

function dailyDays({ interval, byday }: Rule, startDay: number, last: number) {
  const days: number[] = [];
  for (let n = startDay + interval; n <= last; n += interval) {
    if (!byday || byday.includes(weekdayOf(n))) days.push(n);
  }
  return days;
}

function weeklyDays({ interval, byday, wkst }: Rule, startDay: number, last: number) {
  const offsets = (byday ?? [weekdayOf(startDay)]).map(code => (code - wkst + 7) % 7);
  offsets.sort((a, b) => a - b);
  const weekStart = startDay - ((weekdayOf(startDay) - wkst + 7) % 7);
  const days: number[] = [];
  for (let ws = weekStart; ws <= last; ws += 7 * interval) {
    for (const offset of offsets) {
      const n = ws + offset;
      if (n > startDay && n <= last) days.push(n);
    }
  }
  return days;
}

function monthlyDays({ interval, byday }: Rule, startDay: number, last: number) {
  const [startYear, startMonth, startDayOfMonth] = civil(startDay);
  const matches = (n: number, dom: number) =>
    byday ? byday.includes(weekdayOf(n)) : dom === startDayOfMonth;
  const days: number[] = [];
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

function yearlyDays({ interval }: Rule, startDay: number, last: number) {
  const [startYear, startMonth, startDayOfMonth] = civil(startDay);
  const days: number[] = [];
  for (let k = 0; ; k += interval) {
    const ms = Date.UTC(startYear + k, startMonth - 1, startDayOfMonth);
    const n = Math.round(ms / DAY_MS);
    if (n > last) break;
    // Feb 29 in a common year rolls over to March, so it is skipped.
    if (n > startDay && new Date(ms).getUTCDate() === startDayOfMonth) days.push(n);
  }
  return days;
}

function momentOn(day: number, start: FeedMoment): Moment {
  if (start.allDay) return { allDay: true, day };
  const [year, month, dayOfMonth] = civil(day);
  return {
    allDay: false,
    day,
    ms: wallToUtc(year, month, dayOfMonth, start.h, start.mi, start.s, start.zone),
  };
}

function untilAllows(until: Moment, moment: Moment) {
  return moment.allDay || until.allDay ? moment.day <= until.day : moment.ms <= until.ms;
}

export function inWindow(moment: Moment, length: number, window: TimeWindow) {
  return moment.allDay
    ? moment.day < window.toDay && moment.day + length > window.fromDay
    : moment.ms < window.to && moment.ms + Math.max(length, 1) > window.from;
}
