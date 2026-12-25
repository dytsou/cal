// Reads an iCalendar (RFC 5545) feed and returns the events that overlap a time window.
// Recurrence covers the common subset: FREQ DAILY/WEEKLY/MONTHLY/YEARLY with INTERVAL, COUNT,
// UNTIL, BYDAY and WKST, plus EXDATE and RECURRENCE-ID overrides.
// shortcut: other RRULE parts (BYSETPOS, BYMONTH, ordinal BYDAY, ...) show only DTSTART,
// upgrade when a real feed needs them.

import { type EventRecord, readRecords } from './ics/records.ts';
import { inWindow, occurrences } from './ics/recurrence.ts';
import { DAY_MS, isoDay, isZone, keyOf, type Moment } from './ics/time.ts';

export type CalendarOptions = {
  // UTC instants in ms.
  from: number;
  to: number;
  userEmails?: string[];
  // Used for floating times and unknown TZIDs.
  defaultTimeZone?: string;
};

// Timed values are ISO instants; all-day values are YYYY-MM-DD with an exclusive end.
export type CalendarEvent = {
  start: string;
  end: string;
  allDay: boolean;
  title: string;
  location: string;
  isPublic: boolean;
};

// Returns the events sorted by start.
export function expandCalendar(
  text: string,
  { from, to, userEmails = [], defaultTimeZone = 'UTC' }: CalendarOptions
): CalendarEvent[] {
  const zone = isZone(defaultTimeZone) ? defaultTimeZone : 'UTC';
  const emails = userEmails.map(email => email.toLowerCase());
  const records = readRecords(text, zone, emails);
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
  const found: ReturnType<typeof describe>[] = [];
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
function replacedOccurrences(records: EventRecord[]) {
  const replaced = new Map<string, Set<string>>();
  for (const record of records) {
    if (!record.recurrenceId) continue;
    const keys = replaced.get(record.uid) ?? new Set();
    replaced.set(record.uid, keys.add(keyOf(record.recurrenceId)));
  }
  return replaced;
}

function describe(record: EventRecord, moment: Moment) {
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
