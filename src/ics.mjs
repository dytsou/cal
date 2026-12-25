// Reads an iCalendar (RFC 5545) feed and returns the events that overlap a time window.
// Recurrence covers the common subset: FREQ DAILY/WEEKLY/MONTHLY/YEARLY with INTERVAL, COUNT,
// UNTIL, BYDAY and WKST, plus EXDATE and RECURRENCE-ID overrides.
// shortcut: other RRULE parts (BYSETPOS, BYMONTH, ordinal BYDAY, ...) show only DTSTART,
// upgrade when a real feed needs them.

import { readRecords } from './ics/records.mjs';
import { inWindow, occurrences } from './ics/recurrence.mjs';
import { DAY_MS, isoDay, isZone, keyOf } from './ics/time.mjs';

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
