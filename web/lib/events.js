import { addDays, dayKey, startOfDay } from './dates.js';

// All-day values are YYYY-MM-DD (local calendar dates); timed values are ISO instants.
function parseApiTime(value) {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    const [y, m, d] = value.split('-').map(Number);
    return new Date(y, m - 1, d);
  }
  return new Date(value);
}

export function toEvent(raw) {
  const start = parseApiTime(raw.start);
  let end = parseApiTime(raw.end);
  if (end <= start) end = raw.allDay ? addDays(start, 1) : new Date(start.getTime() + 60_000);
  return {
    allDay: Boolean(raw.allDay),
    busy: Boolean(raw.busy),
    title: raw.title ?? '',
    location: raw.location ?? '',
    start,
    end,
  };
}

// Local day keys a span touches. An end at exactly midnight does not touch that day.
export function daysOf(event) {
  const keys = [];
  for (let d = startOfDay(event.start); d < event.end; d = addDays(d, 1)) keys.push(dayKey(d));
  return keys;
}

export const labelOf = event => (event.busy ? i18n.text.busy : event.title || i18n.text.untitled);
export const kindOf = event => (event.busy ? 'is-busy' : 'is-public');
export const byStart = (a, b) => b.allDay - a.allDay || a.start - b.start;
