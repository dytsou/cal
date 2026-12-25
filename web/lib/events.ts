import { i18n } from '../i18n.ts';
import { addDays, dayKey, startOfDay } from './dates.ts';

// An event as /api/events returns it.
export type ApiEvent = {
  start: string;
  end: string;
  allDay: boolean;
  busy?: true;
  title?: string;
  location?: string;
};
export type ViewEvent = {
  start: Date;
  end: Date;
  allDay: boolean;
  busy: boolean;
  title: string;
  location: string;
};

// All-day values are YYYY-MM-DD (local calendar dates); timed values are ISO instants.
function parseApiTime(value: string) {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    const [y, m, d] = value.split('-').map(Number);
    return new Date(y, m - 1, d);
  }
  return new Date(value);
}

export function toEvent(raw: ApiEvent): ViewEvent {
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
export function daysOf(event: ViewEvent) {
  const keys: string[] = [];
  for (let d = startOfDay(event.start); d < event.end; d = addDays(d, 1)) keys.push(dayKey(d));
  return keys;
}

export const labelOf = (event: ViewEvent) =>
  event.busy ? i18n.text.busy : event.title || i18n.text.untitled;
export const kindOf = (event: ViewEvent) => (event.busy ? 'is-busy' : 'is-public');
export const byStart = (a: ViewEvent, b: ViewEvent) =>
  Number(b.allDay) - Number(a.allDay) || a.start.getTime() - b.start.getTime();
