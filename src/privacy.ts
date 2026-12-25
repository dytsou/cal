import type { CalendarEvent } from './ics.ts';

// What leaves the Worker. Only PUBLIC events keep a title and location; every other event is a
// busy block with its time span alone. Descriptions, attendees, calendar names and feed URLs
// are never included.
export function toViewEvent(event: CalendarEvent) {
  const span = { start: event.start, end: event.end, allDay: event.allDay };
  return event.isPublic
    ? { ...span, title: event.title, location: event.location }
    : { ...span, busy: true };
}
