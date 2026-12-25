import { i18n } from '../i18n.ts';
import { addDays, dayKey, DOW_TEXT, sameDay } from '../lib/dates.ts';
import { h } from '../lib/dom.ts';
import { byStart, daysOf, type ViewEvent } from '../lib/events.ts';
import { Chip } from './chip.tsx';

const MAX_CHIPS = 3;

type MonthViewProps = { start: Date; events: ViewEvent[]; month: number };

// In lists, components are called directly: this is not React, so a `key` would mean nothing.
// Six weeks from `start`; days outside `month` are dimmed.
export function MonthView({ start, events, month }: MonthViewProps) {
  const byDay = groupByDay(events);
  const days = Array.from({ length: 42 }, (_, i) => addDays(start, i));
  return (
    <div class="month">
      {days.slice(0, 7).map(day => DowHead({ day }))}
      {days.map(day => DayCell({ day, events: byDay.get(dayKey(day)) ?? [], month }))}
    </div>
  );
}

function DowHead({ day }: { day: Date }) {
  return <div class="dow-head">{DOW_TEXT.format(day)}</div>;
}

function groupByDay(events: ViewEvent[]) {
  const byDay = new Map<string, ViewEvent[]>();
  for (const event of events.toSorted(byStart)) {
    for (const key of daysOf(event)) byDay.set(key, [...(byDay.get(key) ?? []), event]);
  }
  return byDay;
}

function DayCell({ day, events, month }: { day: Date; events: ViewEvent[]; month: number }) {
  const classes = ['cell'];
  if (day.getMonth() !== month) classes.push('is-outside');
  if (sameDay(day, new Date())) classes.push('is-today');
  const hidden = events.length - MAX_CHIPS;
  return (
    <div class={classes.join(' ')}>
      <span class="daynum">{String(day.getDate())}</span>
      {events.slice(0, MAX_CHIPS).map(event => Chip({ event }))}
      {hidden > 0 && (
        <a class="more" href={dayUrl(day)}>
          {i18n.text.more(hidden)}
        </a>
      )}
    </div>
  );
}

function dayUrl(day: Date) {
  const query = new URLSearchParams(location.search);
  query.set('mode', 'day');
  query.set('date', dayKey(day).replaceAll('-', ''));
  return `?${query}`;
}
