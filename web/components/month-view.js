import { addDays, dayKey, DOW_TEXT, sameDay } from '../lib/dates.js';
import { h } from '../lib/dom.js';
import { byStart, daysOf } from '../lib/events.js';
import { chip } from './chip.js';

const MAX_CHIPS = 3;

export function monthView(gridStart, events, month) {
  const byDay = groupByDay(events);
  const days = Array.from({ length: 42 }, (_, i) => addDays(gridStart, i));
  return h(
    'div',
    { class: 'month' },
    ...days.slice(0, 7).map(day => h('div', { class: 'dow-head', text: DOW_TEXT.format(day) })),
    ...days.map(day => dayCell(day, byDay.get(dayKey(day)) ?? [], month))
  );
}

function groupByDay(events) {
  const byDay = new Map();
  for (const event of events) {
    for (const key of daysOf(event)) {
      if (!byDay.has(key)) byDay.set(key, []);
      byDay.get(key).push(event);
    }
  }
  return byDay;
}

function dayCell(day, events, month) {
  const classes = ['cell'];
  if (day.getMonth() !== month) classes.push('is-outside');
  if (sameDay(day, new Date())) classes.push('is-today');
  events.sort(byStart);
  const hidden = events.length - MAX_CHIPS;
  return h(
    'div',
    { class: classes.join(' ') },
    h('span', { class: 'daynum', text: String(day.getDate()) }),
    ...events.slice(0, MAX_CHIPS).map(chip),
    hidden > 0 && h('a', { class: 'more', href: dayUrl(day), text: i18n.text.more(hidden) })
  );
}

function dayUrl(day) {
  const query = new URLSearchParams(location.search);
  query.set('mode', 'day');
  query.set('date', dayKey(day).replaceAll('-', ''));
  return `?${query}`;
}
