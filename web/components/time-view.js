import { addDays, dayKey, DOW_TEXT, fmtTime, pad, sameDay } from '../lib/dates.js';
import { h } from '../lib/dom.js';
import { byStart, daysOf, kindOf, labelOf } from '../lib/events.js';
import { layoutLanes, timedSegments } from '../lib/lanes.js';
import { chip } from './chip.js';
import { showDetail } from './event-detail.js';

export const HOUR_PX = 52;
const minutesToPx = minutes => `${(minutes / 60) * HOUR_PX}px`;

// The week and day views: `dayCount` columns of hours, starting at `start`.
export function timeView(start, events, dayCount) {
  const days = Array.from({ length: dayCount }, (_, i) => addDays(start, i));
  return h(
    'div',
    { class: 'tscroll' },
    h(
      'div',
      { class: 'tgrid', style: { '--cols': dayCount, '--hour': `${HOUR_PX}px` } },
      h(
        'div',
        { class: 'thead' },
        h('div', { class: 'corner' }),
        ...days.map(dayHead),
        h('div', { class: 'allday-label', text: i18n.text.allDay }),
        ...days.map(day => allDayCell(day, events))
      ),
      h('div', { class: 'tbody' }, hourGutter(), ...days.map(day => dayColumn(day, events)))
    )
  );
}

function dayHead(day) {
  return h(
    'div',
    { class: `dhead${sameDay(day, new Date()) ? ' is-today' : ''}` },
    h('span', { class: 'dow', text: DOW_TEXT.format(day) }),
    h('span', { class: 'dnum', text: String(day.getDate()) })
  );
}

function allDayCell(day, events) {
  const key = dayKey(day);
  const allDay = events.filter(event => event.allDay && daysOf(event).includes(key));
  allDay.sort(byStart);
  return h('div', { class: 'allday' }, ...allDay.map(chip));
}

function hourGutter() {
  const hours = Array.from({ length: 24 }, (_, hour) =>
    h('span', {
      class: 'hour-label',
      style: { top: minutesToPx(hour * 60) },
      text: hour === 0 ? '' : `${pad(hour)}:00`,
    })
  );
  return h('div', { class: 'gutter' }, ...hours);
}

function dayColumn(day, events) {
  const now = new Date();
  const nowMin = now.getHours() * 60 + now.getMinutes();
  return h(
    'div',
    { class: 'col' },
    ...layoutLanes(timedSegments(day, events)).map(eventBlock),
    sameDay(day, now) && h('div', { class: 'now', style: { top: minutesToPx(nowMin) } })
  );
}

function eventBlock({ event, startMin, endMin, lane, lanes }) {
  return h(
    'button',
    {
      class: `tev ${kindOf(event)}`,
      type: 'button',
      title: labelOf(event),
      onclick: () => showDetail(event),
      style: {
        top: minutesToPx(startMin),
        height: minutesToPx(endMin - startMin),
        left: `calc(${(lane / lanes) * 100}% + 2px)`,
        width: `calc(${100 / lanes}% - 4px)`,
      },
    },
    h('time', { text: fmtTime(event.start) }),
    h('span', { class: 'tev-title', text: labelOf(event) })
  );
}
