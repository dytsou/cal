import { fmtTime } from '../lib/dates.js';
import { h } from '../lib/dom.js';
import { kindOf, labelOf } from '../lib/events.js';
import { showDetail } from './event-detail.js';

export function chip(event) {
  return h(
    'button',
    {
      class: `chip ${kindOf(event)}`,
      type: 'button',
      title: labelOf(event),
      onclick: () => showDetail(event),
    },
    event.allDay ? null : h('time', { text: fmtTime(event.start) }),
    h('span', { class: 'chip-title', text: labelOf(event) })
  );
}
