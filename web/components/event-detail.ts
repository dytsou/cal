import { i18n } from '../i18n.ts';
import { addDays, dateText, fmtTime, sameDay } from '../lib/dates.ts';
import { $ } from '../lib/dom.ts';
import { labelOf, type ViewEvent } from '../lib/events.ts';

export function showDetail(event: ViewEvent) {
  $('detail-title').textContent = labelOf(event);
  $('detail-time').textContent = rangeText(event);
  $('detail-where').textContent = event.busy ? i18n.text.busyDetail : event.location;
  $<HTMLDialogElement>('detail').showModal();
}

function rangeText(event: ViewEvent) {
  if (event.allDay) {
    const last = addDays(event.end, -1);
    const span = sameDay(event.start, last)
      ? dateText(event.start)
      : `${dateText(event.start)} – ${dateText(last)}`;
    return `${span}　${i18n.text.allDay}`;
  }
  if (sameDay(event.start, event.end)) {
    return `${dateText(event.start)}　${fmtTime(event.start)} – ${fmtTime(event.end)}`;
  }
  return `${dateText(event.start)} ${fmtTime(event.start)} – ${dateText(event.end)} ${fmtTime(event.end)}`;
}
