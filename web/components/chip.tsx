import { fmtTime } from '../lib/dates.ts';
import { h } from '../lib/dom.ts';
import { kindOf, labelOf, type ViewEvent } from '../lib/events.ts';
import { showDetail } from './event-detail.ts';

export function Chip({ event }: { event: ViewEvent }) {
  return (
    <button
      class={`chip ${kindOf(event)}`}
      type="button"
      title={labelOf(event)}
      onclick={() => showDetail(event)}
    >
      {!event.allDay && <time>{fmtTime(event.start)}</time>}
      <span class="chip-title">{labelOf(event)}</span>
    </button>
  );
}
