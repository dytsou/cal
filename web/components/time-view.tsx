import { i18n } from '../i18n.ts';
import { addDays, dayKey, DOW_TEXT, fmtTime, pad, sameDay } from '../lib/dates.ts';
import { h } from '../lib/dom.ts';
import { byStart, daysOf, kindOf, labelOf, type ViewEvent } from '../lib/events.ts';
import { type LaidSegment, layoutLanes, timedSegments } from '../lib/lanes.ts';
import { Chip } from './chip.tsx';
import { showDetail } from './event-detail.ts';

export const HOUR_PX = 52;
const minutesToPx = (minutes: number) => `${(minutes / 60) * HOUR_PX}px`;

type DayProps = { day: Date; events: ViewEvent[] };

// The week and day views: `dayCount` columns of hours, starting at `start`.
export function TimeView(props: { start: Date; events: ViewEvent[]; dayCount: number }) {
  const { start, events, dayCount } = props;
  const days = Array.from({ length: dayCount }, (_, i) => addDays(start, i));
  return (
    <div class="tscroll">
      <div class="tgrid" style={{ '--cols': String(dayCount), '--hour': `${HOUR_PX}px` }}>
        <div class="thead">
          <div class="corner" />
          {days.map(day => (
            <DayHead day={day} />
          ))}
          <div class="allday-label">{i18n.text.allDay}</div>
          {days.map(day => (
            <AllDayCell day={day} events={events} />
          ))}
        </div>
        <div class="tbody">
          <HourGutter />
          {days.map(day => (
            <DayColumn day={day} events={events} />
          ))}
        </div>
      </div>
    </div>
  );
}

function DayHead({ day }: { day: Date }) {
  return (
    <div class={`dhead${sameDay(day, new Date()) ? ' is-today' : ''}`}>
      <span class="dow">{DOW_TEXT.format(day)}</span>
      <span class="dnum">{String(day.getDate())}</span>
    </div>
  );
}

function AllDayCell({ day, events }: DayProps) {
  const key = dayKey(day);
  const allDay = events.filter(event => event.allDay && daysOf(event).includes(key));
  return (
    <div class="allday">
      {allDay.toSorted(byStart).map(event => (
        <Chip event={event} />
      ))}
    </div>
  );
}

function HourGutter() {
  return (
    <div class="gutter">
      {Array.from({ length: 24 }, (_, hour) => (
        <span class="hour-label" style={{ top: minutesToPx(hour * 60) }}>
          {hour > 0 && `${pad(hour)}:00`}
        </span>
      ))}
    </div>
  );
}

function DayColumn({ day, events }: DayProps) {
  const now = new Date();
  const nowMin = now.getHours() * 60 + now.getMinutes();
  return (
    <div class="col">
      {layoutLanes(timedSegments(day, events)).map(segment => (
        <EventBlock segment={segment} />
      ))}
      {sameDay(day, now) && <div class="now" style={{ top: minutesToPx(nowMin) }} />}
    </div>
  );
}

function EventBlock({ segment }: { segment: LaidSegment }) {
  const { event, startMin, endMin, lane, lanes } = segment;
  return (
    <button
      class={`tev ${kindOf(event)}`}
      type="button"
      title={labelOf(event)}
      onclick={() => showDetail(event)}
      style={{
        top: minutesToPx(startMin),
        height: minutesToPx(endMin - startMin),
        left: `calc(${(lane / lanes) * 100}% + 2px)`,
        width: `calc(${100 / lanes}% - 4px)`,
      }}
    >
      <time>{fmtTime(event.start)}</time>
      <span class="tev-title">{labelOf(event)}</span>
    </button>
  );
}
