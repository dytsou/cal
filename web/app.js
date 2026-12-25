import { monthView } from './components/month-view.js';
import { HOUR_PX, timeView } from './components/time-view.js';
import {
  addDays,
  DATE_TEXT,
  dateText,
  MONTH_TEXT,
  parseDay,
  startOfDay,
  startOfWeek,
} from './lib/dates.js';
import { $ } from './lib/dom.js';
import { toEvent } from './lib/events.js';

const params = new URLSearchParams(location.search);
const state = {
  mode: ['month', 'week', 'day'].includes(params.get('mode')) ? params.get('mode') : 'week',
  anchor: parseDay(params.get('date')) ?? startOfDay(new Date()),
  events: [],
  controller: null,
};

function viewRange() {
  const a = state.anchor;
  if (state.mode === 'month') {
    const start = startOfWeek(new Date(a.getFullYear(), a.getMonth(), 1));
    return { start, end: addDays(start, 42) };
  }
  if (state.mode === 'week') {
    const start = startOfWeek(a);
    return { start, end: addDays(start, 7) };
  }
  return { start: startOfDay(a), end: addDays(a, 1) };
}

async function load() {
  // Without ?date=, a page left open moves on to the new day.
  state.anchor = parseDay(params.get('date')) ?? startOfDay(new Date());
  const { start, end } = viewRange();
  state.controller?.abort();
  const controller = new AbortController();
  state.controller = controller;
  setStatus(i18n.text.loading);
  try {
    const query = new URLSearchParams({ from: start.toISOString(), to: end.toISOString() });
    const res = await fetch(`api/events?${query}`, {
      headers: { accept: 'application/json' },
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    state.events = data.events.map(toEvent);
    setStatus('');
  } catch (error) {
    if (error.name === 'AbortError') return;
    state.events = [];
    setStatus(i18n.text.loadFailed);
  }
  render();
}

function setStatus(text) {
  $('status').textContent = text;
}

function render() {
  const { start, end } = viewRange();
  $('period').textContent = periodTitle(start, end);
  const events = state.events.filter(event => event.start < end && event.end > start);
  const view = $('view');
  const previousScroll = view.querySelector('.tscroll')?.scrollTop;
  view.replaceChildren(
    state.mode === 'month'
      ? monthView(start, events, state.anchor.getMonth())
      : timeView(start, events, state.mode === 'day' ? 1 : 7)
  );
  const scroller = view.querySelector('.tscroll');
  if (scroller) scroller.scrollTop = previousScroll ?? 7 * HOUR_PX;
}

function periodTitle(start, end) {
  if (state.mode === 'month') {
    return MONTH_TEXT.format(state.anchor);
  }
  if (state.mode === 'day') return dateText(state.anchor);
  return `${DATE_TEXT.format(start)} – ${DATE_TEXT.format(addDays(end, -1))}`;
}

// The API answers from a 10-minute cache, so checking again every 5 minutes is cheap.
setInterval(() => {
  if (document.visibilityState === 'visible') void load();
}, 5 * 60_000);

render();
void load();
