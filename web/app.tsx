import { MonthView } from './components/month-view.tsx';
import { HOUR_PX, TimeView } from './components/time-view.tsx';
import { i18n } from './i18n.ts';
import {
  addDays,
  DATE_TEXT,
  dateText,
  MONTH_TEXT,
  parseDay,
  startOfDay,
  startOfWeek,
} from './lib/dates.ts';
import { $, h } from './lib/dom.ts';
import { type ApiEvent, toEvent, type ViewEvent } from './lib/events.ts';

const params = new URLSearchParams(location.search);
const state = {
  mode: ['month', 'day'].find(mode => mode === params.get('mode')) ?? 'week',
  anchor: parseDay(params.get('date')) ?? startOfDay(new Date()),
  events: [] as ViewEvent[],
  controller: null as AbortController | null,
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
    const data = (await res.json()) as { events: ApiEvent[] };
    state.events = data.events.map(toEvent);
    setStatus('');
  } catch (error) {
    // A newer load() replaced this one.
    if (controller.signal.aborted) return;
    console.error('calendar load failed:', error);
    state.events = [];
    setStatus(i18n.text.loadFailed);
  }
  render();
}

function setStatus(text: string) {
  $('status').textContent = text;
}

function render() {
  const { start, end } = viewRange();
  $('period').textContent = periodTitle(start, end);
  const events = state.events.filter(event => event.start < end && event.end > start);
  const dayCount = state.mode === 'day' ? 1 : 7;
  const view = $('view');
  const previousScroll = view.querySelector('.tscroll')?.scrollTop;
  view.replaceChildren(
    state.mode === 'month' ? (
      <MonthView start={start} events={events} month={state.anchor.getMonth()} />
    ) : (
      <TimeView start={start} events={events} dayCount={dayCount} />
    )
  );
  const scroller = view.querySelector('.tscroll');
  if (scroller) scroller.scrollTop = previousScroll ?? 7 * HOUR_PX;
}

function periodTitle(start: Date, end: Date) {
  if (state.mode === 'month') {
    return MONTH_TEXT.format(state.anchor);
  }
  if (state.mode === 'day') return dateText(state.anchor);
  return `${DATE_TEXT.format(start)} – ${DATE_TEXT.format(addDays(end, -1))}`;
}

function start() {
  render();
  void load();
  // The API answers from a 10-minute cache, so checking again every 5 minutes is cheap.
  setInterval(() => {
    if (document.visibilityState === 'visible') void load();
  }, 5 * 60_000);
}

start();
