(() => {
  'use strict';

  const HOUR_PX = 52;
  const DOW = ['日', '一', '二', '三', '四', '五', '六'];
  const DATE_TEXT = new Intl.DateTimeFormat('zh-TW', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });
  const $ = id => document.getElementById(id);

  const params = new URLSearchParams(location.search);
  const state = {
    mode: ['month', 'week', 'day'].includes(params.get('mode')) ? params.get('mode') : 'week',
    anchor: parseDay(params.get('date')) ?? startOfDay(new Date()),
    events: [],
    controller: null,
  };

  // ---- dates ----------------------------------------------------------------------------------

  const pad = n => String(n).padStart(2, '0');
  const startOfDay = d => new Date(d.getFullYear(), d.getMonth(), d.getDate());
  const addDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
  const startOfWeek = d => addDays(startOfDay(d), -d.getDay());
  const dayKey = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const sameDay = (a, b) => dayKey(a) === dayKey(b);
  const fmtTime = d => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const dateText = d => `${DATE_TEXT.format(d)} 週${DOW[d.getDay()]}`;

  function parseDay(value) {
    const match = /^(\d{4})(\d{2})(\d{2})$/.exec(value ?? '');
    if (!match) return null;
    const date = new Date(+match[1], +match[2] - 1, +match[3]);
    return date.getMonth() === +match[2] - 1 ? date : null;
  }

  // All-day values are YYYY-MM-DD (local calendar dates); timed values are ISO instants.
  function parseApiTime(value) {
    if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
      const [y, m, d] = value.split('-').map(Number);
      return new Date(y, m - 1, d);
    }
    return new Date(value);
  }

  function toEvent(raw) {
    const start = parseApiTime(raw.start);
    let end = parseApiTime(raw.end);
    if (end <= start) end = raw.allDay ? addDays(start, 1) : new Date(start.getTime() + 60_000);
    return {
      allDay: Boolean(raw.allDay),
      busy: Boolean(raw.busy),
      title: raw.title ?? '',
      location: raw.location ?? '',
      start,
      end,
    };
  }

  // Local day keys a span touches. An end at exactly midnight does not touch that day.
  function daysOf(event) {
    const keys = [];
    for (let d = startOfDay(event.start); d < event.end; d = addDays(d, 1)) keys.push(dayKey(d));
    return keys;
  }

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

  // ---- data -----------------------------------------------------------------------------------

  async function load() {
    const { start, end } = viewRange();
    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    setStatus('載入中…');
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
      setStatus('無法載入行事曆，請稍後再試。');
    }
    render();
  }

  function setStatus(text) {
    $('status').textContent = text;
  }

  // ---- rendering ------------------------------------------------------------------------------

  // h('div', {class, style, onclick, ...}, ...children). Text is always set as text, never HTML.
  function h(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'style') {
        for (const [prop, val] of Object.entries(value)) {
          if (prop.startsWith('--')) node.style.setProperty(prop, val);
          else node.style[prop] = val;
        }
      } else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value);
    }
    node.append(
      ...children.filter(child => child !== null && child !== undefined && child !== false)
    );
    return node;
  }

  function render() {
    const { start, end } = viewRange();
    $('period').textContent = periodTitle(start, end);
    for (const button of document.querySelectorAll('[data-mode]')) {
      button.setAttribute('aria-pressed', String(button.dataset.mode === state.mode));
    }
    const events = state.events.filter(event => event.start < end && event.end > start);
    const view = $('view');
    const previousScroll = view.querySelector('.tscroll')?.scrollTop;
    view.replaceChildren(
      state.mode === 'month' ? monthView(start, events) : timeView(start, events)
    );
    const scroller = view.querySelector('.tscroll');
    if (scroller) scroller.scrollTop = previousScroll ?? 7 * HOUR_PX;
    syncUrl();
  }

  function periodTitle(start, end) {
    if (state.mode === 'month') {
      return `${state.anchor.getFullYear()} 年 ${state.anchor.getMonth() + 1} 月`;
    }
    if (state.mode === 'day') return dateText(state.anchor);
    return `${DATE_TEXT.format(start)} – ${DATE_TEXT.format(addDays(end, -1))}`;
  }

  function syncUrl() {
    const query = new URLSearchParams({
      mode: state.mode,
      date: dayKey(state.anchor).replaceAll('-', ''),
      theme: document.documentElement.dataset.theme,
    });
    history.replaceState(null, '', `?${query}`);
  }

  const labelOf = event => (event.busy ? '忙碌' : event.title || '（無標題）');
  const kindOf = event => (event.busy ? 'is-busy' : 'is-public');
  const byStart = (a, b) => b.allDay - a.allDay || a.start - b.start;

  function chip(event) {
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

  function monthView(gridStart, events) {
    const byDay = new Map();
    for (const event of events) {
      for (const key of daysOf(event)) {
        if (!byDay.has(key)) byDay.set(key, []);
        byDay.get(key).push(event);
      }
    }
    const today = new Date();
    const cells = Array.from({ length: 42 }, (_, i) => {
      const day = addDays(gridStart, i);
      const list = (byDay.get(dayKey(day)) ?? []).sort(byStart);
      const open = () => goTo('day', day);
      return h(
        'div',
        {
          class: [
            'cell',
            day.getMonth() !== state.anchor.getMonth() && 'is-outside',
            sameDay(day, today) && 'is-today',
          ]
            .filter(Boolean)
            .join(' '),
        },
        h('button', {
          class: 'daynum',
          type: 'button',
          text: String(day.getDate()),
          onclick: open,
          'aria-label': `${day.getMonth() + 1} 月 ${day.getDate()} 日`,
        }),
        ...list.slice(0, 3).map(chip),
        list.length > 3
          ? h('button', {
              class: 'more',
              type: 'button',
              text: `另有 ${list.length - 3} 項`,
              onclick: open,
            })
          : null
      );
    });
    return h(
      'div',
      { class: 'month' },
      ...DOW.map(label => h('div', { class: 'dow-head', text: `週${label}` })),
      ...cells
    );
  }

  function timeView(start, events) {
    const days = Array.from({ length: state.mode === 'day' ? 1 : 7 }, (_, i) => addDays(start, i));
    const today = new Date();
    const nowMin = today.getHours() * 60 + today.getMinutes();

    const head = h(
      'div',
      { class: 'thead' },
      h('div', { class: 'corner' }),
      ...days.map(day =>
        h(
          'div',
          { class: `dhead${sameDay(day, today) ? ' is-today' : ''}` },
          h('span', { class: 'dow', text: `週${DOW[day.getDay()]}` }),
          h('span', { class: 'dnum', text: String(day.getDate()) })
        )
      ),
      h('div', { class: 'allday-label', text: '全天' }),
      ...days.map(day => {
        const key = dayKey(day);
        const alldays = events
          .filter(event => event.allDay && daysOf(event).includes(key))
          .sort(byStart);
        return h('div', { class: 'allday' }, ...alldays.map(chip));
      })
    );

    const columns = days.map(day => {
      const laid = layoutLanes(timedSegments(day, events));
      const column = h('div', { class: 'col' }, ...laid.map(eventBlock));
      if (sameDay(day, today)) {
        column.append(h('div', { class: 'now', style: { top: `${(nowMin / 60) * HOUR_PX}px` } }));
      }
      return column;
    });
    const hours = Array.from({ length: 24 }, (_, hour) =>
      h('span', {
        class: 'hour-label',
        style: { top: `${hour * HOUR_PX}px` },
        text: hour === 0 ? '' : `${pad(hour)}:00`,
      })
    );
    const body = h('div', { class: 'tbody' }, h('div', { class: 'gutter' }, ...hours), ...columns);

    return h(
      'div',
      { class: 'tscroll' },
      h(
        'div',
        { class: 'tgrid', style: { '--cols': days.length, '--hour': `${HOUR_PX}px` } },
        head,
        body
      )
    );
  }

  // The part of each timed event that falls on `day`, as minutes from local midnight.
  function timedSegments(day, events) {
    const dayEnd = addDays(day, 1);
    const segments = [];
    for (const event of events) {
      if (event.allDay || event.start >= dayEnd || event.end <= day) continue;
      const startMin =
        event.start > day ? event.start.getHours() * 60 + event.start.getMinutes() : 0;
      const endMin =
        event.end >= dayEnd ? 1440 : event.end.getHours() * 60 + event.end.getMinutes();
      segments.push({ event, startMin, endMin: Math.min(Math.max(endMin, startMin + 18), 1440) });
    }
    return segments;
  }

  // Overlapping events share their time span side by side, in lanes.
  function layoutLanes(segments) {
    const sorted = segments.sort((a, b) => a.startMin - b.startMin || b.endMin - a.endMin);
    const laid = [];
    let group = [];
    let laneEnds = [];
    let groupEnd = -1;
    const closeGroup = () => {
      for (const segment of group) laid.push({ ...segment, lanes: laneEnds.length });
      group = [];
      laneEnds = [];
    };
    for (const segment of sorted) {
      if (group.length && segment.startMin >= groupEnd) closeGroup();
      let lane = laneEnds.findIndex(end => end <= segment.startMin);
      if (lane === -1) {
        lane = laneEnds.length;
        laneEnds.push(segment.endMin);
      } else {
        laneEnds[lane] = segment.endMin;
      }
      group.push({ ...segment, lane });
      groupEnd = Math.max(groupEnd, segment.endMin);
    }
    closeGroup();
    return laid;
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
          top: `${(startMin / 60) * HOUR_PX}px`,
          height: `${((endMin - startMin) / 60) * HOUR_PX}px`,
          left: `calc(${(lane / lanes) * 100}% + 2px)`,
          width: `calc(${100 / lanes}% - 4px)`,
        },
      },
      h('time', { text: fmtTime(event.start) }),
      h('span', { class: 'tev-title', text: labelOf(event) })
    );
  }

  // ---- detail dialog --------------------------------------------------------------------------

  function showDetail(event) {
    $('detail-title').textContent = labelOf(event);
    $('detail-time').textContent = rangeText(event);
    $('detail-where').textContent = event.busy ? '非公開行程，只顯示時段。' : event.location;
    $('detail').showModal();
  }

  function rangeText(event) {
    if (event.allDay) {
      const last = addDays(event.end, -1);
      const span = sameDay(event.start, last)
        ? dateText(event.start)
        : `${dateText(event.start)} – ${dateText(last)}`;
      return `${span}　全天`;
    }
    if (sameDay(event.start, event.end)) {
      return `${dateText(event.start)}　${fmtTime(event.start)} – ${fmtTime(event.end)}`;
    }
    return `${dateText(event.start)} ${fmtTime(event.start)} – ${dateText(event.end)} ${fmtTime(event.end)}`;
  }

  // ---- navigation -----------------------------------------------------------------------------

  function goTo(mode, anchor) {
    state.mode = mode;
    state.anchor = anchor;
    void load();
  }

  function shift(direction) {
    const a = state.anchor;
    const next =
      state.mode === 'month'
        ? new Date(a.getFullYear(), a.getMonth() + direction, 1)
        : addDays(a, direction * (state.mode === 'week' ? 7 : 1));
    goTo(state.mode, next);
  }

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $('theme').textContent = theme === 'dark' ? '淺色' : '深色';
  }

  document.querySelector('.modes').addEventListener('click', event => {
    const button = event.target.closest('[data-mode]');
    if (button) goTo(button.dataset.mode, state.anchor);
  });
  $('prev').addEventListener('click', () => shift(-1));
  $('next').addEventListener('click', () => shift(1));
  $('today').addEventListener('click', () => goTo(state.mode, startOfDay(new Date())));
  $('theme').addEventListener('click', () => {
    setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
    render();
  });
  // The API answers from a 10-minute cache, so checking again every 5 minutes is cheap.
  setInterval(() => {
    if (document.visibilityState === 'visible') void load();
  }, 5 * 60_000);

  setTheme(document.documentElement.dataset.theme);
  render();
  void load();
})();
