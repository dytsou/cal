// Page language: ?lang= wins, then the device setting. The HTML itself is Traditional Chinese;
// for English, every [data-i18n] element gets its text from HTML_EN.
// The pages load it (alone or inside app.js) as a blocking script, so English is in place before
// the first paint.
const HTML_EN: Record<string, string> = {
  calendar: 'Calendar',
  note: 'Times are shown in this device’s time zone. “Busy” marks a non-public event; only its time is shown.',
  event: 'Event',
  close: 'Close',
  apiTitle: 'API · Calendar',
  apiIntro: 'Base URL: <code>/cal</code>. No authentication; only <code>GET</code> is accepted.',
  page: 'Page',
  pageSummary: 'Calendar page',
  pageIntro: 'The view, date, theme and language are all set with URL parameters.',
  mode: 'View: month, week or day. Default <code>week</code>.',
  date: 'The day to show, as <code>YYYYMMDD</code>. Default today.',
  theme: '<code>light</code> or <code>dark</code>. Defaults to the device’s appearance setting.',
  lang: '<code>zh-Hant</code> or <code>en</code>. Defaults to the device language: Chinese devices get Chinese, all others English.',
  device: 'Same as device',
  execute: 'Execute (opens a new tab)',
  page200: 'The HTML page. Invalid parameter values fall back to the default.',
  events: 'Events',
  eventsSummary: 'Get the events in a period',
  eventsIntro:
    'The range is widened to whole UTC days, 100 days at most. Events are sorted by start time and cached for 10 minutes; if a calendar feed cannot be read, the result may be up to 24 hours old.',
  from: 'Start, as an ISO 8601 date or time. Default today (UTC).',
  to: 'End (exclusive), in the same format. Default 14 days after <code>from</code>.',
  events200: 'The events in the period, <code>application/json</code>.',
  events400:
    'A time cannot be parsed, <code>to</code> is not after <code>from</code>, or the range is over 100 days.',
  events405: 'A method other than <code>GET</code> was used. The response is plain text.',
  events503: 'A calendar feed could not be read and nothing is cached.',
  start: 'Start. A UTC time, or <code>YYYY-MM-DD</code> for an all-day event.',
  end: 'End, in the same format as <code>start</code>. Exclusive for all-day events.',
  allDay: 'Whether this is an all-day event.',
  title: 'Title. Only on public events; may be an empty string.',
  location: 'Location. Only on public events; may be an empty string.',
  busy: 'Only on non-public events; always <code>true</code>.',
  back: 'Back to the calendar',
};

// Text that app.js writes.
const TEXT = {
  'zh-Hant': {
    loading: '載入中…',
    loadFailed: '無法載入行事曆，請稍後再試。',
    busy: '忙碌',
    untitled: '（無標題）',
    more: (n: number) => `另有 ${n} 項`,
    allDay: '全天',
    busyDetail: '非公開行程，只顯示時段。',
  },
  en: {
    loading: 'Loading…',
    loadFailed: 'The calendar could not be loaded. Please try again later.',
    busy: 'Busy',
    untitled: '(No title)',
    more: (n: number) => `${n} more`,
    allDay: 'All day',
    busyDetail: 'Non-public event; only its time is shown.',
  },
};

const asked = new URLSearchParams(location.search).get('lang');
const device = navigator.language.toLowerCase().startsWith('zh') ? 'zh-Hant' : 'en';
const lang = asked === 'zh-Hant' || asked === 'en' ? asked : device;

document.documentElement.lang = lang;
if (lang === 'en') {
  for (const node of document.querySelectorAll<HTMLElement>('[data-i18n]')) {
    node.innerHTML = HTML_EN[node.dataset.i18n!];
  }
}
// Links between the two pages keep ?lang= and ?theme=.
for (const link of document.querySelectorAll<HTMLAnchorElement>('a[data-keep-query]'))
  link.search = location.search;

export const i18n = { locale: lang === 'en' ? 'en-US' : 'zh-TW', text: TEXT[lang] };
