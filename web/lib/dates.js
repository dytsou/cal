// Local-time date helpers and formatters. `i18n` is the global that i18n.js sets.
const formatter = options => new Intl.DateTimeFormat(i18n.locale, options);
const DATE = { year: 'numeric', month: 'long', day: 'numeric' };
export const DATE_TEXT = formatter(DATE);
const DATE_DOW_TEXT = formatter({ ...DATE, weekday: 'short' });
export const MONTH_TEXT = formatter({ year: 'numeric', month: 'long' });
export const DOW_TEXT = formatter({ weekday: 'short' });

export const pad = n => String(n).padStart(2, '0');
export const startOfDay = d => new Date(d.getFullYear(), d.getMonth(), d.getDate());
export const addDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
export const startOfWeek = d => addDays(startOfDay(d), -d.getDay());
export const dayKey = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const sameDay = (a, b) => dayKey(a) === dayKey(b);
export const fmtTime = d => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
export const dateText = d => DATE_DOW_TEXT.format(d);

export function parseDay(value) {
  const match = /^(\d{4})(\d{2})(\d{2})$/.exec(value ?? '');
  if (!match) return null;
  const date = new Date(+match[1], +match[2] - 1, +match[3]);
  return date.getMonth() === +match[2] - 1 ? date : null;
}
