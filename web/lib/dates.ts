// Local-time date helpers and formatters.
import { i18n } from '../i18n.ts';

const formatter = (options: Intl.DateTimeFormatOptions) =>
  new Intl.DateTimeFormat(i18n.locale, options);
const DATE = { year: 'numeric', month: 'long', day: 'numeric' } as const;
export const DATE_TEXT = formatter(DATE);
const DATE_DOW_TEXT = formatter({ ...DATE, weekday: 'short' });
export const MONTH_TEXT = formatter({ year: 'numeric', month: 'long' });
export const DOW_TEXT = formatter({ weekday: 'short' });

export const pad = (n: number) => String(n).padStart(2, '0');
export const startOfDay = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
export const addDays = (d: Date, n: number) =>
  new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
export const startOfWeek = (d: Date) => addDays(startOfDay(d), -d.getDay());
export const dayKey = (d: Date) =>
  `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const sameDay = (a: Date, b: Date) => dayKey(a) === dayKey(b);
export const fmtTime = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
export const dateText = (d: Date) => DATE_DOW_TEXT.format(d);

export function parseDay(value: string | null) {
  const match = /^(\d{4})(\d{2})(\d{2})$/.exec(value ?? '');
  if (!match) return null;
  const date = new Date(+match[1], +match[2] - 1, +match[3]);
  return date.getMonth() === +match[2] - 1 ? date : null;
}
