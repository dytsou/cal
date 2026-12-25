// Calendar arithmetic and time zones. A "day" is a number of days since 1970-01-01.

export const DAY_MS = 86_400_000;
export const MINUTE_MS = 60_000;
const DATE_TIME = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?(Z)?)?$/;

export type DayMoment = { allDay: true; day: number };
export type TimedMoment = { allDay: false; day: number; ms: number };
// `day` is the local calendar day, `ms` the UTC instant.
export type Moment = DayMoment | TimedMoment;
// A moment read from the feed also keeps its wall-clock time and zone, for recurrences.
export type FeedMoment =
  DayMoment | (TimedMoment & { h: number; mi: number; s: number; zone: string });

const zoneNames = new Map<string, boolean>();
const formatters = new Map<string, Intl.DateTimeFormat>();

export function weekdayOf(day: number) {
  return (((day + 4) % 7) + 7) % 7; // 1970-01-01 was a Thursday
}

export function civil(day: number) {
  const date = new Date(day * DAY_MS);
  return [date.getUTCFullYear(), date.getUTCMonth() + 1, date.getUTCDate()];
}

export function daysInMonth(year: number, monthIndex: number) {
  return new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
}

export function isoDay(day: number) {
  return new Date(day * DAY_MS).toISOString().slice(0, 10);
}

export function isZone(name: string | undefined): name is string {
  if (!name) return false;
  let valid = zoneNames.get(name);
  if (valid === undefined) {
    try {
      new Intl.DateTimeFormat('en-US', { timeZone: name });
      valid = true;
    } catch {
      valid = false;
    }
    zoneNames.set(name, valid);
  }
  return valid;
}

// Offset of `zone` from UTC at the instant utcMs, in ms.
function zoneOffsetMs(utcMs: number, zone: string) {
  let formatter = formatters.get(zone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone: zone,
      hourCycle: 'h23',
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: 'numeric',
      second: 'numeric',
    });
    formatters.set(zone, formatter);
  }
  const parts: Record<string, number> = {};
  for (const { type, value } of formatter.formatToParts(new Date(utcMs))) {
    parts[type] = Number(value);
  }
  const wallAsUtc = Date.UTC(
    parts.year,
    parts.month - 1,
    parts.day,
    parts.hour,
    parts.minute,
    parts.second
  );
  return wallAsUtc - Math.floor(utcMs / 1000) * 1000;
}

// UTC instant of a wall-clock time in `zone`. Two passes handle the offset change at DST.
export function wallToUtc(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  zone: string
) {
  const wall = Date.UTC(year, month - 1, day, hour, minute, second);
  const first = wall - zoneOffsetMs(wall, zone);
  return wall - zoneOffsetMs(first, zone);
}

export function parseDateTime(
  value: string,
  params: Record<string, string>,
  zone: string
): FeedMoment | null {
  const match = DATE_TIME.exec(value.trim());
  if (!match) return null;
  const [, y, mo, d, h, mi, s, z] = match;
  const day = Math.round(Date.UTC(+y, +mo - 1, +d) / DAY_MS);
  if (h === undefined) return { allDay: true, day };
  const localZone = isZone(params.TZID) ? params.TZID : zone;
  const tz = z ? 'UTC' : localZone;
  const sec = s === undefined ? 0 : +s;
  return {
    allDay: false,
    day,
    h: +h,
    mi: +mi,
    s: sec,
    zone: tz,
    ms: wallToUtc(+y, +mo, +d, +h, +mi, sec, tz),
  };
}

export function keyOf(moment: Moment) {
  return moment.allDay ? `d${moment.day}` : `t${moment.ms}`;
}
