// Calendar arithmetic and time zones. A "day" is a number of days since 1970-01-01.

export const DAY_MS = 86_400_000;
export const MINUTE_MS = 60_000;
const DATE_TIME = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?(Z)?)?$/;

const zoneNames = new Map();
const formatters = new Map();

export function weekdayOf(day) {
  return (((day + 4) % 7) + 7) % 7; // 1970-01-01 was a Thursday
}

export function civil(day) {
  const date = new Date(day * DAY_MS);
  return [date.getUTCFullYear(), date.getUTCMonth() + 1, date.getUTCDate()];
}

export function daysInMonth(year, monthIndex) {
  return new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
}

export function isoDay(day) {
  return new Date(day * DAY_MS).toISOString().slice(0, 10);
}

export function isZone(name) {
  if (!name) return false;
  if (!zoneNames.has(name)) {
    let valid = true;
    try {
      new Intl.DateTimeFormat('en-US', { timeZone: name });
    } catch {
      valid = false;
    }
    zoneNames.set(name, valid);
  }
  return zoneNames.get(name);
}

// Offset of `zone` from UTC at the instant utcMs, in ms.
function zoneOffsetMs(utcMs, zone) {
  if (!formatters.has(zone)) {
    formatters.set(
      zone,
      new Intl.DateTimeFormat('en-US', {
        timeZone: zone,
        hourCycle: 'h23',
        year: 'numeric',
        month: 'numeric',
        day: 'numeric',
        hour: 'numeric',
        minute: 'numeric',
        second: 'numeric',
      })
    );
  }
  const parts = {};
  for (const { type, value } of formatters.get(zone).formatToParts(new Date(utcMs))) {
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
export function wallToUtc(year, month, day, hour, minute, second, zone) {
  const wall = Date.UTC(year, month - 1, day, hour, minute, second);
  const first = wall - zoneOffsetMs(wall, zone);
  return wall - zoneOffsetMs(first, zone);
}

// Returns {allDay, day, ms, h, mi, s, zone}: day is the local calendar day as days since
// 1970-01-01, ms the UTC instant of a timed value.
export function parseDateTime(value, params, zone) {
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

export function keyOf(moment) {
  return moment.allDay ? `d${moment.day}` : `t${moment.ms}`;
}
