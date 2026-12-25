// Reads .ics text into event records.
import { DAY_MS, type FeedMoment, keyOf, MINUTE_MS, parseDateTime } from './time.ts';

type Line = { name: string; params: Record<string, string>; value: string };
export type EventRecord = NonNullable<ReturnType<typeof readRecord>>;

const DURATION = /^[+-]?P(?:\d+[WD])*(?:T(?:\d+[HMS])*)?$/;
const DURATION_UNIT_MS: Record<string, number> = {
  W: 7 * DAY_MS,
  D: DAY_MS,
  H: 3_600_000,
  M: MINUTE_MS,
  S: 1000,
};

export function readRecords(text: string, zone: string, emails: string[]) {
  return readEvents(text)
    .map(lines => readRecord(lines, zone, emails))
    .filter(record => record !== null);
}

function readEvents(text: string) {
  const events: Line[][] = [];
  let current: Line[] | null = null;
  let inAlarm = false;
  for (const raw of text.replace(/\r?\n[ \t]/g, '').split(/\r?\n/)) {
    const line = parseLine(raw);
    if (!line) continue;
    switch (`${line.name}:${line.value}`) {
      case 'BEGIN:VEVENT':
        current = [];
        break;
      case 'END:VEVENT':
        if (current) events.push(current);
        current = null;
        break;
      case 'BEGIN:VALARM':
        inAlarm = true;
        break;
      case 'END:VALARM':
        inAlarm = false;
        break;
      default:
        if (current && !inAlarm) current.push(line);
    }
  }
  return events;
}

function parseLine(raw: string): Line | null {
  // The first colon outside a quoted parameter value separates name;params from the value.
  let colon = -1;
  let quoted = false;
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '"') quoted = !quoted;
    else if (raw[i] === ':' && !quoted) {
      colon = i;
      break;
    }
  }
  if (colon < 0) return null;
  const [name, ...rawParams] = raw.slice(0, colon).match(/(?:[^;"]|"[^"]*")+/g) ?? [];
  if (!name) return null;
  const params: Line['params'] = {};
  for (const param of rawParams) {
    const eq = param.indexOf('=');
    if (eq > 0)
      params[param.slice(0, eq).toUpperCase()] = param.slice(eq + 1).replace(/^"(.*)"$/, '$1');
  }
  return { name: name.toUpperCase(), params, value: raw.slice(colon + 1) };
}

function unescapeText(value: string) {
  return value.replace(/\\([\\;,nN])/g, (_, char: string) =>
    char === 'n' || char === 'N' ? '\n' : char
  );
}

function readRecord(lines: Line[], zone: string, emails: string[]) {
  const get = (name: string) => lines.find(line => line.name === name);
  const startLine = get('DTSTART');
  const start = startLine && parseDateTime(startLine.value, startLine.params, zone);
  if (!start) return null;

  const endLine = get('DTEND');
  const end = endLine ? parseDateTime(endLine.value, endLine.params, zone) : null;
  const durationLine = get('DURATION');
  const duration = durationLine ? parseDuration(durationLine.value) : 0;
  const status = (get('STATUS')?.value ?? '').trim().toUpperCase();
  // An attendee line for one of the owner's addresses with PARTSTAT=DECLINED hides the event.
  const declined = lines.some(
    line =>
      line.name === 'ATTENDEE' &&
      (line.params.PARTSTAT ?? '').toUpperCase() === 'DECLINED' &&
      emails.some(email => line.value.toLowerCase().includes(email))
  );
  const recurrenceLine = get('RECURRENCE-ID');
  const exdates = lines
    .filter(line => line.name === 'EXDATE')
    .flatMap(line =>
      line.value
        .split(',')
        .map(value => parseDateTime(value, line.params, zone))
        .filter(moment => moment !== null)
        .map(keyOf)
    );

  return {
    uid: get('UID')?.value ?? '',
    start,
    length: lengthOf(start, end, duration),
    rrule: get('RRULE')?.value,
    exdates: new Set(exdates),
    recurrenceId: recurrenceLine
      ? parseDateTime(recurrenceLine.value, recurrenceLine.params, zone)
      : null,
    hidden: status === 'CANCELLED' || status === 'DECLINED' || declined,
    isPublic: (get('CLASS')?.value ?? '').trim().toUpperCase() === 'PUBLIC',
    title: unescapeText(get('SUMMARY')?.value ?? ''),
    location: unescapeText(get('LOCATION')?.value ?? ''),
  };
}

// All-day lengths are in days, timed lengths in ms.
function lengthOf(start: FeedMoment, end: FeedMoment | null, duration: number) {
  if (start.allDay) {
    if (end?.allDay) return Math.max(1, end.day - start.day);
    return duration ? Math.max(1, Math.ceil(duration / DAY_MS)) : 1;
  }
  if (end && !end.allDay) return Math.max(0, end.ms - start.ms);
  return duration;
}

function parseDuration(value: string) {
  const text = value.trim().toUpperCase();
  if (!DURATION.test(text)) return 0;
  let ms = 0;
  let amount = 0;
  for (const token of text.match(/\d+|[WDHMS]/g) ?? []) {
    if (token in DURATION_UNIT_MS) ms += amount * DURATION_UNIT_MS[token];
    else amount = Number(token);
  }
  return ms;
}
