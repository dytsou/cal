import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { type CalendarEvent, expandCalendar } from '../src/ics.ts';
import { toViewEvent } from '../src/privacy.ts';

const here = dirname(fileURLToPath(import.meta.url));
const feed = readFileSync(join(here, 'fixtures', 'feed.ics'), 'utf8');
const utc = (y: number, mo: number, d: number, h = 0, mi = 0) => Date.UTC(y, mo - 1, d, h, mi);
const expand = (from: number, to: number, options = {}) =>
  expandCalendar(feed, { from, to, userEmails: ['owner@example.test'], ...options });
const titled = (events: CalendarEvent[], title: string) =>
  events.filter(event => event.title === title);

test('a TZID time becomes a UTC instant; PUBLIC events keep title and location', () => {
  const [review] = titled(expand(utc(2026, 12, 20), utc(2027, 1, 3)), '專案討論');
  assert.equal(review.start, '2026-12-28T02:00:00.000Z');
  assert.equal(review.end, '2026-12-28T03:30:00.000Z');
  assert.equal(review.location, '會議室 A');
  assert.equal(review.isPublic, true);
});

test('weekly COUNT keeps each Monday at 14:00 Taipei and EXDATE removes Jan 4', () => {
  const starts = (from: number, to: number) =>
    titled(expand(from, to), '私人看診').map(event => event.start);
  assert.deepEqual(starts(utc(2026, 12, 20), utc(2027, 1, 3)), [
    '2026-12-21T06:00:00.000Z',
    '2026-12-28T06:00:00.000Z',
  ]);
  assert.deepEqual(starts(utc(2027, 1, 1), utc(2027, 1, 12)), ['2027-01-11T06:00:00.000Z']);
});

test('all-day events keep dates and an exclusive end', () => {
  const [holiday] = titled(expand(utc(2026, 12, 20), utc(2027, 1, 3)), '連假');
  assert.deepEqual(
    { start: holiday.start, end: holiday.end, allDay: holiday.allDay },
    { start: '2026-12-30', end: '2027-01-02', allDay: true }
  );
});

test('cancelled events and events the owner declined are dropped', () => {
  const titles = expand(utc(2026, 12, 1), utc(2027, 1, 31)).map(event => event.title);
  assert.equal(titles.includes('取消的會議'), false);
  assert.equal(titles.includes('我婉拒的邀約'), false);
});

test('UNTIL ends the series; a RECURRENCE-ID override replaces only its own occurrence', () => {
  const reviews = expand(utc(2026, 12, 1), utc(2027, 2, 1)).filter(event =>
    event.title.startsWith('每月對帳')
  );
  assert.deepEqual(
    reviews.map(event => [event.title, event.start]),
    [
      ['每月對帳', '2026-12-15T01:00:00.000Z'],
      ['每月對帳（改期）', '2027-01-16T03:00:00.000Z'],
    ]
  );
});

test('floating times use DEFAULT_TIMEZONE, and UTC when it is not set', () => {
  const from = utc(2026, 12, 25);
  const to = utc(2026, 12, 27);
  const [utcLunch] = titled(expand(from, to), '午餐, 慶功; 小聚');
  assert.equal(utcLunch.start, '2026-12-26T12:00:00.000Z');
  const [taipeiLunch] = titled(
    expand(from, to, { defaultTimeZone: 'Asia/Taipei' }),
    '午餐, 慶功; 小聚'
  );
  assert.equal(taipeiLunch.start, '2026-12-26T04:00:00.000Z');
});

test('text escapes and folded lines are decoded; VALARM content is ignored', () => {
  const events = expand(utc(2026, 12, 25), utc(2026, 12, 27));
  assert.ok(events.some(event => event.title === '午餐, 慶功; 小聚'));
  const [long] = events.filter(event => event.title.includes('很長的標題'));
  assert.match(long.title, /接續這段文字也就是說第二行會以空白開頭$/);
  assert.equal(JSON.stringify(events).includes('提醒內容'), false);
});

test('an event without CLASS is not PUBLIC', () => {
  const [event] = titled(expand(utc(2026, 12, 27), utc(2026, 12, 28)), '沒有 CLASS 的事件');
  assert.equal(event.isPublic, false);
});

test('results come back sorted by start', () => {
  const times = expand(utc(2026, 12, 1), utc(2027, 2, 1)).map(event => Date.parse(event.start));
  assert.deepEqual(
    times,
    [...times].sort((a, b) => a - b)
  );
});

test('a DAILY rule keeps 09:00 local wall time across the US DST change', () => {
  const ics = [
    'BEGIN:VCALENDAR',
    'BEGIN:VEVENT',
    'UID:dst@example.test',
    'DTSTART;TZID=America/New_York:20260307T090000',
    'DTEND;TZID=America/New_York:20260307T100000',
    'RRULE:FREQ=DAILY;COUNT=4',
    'SUMMARY:晨會',
    'CLASS:PUBLIC',
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\r\n');
  const starts = expandCalendar(ics, { from: utc(2026, 3, 1), to: utc(2026, 3, 12) }).map(
    event => event.start
  );
  assert.deepEqual(starts, [
    '2026-03-07T14:00:00.000Z',
    '2026-03-08T13:00:00.000Z',
    '2026-03-09T13:00:00.000Z',
    '2026-03-10T13:00:00.000Z',
  ]);
});

test('RRULE parts outside the supported subset show only the first occurrence', () => {
  for (const rrule of ['FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1', 'FREQ=MONTHLY;BYDAY=1MO']) {
    const ics = [
      'BEGIN:VCALENDAR',
      'BEGIN:VEVENT',
      'UID:partial@example.test',
      'DTSTART:20260105T090000Z',
      'DTEND:20260105T100000Z',
      `RRULE:${rrule}`,
      'SUMMARY:第一次',
      'END:VEVENT',
      'END:VCALENDAR',
    ].join('\n');
    const events = expandCalendar(ics, { from: utc(2026, 1, 1), to: utc(2026, 3, 1) });
    assert.equal(events.length, 1, rrule);
  }
});

test('privacy: non-PUBLIC events expose only their time span', () => {
  const secret = {
    start: 'a',
    end: 'b',
    allDay: false,
    isPublic: false,
    title: 'x',
    location: 'y',
  };
  assert.deepEqual(toViewEvent(secret), { start: 'a', end: 'b', allDay: false, busy: true });
  assert.deepEqual(toViewEvent({ ...secret, isPublic: true }), {
    start: 'a',
    end: 'b',
    allDay: false,
    title: 'x',
    location: 'y',
  });
});

function singleEvent(dtstart: string, rrule: string) {
  return [
    'BEGIN:VCALENDAR',
    'BEGIN:VEVENT',
    'UID:rule@example.test',
    dtstart,
    `RRULE:${rrule}`,
    'SUMMARY:規則',
    'END:VEVENT',
    'END:VCALENDAR',
  ].join('\n');
}

test('YEARLY on Feb 29 only lands in leap years', () => {
  const ics = singleEvent('DTSTART;VALUE=DATE:20200229', 'FREQ=YEARLY');
  const starts = expandCalendar(ics, { from: utc(2026, 1, 1), to: utc(2033, 1, 1) }).map(
    e => e.start
  );
  assert.deepEqual(starts, ['2028-02-29', '2032-02-29']);
});

test('WEEKLY with INTERVAL=2 and two BYDAY values counts DTSTART first', () => {
  const ics = singleEvent('DTSTART:20260105T090000Z', 'FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,FR;COUNT=5');
  const starts = expandCalendar(ics, { from: utc(2026, 1, 1), to: utc(2026, 2, 28) }).map(
    e => e.start
  );
  assert.deepEqual(starts, [
    '2026-01-05T09:00:00.000Z',
    '2026-01-09T09:00:00.000Z',
    '2026-01-19T09:00:00.000Z',
    '2026-01-23T09:00:00.000Z',
    '2026-02-02T09:00:00.000Z',
  ]);
});

test('MONTHLY with BYDAY repeats every matching weekday, and COUNT includes DTSTART', () => {
  const ics = singleEvent('DTSTART:20260105T090000Z', 'FREQ=MONTHLY;BYDAY=FR;COUNT=3');
  const starts = expandCalendar(ics, { from: utc(2026, 1, 1), to: utc(2026, 3, 1) }).map(
    e => e.start
  );
  assert.deepEqual(starts, [
    '2026-01-05T09:00:00.000Z',
    '2026-01-09T09:00:00.000Z',
    '2026-01-16T09:00:00.000Z',
  ]);
});
