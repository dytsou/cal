import { addDays } from './dates.js';

// The part of each timed event that falls on `day`, as minutes from local midnight.
export function timedSegments(day, events) {
  const dayEnd = addDays(day, 1);
  const segments = [];
  for (const event of events) {
    if (event.allDay || event.start >= dayEnd || event.end <= day) continue;
    const startMin = event.start > day ? event.start.getHours() * 60 + event.start.getMinutes() : 0;
    const endMin = event.end >= dayEnd ? 1440 : event.end.getHours() * 60 + event.end.getMinutes();
    segments.push({ event, startMin, endMin: Math.min(Math.max(endMin, startMin + 18), 1440) });
  }
  return segments;
}

// Overlapping events share their time span side by side, in lanes.
export function layoutLanes(segments) {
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
