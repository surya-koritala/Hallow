/** How far back the leader's numbers can be shown. */
export const RANGES = [
  { id: '1h', title: '1 hour' },
  { id: '24h', title: '24 hours' },
  { id: '7d', title: '7 days' },
  { id: '30d', title: '30 days' },
] as const;
export type Range = (typeof RANGES)[number]['id'];

const clock: Intl.DateTimeFormatOptions = { hour: '2-digit', minute: '2-digit' };
const day: Intl.DateTimeFormatOptions = { weekday: 'short', day: 'numeric', month: 'short' };
const TICKS = 5;

/** What stands under a chart, from left to right. */
export function timesUnder(points: { ts: number }[], range: Range): string[] {
  if (points.length < 2) return [];
  const format = new Intl.DateTimeFormat(undefined, range === '1h' || range === '24h' ? clock : day);
  const step = (points.length - 1) / (TICKS - 1);
  return Array.from({ length: TICKS }, (_, i) => format.format(points[Math.round(i * step)].ts));
}

export const fmtMoment = (ts: number): string =>
  new Intl.DateTimeFormat(undefined, { ...day, ...clock }).format(ts);
