/** How far back to look in stored logs. */
export const TIMES = [
  { last: '15m', title: 'Last 15 minutes', minutes: 15 },
  { last: '1h', title: 'Last hour', minutes: 60 },
  { last: '6h', title: 'Last 6 hours', minutes: 6 * 60 },
  { last: '24h', title: 'Last 24 hours', minutes: 24 * 60 },
  { last: '168h', title: 'Last 7 days', minutes: 7 * 24 * 60 },
] as const;

/** The start of a search in nanoseconds. Without `minutes` it looks at everything. */
export const startNs = (now: number, minutes: number): string | undefined =>
  minutes > 0 ? `${Math.round(now - minutes * 60_000)}000000` : undefined;

/** What to send from the archive of the machines to one of their connections. */
export interface StoredAsk {
  destination: string;
  /** Empty without groups */
  group: string;
  /** How far back, like `15m` */
  last: string;
  service: string;
  severity: number;
  text: string;
  /** Also logs that the connection got already */
  all: boolean;
}

export interface StoredReport {
  sent?: number;
  already_sent?: number;
  failed?: number;
  unreadable?: number;
  limit_reached?: boolean;
  /** On a leader the number of machines that are still sending */
  running?: boolean | number;
  machines?: number;
  answered?: number;
}

/** Where to ask for it. A tool with alerts can call the same address. */
export function storedPath(ask: StoredAsk): string {
  const query = new URLSearchParams();
  if (ask.group) query.set('group', ask.group);
  query.set('destination', ask.destination);
  query.set('last', ask.last);
  if (ask.service.trim()) query.set('service', ask.service.trim());
  if (ask.severity > 0) query.set('min_severity', String(ask.severity));
  if (ask.text.trim()) query.set('text', ask.text.trim());
  if (ask.all) query.set('all', 'true');
  return `/api/v1/stored/send?${query}`;
}

const logs = (count: number) => `${count.toLocaleString('en-US')} ${count === 1 ? 'log' : 'logs'}`;

/** What happened, in words, and whether something went wrong. */
export function sentText(report: StoredReport): { text: string; isError: boolean } {
  const { sent = 0, already_sent = 0, failed = 0, unreadable = 0, running } = report;
  const silent = (report.machines ?? 0) - (report.answered ?? 0);
  let start = `Sent ${logs(sent)}`;
  if (sent + failed + unreadable === 0) {
    if (running) start = 'Still sending';
    else start = already_sent > 0 ? 'Nothing to send' : 'No stored logs fit';
  }
  const parts = [
    start,
    already_sent > 0 && `${logs(already_sent)} had arrived before`,
    failed > 0 && `${logs(failed)} could not be sent`,
    unreadable > 0 && `${unreadable} stored files could not be read`,
    report.limit_reached && 'there are more',
    running && 'it goes on in the background',
    silent > 0 && `${silent} of ${report.machines} machines did not answer`,
  ];
  return { text: parts.filter(Boolean).join(', '), isError: failed + unreadable + silent > 0 };
}
