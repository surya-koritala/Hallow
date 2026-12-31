import type { AlertEvent, ChannelKind } from './api.ts';

export interface Program {
  id: ChannelKind;
  title: string;
  /** What the address is called there. Empty when it is always the same. */
  address: string;
  example: string;
  /** What the second secret is called. Empty when there is none. */
  key: string;
  help: string;
}

export const PROGRAMS: Program[] = [
  {
    id: 'slack',
    title: 'Slack',
    address: 'Webhook address',
    example: 'https://hooks.slack.com/services/…',
    key: '',
    help: 'In Slack, add the app Incoming Webhooks to a channel and copy its address.',
  },
  {
    id: 'teams',
    title: 'Microsoft Teams',
    address: 'Workflow address',
    example: 'https://…',
    key: '',
    help: 'In Teams, open Workflows and pick the one that posts to a channel when a webhook request comes in.',
  },
  {
    id: 'pagerduty',
    title: 'PagerDuty',
    address: '',
    example: '',
    key: 'Integration key',
    help: 'In PagerDuty, add the integration Events API v2 to a service. The incident closes by itself when the problem is fixed.',
  },
  {
    id: 'alertmanager',
    title: 'Prometheus Alertmanager',
    address: 'Address',
    example: 'http://alertmanager:9093',
    key: 'Token (optional)',
    help: 'Your routes and silences there apply.',
  },
  {
    id: 'webhook',
    title: 'Webhook',
    address: 'Address',
    example: 'https://…',
    key: 'Token (optional)',
    help: 'Gets each problem as JSON, and once more when it is fixed.',
  },
];

export const CHANNEL_ICONS: Partial<Record<ChannelKind, string>> = { alertmanager: 'prometheus' };

export const programOf = (kind: ChannelKind): Program =>
  PROGRAMS.find((p) => p.id === kind) ?? PROGRAMS[4];

export const MUTES = [
  { minutes: 60, title: 'For 1 hour' },
  { minutes: 480, title: 'For 8 hours' },
  { minutes: 1_440, title: 'For 1 day' },
  { minutes: 10_080, title: 'For 1 week' },
] as const;

/** What was wrong, for the list of problems that are over. */
export function whatWas(
  a: Pick<AlertEvent, 'problem' | 'machines' | 'destination' | 'group'>,
): string {
  const who = a.machines.length === 1 ? a.machines[0] : `${a.machines.length} machines`;
  switch (a.problem) {
    case 'machine':
      return `${who} did not report`;
    case 'destination':
      return `Nothing got through to ${a.destination}`;
    case 'refused':
      return `${a.destination} refused some logs`;
    case 'lost':
      return `Logs for ${a.destination} got lost`;
    case 'settings':
      return `${who} did not take the new settings`;
    case 'upgrade':
      return `The upgrade of ${a.group} stopped at ${who}`;
    case 'loop':
      return `${a.destination || 'An agent'} repeated the same call`;
  }
}
