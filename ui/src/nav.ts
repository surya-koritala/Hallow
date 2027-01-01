import { createSignal } from 'solid-js';
import type { Role } from './api';

export type PageId =
  | 'home'
  | 'logs'
  | 'connections'
  | 'rules'
  | 'alerts'
  | 'agents'
  | 'machines'
  | 'settings';

export interface Page {
  id: PageId;
  title: string;
  /** The lines of its picture in the menu */
  icon: string;
}

/** The pages, in the order of the menu */
export const PAGES: Page[] = [
  { id: 'home', title: 'Home', icon: 'M2.5 7.2 8 2.5l5.5 4.7v6.3h-3.7V9.7H6.2v3.8H2.5z' },
  { id: 'logs', title: 'Logs', icon: 'M2.5 4h11M2.5 8h8M2.5 12h9.5' },
  { id: 'connections', title: 'Connections', icon: 'M2 8h9m0 0L8 5m3 3-3 3M13.8 3v10' },
  { id: 'rules', title: 'Rules', icon: 'M2 4.5h6.2M12.4 4.5H14M2 11.5h1.6M7.8 11.5H14M12.4 4.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0ZM7.8 11.5a2.1 2.1 0 1 1-4.2 0 2.1 2.1 0 0 1 4.2 0Z' },
  { id: 'alerts', title: 'Alerts', icon: 'M3 11.5h10c-1-1-1.4-2-1.4-4.6A3.6 3.6 0 0 0 8 3.2a3.6 3.6 0 0 0-3.6 3.7C4.4 9.5 4 10.5 3 11.5ZM6.7 13.7a1.5 1.5 0 0 0 2.6 0' },
  { id: 'agents', title: 'AI agents', icon: 'M8 1.8v2.7M4 4.5h8A1.5 1.5 0 0 1 13.5 6v6a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 12V6A1.5 1.5 0 0 1 4 4.5ZM6 8.2v1.6M10 8.2v1.6' },
  { id: 'machines', title: 'Machines', icon: 'M3 2.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1ZM3 9.5h10a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-2a1 1 0 0 1 1-1Z' },
  { id: 'settings', title: 'Settings', icon: 'M8 10.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM8 1.6l.9 1.9 2.1-.4.7 2 2 .8-.4 2.1L15 8l-1.7 1 .4 2.1-2 .7-.7 2-2.1-.4L8 14.4l-.9-1-2.1.4-.7-2-2-.7.4-2.1L1 8l1.7-1-.4-2.1 2-.8.7-2 2.1.4z' },
];

export type SectionId =
  | 'sent'
  | 'personal-data'
  | 'full-copy'
  | 'log-types'
  | 'traces-metrics'
  | 'general'
  | 'people'
  | 'sign-in'
  | 'keys'
  | 'updates'
  | 'channels'
  | 'history'
  | 'file';

export interface Section {
  id: SectionId;
  title: string;
  /** What is on it, for the search */
  has: string[];
  /** Only a leader has it. */
  leader?: boolean;
  role?: Role;
}

/** The parts of the settings */
export const SECTIONS: { title: string; items: Section[] }[] = [
  {
    title: 'Data',
    items: [
      { id: 'sent', title: 'What gets sent', has: ['Only what is new', 'Always send', 'A log is new again after', 'Never hold back'] },
      { id: 'personal-data', title: 'Personal data', has: ['Email addresses', 'Credit cards', 'Social security numbers', 'IP addresses', 'Phone numbers', 'Your own patterns', 'Mask', 'Redact', 'GDPR'] },
      { id: 'full-copy', title: 'Full copy', has: ['Archive', 'S3 bucket', 'Azure Blob', 'Google Cloud Storage', 'Parquet', 'Compression'] },
      { id: 'log-types', title: 'Log types', has: ['Fields', 'Parsing', 'OCSF'] },
      { id: 'traces-metrics', title: 'Traces and metrics', has: ['Sampling', 'Slow requests', 'Errors', 'Cardinality', 'Spans'] },
    ],
  },
  {
    title: 'Workspace',
    items: [
      { id: 'general', title: 'General', has: ['Dark', 'Light', 'Theme', 'Version', 'License'] },
      { id: 'people', title: 'People', has: ['Users', 'Roles', 'Invite'], leader: true, role: 'admin' },
      { id: 'sign-in', title: 'Sign-in', has: ['Password', 'Passkeys', 'Company login', 'SSO', 'SAML', 'OIDC'], leader: true },
      { id: 'keys', title: 'Keys', has: ['API keys', 'Machine keys', 'Tokens'], leader: true, role: 'admin' },
    ],
  },
  {
    title: 'System',
    items: [
      { id: 'updates', title: 'Machines and updates', has: ['Upgrade', 'Groups', 'Git', 'OpAMP'], leader: true },
      { id: 'channels', title: 'Alert channels', has: ['Slack', 'Teams', 'PagerDuty', 'Webhook'], leader: true },
      { id: 'history', title: 'History', has: ['Audit', 'Who changed what', 'Versions', 'Go back'], leader: true },
      { id: 'file', title: 'Settings file', has: ['TOML', 'Edit as text', 'Download'] },
    ],
  },
];

export const sectionOf = (id: string): Section | undefined =>
  SECTIONS.flatMap((s) => s.items).find((s) => s.id === id);

/** Where someone is: a page and a part of it */
export interface Place {
  page: PageId;
  sub: string;
}

/** Addresses from before 0.31 */
const MOVED: Record<string, string> = {
  savings: 'home',
  overview: 'home',
  search: 'logs',
  packs: 'rules/packs',
  fleet: 'machines',
  audit: 'settings/history',
  people: 'settings/people',
};

export function placeOf(hash: string): Place {
  const path = hash.replace(/^#?\/?/, '');
  const [page, sub = ''] = (MOVED[path] ?? path).split('/');
  const found = PAGES.find((p) => p.id === page);
  return found ? { page: found.id, sub } : { page: 'home', sub: '' };
}

export const addressOf = ({ page, sub }: Place): string => `#/${page}${sub ? `/${sub}` : ''}`;

const [place, setPlace] = createSignal<Place>(
  placeOf(typeof location === 'undefined' ? '' : location.hash),
);
export { place };

/** Goes to a page, or a part of it. */
export function go(page: PageId, sub = ''): void {
  const next = addressOf({ page, sub });
  if (next === addressOf(place())) return;
  history.pushState(null, '', next);
  setPlace({ page, sub });
  window.scrollTo(0, 0);
}

/** Follows the back button and links. Returns what stops it. */
export function followAddress(): () => void {
  const read = () => setPlace(placeOf(location.hash));
  window.addEventListener('popstate', read);
  window.addEventListener('hashchange', read);
  return () => {
    window.removeEventListener('popstate', read);
    window.removeEventListener('hashchange', read);
  };
}
