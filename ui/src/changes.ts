import { createSignal } from 'solid-js';
import { apiFetch, type WorkerGroup } from './api';
import { whoami } from './session';

/** The settings that run now. On a leader these are the ones of a group. */
export interface Settings {
  mode: 'leader' | 'standalone';
  version: number;
  machines: number;
  config_toml: string;
  /** Version that some of the machines try, and their share. */
  canary_version?: number;
  canary_pct?: number;
  /** The settings file of a machine that runs on its own. */
  path?: string;
  can_save?: boolean;
}

/** What someone wants to change. */
export interface Change {
  config_toml?: string;
  /** A pack to add. */
  pack?: string;
  /** A version that the leader has. */
  version?: number;
  mode?: 'add' | 'replace';
}

/** What a change does. */
export interface Plan {
  based_on: number;
  machines: number;
  config_toml: string;
  diff: string;
  changes: { kind: 'added' | 'changed' | 'removed'; what: string; detail: string }[];
  kept: string[];
  warnings: string[];
}

export interface Done {
  version?: number;
  canary_pct?: number;
  unchanged?: boolean;
  saved?: boolean;
  save_error?: string;
}

/** A change to look at before it is sent. */
export interface Ask {
  title: string;
  /** With a function, the change is made anew when someone else was faster. */
  change: Change | ((now: Settings) => Change);
  /** Stands next to the version. */
  description?: string;
  /** The version that the change was written for. */
  seen?: number;
  /** The change is for the group that is chosen now, and not for another. */
  oneGroup?: boolean;
  onSent?: (done: Done) => void;
  /** Goes back to where the change was made, with everything as it was. */
  back?: () => void;
}

/** The group of machines that all pages work with. Empty until the groups are known. */
export const [group, setGroup] = createSignal('');
export const [groups, setGroups] = createSignal<WorkerGroup[]>([]);

/** The change that is open in the dialog. */
export const [asked, askChange] = createSignal<Ask | null>(null);

/** Settings that someone is writing on the Rules page. They stay while other pages are open. */
export const [draft, setDraft] = createSignal<{ from: Settings; text: string } | null>(null);
export const isEdited = () => draft() !== null && draft()?.text !== draft()?.from.config_toml;

const onLeader = () => whoami()?.mode === 'leader';

export async function loadGroups(): Promise<void> {
  if (!onLeader()) return;
  const { groups: all } = await apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups');
  setGroups(all);
  if (all.some((g) => g.name === group())) return;
  setGroup((all.find((g) => g.worker_count > 0) ?? all[0])?.name ?? 'default');
}

export const loadSettings = (of = group()): Promise<Settings> =>
  apiFetch(`/api/v1/config/settings${onLeader() ? `?group=${encodeURIComponent(of)}` : ''}`);

const send = <T>(path: string, body: object): Promise<T> =>
  apiFetch(path, {
    method: 'POST',
    body: JSON.stringify(onLeader() ? { group: group(), ...body } : body),
  });

export const planChange = (
  change: Change & { service?: string; onto?: string },
): Promise<Plan> => send('/api/v1/config/plan', change);

export const sendChange = (
  change: Change & {
    service?: string;
    based_on: number;
    description?: string;
    canary_pct?: number;
    save?: boolean;
  },
): Promise<Done> => send('/api/v1/config/apply', change);

/** What to tell someone when a change runs now and a restart would forget it. */
export function notKept(now: Settings, done: Done): string {
  if (onLeader() || done.saved) return '';
  if (done.save_error) return `It runs now, but it was not saved: ${done.save_error}`;
  return `It runs now. Hallow may not write to ${now.path ?? 'a settings file'}, so a restart forgets it.`;
}

export const machinesText = (n: number): string => `${n} ${n === 1 ? 'machine' : 'machines'}`;
