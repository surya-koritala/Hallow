import { createSignal } from 'solid-js';
import type { Role, WhoAmI } from './api';

const RANK: Record<Role, number> = { machine: 0, viewer: 1, operator: 2, editor: 3, admin: 4 };

export const ROLES: { id: Role; title: string; text: string }[] = [
  { id: 'viewer', title: 'Viewer', text: 'Sees everything in their groups and changes nothing.' },
  { id: 'operator', title: 'Operator', text: 'Also tests connections and sends saved logs again.' },
  { id: 'editor', title: 'Editor', text: 'Also changes rules and rolls them out.' },
  { id: 'admin', title: 'Admin', text: 'Also manages people, keys and groups. Sees all groups.' },
];

export const roleTitle = (role: Role): string =>
  role === 'machine' ? 'Machine' : (ROLES.find((r) => r.id === role)?.title ?? role);

/** Who is signed in. */
export const [whoami, setWhoami] = createSignal<WhoAmI | null>(null);

/** Whether the person signed in may do what this role may do. */
export const can = (role: Role): boolean => RANK[whoami()?.role ?? 'machine'] >= RANK[role];

/** Tooltip for a button the person may not use. */
export const needs = (role: Role): string | undefined =>
  can(role) ? undefined : `This needs the role ${role}`;
