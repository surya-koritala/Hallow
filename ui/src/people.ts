import type { AccessKey, Person } from './api.ts';

/** Human-readable list of groups for a person or key. */
export const groupText = (groups: string[]): string =>
  groups.includes('*') ? 'All groups' : groups.join(', ');

/** Short summary of how a person signs in. */
export function signInSummary(p: Pick<Person, 'company' | 'passkeys' | 'has_password'>): string {
  if (p.company) return 'Company login';
  const count = p.passkeys?.length ?? 0;
  const pk = count === 1 ? '1 passkey' : count > 1 ? `${count} passkeys` : '';
  const pw = p.has_password === false ? '' : 'Password';
  return [pk, pw].filter(Boolean).join(', ') || 'No sign-in set';
}

/** Settings for an AI assistant, in the JSON shape that most tools read. */
export function assistantSettings(origin: string, key: string): string {
  const hallow = {
    type: 'http',
    url: `${origin.replace(/\/$/, '')}/mcp`,
    headers: { Authorization: `Bearer ${key}` },
  };
  return JSON.stringify({ mcpServers: { hallow } }, null, 2);
}

/** Whether an access key has passed its expiry time. */
export function isKeyExpired(k: Pick<AccessKey, 'expires_ns'>, nowMs: number): boolean {
  return k.expires_ns > 0 && k.expires_ns / 1e6 < nowMs;
}
