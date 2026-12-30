import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Settings } from '../src/changes.ts';
import {
  aboutLock,
  aboutOf,
  isRead,
  listOf,
  rateText,
  UNLOCK,
  withSources,
  type Found,
  type Look,
} from '../src/start.ts';
import { readToml } from '../src/toml.ts';

const found = (id: string, path: string, more: Partial<Found> = {}): Found => ({
  id,
  path,
  count: 0,
  names: [],
  locked: false,
  a_second: 0,
  ...more,
});
const nginx = found('nginx', '/var/log/nginx/*.log');
const journal = found('journal', '');
const look: Look = {
  found: [nginx, journal],
  archive: true,
  positions: '/s/files.json',
  journal_position: '/s/journal.cursor',
  is_service: true,
};
/** (what was parsed has no prototype) */
const plain = (value: unknown) => JSON.parse(JSON.stringify(value));
const settings = (config_toml: string): Settings => ({
  mode: 'standalone',
  version: 1,
  machines: 1,
  config_toml,
});

test('logs that were chosen are read, from now on', () => {
  const next = withSources(settings('# mine\n[pii]\nenabled = true\n'), look, [nginx, journal]);
  assert.match(next.config_toml, /# mine/);
  assert.deepEqual(plain(readToml(next.config_toml).sources), {
    files: {
      enabled: true,
      paths: ['/var/log/nginx/*.log'],
      checkpoint_path: '/s/files.json',
      start_at_beginning: false,
    },
    journald: { enabled: true, checkpoint_path: '/s/journal.cursor' },
  });
  assert.ok(isRead(next, nginx) && isRead(next, journal));
  assert.equal(withSources(next, look, []), next);
});

test('files that are read already stay, and examples that are off go', () => {
  const files = (enabled: boolean) => `[sources.files]
enabled = ${enabled}
paths = ["/srv/app.log"]
checkpoint_path = "/c.json"
multiline = true
`;
  const paths = (now: Settings) =>
    plain(readToml(withSources(now, look, [nginx]).config_toml).sources);
  assert.deepEqual(paths(settings(files(true))).files, {
    enabled: true,
    paths: ['/srv/app.log', '/var/log/nginx/*.log'],
    checkpoint_path: '/c.json',
    multiline: true,
  });
  assert.deepEqual(paths(settings(files(false))).files, {
    enabled: true,
    paths: ['/var/log/nginx/*.log'],
    checkpoint_path: '/c.json',
    multiline: true,
    start_at_beginning: false,
  });
  assert.ok(!isRead(settings(files(false)), found('x', '/srv/app.log')));
});

test('it says what was found in a few words', () => {
  const pods = found('containers', '/p', { count: 12, names: ['checkout', 'cart'] });
  assert.equal(aboutOf(pods), '12, such as checkout and cart');
  assert.equal(aboutOf({ ...pods, count: 1, names: ['cart'] }), 'cart');
  assert.equal(aboutOf(nginx), '/var/log/nginx/*.log');
  assert.equal(rateText({ ...nginx, a_second: 1240 }), '1,240 a second');
  assert.equal(rateText({ ...nginx, a_second: null }), '');
});

test('lists read like sentences', () => {
  assert.equal(listOf(['a']), 'a');
  assert.equal(listOf(['a', 'b']), 'a and b');
  assert.equal(listOf(['a', 'b', 'c']), 'a, b and c');
  const locked = [found('containers', '/p'), nginx, journal].map(aboutLock);
  assert.equal(
    listOf(locked),
    'the logs of containers, /var/log/nginx/*.log and the journal of the system',
  );
  assert.match(UNLOCK, /printf '\[Service\]\\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\\n/);
});
