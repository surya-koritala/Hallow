import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { DestinationRow } from '../src/api.ts';
import type { Settings } from '../src/changes.ts';
import {
  connectionsOf,
  edited,
  entryIn,
  healthText,
  outputsIn,
  switched,
  waitingIn,
  waitingLines,
  whichLogs,
  whichText,
  withEntry,
  withWhich,
  type Which,
} from '../src/connections.ts';

const row = (worker_id: string, group: string, name: string, waiting = 0): DestinationRow => ({
  worker_id,
  group,
  admin_url: '',
  name,
  kind: 'webhook',
  endpoint: `https://${name}`,
  events_sent: 10,
  batches_sent: 1,
  bytes_sent: 100,
  failures: 0,
  failing_ms: waiting * 1_000,
  refused: 0,
  lost: 0,
  held_back: 2,
  problem: waiting > 0 ? 'HTTP 503' : '',
  dlq_written: waiting,
  dlq_replayed: 0,
  failovers: 0,
});

test('one line for all machines of a group', () => {
  const stopped = [
    { group: 'web', name: 'old', kind: 'webhook', endpoint: '' },
    { group: 'pay', name: 'splunk', kind: 'webhook', endpoint: '' },
  ];
  const all = connectionsOf(
    [row('w1', 'web', 'splunk'), row('w2', 'web', 'splunk', 3), row('p1', 'pay', 'splunk')],
    stopped,
  );
  assert.deepEqual(
    all.map((c) => [c.group, c.name, c.machines.length, c.events, c.problem, c.waiting, c.heldBack]),
    [
      ['web', 'old', 0, 0, '', 0, 0],
      ['pay', 'splunk', 1, 10, '', 0, 2],
      ['web', 'splunk', 2, 20, 'HTTP 503', 3, 4],
    ],
  );
  assert.deepEqual(all.map(healthText).slice(1), [
    'Working',
    'Nothing gets through from 1 of 2 machines',
  ]);
});

const text = `# Ours
[destinations]
enabled = true

# Security team
[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk:8088"
token = "(hidden)"
batch_max_events = 500 # they asked for it

[[destinations.destinations]]
name = "lake"
kind = "webhook"
endpoint = "https://lake"
`;
const from: Settings = { mode: 'leader', version: 4, machines: 2, config_toml: text };

test('a changed connection keeps what the form does not know', () => {
  const entry = entryIn(from, 'splunk')!;
  const before = { name: 'splunk', endpoint: 'https://splunk:8088', auth_mode: 'none' };
  const after = { ...before, endpoint: 'https://splunk-2:8088', token_env: 'SPLUNK_TOKEN' };
  const { config_toml } = withEntry(from, 'splunk', edited(entry, before, after));
  assert.match(config_toml!, /endpoint = "https:\/\/splunk-2:8088"/);
  assert.match(config_toml!, /token_env = "SPLUNK_TOKEN"/);
  assert.match(config_toml!, /batch_max_events = 500 # they asked for it/);
  assert.match(config_toml!, /# Security team/);
  assert.doesNotMatch(config_toml!, /auth_mode|token = /);
  assert.equal(entryIn({ ...from, config_toml: config_toml! }, 'lake')?.endpoint, 'https://lake');
});

test('a changed table keeps what the form does not know', () => {
  const tls = { ca_path: '/etc/ca.pem', proxy_url: 'http://proxy' };
  const form = { name: 'a', tls: { proxy_url: 'http://proxy' } };
  assert.deepEqual(edited({ name: 'a', tls }, form, { name: 'a' }), {
    name: 'a',
    tls: { ca_path: '/etc/ca.pem' },
  });
  assert.deepEqual(edited(form, form, { name: 'a' }), { name: 'a' });
  // The first token of PagerDuty takes the place of a key that the form does not show.
  const pager = { kind: 'pagerduty', index: 'old' };
  assert.deepEqual(edited(pager, {}, { token: 'new' }), { kind: 'pagerduty', token: 'new' });
  const proxy = { ...pager, token: 'proxy' };
  assert.equal(edited(proxy, { token: 'proxy' }, { token: 'new' }).index, 'old');
  assert.equal(edited(pager, {}, { enabled: false }).index, 'old');
  assert.equal(edited(pager, {}, { token: 'proxy', auth_mode: 'bearer' }).index, 'old');
  const other = { name: 'a', tls: { proxy_url: 'http://other' } };
  assert.deepEqual(edited({ name: 'a', tls }, form, other).tls, { ...tls, ...other.tls });
  assert.deepEqual(edited({ name: 'a' }, { name: 'a' }, form), form);
});

test('stop and start', () => {
  const after = (config_toml: string) => ({ ...from, config_toml });
  const flip = (text: string, name: string, on: boolean) =>
    switched(after(text), name, 'webhook', on).config_toml!;

  const off = flip(text, 'lake', false);
  assert.equal(entryIn(after(off), 'lake')?.enabled, false);
  assert.match(off, /# Security team/);
  assert.equal(flip(off, 'lake', true), text.trimEnd() + '\n');

  // One that only the machines' own files have
  const own = flip(text, 'other', false);
  assert.deepEqual({ ...entryIn(after(own), 'other') }, { name: 'other', kind: 'webhook', enabled: false });
  assert.equal(entryIn(after(flip(own, 'other', true)), 'other'), undefined);
  const alone = flip('', 'other', false);
  assert.equal(entryIn(after(alone), 'other')?.enabled, false);
  assert.equal(flip(alone, 'other', true).trim(), '');
});

const at = (config_toml: string): Settings => ({ ...from, config_toml });

const ALL: Which = { only: 'all', names: '', onlyNew: false };
const which = (only: Which['only'], names: string): Which => ({ ...ALL, only, names });
const choose = (text: string, name: string, only: Which['only'], names = '', onlyNew = false) =>
  withWhich(at(text), name, name, { only, names, onlyNew }).config_toml!;

test('only errors go to one of them', () => {
  assert.deepEqual(whichLogs(from, 'splunk'), ALL);
  const errors = choose(text, 'splunk', 'errors');
  assert.deepEqual(whichLogs(at(errors), 'splunk'), which('errors', 'errors'));
  assert.deepEqual(whichLogs(at(errors), 'lake'), ALL);
  assert.deepEqual(outputsIn(at(errors)), ['errors']);
  assert.match(errors, /\[\[pipelines\.routes\]\]\nname = "errors"\nfilter = "severity >= 17"/);
  assert.match(errors, /# they asked for it/);
  // And back
  assert.equal(choose(errors, 'splunk', 'all'), text.trimEnd() + '\n');
  assert.equal(choose(errors, 'splunk', 'errors'), errors);
});

test('errors come before other rules', () => {
  const rules = `${text}
# Noise
[pipelines]
enabled = true

[[pipelines.routes]]
name = "health"
filter = 'body contains "/healthz"'
pipeline = "drop"
output = "null"

[[pipelines.pipelines]]
name = "drop"
`;
  const errors = choose(rules, 'splunk', 'errors');
  assert.ok(errors.indexOf('name = "errors"') < errors.indexOf('name = "health"'), errors);
  assert.match(errors, /# Noise/);
  assert.equal(choose(errors, 'splunk', 'all'), rules);
  assert.throws(() => choose(rules.replace(/enabled = true(?=\n\n\[\[pipe)/, 'enabled = false'), 'splunk', 'errors'), /switched off/);
});

test('some services, a rule of your own, and a new name', () => {
  const pay = choose(text, 'lake', 'services', 'pay*, checkout');
  assert.deepEqual(whichLogs(at(pay), 'lake'), which('services', 'pay*, checkout'));
  assert.deepEqual(whichLogs(at(pay), 'splunk'), ALL);
  const siem = choose(pay, 'splunk', 'output', 'siem');
  assert.deepEqual(whichLogs(at(siem), 'splunk'), which('output', 'siem'));
  assert.deepEqual(whichLogs(at(siem), 'lake'), which('services', 'pay*, checkout'));

  const entry = { ...entryIn(at(siem), 'lake')!, name: 'archive' };
  const now = at(withEntry(at(siem), 'lake', entry).config_toml!);
  const pays = which('services', 'pay*, checkout');
  const moved = withWhich(now, 'lake', 'archive', pays).config_toml!;
  assert.deepEqual(whichLogs(at(moved), 'archive'), which('services', 'pay*, checkout'));
  assert.doesNotMatch(moved, /"lake"\]/);
});

test('routes that the form cannot show stay', () => {
  const pool = `${text}
[[destinations.routes]]
name = "pool"
pool_mode = "failover"
targets = ["splunk", "lake"] # lake helps out
`;
  assert.equal(whichLogs(at(pool), 'splunk').only, 'kept');
  assert.equal(choose(pool, 'splunk', 'kept'), pool);
  const errors = choose(pool, 'splunk', 'errors');
  assert.deepEqual(whichLogs(at(errors), 'lake'), ALL);
  // A final route keeps logs from the ones below it
  const final = pool.replace('pool_mode = "failover"', 'final_route = true');
  const pay = choose(final, 'splunk', 'services', 'pay');
  assert.deepEqual(whichLogs(at(pay), 'splunk'), which('services', 'pay'));
});

test('only new logs go to one of them', () => {
  const news = choose(text, 'splunk', 'all', '', true);
  assert.match(news, /targets = \[ "lake" \]/);
  assert.match(news, /name = "splunk"\ntargets = \[ "splunk" \]\nonly_new = true/);
  assert.deepEqual(whichLogs(at(news), 'splunk'), { ...ALL, onlyNew: true });
  assert.deepEqual(whichLogs(at(news), 'lake'), ALL);
  assert.equal(choose(news, 'splunk', 'all', '', true), news);
  assert.equal(choose(news, 'splunk', 'all'), text.trimEnd() + '\n');

  // Both, then some services
  const both = choose(news, 'lake', 'all', '', true);
  assert.deepEqual(whichLogs(at(both), 'lake'), { ...ALL, onlyNew: true });
  assert.deepEqual(whichLogs(at(both), 'splunk'), { ...ALL, onlyNew: true });
  const pay = choose(both, 'lake', 'services', 'pay*, checkout', true);
  const pays = which('services', 'pay*, checkout');
  assert.deepEqual(whichLogs(at(pay), 'lake'), { ...pays, onlyNew: true });

  // The form has one box for all routes
  const half = pay.replace('only_new = true\nmatch_service = "pay*"', 'match_service = "pay*"');
  assert.notEqual(half, pay);
  assert.equal(whichLogs(at(half), 'lake').only, 'kept');
});

test('which logs a connection gets, in a few words', () => {
  const which = (some: Partial<Which>): Which => ({ only: 'all', names: '', onlyNew: false, ...some });
  assert.equal(whichText(which({})), '');
  assert.equal(whichText(which({ onlyNew: true })), 'Only what is new');
  assert.equal(whichText(which({ only: 'errors' })), 'Only errors');
  assert.equal(
    whichText(which({ only: 'services', names: 'web, pay', onlyNew: true })),
    'Only web, pay, only what is new',
  );
});

test('the settings for waiting are read back as they were chosen', () => {
  for (const waiting of ['disk', 'always', 'slow', 'drop'] as const) {
    const lines = waitingLines(waiting, '5GiB');
    const entry = Object.fromEntries(
      lines.map((line) => line.split(' = ')).map(([name, value]) => [name, JSON.parse(value)]),
    );
    assert.equal(waitingIn(entry), waiting);
  }
  assert.deepEqual(waitingLines('disk', '5GiB'), [
    'wal_mode = "on_backpressure"',
    'wal_max_bytes = "5GiB"',
  ]);
  assert.equal(waitingIn({ wal_mode: 'off' }), 'slow');
});
