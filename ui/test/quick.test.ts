import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ConnectionTestResult } from '../src/api.ts';
import type { Settings } from '../src/changes.ts';
import {
  certificateIn,
  connected,
  entryFor,
  fingerprintText,
  freeName,
  noAnswer,
  stepsOf,
  toolOf,
  type Tool,
} from '../src/quick.ts';
import { readToml } from '../src/toml.ts';

const tool = (id: string) => toolOf(id) as Tool;
const splunk = tool('splunk_hec');
const said = (message: string): ConnectionTestResult => ({
  reachable: false,
  latency_ms: 18,
  status_code: 0,
  protocol: 'log',
  message,
  delivered: false,
});
/** (what was parsed has no prototype) */
const plain = (value: unknown) => JSON.parse(JSON.stringify(value));
const settings = (config_toml: string): Settings => ({
  mode: 'standalone',
  version: 1,
  machines: 1,
  config_toml,
});

test('what people type becomes the address that takes logs', () => {
  const first = (id: string, typed: string) => tool(id).addresses(typed)[0];
  assert.equal(first('splunk_hec', ' splunk.acme.com '), 'https://splunk.acme.com:8088');
  assert.equal(
    first('splunk_hec', 'https://splunk.acme.com:8000/en-US/app/launcher/home'),
    'https://splunk.acme.com:8088',
  );
  assert.equal(first('splunk_hec', 'http://10.0.0.7:9088'), 'http://10.0.0.7:9088');
  assert.equal(first('splunk_hec', '[::1]'), 'https://[::1]:8088');
  assert.equal(
    first('splunk_hec', 'https://acme.splunkcloud.com/en-US/'),
    'https://http-inputs-acme.splunkcloud.com:443',
  );
  assert.equal(
    first('splunk_hec', 'http-inputs-acme.splunkcloud.com'),
    'https://http-inputs-acme.splunkcloud.com:443',
  );
  assert.equal(
    first('elastic_bulk', 'https://acme.kb.us-east-1.aws.elastic.cloud/app/home'),
    'https://acme.es.us-east-1.aws.elastic.cloud',
  );
  assert.equal(first('elastic_bulk', 'http://kibana:5601'), 'http://kibana:9200');
  assert.equal(first('loki', 'https://logs-prod-006.grafana.net'), 'https://logs-prod-006.grafana.net');
  assert.equal(first('datadog_logs', 'datadoghq.eu'), 'https://http-intake.logs.datadoghq.eu');
  assert.equal(first('splunk_hec', '  '), undefined);
});

test('a token never goes out without encryption unless someone typed http', () => {
  for (const id of ['splunk_hec', 'elastic_bulk', 'loki']) {
    for (const typed of ['logs.acme.com', 'logs.acme.com:80', 'acme.splunkcloud.com', 'HTTPS://a.b']) {
      for (const at of tool(id).addresses(typed)) assert.match(at, /^https:/);
    }
  }
});

test('the settings have what the tool needs and wait on the disk', () => {
  const entry = entryFor(splunk, 'splunk', 'https://s:8088', { token: ' abc ' });
  assert.deepEqual(entry, {
    name: 'splunk',
    kind: 'splunk_hec',
    endpoint: 'https://s:8088',
    index: '',
    token: 'abc',
    compression: 'gzip',
    wal_mode: 'on_backpressure',
    wal_max_bytes: '5GiB',
  });
  const elastic = entryFor(tool('elastic_bulk'), 'e', 'https://e', { token: 'id:key', trusted: 'ab' });
  assert.equal(elastic.token, btoa('id:key'));
  assert.equal(elastic.auth_mode, 'api_key');
  assert.deepEqual(elastic.tls, { trusted_cert_sha256: 'ab' });
  const loki = entryFor(tool('loki'), 'l', 'https://l', { token: '', user: '12' });
  assert.equal(loki.username, '12');
  assert.ok(!('token' in loki));
});

test('it gets all logs, also next to others with routes', () => {
  const entry = entryFor(splunk, 'splunk', 'https://s:8088', { token: 'abc' });
  const empty = readToml(connected(settings(''), entry).config_toml ?? '');
  assert.deepEqual(plain(empty.destinations), { enabled: true, destinations: [entry] });

  const now = settings(`[destinations]
enabled = true
[[destinations.destinations]]
name = "splunk"
kind = "loki"
[[destinations.routes]]
name = "web"
match_service = "web"
targets = ["splunk"]
`);
  assert.equal(freeName(now, splunk), 'splunk-2');
  const next = readToml(connected(now, { ...entry, name: 'splunk-2' }).config_toml ?? '');
  assert.deepEqual(plain(next.destinations).routes, [
    { name: 'web', match_service: 'web', targets: ['splunk'] },
    { name: 'splunk-2', targets: ['splunk-2'] },
  ]);
});

test('a test says step by step what worked', () => {
  const at = 'https://splunk.acme.com:8088';
  const all = stepsOf(splunk, at, true, { ...said('a test log arrived (18 ms)'), delivered: true });
  assert.deepEqual(
    all.map((s) => [s.ok, s.text, s.more]),
    [
      [true, 'Found Splunk at splunk.acme.com:8088', ''],
      [true, 'The token works', ''],
      [true, 'A test log arrived', '18 ms'],
    ],
  );
  const steps = (message: string) => stepsOf(splunk, at, true, said(message));
  const wrong = steps('HTTP 403 Forbidden: {"text":"Invalid token","code":4}');
  assert.deepEqual(wrong.map((s) => s.ok), [true, false]);
  assert.equal(wrong[1].text, 'Splunk does not accept this token');
  assert.match(wrong[1].more, /HTTP Event Collector/);
  assert.match(steps('HTTP 400 Bad Request: {"text":"Incorrect index","code":7}')[1].text, /index/);
  assert.match(steps('HTTP 403 Forbidden: {"text":"Token disabled","code":1}')[1].text, /off/);
  assert.match(steps('HTTP 303 See Other')[1].text, /not where Splunk takes logs/);
  assert.equal(steps('something new')[0].more, 'something new');
});

test('no answer has a reason that people can act on', () => {
  const why = (message: string) => noAnswer(said(`transport error: client error (Connect): ${message}`));
  assert.equal(why('dns error: failed to lookup address information'), 'name');
  assert.equal(why('tcp connect error: Connection refused (os error 111)'), 'closed');
  assert.equal(why('tcp connect error: deadline has elapsed: timed out'), 'silent');
  assert.equal(noAnswer(said('request timeout')), 'silent');
  assert.equal(why('received corrupt message of type InvalidContentType'), 'plain');
  assert.equal(noAnswer(said('HTTP 504 Gateway Timeout')), undefined);

  const sha = 'ab'.repeat(32);
  const refused = said(`transport error: invalid peer certificate: UnknownIssuer (certificate SHA-256 ${sha})`);
  assert.equal(noAnswer(refused), 'certificate');
  assert.equal(certificateIn(refused), sha);
  assert.ok(fingerprintText(sha).startsWith('AB:AB:'));
});
