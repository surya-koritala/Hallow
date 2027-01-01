import assert from 'node:assert/strict';
import { test } from 'node:test';
import { edited, entryIn, whichLogs, withEntry } from '../src/connections.ts';
import {
  buildToml,
  defaultForm,
  destinationEntryFrom,
  formFromDestination,
  formFromSource,
  sourceEntryFrom,
  validateForm,
  withAllTargets,
  type ConnectorShape,
} from '../src/connectionForm.ts';

const SPLUNK: ConnectorShape = {
  id: 'splunk_hec',
  name: 'Splunk (HEC)',
  category: 'destination',
  protocol: 'HTTPS · Event Collector',
  defaultEndpoint: 'https://splunk.internal:8088/services/collector/event',
  defaultCompression: 'gzip',
  defaultAuthMode: 'splunk',
  defaultTokenEnv: 'SPLUNK_HEC_TOKEN',
  resourceLabel: 'Index',
  defaultResource: 'main',
  messages: 'text',
  hasTlsProxy: true,
};

const KAFKA_SRC: ConnectorShape = {
  id: 'src_kafka',
  name: 'Apache Kafka',
  category: 'source',
  protocol: 'Fetch v11',
  defaultEndpoint: '127.0.0.1:9092',
  defaultCompression: 'zstd',
  defaultAuthMode: 'none',
  defaultTokenEnv: 'KAFKA_SASL_PASSWORD',
  resourceLabel: 'Topic',
  defaultResource: 'raw-logs',
  isKafka: true,
  hasTlsProxy: true,
};

test('stored encrypted tokens stay untouched unless replaced', () => {
  const from = {
    mode: 'leader' as const,
    version: 2,
    machines: 3,
    config_toml: `[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk.acme.com:8088"
index = "main"
token = "(hidden)"
compression = "gzip"
wal_mode = "on_backpressure"
wal_max_bytes = "5GiB"
`,
  };
  const entry = entryIn(from, 'splunk')!;
  const initial = formFromDestination(SPLUNK, 'splunk', entry, whichLogs(from, 'splunk'), '');
  assert.equal(initial.hasStoredSecret, true);
  assert.equal(initial.replacingSecret, false);

  const before = destinationEntryFrom(buildToml(SPLUNK, initial, true));
  const changed = { ...initial, resource: 'security' };
  const after = destinationEntryFrom(buildToml(SPLUNK, changed, true));
  const merged = edited(entry, before, after);
  assert.equal(merged.index, 'security');
  assert.equal(merged.token, '(hidden)');

  // Replacing with a new direct token writes `token`
  const replaced = {
    ...initial,
    replacingSecret: true,
    secretMode: 'direct' as const,
    directSecret: 'new-token-123',
  };
  const afterReplace = destinationEntryFrom(buildToml(SPLUNK, replaced, true));
  assert.equal(edited(entry, before, afterReplace).token, 'new-token-123');

  // Switching to an env var removes inline `token`
  const toEnv = {
    ...initial,
    replacingSecret: true,
    secretMode: 'env' as const,
    tokenEnv: 'MY_SPLUNK_TOKEN',
  };
  const afterEnv = destinationEntryFrom(buildToml(SPLUNK, toEnv, true));
  const mergedEnv = edited(entry, before, afterEnv);
  assert.equal(mergedEnv.token_env, 'MY_SPLUNK_TOKEN');
  assert.equal('token' in mergedEnv, false);
});

test('certificate settings round-trip inside tls without dropping proxy_url', () => {
  const from = {
    mode: 'standalone' as const,
    version: 1,
    machines: 1,
    config_toml: `[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk.acme.com:8088"
tls = { proxy_url = "http://proxy:8080", ca_path = "/etc/ssl/acme.pem" }
`,
  };
  const entry = entryIn(from, 'splunk')!;
  const loaded = formFromDestination(SPLUNK, 'splunk', entry, whichLogs(from, 'splunk'), '');
  assert.equal(loaded.certMode, 'ca_file');
  assert.equal(loaded.caFile, '/etc/ssl/acme.pem');
  assert.equal(loaded.tlsProxyUrl, 'http://proxy:8080');
  assert.match(buildToml(SPLUNK, loaded, true), /ca_path = "\/etc\/ssl\/acme.pem"/);

  const before = destinationEntryFrom(buildToml(SPLUNK, loaded, true));
  const resetCert = { ...loaded, certMode: 'usual' as const };
  const after = destinationEntryFrom(buildToml(SPLUNK, resetCert, true));
  const saved = withEntry(from, 'splunk', edited(entry, before, after)).config_toml!;
  assert.match(saved, /proxy_url = "http:\/\/proxy:8080"/);
  assert.doesNotMatch(saved, /ca_path/);
});

test('kafka source preserves multiple topics on edit', () => {
  const raw = {
    enabled: true,
    brokers: ['b1:9092', 'b2:9092'],
    topics: ['app-logs', 'audit-logs'],
    consumer_group: 'hallow-in',
  };
  const loaded = formFromSource(KAFKA_SRC, raw);
  assert.equal(loaded.endpoint, 'b1:9092, b2:9092');
  assert.equal(loaded.resource, 'app-logs, audit-logs');
  const parsed = sourceEntryFrom(buildToml(KAFKA_SRC, loaded, true), 'kafka');
  assert.deepEqual(parsed.topics, ['app-logs', 'audit-logs']);
});

const source = (id: string): ConnectorShape => ({
  ...KAFKA_SRC,
  id,
  isKafka: false,
  defaultEndpoint: '0.0.0.0:1',
});

test('a GELF source stays on its protocol', () => {
  const gelf = source('src_gelf');
  for (const key of ['udp_addr', 'tcp_addr', 'http_addr']) {
    const raw = { enabled: true, [key]: '0.0.0.0:12201' };
    const form = { ...formFromSource(gelf, raw), endpoint: '0.0.0.0:12202' };
    const after = sourceEntryFrom(buildToml(gelf, form, true), 'gelf');
    assert.equal(after[key], '0.0.0.0:12202');
    assert.equal(Object.keys(after).filter((k) => k.endsWith('_addr')).length, 1);
  }
});

test('Prometheus keeps the places that the form does not show', () => {
  const prom = source('src_prometheus_scrape');
  const raw = {
    enabled: true,
    targets: [
      { url: 'http://a/metrics', job: 'a', metrics_path: '/m' },
      { url: 'http://b/metrics', job: 'b' },
    ],
  };
  const initial = formFromSource(prom, raw);
  const table = (form: typeof initial) =>
    sourceEntryFrom(buildToml(prom, form, true), 'prometheus_scrape');
  const [before, after] = withAllTargets(
    raw,
    table(initial),
    table({ ...initial, endpoint: 'http://c/metrics' }),
  );
  assert.deepEqual(edited(raw, before, after).targets, [
    { url: 'http://c/metrics', job: 'a', metrics_path: '/m' },
    { url: 'http://b/metrics', job: 'b' },
  ]);
  const [same, still] = withAllTargets(raw, table(initial), table(initial));
  assert.deepEqual(edited(raw, same, still), raw);
});

test('validation points to the tab that holds the invalid field', () => {
  const v = defaultForm(SPLUNK);
  assert.equal(validateForm(SPLUNK, v)?.tab, 'connection');

  const missingServices = {
    ...v,
    endpoint: 'https://splunk.acme.com:8088',
    which: 'services' as const,
    services: '',
  };
  assert.equal(validateForm(SPLUNK, missingServices)?.tab, 'what');

  const badNames = {
    ...v,
    endpoint: 'https://splunk.acme.com:8088',
    look: { ...v.look, names: 'broken-line' },
  };
  assert.equal(validateForm(SPLUNK, badNames)?.tab, 'fields');
});

test('a syslog source only opens the port that was asked for', () => {
  const shape: ConnectorShape = {
    ...KAFKA_SRC,
    id: 'src_syslog',
    name: 'Syslog',
    defaultEndpoint: '0.0.0.0:6514',
    isKafka: false,
  };
  const form = (proto: 'tcp' | 'udp', endpoint: string) => ({
    ...defaultForm(shape),
    syslogProto: proto,
    endpoint,
  });
  const tcp = sourceEntryFrom(buildToml(shape, form('tcp', '0.0.0.0:6514'), false), 'syslog');
  assert.deepEqual([tcp.tcp_addr, tcp.udp_addr], ['0.0.0.0:6514', '']);
  const udp = sourceEntryFrom(buildToml(shape, form('udp', '0.0.0.0:5140'), false), 'syslog');
  assert.deepEqual([udp.tcp_addr, udp.udp_addr], ['', '0.0.0.0:5140']);

  // One that has both keeps the other when it is changed.
  const both = { enabled: true, tcp_addr: '0.0.0.0:6514', udp_addr: '0.0.0.0:5140' };
  const before = formFromSource(shape, both);
  const after = { ...before, endpoint: '0.0.0.0:7000' };
  const entries = [before, after].map((v) => sourceEntryFrom(buildToml(shape, v, true), 'syslog'));
  const merged = edited(both, entries[0], entries[1]);
  assert.deepEqual([merged.tcp_addr, merged.udp_addr], ['0.0.0.0:7000', '0.0.0.0:5140']);
});
