import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ConnectionTestResult } from '../src/api.ts';
import type { Settings } from '../src/changes.ts';
import {
  formatAddr,
  formatLastTest,
  formatPorts,
  fullCopyIn,
  rateCell,
  ratesFrom,
  sourcesIn,
  sourceSwitched,
  withOneMore,
  withSource,
} from '../src/sources.ts';

const settings = (config_toml: string): Settings => ({
  mode: 'standalone',
  version: 1,
  machines: 1,
  config_toml,
});

test('listen addresses format cleanly as ports', () => {
  assert.equal(formatAddr('0.0.0.0:5514'), 'port 5514');
  assert.equal(formatAddr('[::]:4317'), 'port 4317');
  assert.equal(formatAddr('127.0.0.1:8088'), '127.0.0.1:8088');
  assert.equal(formatPorts(['0.0.0.0:4317', '0.0.0.0:4318']), 'ports 4317 and 4318');
  assert.equal(formatPorts(['0.0.0.0:5514', '']), 'port 5514');
  assert.equal(formatPorts(['10.0.0.1:514', '0.0.0.0:5514']), '10.0.0.1:514, port 5514');
});

test('active sources are read from settings and disabled ones are skipped', () => {
  const toml = `
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"

[sources.syslog]
enabled = true
tcp_addr = "0.0.0.0:5514"

[sources.files]
enabled = true
paths = ["/var/log/pods/*/*/*.log"]

[sources.beats]
enabled = false
addr = "0.0.0.0:5044"

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token_env = "HEC_TOKEN"

[[sources.collectors]]
name = "okta-prod"
enabled = true
preset = "okta_system_log"
url = "https://acme.okta.com/api/v1/logs"

[[sources.collectors]]
name = "paused-github"
enabled = false
preset = "github_audit"
url = "https://api.github.com/orgs/acme/audit-log"
`;
  const list = sourcesIn(settings(toml));
  assert.deepEqual(
    list.map((s) => [s.connectorId, s.name, s.address]),
    [
      ['src_otlp', 'OpenTelemetry', 'ports 4317 and 4318'],
      ['src_syslog', 'Syslog', 'port 5514'],
      ['src_files', 'Log files', '/var/log/pods/*/*/*.log'],
      ['src_splunk_hec', 'Splunk forwarders', 'port 8088'],
      ['src_col_okta', 'okta-prod', 'https://acme.okta.com/api/v1/logs'],
    ],
  );
});

test('full copy state and storage icon are read from cold_tap', () => {
  assert.deepEqual(fullCopyIn(settings('')), {
    enabled: false,
    destination: '',
    icon: 's3_lake',
  });
  assert.deepEqual(
    fullCopyIn(settings('[cold_tap]\nenabled = true\ndestination = "s3://logs-bucket/hallow"\n')),
    { enabled: true, destination: 's3://logs-bucket/hallow', icon: 's3_lake' },
  );
  assert.deepEqual(
    fullCopyIn(settings('[cold_tap]\nenabled = true\ndestination = "gs://logs-bucket/hallow"\n')),
    { enabled: true, destination: 'gs://logs-bucket/hallow', icon: 'object_storage' },
  );
});

test('sources and collectors can be switched off and edited without losing comments', () => {
  const toml = `# Firewalls
[sources.syslog]
enabled = true
tcp_addr = "0.0.0.0:5514" # main port
default_service = "fw"

[[sources.collectors]]
name = "okta-prod"
enabled = true
preset = "okta_system_log"
url = "https://acme.okta.com/api/v1/logs"
`;
  const off = sourceSwitched(settings(toml), { section: 'syslog' }, false).config_toml!;
  assert.match(off, /# Firewalls/);
  assert.equal(sourcesIn(settings(off)).some((s) => s.section === 'syslog'), false);

  const editedSyslog = withSource(
    settings(toml),
    { section: 'syslog' },
    { enabled: true, tcp_addr: '0.0.0.0:5514', default_service: 'fw' },
    { enabled: true, tcp_addr: '0.0.0.0:6514', default_service: 'fw' },
  ).config_toml!;
  assert.match(editedSyslog, /tcp_addr = "0\.0\.0\.0:6514"/);
  assert.match(editedSyslog, /# Firewalls/);

  const colOff = sourceSwitched(
    settings(toml),
    { section: 'collectors', collectorName: 'okta-prod' },
    false,
  ).config_toml!;
  assert.equal(sourcesIn(settings(colOff)).some((s) => s.section === 'collectors'), false);
});

test('one more source of a kind gets a name and its own place', () => {
  const first = `# Office
[sources.syslog]
enabled = true
tcp_addr = "0.0.0.0:5514"

[sources.files]
enabled = true
paths = ["/a"]
checkpoint_path = "/var/lib/hallow/files.json"
`;
  const entry = { enabled: true, tcp_addr: '0.0.0.0:5515' };
  assert.equal(withOneMore(settings(''), 'syslog', 'x', entry), null);
  assert.equal(withOneMore(settings(first), 'journald', 'x', { enabled: true }), null);
  const two = withOneMore(settings(first), 'syslog', 'DMZ firewalls', entry)!.config_toml!;
  assert.match(two, /# Office/);
  const added = sourcesIn(settings(two)).find((s) => s.more)!;
  assert.deepEqual(
    [added.more, added.key, added.name, added.address, added.raw.udp_addr],
    ['DMZ-firewalls', 'syslog.DMZ-firewalls', 'Syslog DMZ-firewalls', 'port 5515', ''],
  );
  const three = withOneMore(settings(two), 'syslog', 'DMZ firewalls', entry)!.config_toml!;
  assert.ok(sourcesIn(settings(three)).some((s) => s.more === 'DMZ-firewalls-2'));

  const files = withOneMore(settings(two), 'files', 'b', {
    enabled: true,
    paths: ['/b'],
    checkpoint_path: '/var/lib/hallow/files.json',
  })!.config_toml!;
  const b = sourcesIn(settings(files)).find((s) => s.more === 'b')!;
  assert.equal(b.raw.checkpoint_path, '/var/lib/hallow/files-b.json');

  const moved = withSource(settings(two), added, entry, { ...entry, tcp_addr: '0.0.0.0:5516' });
  const off = sourceSwitched(settings(moved.config_toml!), added, false).config_toml!;
  assert.match(off, /5516/);
  assert.deepEqual(
    sourcesIn(settings(off)).map((s) => s.key),
    ['syslog', 'files'],
  );
});

test('rates are calculated from two refreshes and handle restarts', () => {
  const first = { ts: 1000, events: { splunk: 1000, loki: 500 } };
  const second = { ts: 3000, events: { splunk: 1924, loki: 100 } };
  assert.deepEqual(ratesFrom(null, first), { splunk: null, loki: null });
  assert.deepEqual(ratesFrom(first, second), { splunk: 462, loki: null });

  assert.equal(rateCell(462, 1924, false).text, '462');
  assert.equal(rateCell(2.4, 100, false).text, '2.4');
  assert.equal(rateCell(null, 5200, false).text, '5.2k');
  assert.equal(rateCell(100, 5200, true).text, '–');
});

test('last test result formats in plain English', () => {
  const ok: ConnectionTestResult = {
    reachable: true,
    delivered: true,
    latency_ms: 210,
    status_code: 200,
    protocol: 'log',
    message: 'ok',
  };
  assert.deepEqual(formatLastTest(ok, 'main'), {
    ok: true,
    title: 'Worked',
    text: 'A test log arrived in main after 0.2 seconds.',
  });
  const fail: ConnectionTestResult = {
    reachable: false,
    delivered: false,
    latency_ms: 40,
    status_code: 403,
    protocol: 'log',
    message: 'HTTP 403 Forbidden',
    tested_by: 'edge-1',
  };
  assert.deepEqual(formatLastTest(fail), {
    ok: false,
    title: 'Did not work from edge-1',
    text: 'HTTP 403 Forbidden',
  });
});
