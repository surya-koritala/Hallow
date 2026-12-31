import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { GroupUpgrade, WorkerRow } from '../src/api.ts';
import {
  collectorState,
  decodeOpAmpCapabilities,
  filterMachines,
  forKubernetes,
  forOpAmp,
  forServer,
  gitOpsState,
  groupNamesOf,
  machineFromSub,
  machineState,
  opampEndpoint,
  remoteConfigState,
  settingsVersionText,
  upgradeBlocked,
  upgradeDetail,
  upgradeTitle,
} from '../src/machines.ts';
import { readToml } from '../src/toml.ts';

const leader = 'https://hallow.example.com:9095';

const worker = (more: Partial<WorkerRow> = {}): WorkerRow => ({
  worker_id: 'web-1',
  group: 'prod',
  status: 'healthy',
  hallow_version: '0.31.0',
  admin_url: 'http://10.0.0.1:9090',
  applied_version: 4,
  target_version: 4,
  canary_assigned: false,
  last_seen_age_ms: 1200,
  logs_ingested: 1000,
  spans_ingested: 200,
  pii_redactions: 15,
  dest_events_sent: 500,
  dest_failures: 0,
  dest_dlq_written: 0,
  cpu_shards: 4,
  last_reload_error: '',
  upgrade: { state: 'done', why: '' },
  ...more,
});

test('a new server gets settings that Hallow can read', () => {
  const lines = forServer(leader, 'web', 'hk_1');
  const settings = lines.split("<<'EOF'\n")[1]?.split('\nEOF')[0] ?? '';
  assert.deepEqual(JSON.parse(JSON.stringify(readToml(settings))), {
    control_plane: { enabled: true, leader_url: leader, worker_group: 'web', auth_token: 'hk_1' },
    hot_export: { enabled: false },
  });
});

test('a new cluster keeps the key in a secret', () => {
  const [, secret, ...install] = forKubernetes(leader, 'cluster', 'hk_1').split('\n');
  assert.match(secret ?? '', /--from-literal=key=hk_1$/);
  assert.ok(install.every((line) => !line.includes('hk_1')));
  assert.ok(install.join('\n').includes(`worker.controlPlane.leaderUrl=${leader}`));
});

test('OpenTelemetry collector config points at the leader endpoint', () => {
  assert.equal(opampEndpoint(`${leader}/`), `${leader}/v1/opamp`);
  assert.equal(opampEndpoint(''), 'http://<leader>:9095/v1/opamp');
  assert.ok(forOpAmp(leader).includes(`endpoint: "${leader}/v1/opamp"`));
});

test('machine state and settings version text cover every case', () => {
  assert.deepEqual(machineState(worker()), { dot: 'dot-ok', text: 'Healthy' });
  assert.deepEqual(
    machineState(worker({ last_reload_error: 'bad line' })),
    { dot: 'dot-warn', text: 'Did not take the new settings' },
  );
  assert.deepEqual(
    machineState(worker({ upgrade: { state: 'busy', why: '' } })),
    { dot: 'dot-warn', text: 'Upgrading' },
  );
  assert.deepEqual(
    machineState(worker({ status: 'stale', upgrade: { state: 'busy', why: '' } })),
    { dot: 'dot-danger', text: 'Not reporting' },
  );
  assert.equal(settingsVersionText({ applied_version: 0, target_version: 0 }), 'Local file');
  assert.equal(settingsVersionText({ applied_version: 5, target_version: 5 }), 'Version 5');
  assert.equal(
    settingsVersionText({ applied_version: 4, target_version: 5 }),
    'Version 4, moving to 5',
  );
});

test('machine filtering, group list and URL decoding', () => {
  const list = [
    worker({ worker_id: 'web-1', group: 'prod', hallow_version: '0.31.0' }),
    worker({ worker_id: 'db-1', group: 'data', status: 'stale', hallow_version: '0.30.0' }),
  ];
  assert.deepEqual(
    filterMachines(list, '', 'data').map((w) => w.worker_id),
    ['db-1'],
  );
  assert.deepEqual(
    filterMachines(list, 'not reporting', '').map((w) => w.worker_id),
    ['db-1'],
  );
  assert.deepEqual(
    filterMachines(list, '0.31', '').map((w) => w.worker_id),
    ['web-1'],
  );
  assert.deepEqual(groupNamesOf(['default', 'prod'], list), ['data', 'default', 'prod']);
  assert.equal(machineFromSub('web%2F1'), 'web/1');
  assert.equal(machineFromSub('%E0%A4%A'), '%E0%A4%A');
});

test('OpenTelemetry capabilities and status helpers', () => {
  assert.deepEqual(decodeOpAmpCapabilities(0), []);
  assert.deepEqual(decodeOpAmpCapabilities((1 << 0) | (1 << 2) | (1 << 11)), [
    'Status',
    'Running settings',
    'Health',
  ]);
  assert.deepEqual(remoteConfigState('failed'), { cls: 'tag tag-danger', label: 'Failed' });
  assert.deepEqual(remoteConfigState('unset'), { cls: 'tag', label: 'Not set' });
  assert.deepEqual(
    collectorState({ status: 'healthy', healthy: true, health_status: '' }),
    { dot: 'dot-ok', text: 'Healthy' },
  );
  assert.deepEqual(
    collectorState({ status: 'healthy', healthy: false, health_status: 'Queue full' }),
    { dot: 'dot-danger', text: 'Queue full' },
  );
});

test('Git and upgrade helpers summarize states cleanly', () => {
  assert.deepEqual(gitOpsState({ enabled: false, state: 'in_sync' }), { dot: 'dot-muted', text: 'Off' });
  assert.deepEqual(gitOpsState({ enabled: true, state: 'in_sync' }), { dot: 'dot-ok', text: 'Matches Git' });
  assert.deepEqual(gitOpsState({ enabled: true, state: 'drifted' }), { dot: 'dot-warn', text: 'Different from Git' });
  assert.deepEqual(gitOpsState({ enabled: true, state: 'error' }), { dot: 'dot-danger', text: 'Error' });

  const grp: GroupUpgrade = {
    group: 'prod',
    state: 'running',
    done: 1,
    busy: 2,
    waiting: 1,
    blocked: 1,
    failed: 0,
    by: 'ana',
    started_ms: 0,
    stopped_ms: 0,
    machine: '',
    why: '',
  };
  const ws = [
    worker({ worker_id: 'web-1', hallow_version: '0.30.0', upgrade: { state: 'busy', why: '' } }),
    worker({ worker_id: 'web-2', hallow_version: '0.31.0', upgrade: { state: 'busy', why: '' } }),
    worker({ worker_id: 'web-3', upgrade: { state: 'blocked', why: 'Managed by Helm' } }),
  ];
  assert.equal(upgradeTitle(grp), 'prod: 1 of 4 machines upgraded');
  assert.equal(
    upgradeDetail(grp, ws, '0.31.0'),
    'Changing now: web-1. Checking that it works: web-2.',
  );
  assert.deepEqual(upgradeBlocked(grp, ws), [['Managed by Helm', ['web-3']]]);
});
