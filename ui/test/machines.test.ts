import assert from 'node:assert/strict';
import { test } from 'node:test';
import { forKubernetes, forServer } from '../src/machines.ts';
import { readToml } from '../src/toml.ts';

const leader = 'https://hallow.example.com:9095';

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
