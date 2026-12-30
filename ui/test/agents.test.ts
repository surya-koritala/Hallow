import assert from 'node:assert/strict';
import { test } from 'node:test';
import { agentSettings, fmtCost, isFor, pricesIn, rowsOf, withAgentSettings, withPrices } from '../src/agents.ts';
import type { AgentUse } from '../src/api.ts';
import type { Settings } from '../src/changes.ts';
import { readToml } from '../src/toml.ts';

const settings = (config_toml: string): Settings => ({
  mode: 'leader',
  version: 3,
  machines: 2,
  config_toml,
});

const agentsIn = (text: string) => JSON.parse(JSON.stringify(readToml(text).agents));

const BY_HAND = `# Kept by hand
[pii]
enabled = true # the law says so
`;

test('turning it on adds only what is needed and keeps the rest', () => {
  const on = { enabled: true, sendOnce: true, loopCalls: 10 };
  const { config_toml: text = '', mode } = withAgentSettings(settings(BY_HAND), on);
  assert.equal(mode, 'replace');
  assert.ok(text.startsWith(BY_HAND), text);
  assert.deepEqual(agentsIn(text), { enabled: true });
  assert.deepEqual(agentSettings(text), on);

  const count = { enabled: true, sendOnce: false, loopCalls: 0 };
  const { config_toml: next = '' } = withAgentSettings(settings(text), count);
  assert.deepEqual(agentsIn(next), { enabled: true, send_once: false, loop_calls: 0 });
  assert.deepEqual(agentSettings(next), count);

  const { config_toml: off = '' } = withAgentSettings(settings(next), { ...count, enabled: false });
  assert.equal(agentSettings(off).enabled, false);
  assert.equal(agentSettings(off).sendOnce, false);
});

test('prices are written as entries of their own, in their order', () => {
  const was = `${BY_HAND}
[agents]
enabled = true

# our own machines
[[agents.prices]]
model = "own*"
input = 0
output = 0
`;
  const rows = pricesIn(was);
  assert.deepEqual(rows, [{ model: 'own*', input: '0', cached: '', output: '0' }]);
  const { config_toml: text = '' } = withPrices(settings(was), [
    { model: ' small-3 ', input: '0.3', cached: '0.03', output: '1.2' },
    ...rows,
    { model: 'no price', input: '', cached: '', output: '' },
  ]);
  assert.deepEqual(agentsIn(text), {
    enabled: true,
    prices: [
      { model: 'small-3', input: 0.3, cached_input: 0.03, output: 1.2 },
      { model: 'own*', input: 0, output: 0 },
    ],
  });
  assert.equal(text.split('[[agents.prices]]').length, 3, text);
  assert.ok(text.includes('# our own machines\n[[agents.prices]]\nmodel = "own*"'), text);
  const { config_toml: none = '' } = withPrices(settings(text), []);
  assert.deepEqual(pricesIn(none), []);
});

test('a star in a price stands for any text', () => {
  assert.ok(isFor('small-*', 'Small-3'));
  assert.ok(isFor('*', 'x'));
  assert.ok(isFor('a.b', 'a.b'));
  assert.ok(!isFor('a.b', 'axb'));
  assert.ok(!isFor('small', 'small-3'));
});

test('uses add up', () => {
  const use = (more: Partial<AgentUse>): AgentUse => ({
    ...{ group: 'web', service: 'bot', kind: 'model', name: 'small', calls: 0, failed: 0 },
    ...{ input: 0, cached: 0, output: 0, cost_usd: 0, time_ms: 0, loops: 0 },
    ...more,
  });
  const uses = [
    use({ calls: 5, input: 100, cost_usd: 0.5 }),
    use({ calls: 2, service: 'other', input: 10 }),
    use({ calls: 1, kind: 'agent', name: 'planner' }),
    use({ calls: 9, kind: 'tool', name: 'search', loops: 1, failed: 2 }),
  ];
  const [bot, other] = rowsOf(uses, (u) => u.service);
  assert.deepEqual([bot.runs, bot.asked, bot.failed, bot.loops, bot.input], [1, 5, 2, 1, 100]);
  assert.deepEqual([other.service, other.asked], ['other', 2]);
  const models = rowsOf(uses.filter((u) => u.kind === 'model'), (u) => u.name);
  assert.deepEqual(models.map((m) => [m.name, m.calls, m.input]), [['small', 7, 110]]);
});

test('small amounts can be seen', () => {
  assert.deepEqual(
    [0, 0.00421, 0.5, 12.3, 1234.5].map(fmtCost),
    ['$0', '$0.0042', '$0.50', '$12.30', '$1,235'],
  );
});
