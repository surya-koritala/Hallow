import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  countText,
  ideasOf,
  moneyText,
  paid,
  percentText,
  reportText,
  saved,
  sizeText,
  totalOf,
  withPrice,
  withRule,
  type GroupSavings,
  type Kind,
} from '../src/savings.ts';
import { readToml } from '../src/toml.ts';

const kind = (what: Kind['what'], gb: number, logs = 0): Kind => ({
  what,
  service: 'Check out',
  example: 'GET /healthz 200',
  filter: 'severity < 13 && body ~= "a\\\\d\\"b"',
  logs,
  to: { splunk: gb * 1e9 },
  to_logs: { splunk: logs },
});

const web = (perGb: number, kinds: Kind[] = []): GroupSavings => ({
  group: 'web',
  machines: 1,
  seconds: 7200,
  logs_a_day: 400e6,
  bytes_a_day: 400e9,
  archived: true,
  destinations: [
    {
      name: 'splunk',
      kind: 'splunk_hec',
      logs: 157e6,
      bytes: 157e9,
      price: { per_gb: perGb, per_million: 0 },
    },
  ],
  kinds,
});

test('what is saved is what the rest would have cost', () => {
  const group = web(2.5);
  assert.equal(paid(group.destinations[0]), 30 * 157 * 2.5);
  assert.equal(saved(group, group.destinations[0]), 30 * 243 * 2.5);
  const total = totalOf([group, group]);
  assert.equal(total.saved, 2 * 30 * 243 * 2.5);
  assert.equal(total.share, 157 / 400);
  assert.ok(total.priced && total.measured);
  assert.equal(totalOf([web(0)]).priced, false);
  assert.equal(totalOf([]).measured, false);

  // Paid by the log: 243 million fewer
  const [splunk] = group.destinations;
  assert.equal(saved(group, { ...splunk, price: { per_gb: 0, per_million: 1.7 } }), 30 * 243 * 1.7);
  // Rules that add fields save nothing.
  assert.equal(saved(group, { ...splunk, bytes: 500e9 }), 0);
});

test('ideas come with what they are worth, the most first', () => {
  const ideas = ideasOf([web(2, [kind('same_line', 10), kind('debug', 9.95), kind('debug', 0)])]);
  assert.deepEqual(
    ideas.map((i) => [i.kind.what, Math.round(i.money)]),
    [
      ['debug', 597],
      ['same_line', 594],
    ],
  );
  assert.deepEqual(ideasOf([web(0, [kind('debug', 1)])])[0].money, 0);

  // Paid by the log: only for those that go there.
  const group = web(0, [{ ...kind('debug', 1, 2e6), to_logs: { splunk: 1e6 } }]);
  group.destinations[0].price.per_million = 2;
  assert.equal(ideasOf([group])[0].money, 30 * 2);
});

const RULES = `# My rules
[pipelines]
enabled = true

[[pipelines.routes]]
name = "errors"
filter = "severity >= 17"
pipeline = "keep"

[[pipelines.pipelines]]
name = "keep"
steps = [{ type = "redact_pii" }]
`;

test('a rule comes before all others, and nothing else changes', () => {
  const debug = kind('debug', 1);
  const text = withRule(RULES, debug);
  assert.match(text, /^# My rules/);
  const rules = readToml(text).pipelines as unknown as {
    routes: Record<string, unknown>[];
    pipelines: { name: string; steps: Record<string, unknown>[] }[];
  };
  assert.deepEqual(
    rules.routes.map((r) => r.name),
    ['drop-debug-check-out', 'errors'],
  );
  assert.equal(rules.routes[0].filter, debug.filter);
  assert.deepEqual({ ...rules.pipelines[1].steps[0] }, { type: 'drop_event' });

  // A second one gets another name, and a line that is thinned out goes on to the other rules.
  const again = readToml(withRule(text, debug)).pipelines as unknown as typeof rules;
  assert.equal(again.routes[0].name, 'drop-debug-check-out-2');
  const thin = readToml(withRule('', kind('same_line', 1))).pipelines as unknown as typeof rules;
  assert.equal(thin.routes[0].final_route, false);
  assert.equal(thin.routes[0].output, 'next_rule');
  assert.deepEqual({ ...thin.pipelines[0].steps[0] }, { type: 'sample', rate: 100 });
  assert.equal(readToml(withRule('', debug)).pipelines !== undefined, true);

  // Switching rules on would also switch on the old ones.
  assert.throws(() => withRule(RULES.replace('true', 'false'), debug), /switched off/);
});

test('a price is written next to its destination', () => {
  const text = `[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk" # the big one
kind = "splunk_hec"
price_per_million = 3
`;
  const priced = withPrice(text, 'splunk', { per_gb: 2.5, per_million: 0 });
  assert.match(priced, /price_per_gb = 2.5/);
  assert.match(priced, /# the big one/);
  assert.doesNotMatch(priced, /price_per_million/);
  assert.equal(withPrice(text, 'other', { per_gb: 1, per_million: 0 }), text);
});

test('numbers are short words', () => {
  assert.equal(countText(14_200_000), '14 million');
  assert.equal(countText(157_000_000), '157 million');
  assert.equal(countText(23_456), '23,000');
  assert.equal(countText(1_500_000_000), '1.5 billion');
  assert.equal(sizeText(157e9), '157 GB');
  assert.equal(sizeText(1.25e12), '1.3 TB');
  assert.equal(moneyText(18_444), '$18,440');
  assert.equal(moneyText(6.2), '$6.20');
  assert.equal(percentText(0.39), '39%');
  assert.equal(percentText(0.001), 'less than 1%');
  assert.equal(percentText(0.999), 'more than 99%');
  const text = reportText([web(2.5, [kind('health_checks', 20)])], () => 'Splunk');
  assert.match(text, /^Hallow saves \$18,230 a month/);
  assert.match(text, /Splunk gets 157 GB of 400 GB a day \(39%\)/);
  assert.match(text, /- Health checks: \$1,500 a month/);
});
