import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readToml, sameToml, writeToml, type TomlTable } from '../src/toml.ts';

const BY_HAND = `# Kept by hand
[ingress]
grpc_addr = "127.0.0.1:0" # port

[pii]
enabled = true # the law says so

[pipelines]
enabled = true

# first: noise
[[pipelines.routes]]
name = "a"
filter = 'body contains "x"' # why
pipeline = "p1"
output = "null"

# second
[[pipelines.routes]]
name = "b"
filter = 'true'
pipeline = "p2"
final_route = false

[[pipelines.pipelines]]
name = "p1"
steps = [
  { type = "parse_json" }, # read
  { type = "filter", expr = "false", drop_on_false = true },
]

[[pipelines.pipelines]]
name = "p2"
steps = [{ type = "parse_json" }]

[destinations]
enabled = true

[[destinations.destinations]]
name = "one" # the one
kind = "webhook"
endpoint = "http://x/"
token = "(hidden)"
`;

const STARTS = [
  BY_HAND,
  '',
  '[pipelines]\nenabled = false\nroutes = [{ name = "a", filter = "true", pipeline = "p" }]\npipelines = [{ name = "p", steps = [] }]\n',
  '[[pipelines.pipelines]]\nname = "p"\n[[pipelines.pipelines.steps]]\ntype = "parse_json"\n[[pipelines.pipelines.steps]]\ntype = "set"\nfield = "a"\nvalue = "b"\n\n[logs]\nquiet_after = "5m"\n',
];

const pipes = (all: TomlTable) => {
  const p = (all.pipelines ??= {}) as TomlTable;
  p.routes ??= [];
  p.pipelines ??= [];
  return { routes: p.routes as TomlTable[], pipelines: p.pipelines as TomlTable[] };
};

test('a change leaves the rest of the text alone', () => {
  const next = readToml(BY_HAND);
  (next.pii as TomlTable).detect_phone = true;
  pipes(next).routes[1].filter = 'service == "shop"';
  assert.equal(
    writeToml(BY_HAND, next),
    BY_HAND.replace('says so\n', 'says so\ndetect_phone = true\n').replace(
      "'true'",
      "'service == \"shop\"'",
    ),
  );
});

test('new rules are easy to read', () => {
  const next = readToml(BY_HAND);
  pipes(next).pipelines.push({ name: 'new', steps: [{ type: 'parse_json' }, { type: 'redact_pii' }] });
  const text = writeToml(BY_HAND, next);
  const added = `[[pipelines.pipelines]]
name = "new"
steps = [
  { type = "parse_json" },
  { type = "redact_pii" },
]
`;
  assert.ok(text.includes(added), text);
  assert.ok(text.includes('# read\n') && text.includes('# second\n'), text);
  const fromNothing = writeToml('', { pii: { enabled: true }, pipelines: { enabled: true, pipelines: pipes(next).pipelines.slice(2) } });
  assert.equal(fromNothing, `[pii]\nenabled = true\n\n[pipelines]\nenabled = true\n\n${added}`);
});

test('any change can be read back', () => {
  let seed = 7;
  const pick = (n: number) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return (seed >> 8) % n;
  };
  const swap = <T>(list: T[]) => {
    if (list.length < 2) return;
    const i = pick(list.length - 1);
    [list[i], list[i + 1]] = [list[i + 1], list[i]];
  };
  const steps: TomlTable[] = [
    { type: 'parse_json' },
    { type: 'set', field: 'q"\'', value: 'line\n2' },
    { type: 'drop_fields', fields: ['a', 'b'] },
    { type: 'filter', expr: 'service == "x"', drop_on_false: true },
    { type: 'sample', rate: 10 },
  ];
  const step = () => structuredClone(steps[pick(steps.length)]);
  const changes: ((all: TomlTable) => void)[] = [
    (all) => ((all.pii ??= {}) as TomlTable).enabled = pick(2) === 0,
    (all) => ((all.logs ??= {}) as TomlTable).enabled = pick(2) === 0,
    (all) => pipes(all).routes.push({ name: `r${pick(99)}`, filter: 'true', pipeline: 'p' }),
    (all) => swap(pipes(all).routes),
    (all) => pipes(all).routes.splice(pick(3), 1),
    (all) => pipes(all).routes.forEach((r) => pick(2) || (r.filter = `body contains "é${pick(9)}"`)),
    (all) => pipes(all).pipelines.push({ name: `n${pick(99)}`, steps: [step(), step()] }),
    (all) => pipes(all).pipelines.splice(pick(3), 1),
    (all) => pipes(all).pipelines.forEach((p) => ((p.steps ??= []) as TomlTable[]).push(step())),
    (all) => pipes(all).pipelines.forEach((p) => swap((p.steps ??= []) as TomlTable[])),
    (all) => pipes(all).pipelines.forEach((p) => ((p.steps ??= []) as TomlTable[]).splice(pick(2), 1)),
  ];
  for (let round = 0; round < 400; round += 1) {
    const start = STARTS[pick(STARTS.length)];
    let text = start;
    for (let i = 0; i < 8; i += 1) {
      const next = readToml(text);
      changes[pick(changes.length)](next);
      const written = writeToml(text, next);
      assert.ok(sameToml(readToml(written), next), `${text}\n~~~\n${written}`);
      if (start === BY_HAND) assert.match(written, /# Kept by hand\n[^]*# the one\n/);
      text = written;
    }
  }
});
