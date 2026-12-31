import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  STEP_TYPES,
  addRule,
  changedFields,
  describeRule,
  describeStep,
  diffKind,
  duplicatePipelineForRoute,
  filterPacks,
  moved,
  movedTo,
  newId,
  newStep,
  outputNames,
  packCategories,
  packCutText,
  readModel,
  removeRule,
  renamePipelineInModel,
  severityText,
  writeModel,
  type VisualModel,
} from '../src/rules.ts';
import { readToml, tablesIn, writeToml, type TomlTable } from '../src/toml.ts';

const schema = JSON.parse(
  readFileSync(new URL('../../docs/schema/hallow-config.schema.json', import.meta.url), 'utf8'),
);

/** Limits that nobody has to set. They stay in the settings, and only the TOML tab shows them. */
const NOT_SHOWN = ['max_events_per_session', 'max_groups', 'max_keys', 'max_samples_per_group', 'max_series', 'max_sessions'];

test('the editor has every step with every setting', () => {
  const ofSchema = schema.$defs.TransformStep.oneOf.map((step: any) => {
    const { type, steps, otherwise, ...settings } = step.properties;
    const shown = Object.entries<any>(settings).filter(([key]) => !NOT_SHOWN.includes(key));
    const fields = shown.map(([key, s]) => [
      key,
      step.required.includes(key) ? undefined : s.default,
      s.enum,
    ]);
    return [type.const, fields.sort()];
  });
  const ofEditor = STEP_TYPES.map(({ type, fields }) => [
    type,
    fields.map((f) => [f.key, f.std, f.options?.map(([value]) => value)]).sort(),
  ]);
  assert.deepEqual(ofEditor.sort(), ofSchema.sort());
});

const RULES = `[pipelines]
enabled = true

[[pipelines.routes]]
name = "copy"
filter = "true"
pipeline = "p"
output = "lake"
copy = true

[[pipelines.pipelines]]
name = "p"
steps = [
  { type = "when", expr = 'exists(user)', steps = [{ type = "drop_fields", fields = ["user"] }, { type = "suppress", key_field = "body", window_ms = 5, max_keys = 9 }] }, # why
  { type = "parse_json" },
]
`;

const edited = (change: (m: VisualModel) => void): string => {
  const model = readModel(RULES);
  change(model);
  return writeToml(RULES, writeModel(model));
};

test('what nobody changes stays as it is', () => {
  assert.equal(edited(() => {}), RULES);
});

test('steps in a step can be changed', () => {
  const text = edited((m) => {
    const [when] = m.pipelines[0].steps;
    const [drop, suppress] = when.steps;
    const changed = { ...suppress, values: { ...suppress.values, window_ms: 60 }, raw: undefined };
    m.pipelines[0].steps[0] = {
      ...when,
      steps: [drop, changed],
      otherwise: [newStep('drop_event')],
      raw: undefined,
    };
  });
  const rules = readToml(text).pipelines as TomlTable;
  const step = JSON.parse(JSON.stringify(tablesIn(tablesIn(rules.pipelines)[0].steps)[0]));
  assert.deepEqual(step, {
    type: 'when',
    expr: 'exists(user)',
    steps: [
      { type: 'drop_fields', fields: ['user'] },
      { type: 'suppress', key_field: 'body', window_ms: 60, max_keys: 9 },
    ],
    otherwise: [{ type: 'drop_event' }],
  });
});

test('a route says what the log does next', () => {
  const route = (then: VisualModel['routes'][0]['then']) => {
    const text = edited((m) => void (m.routes[0] = { ...m.routes[0], then }));
    const { copy = false, final_route = true } = tablesIn((readToml(text).pipelines as TomlTable).routes)[0];
    return { copy, final_route };
  };
  assert.deepEqual(route('stop'), { copy: false, final_route: true });
  assert.deepEqual(route('changed'), { copy: false, final_route: false });
  assert.equal(route('as_it_came').copy, true);
});

test('another kind of step keeps what both have', () => {
  const rename = { ...newStep('rename'), values: { from: 'a', to: 'b' } };
  assert.deepEqual(newStep('copy_field', rename).values, { from: 'a', to: 'b' });
  const { values, id } = newStep('parse_csv', rename);
  assert.equal(id, rename.id);
  assert.deepEqual(values, { headers: ['col1', 'col2'], delimiter: ',', source: '' });
});

test('moved and movedTo reorder items safely', () => {
  assert.deepEqual(moved(['a', 'b', 'c'], 0, 1), ['b', 'a', 'c']);
  assert.deepEqual(moved(['a', 'b', 'c'], 0, -1), ['a', 'b', 'c']);
  assert.deepEqual(movedTo(['a', 'b', 'c', 'd'], 3, 1), ['a', 'd', 'b', 'c']);
  assert.deepEqual(movedTo(['a', 'b'], 0, 5), ['a', 'b']);
});

test('describeStep and describeRule summarise rules in plain English', () => {
  const drop = newStep('drop_event');
  const sample = { ...newStep('sample'), values: { rate: 100, key_field: '' } };
  const dropOne = { ...newStep('drop_fields'), values: { fields: ['debug_blob'] } };
  const dropMany = { ...newStep('drop_fields'), values: { fields: ['a', 'b', 'c'] } };
  assert.equal(describeStep(drop), 'Drop');
  assert.equal(describeStep(sample), 'Keep 1 of 100');
  assert.equal(describeStep(dropOne), 'Drop debug_blob');
  assert.equal(describeStep(dropMany), 'Drop 3 fields');

  const baseRoute = {
    id: newId(),
    name: 'r',
    filter: 'true',
    pipeline: 'p',
    output: 'default',
    then: 'stop' as const,
  };
  assert.equal(describeRule({ ...baseRoute, output: 'null' }, undefined), 'Drop');
  assert.equal(describeRule(baseRoute, undefined), 'Missing steps');
  assert.equal(describeRule(baseRoute, { id: newId(), name: 'p', steps: [] }), 'Pass through');
  assert.equal(
    describeRule({ ...baseRoute, output: 'siem' }, { id: newId(), name: 'p', steps: [] }),
    'Send to siem',
  );
  assert.equal(
    describeRule(baseRoute, { id: newId(), name: 'p', steps: [newStep('parse_json'), dropOne] }),
    'Read JSON, drop debug_blob',
  );
  assert.equal(
    describeRule(baseRoute, {
      id: newId(),
      name: 'p',
      steps: [newStep('parse_json'), dropOne, newStep('redact_pii')],
    }),
    'Read JSON, +2 more',
  );
});

test('addRule, removeRule, duplicatePipelineForRoute and renamePipelineInModel keep routes and pipelines consistent', () => {
  const start = readModel('');
  const added = addRule(start);
  assert.equal(added.model.pipelinesEnabled, true);
  assert.equal(added.model.routes.length, 1);
  assert.equal(added.model.pipelines.length, 1);
  assert.equal(added.model.routes[0].id, added.routeId);
  assert.equal(added.model.routes[0].pipeline, added.model.pipelines[0].name);

  // Removing a rule with a private pipeline removes both.
  const empty = removeRule(added.model, added.routeId);
  assert.equal(empty.routes.length, 0);
  assert.equal(empty.pipelines.length, 0);

  // Shared pipeline stays when one route is removed, and can be duplicated cleanly.
  const shared: VisualModel = {
    ...added.model,
    routes: [
      added.model.routes[0],
      { ...added.model.routes[0], id: newId(), name: 'rule-2' },
    ],
  };
  const afterRemove = removeRule(shared, shared.routes[0].id);
  assert.equal(afterRemove.routes.length, 1);
  assert.equal(afterRemove.pipelines.length, 1);

  const forked = duplicatePipelineForRoute(shared, shared.routes[1].id);
  assert.equal(forked.pipelines.length, 2);
  assert.notEqual(forked.routes[0].pipeline, forked.routes[1].pipeline);

  const renamed = renamePipelineInModel(shared, shared.pipelines[0].id, 'clean');
  assert.equal(renamed.pipelines[0].name, 'clean');
  assert.deepEqual(
    renamed.routes.map((r) => r.pipeline),
    ['clean', 'clean'],
  );
});

test('outputNames lists default, null and destination outputs', () => {
  const all = readToml(`
[[destinations.routes]]
name = "a"
match_output = "siem"
targets = ["splunk"]
`);
  assert.deepEqual(outputNames(all), ['default', 'null', 'siem']);
});

test('diffKind and changedFields classify logs cleanly', () => {
  const base = {
    dropped: false,
    pii_redactions: 0,
    before_body: 'hello',
    after_body: 'hello',
    before_service: 'api',
    after_service: 'api',
    before_severity: 9,
    after_severity: 9,
    before_fields: { env: 'prod', debug: '1' },
    after_fields: { env: 'prod', debug: '1' },
  };
  assert.equal(diffKind(base), 'same');
  assert.equal(diffKind({ ...base, dropped: true }), 'dropped');
  assert.equal(diffKind({ ...base, after_body: 'hi' }), 'changed');
  assert.equal(diffKind({ ...base, pii_redactions: 1 }), 'changed');
  assert.equal(diffKind({ ...base, after_fields: { env: 'prod', tier: 'web' } }), 'changed');
  assert.equal(
    diffKind({ ...base, matched_any_route: false, after_fields: { env: 'prod', tier: 'web' } }),
    'same',
  );
  assert.deepEqual(
    changedFields(base.before_fields, { env: 'prod', tier: 'web' }),
    [
      { key: 'debug', before: '1', after: undefined },
      { key: 'tier', before: undefined, after: 'web' },
    ],
  );
});

test('severityText, packCategories, filterPacks and packCutText', () => {
  assert.deepEqual(severityText(17), { label: 'Error', tone: 'danger' });
  assert.deepEqual(severityText(13), { label: 'Warning', tone: 'warn' });
  assert.deepEqual(severityText(9), { label: 'Info', tone: 'info' });
  assert.deepEqual(severityText(5), { label: 'Debug', tone: 'muted' });

  const packs = [
    { name: 'AWS CloudTrail', category: 'Cloud', summary: 'Cut read noise', tags: ['aws'] },
    { name: 'Nginx', category: 'Network', summary: 'Drop health checks', tags: ['http'] },
    { name: 'Custom', category: 'Edge', summary: 'Custom pack', tags: [] },
  ];
  assert.deepEqual(packCategories(packs), ['Cloud', 'Network', 'Edge']);
  assert.deepEqual(
    filterPacks(packs, 'Cloud', '').map((p) => p.name),
    ['AWS CloudTrail'],
  );
  assert.deepEqual(
    filterPacks(packs, '', 'health').map((p) => p.name),
    ['Nginx'],
  );
  assert.equal(packCutText(78.4), 'About 78% less on its sample logs');
  assert.equal(packCutText(0), 'Hides personal data on its sample logs');
});
