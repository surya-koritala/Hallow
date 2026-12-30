import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { STEP_TYPES, newStep, readModel, writeModel, type VisualModel } from '../src/rules.ts';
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
