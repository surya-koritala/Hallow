import { isTable, readToml, tablesIn, type TomlTable, type TomlValue } from './toml.ts';

export type PiiAction = 'mask' | 'sha256_hash' | 'ff1_encrypt' | 'drop_field';

export const PII_DEFAULTS = {
  enabled: false,
  default_action: 'mask' as PiiAction,
  detect_email: true,
  detect_ssn: true,
  detect_credit_card: true,
  detect_jwt: true,
  detect_ipv4: false,
  detect_phone: false,
};
export type PiiModel = typeof PII_DEFAULTS;

/** What a log does after a route took it. */
export type Then = 'stop' | 'changed' | 'as_it_came';

export interface RouteModel {
  id: number;
  name: string;
  filter: string;
  pipeline: string;
  output: string;
  then: Then;
  /** The entry as it was read. */
  raw?: TomlTable;
}

export interface StepModel {
  id: number;
  type: string;
  /** Its settings, with the defaults for what is left out. */
  values: TomlTable;
  /** For the step `when`: the steps for the logs it is about, and those for the others. */
  steps: StepModel[];
  otherwise: StepModel[];
  /** The step as it was read, until someone changes it. */
  raw?: TomlTable;
}

export interface PipelineModel {
  id: number;
  name: string;
  steps: StepModel[];
  raw?: TomlTable;
}

export interface VisualModel {
  /** All settings, also the ones that the editor does not show. */
  all: TomlTable;
  pii: PiiModel;
  pipelinesEnabled: boolean;
  routes: RouteModel[];
  pipelines: PipelineModel[];
  parseError: string | null;
}

// ============================================================================
// The steps, as in `TransformStep` of src/pipeline.rs
// ============================================================================

export interface StepField {
  key: string;
  label: string;
  /** One line of text if it is not said. */
  kind?: 'char' | 'list' | 'count' | 'check' | 'choice';
  /** What Hallow takes when it is left out. A field without this is needed. */
  std?: TomlValue;
  /** What a new step has, if that is something else. */
  start?: TomlValue;
  hint?: string;
  options?: readonly (readonly [value: string, label: string])[];
  /** A few words above a check box. */
  above?: string;
}

export interface StepType {
  type: string;
  label: string;
  group: string;
  fields: readonly StepField[];
  note?: string;
}

const SOURCE: StepField = { key: 'source', label: 'Field to read (optional)', std: '', hint: 'body' };
const RESULT: StepField = {
  key: 'target_field',
  label: 'Put the result in (optional)',
  std: '',
  hint: 'body',
};
const FIELD: StepField = { key: 'field', label: 'Field', hint: 'env' };
const LOOK_UP_BY: StepField = { key: 'key_field', label: 'Look up by' };
const prefix = (std: string, start = std): StepField => ({
  key: 'prefix',
  label: 'Prefix',
  std,
  start,
  hint: start,
});

const inGroup = (
  group: string,
  steps: Record<string, [label: string, fields?: StepField[], note?: string]>,
): StepType[] =>
  Object.entries(steps).map(([type, [label, fields = [], note]]) => ({ type, label, group, fields, note }));

export const STEP_TYPES: readonly StepType[] = [
  ...inGroup('Read', {
    parse_json: [
      'Read JSON',
      [
        {
          key: 'as_log',
          label: 'Use its message, level, time and service as those of the log',
          kind: 'check',
          std: false,
          start: true,
        },
        SOURCE,
        { key: 'text', label: 'Which member is the message (optional)', std: '', hint: 'message' },
        {
          key: 'keep_text',
          label: 'Without a message, keep the line as the text',
          kind: 'check',
          std: true,
        },
        { key: 'into', label: 'Put the fields under a name (optional)', std: '', hint: 'parsed' },
      ],
    ],
    parse_kv: ['Read key=value', [SOURCE]],
    parse_syslog: ['Read syslog', [SOURCE]],
    parse_csv: [
      'Read CSV',
      [
        {
          key: 'headers',
          label: 'Column names, separated by commas',
          kind: 'list',
          std: [],
          start: ['col1', 'col2'],
          hint: 'ts, level, msg',
        },
        { key: 'delimiter', label: 'Separator', kind: 'char', std: ',' },
        SOURCE,
      ],
    ],
    parse_xml: ['Read XML', [SOURCE]],
    parse_cef: ['Read CEF', [SOURCE]],
    parse_leef: ['Read LEEF', [SOURCE]],
    parse_avro: [
      'Read Avro',
      [{ key: 'schema_json', label: 'Schema', hint: '{"type": "record", …}' }, SOURCE],
    ],
    regex_extract: [
      'Read with a pattern',
      [
        { key: 'pattern', label: 'Pattern', start: 'user=([^ ]+)' },
        {
          key: 'fields',
          label: 'A field for each group, separated by commas',
          kind: 'list',
          start: ['user'],
        },
        SOURCE,
      ],
    ],
    auto_timestamp: ['Read the time', [{ ...SOURCE, key: 'field' }]],
  }),
  ...inGroup('Keep or drop', {
    when: [
      'Only for some logs',
      [{ key: 'expr', label: 'When', start: 'severity >= 17', hint: 'service == "web"' }],
    ],
    filter: [
      'Keep or drop by condition',
      [
        { key: 'expr', label: 'When', start: 'true', hint: 'severity >= 13 || body contains "error"' },
        {
          key: 'drop_on_false',
          label: 'Drop the log',
          kind: 'check',
          std: false,
          start: true,
          above: 'If not',
        },
      ],
    ],
    sample: [
      'Keep 1 in N',
      [
        { key: 'rate', label: 'Keep 1 in', kind: 'count', start: 10 },
        { key: 'key_field', label: 'Same choice for each (optional)', std: '', hint: 'trace_id' },
      ],
    ],
    suppress: [
      'Drop repeats',
      [
        { key: 'key_field', label: 'With the same', start: 'body' },
        { key: 'window_ms', label: 'Within (ms)', kind: 'count', start: 5000 },
      ],
    ],
    drop_event: ['Drop the log', [], 'Drops the log and stops here.'],
  }),
  ...inGroup('Change', {
    drop_fields: [
      'Drop fields',
      [{ key: 'fields', label: 'Fields, separated by commas', kind: 'list', start: ['debug_blob'] }],
      'A * is any text: debug_* drops all that start with debug_.',
    ],
    keep_fields: [
      'Keep only these fields',
      [{ key: 'fields', label: 'Fields, separated by commas', kind: 'list', start: ['level', 'msg'] }],
      'A * is any text: user_* keeps all that start with user_.',
    ],
    rename: [
      'Rename field',
      [
        { key: 'from', label: 'From', start: 'old_field' },
        { key: 'to', label: 'To', start: 'new_field' },
      ],
    ],
    copy_field: [
      'Copy field',
      [
        { key: 'from', label: 'From', start: 'old_field' },
        { key: 'to', label: 'To', start: 'new_field' },
      ],
    ],
    set: [
      'Set field value',
      [
        { ...FIELD, start: 'env' },
        { key: 'value', label: 'Value (text or ${field})', start: 'prod' },
      ],
    ],
    eval: [
      'Compute a field',
      [
        { ...FIELD, start: 'normalized_svc' },
        {
          key: 'expr',
          label: 'Expression',
          start: 'lower(trim(service))',
          hint: 'lower(service) + ":" + sha256(user_id)',
        },
      ],
    ],
    truncate: [
      'Shorten a field',
      [
        { ...FIELD, start: 'body' },
        { key: 'max_bytes', label: 'To at most (bytes)', kind: 'count', start: 8192 },
      ],
    ],
    unwind: [
      'Split a JSON list',
      [
        { key: 'field', label: 'List field', start: 'records' },
        { key: 'target', label: 'Item field', std: '', start: 'record' },
        { key: 'max_items', label: 'At most (items)', kind: 'count', std: 64 },
      ],
    ],
    flatten: [
      'Take dots out of field names',
      [
        { key: 'prefix', label: 'Names that start with (optional)', std: '', hint: 'http.' },
        { key: 'delimiter', label: 'In place of the dot', std: '_' },
      ],
    ],
    unflatten: [
      'Put dots into field names',
      [
        { key: 'prefix', label: 'Names that start with (optional)', std: '', hint: 'http_' },
        { key: 'delimiter', label: 'In place of', std: '_' },
      ],
    ],
  }),
  ...inGroup('Combine', {
    window_aggregate: [
      'Summarise over time',
      [
        { key: 'name', label: 'Name', start: 'latency_rollup' },
        { key: 'value_field', label: 'Number to add up', start: 'latency_ms' },
        { key: 'window_ms', label: 'Window (ms)', kind: 'count', std: 60000 },
        { key: 'group_by', label: 'Group by', kind: 'list', std: [], start: ['service'] },
      ],
    ],
    aggregate_metric: [
      'Count as a metric',
      [
        { key: 'metric_name', label: 'Name of the metric', start: 'logs_total' },
        {
          key: 'kind',
          label: 'Kind',
          kind: 'choice',
          std: 'counter',
          options: [
            ['counter', 'Count the logs'],
            ['sum', 'Add up a number'],
            ['histogram', 'Spread of a number'],
          ],
        },
        { key: 'value_field', label: 'Number (optional)', std: '', hint: 'latency_ms' },
        { key: 'group_by', label: 'Group by', kind: 'list', std: [], start: ['service'] },
      ],
    ],
    correlate: [
      'Join related logs',
      [
        { key: 'key_field', label: 'Join on', start: 'trace_id' },
        { key: 'window_ms', label: 'Stop waiting after (ms)', kind: 'count', std: 30000 },
        { key: 'end_field', label: 'Ends when field', std: '', start: 'status' },
        { key: 'end_value', label: 'equals', std: '', start: 'closed' },
      ],
    ],
  }),
  ...inGroup('Protect', {
    redact_pii: ['Hide personal data', [], 'Hides everything switched on in Settings under Personal data.'],
    normalize_schema: [
      'Convert to a security format',
      [
        {
          key: 'schema',
          label: 'Format',
          kind: 'choice',
          start: 'ocsf',
          options: [
            ['ocsf', 'OCSF'],
            ['ecs', 'Elastic Common Schema'],
            ['cim', 'Splunk CIM'],
          ],
        },
      ],
    ],
  }),
  ...inGroup('Add details', {
    enrich_k8s: [
      'Add Kubernetes details',
      [
        { key: 'ip_field', label: 'Pod IP field', std: '', start: 'pod_ip' },
        { key: 'pod_field', label: 'Pod name field', std: '', hint: 'pod_name' },
        { key: 'namespace_field', label: 'Namespace field', std: '', hint: 'namespace' },
        prefix('k8s.'),
        {
          key: 'include_labels',
          label: 'Pod labels, separated by commas (* for all)',
          kind: 'list',
          std: [],
          start: ['app'],
        },
      ],
    ],
    enrich_cloud_meta: ['Add cloud details', [prefix('cloud.')]],
    enrich_geo_ip: [
      'Add the place of an IP address',
      [{ key: 'ip_field', label: 'IP address field', start: 'client_ip' }, prefix('geo.')],
    ],
    enrich_csv: [
      'Look up in a table',
      [
        { key: 'table', label: 'Table', start: 'assets' },
        { ...LOOK_UP_BY, key: 'match_field', start: 'host' },
        prefix('', 'asset.'),
      ],
    ],
    enrich_ioc: [
      'Check against a threat list',
      [
        { key: 'table', label: 'List', start: 'threats' },
        { key: 'field', label: 'Field to check', start: 'client_ip' },
      ],
    ],
    enrich_redis: [
      'Look up in Redis',
      [
        { key: 'conn', label: 'Redis connection', start: 'session_cache' },
        { ...LOOK_UP_BY, start: 'user_id' },
        prefix('', 'user.'),
      ],
    ],
    enrich_http: [
      'Look up over HTTP',
      [
        { key: 'conn', label: 'HTTP connection', start: 'asset_api' },
        { ...LOOK_UP_BY, start: 'host' },
        prefix('', 'asset.'),
      ],
    ],
  }),
  ...inGroup('Write', {
    serialize_json: [
      'Write as JSON',
      [
        RESULT,
        {
          key: 'nested',
          label: 'Write user.id as {"user":{"id":1}}',
          kind: 'check',
          std: false,
          start: true,
        },
      ],
    ],
    serialize_kv: ['Write as key=value', [RESULT]],
  }),
];

export const STEP_GROUPS = [...new Set(STEP_TYPES.map((s) => s.group))];
const BY_TYPE = new Map(STEP_TYPES.map((s) => [s.type, s]));
export const stepType = (type: string): StepType | undefined => BY_TYPE.get(type);

let lastId = 0;
export const newId = (): number => (lastId += 1);

const isSame = (a: TomlValue | undefined, b: TomlValue | undefined): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

/** A new step. In the place of another one, it takes over what both have. */
export function newStep(type: string, was?: StepModel): StepModel {
  const known = new Map(stepType(was?.type ?? '')?.fields.map((f) => [f.key, f]));
  const values = (stepType(type)?.fields ?? []).map((f) => {
    const first = f.start ?? f.std ?? '';
    const old = was?.values[f.key];
    const isKept = known.get(f.key)?.label === f.label && old !== undefined;
    return [f.key, isKept ? old : first];
  });
  return {
    id: was?.id ?? newId(),
    type,
    values: Object.fromEntries(values),
    steps: [],
    otherwise: [],
  };
}

// ============================================================================
// From settings to the editor and back
// ============================================================================

/** The values of a section. A missing or wrong one is the default. */
function readFields<T extends object>(from: TomlValue | undefined, defaults: T): T {
  const table = isTable(from) ? from : {};
  const known = Object.entries(defaults).map(([key, value]) => [
    key,
    typeof table[key] === typeof value ? table[key] : value,
  ]);
  return Object.fromEntries(known) as T;
}

/** Put values into a section. Defaults that are not in the settings stay out of them. */
function putFields<T extends object>(table: TomlTable, values: T, defaults: Partial<T>): TomlTable {
  const next = { ...table };
  for (const key of Object.keys(values) as (keyof T & string)[]) {
    if (key in table || values[key] !== defaults[key]) next[key] = values[key] as TomlValue;
  }
  return next;
}

const ROUTE_DEFAULTS = {
  name: '',
  filter: 'true',
  pipeline: '',
  output: 'default',
  final_route: true,
  copy: false,
};

function readRoute(raw: TomlTable): RouteModel {
  const { final_route, copy, ...route } = readFields(raw, ROUTE_DEFAULTS);
  return { ...route, then: copy ? 'as_it_came' : final_route ? 'stop' : 'changed', id: newId(), raw };
}

function writeRoute({ id: _, raw, then, ...route }: RouteModel): TomlTable {
  const copy = then === 'as_it_came';
  // (which does not count for a copy)
  const final_route = copy ? raw?.final_route !== false : then === 'stop';
  const defaults = raw ? ROUTE_DEFAULTS : { final_route: true, copy: false };
  return putFields(raw ?? {}, { ...route, final_route, copy }, defaults);
}

function readStep(raw: TomlTable): StepModel {
  const { type, steps, otherwise, ...values } = raw;
  const known = stepType(String(type))?.fields ?? [];
  const std = known.flatMap((f) => (f.std === undefined ? [] : [[f.key, structuredClone(f.std)]]));
  return {
    id: newId(),
    type: String(type),
    values: { ...Object.fromEntries(std), ...values },
    steps: tablesIn(steps).map(readStep),
    otherwise: tablesIn(otherwise).map(readStep),
    raw,
  };
}

function writeStep({ raw, type, values, steps, otherwise }: StepModel): TomlTable {
  if (raw) return raw;
  const step: TomlTable = { type };
  for (const [key, value] of Object.entries(values)) {
    const std = stepType(type)?.fields.find((f) => f.key === key)?.std;
    if (std === undefined || !isSame(value, std)) step[key] = value;
  }
  if (type === 'when') step.steps = steps.map(writeStep);
  if (otherwise.length > 0) step.otherwise = otherwise.map(writeStep);
  return step;
}

export function readModel(text: string): VisualModel {
  let all: TomlTable = {};
  let parseError: string | null = null;
  try {
    all = readToml(text);
  } catch (err) {
    parseError = err instanceof Error ? err.message : String(err);
  }
  const rules = isTable(all.pipelines) ? all.pipelines : {};
  return {
    all,
    parseError,
    pii: readFields(all.pii, PII_DEFAULTS),
    pipelinesEnabled: rules.enabled === true,
    routes: tablesIn(rules.routes).map(readRoute),
    pipelines: tablesIn(rules.pipelines).map((raw) => ({
      id: newId(),
      name: String(raw.name ?? ''),
      steps: tablesIn(raw.steps).map(readStep),
      raw,
    })),
  };
}

/** The settings with what the editor shows. */
export function writeModel(m: VisualModel): TomlTable {
  const section = (key: string) => (isTable(m.all[key]) ? m.all[key] : {});
  const next: TomlTable = {
    ...m.all,
    pii: putFields(section('pii'), m.pii, PII_DEFAULTS),
    pipelines: {
      ...putFields(section('pipelines'), { enabled: m.pipelinesEnabled }, { enabled: false }),
      routes: m.routes.map(writeRoute),
      pipelines: m.pipelines.map(({ name, steps, raw }) => ({
        ...raw,
        name,
        steps: steps.map(writeStep),
      })),
    },
  };
  // Nothing in it, and it was not there before
  const rules = next.pipelines as TomlTable;
  for (const key of ['routes', 'pipelines']) {
    if (tablesIn(rules[key]).length === 0 && !(key in section('pipelines'))) delete rules[key];
  }
  for (const key of ['pii', 'pipelines']) {
    if (Object.keys(next[key]).length === 0 && !(key in m.all)) delete next[key];
  }
  return next;
}

// ============================================================================
// Pure helpers for the Rules screen
// ============================================================================

/** The list with the entry at `index` one place further up or down. */
export function moved<T>(list: readonly T[], index: number, by: -1 | 1): T[] {
  return movedTo(list, index, index + by);
}

/** The list with the entry at `from` placed at `to`. */
export function movedTo<T>(list: readonly T[], from: number, to: number): T[] {
  if (from === to || from < 0 || from >= list.length || to < 0 || to >= list.length) {
    return [...list];
  }
  const next = [...list];
  next.splice(to, 0, ...next.splice(from, 1));
  return next;
}

/** Outputs that the connections ask for, and the one that drops a log. */
export function outputNames(all: TomlTable): string[] {
  const to = isTable(all.destinations) ? tablesIn(all.destinations.routes) : [];
  const asked = to
    .map((r) => r.match_output)
    .filter((o): o is string => typeof o === 'string' && o !== '');
  return [...new Set(['default', 'null', ...asked])];
}

const listValue = (v: TomlValue | undefined): string[] =>
  Array.isArray(v) ? v.map(String).filter((s) => s !== '') : [];

const lowerStart = (text: string): string =>
  /^[A-Z][a-z]/.test(text) && !/^(Kubernetes|Redis|Avro)\b/.test(text)
    ? text.charAt(0).toLowerCase() + text.slice(1)
    : text;

/** What one step does, in a few plain words. */
export function describeStep(step: StepModel): string {
  const v = step.values;
  switch (step.type) {
    case 'drop_event':
      return 'Drop';
    case 'sample': {
      const rate = Number(v.rate);
      return Number.isFinite(rate) && rate >= 1 ? `Keep 1 of ${Math.round(rate)}` : 'Keep 1 in N';
    }
    case 'suppress':
      return 'Drop repeats';
    case 'filter':
      return v.drop_on_false === true ? 'Keep if matching' : 'Stop if not matching';
    case 'when':
      if (step.steps.length === 1 && step.otherwise.length === 0) return describeStep(step.steps[0]);
      return 'Only for some logs';
    case 'drop_fields': {
      const fields = listValue(v.fields);
      if (fields.length === 1) return `Drop ${fields[0]}`;
      return fields.length > 1 ? `Drop ${fields.length} fields` : 'Drop fields';
    }
    case 'keep_fields': {
      const fields = listValue(v.fields);
      if (fields.length === 1) return `Keep only ${fields[0]}`;
      return fields.length > 1 ? `Keep ${fields.length} fields` : 'Keep fields';
    }
    case 'rename':
      return v.from ? `Rename ${String(v.from)}` : 'Rename field';
    case 'copy_field':
      return v.from ? `Copy ${String(v.from)}` : 'Copy field';
    case 'set':
      return v.field ? `Set ${String(v.field)}` : 'Set field';
    case 'eval':
      return v.field ? `Compute ${String(v.field)}` : 'Compute field';
    case 'truncate':
      return v.field ? `Shorten ${String(v.field)}` : 'Shorten field';
    case 'unwind':
      return v.field ? `Split ${String(v.field)}` : 'Split list';
    case 'flatten':
      return 'Flatten fields';
    case 'unflatten':
      return 'Unflatten fields';
    case 'redact_pii':
      return 'Hide personal data';
    case 'normalize_schema':
      return v.schema ? `Convert to ${String(v.schema).toUpperCase()}` : 'Convert format';
    case 'aggregate_metric':
      return v.metric_name ? `Count ${String(v.metric_name)}` : 'Count as metric';
    case 'window_aggregate':
      return 'Summarise over time';
    case 'correlate':
      return 'Join related logs';
    default:
      return stepType(step.type)?.label ?? step.type;
  }
}

/** What a rule does, in a few plain words for the list row. */
export function describeRule(route: RouteModel, pipeline: PipelineModel | undefined): string {
  const dropsByOutput = route.output === 'null';
  if (!pipeline) return dropsByOutput ? 'Drop' : 'Missing steps';
  const parts: string[] = [];
  for (const step of pipeline.steps) {
    const label = describeStep(step);
    if (!parts.includes(label)) parts.push(label);
  }
  if (dropsByOutput && !parts.includes('Drop')) parts.push('Drop');
  if (parts.length === 0) {
    return route.output && route.output !== 'default' ? `Send to ${route.output}` : 'Pass through';
  }
  if (parts.length === 1) return parts[0];
  if (parts.length === 2) return `${parts[0]}, ${lowerStart(parts[1])}`;
  return `${parts[0]}, +${parts.length - 1} more`;
}

function uniqueName(taken: Set<string>, base: string, startNumbered: boolean): string {
  if (!startNumbered && !taken.has(base)) return base;
  let n = startNumbered ? 1 : 2;
  while (taken.has(`${base}-${n}`)) n += 1;
  return `${base}-${n}`;
}

/** Adds a new rule with its own pipeline and switches rules on. */
export function addRule(model: VisualModel): { model: VisualModel; routeId: number } {
  const taken = new Set([
    ...model.routes.map((r) => r.name),
    ...model.pipelines.map((p) => p.name),
  ]);
  const name = uniqueName(taken, 'rule', true);
  const pipeline: PipelineModel = {
    id: newId(),
    name,
    steps: [newStep('drop_fields')],
  };
  const route: RouteModel = {
    id: newId(),
    name,
    filter: 'true',
    pipeline: name,
    output: 'default',
    then: 'stop',
  };
  return {
    routeId: route.id,
    model: {
      ...model,
      pipelinesEnabled: true,
      routes: [...model.routes, route],
      pipelines: [...model.pipelines, pipeline],
    },
  };
}

/** Removes a rule, and removes its pipeline too when no other rule uses it. */
export function removeRule(model: VisualModel, routeId: number): VisualModel {
  const target = model.routes.find((r) => r.id === routeId);
  if (!target) return model;
  const routes = model.routes.filter((r) => r.id !== routeId);
  const stillUsed = routes.some((r) => r.pipeline === target.pipeline);
  const pipelines = stillUsed
    ? model.pipelines
    : model.pipelines.filter((p) => p.name !== target.pipeline);
  return { ...model, routes, pipelines };
}

function cloneStep(step: StepModel): StepModel {
  return {
    id: newId(),
    type: step.type,
    values: structuredClone(step.values),
    steps: step.steps.map(cloneStep),
    otherwise: step.otherwise.map(cloneStep),
  };
}

/** Gives a rule its own editable copy of a shared pipeline. */
export function duplicatePipelineForRoute(model: VisualModel, routeId: number): VisualModel {
  const route = model.routes.find((r) => r.id === routeId);
  const source = route ? model.pipelines.find((p) => p.name === route.pipeline) : undefined;
  if (!route || !source) return model;
  const taken = new Set(model.pipelines.map((p) => p.name));
  const base = route.name || `${source.name}-copy`;
  const name = uniqueName(taken, base, false);
  const copy: PipelineModel = {
    id: newId(),
    name,
    steps: source.steps.map(cloneStep),
  };
  return {
    ...model,
    pipelines: [...model.pipelines, copy],
    routes: model.routes.map((r) => (r.id === routeId ? { ...r, pipeline: name } : r)),
  };
}

/** Renames a pipeline and keeps every rule pointing to it. */
export function renamePipelineInModel(
  model: VisualModel,
  pipelineId: number,
  nextName: string,
): VisualModel {
  const target = model.pipelines.find((p) => p.id === pipelineId);
  if (!target || target.name === nextName) return model;
  return {
    ...model,
    pipelines: model.pipelines.map((p) => (p.id === pipelineId ? { ...p, name: nextName } : p)),
    routes: model.routes.map((r) => (r.pipeline === target.name ? { ...r, pipeline: nextName } : r)),
  };
}

export type DiffKind = 'dropped' | 'changed' | 'same';

export interface DiffFields {
  dropped: boolean;
  /** Whether any rule took it. Fields that log types add are not the work of rules. */
  matched_any_route?: boolean;
  pii_redactions: number;
  before_body: string;
  after_body: string;
  before_service: string;
  after_service: string;
  before_severity: number;
  after_severity: number;
  before_fields: Record<string, string>;
  after_fields: Record<string, string>;
}

export interface FieldChange {
  key: string;
  before?: string;
  after?: string;
}

/** Fields that were added, changed, or removed by the rules. */
export function changedFields(
  before: Record<string, string>,
  after: Record<string, string>,
): FieldChange[] {
  const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
  const out: FieldChange[] = [];
  for (const key of keys) {
    if (before[key] !== after[key]) {
      out.push({ key, before: before[key], after: after[key] });
    }
  }
  return out;
}

/** Whether a log was dropped, changed, or left the same by the rules. */
export function diffKind(d: DiffFields): DiffKind {
  if (d.dropped) return 'dropped';
  if (
    d.pii_redactions > 0 ||
    d.before_body !== d.after_body ||
    (d.matched_any_route !== false &&
      (d.before_service !== d.after_service ||
        d.before_severity !== d.after_severity ||
        changedFields(d.before_fields, d.after_fields).length > 0))
  ) {
    return 'changed';
  }
  return 'same';
}

/** Sentence-case severity label and colour tone. */
export function severityText(sev: number): { label: string; tone: string } {
  if (sev >= 21) return { label: 'Fatal', tone: 'danger' };
  if (sev >= 17) return { label: 'Error', tone: 'danger' };
  if (sev >= 13) return { label: 'Warning', tone: 'warn' };
  if (sev >= 9) return { label: 'Info', tone: 'info' };
  return { label: 'Debug', tone: 'muted' };
}

export const PACK_CATEGORIES = [
  'Cloud',
  'Network',
  'Security',
  'Kubernetes',
  'Compliance',
  'Observability',
] as const;

/** Categories to offer in the filter, keeping the known order plus any new ones. */
export function packCategories(packs: readonly { category: string }[]): string[] {
  const known = new Set<string>(PACK_CATEGORIES);
  const present = new Set(packs.map((p) => p.category).filter(Boolean));
  const ordered = PACK_CATEGORIES.filter((c) => present.size === 0 || present.has(c));
  const extra = [...present].filter((c) => !known.has(c)).sort();
  return [...ordered, ...extra];
}

/** Ready-made packs matching the chosen kind and search words. */
export function filterPacks<
  T extends { name: string; category: string; summary: string; tags?: string[] },
>(packs: readonly T[], category: string, query: string): T[] {
  const cat = category.trim().toLowerCase();
  const q = query.trim().toLowerCase();
  return packs.filter((p) => {
    if (cat && cat !== 'all' && p.category.toLowerCase() !== cat) return false;
    if (!q) return true;
    const text = [p.name, p.category, p.summary, ...(p.tags ?? [])].join(' ').toLowerCase();
    return text.includes(q);
  });
}

/** Short sentence for what a ready-made pack saves on its sample logs. */
export function packCutText(pct: number): string {
  if (Number.isFinite(pct) && pct > 0) return `About ${Math.round(pct)}% less on its sample logs`;
  return 'Hides personal data on its sample logs';
}
