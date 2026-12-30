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
    redact_pii: ['Hide personal data', [], 'Hides everything switched on under Everywhere.'],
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
    serialize_json: ['Write as JSON', [RESULT]],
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
