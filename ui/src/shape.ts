import { isTable, type TomlTable } from './toml.ts';

/** What the settings of a destination say about the look of a log there, as a form shows it. */
export interface Look {
  /** Where the other fields go: `usual`, `none`, `.` for next to the text, or a name. */
  fields: string;
  /** One `name = value` on each line. */
  names: string;
  labels: string;
  source: string;
  sourcetype: string;
  /** The object or column for the fields that say where a log is from. Empty if they are with the others. */
  resource: string;
  /** How the time is written: empty for a date, or `seconds` or `milliseconds` since 1970. */
  time: string;
  /** Splunk's token decides about a source or a source type that is empty here. */
  isUpToToken: boolean;
}

export const USUAL: Look = {
  fields: 'usual',
  names: '',
  labels: '',
  source: '',
  sourcetype: '',
  resource: '',
  time: '',
  isUpToToken: false,
};

const METADATA = 'structured_metadata';
const COLUMNS = ['clickhouse', 'bigquery', 'snowflake', 'azure_monitor', 'sentinel'];
const OBJECTS = ['elastic_bulk', 'opensearch', 'webhook', 'sumo_logic', 'kinesis', 'pubsub', 'event_hubs'];
const FLAT = ['datadog_logs', 'gcp_logging'];
const LINES = ['splunk_hec', 'loki', 'cloudwatch_logs'];
const MESSAGES = ['kafka', 'nats', 'redis', 'sqs', 'firehose', 'object_storage'];

/** Whether the other fields need a column that the table must have. */
export const needsColumn = (kind: string): boolean => COLUMNS.includes(kind);

/** Whether each field goes into the column with its name. */
export const hasOwnColumns = (kind: string, look: Look): boolean =>
  kind === 'clickhouse' && (look.fields.trim() === '.' || look.names !== '' || look.resource !== '');

/** Whether logs have names there that can be other ones: in a JSON object, or next to the text. */
export const takesNames = (kind: string, isJson: boolean, look: Look): boolean =>
  OBJECTS.includes(kind) ||
  FLAT.includes(kind) ||
  hasOwnColumns(kind, look) ||
  (needsColumn(kind) && kind !== 'clickhouse') ||
  ([...LINES, ...MESSAGES].includes(kind) && isJson) ||
  (kind === 'splunk_hec' && look.fields !== 'none');

/** Whether logs are JSON there, so that the time can be a number and some fields an object of their own. */
export const isObject = (kind: string, isJson: boolean): boolean =>
  [...OBJECTS, ...FLAT, ...COLUMNS].includes(kind) || ([...LINES, ...MESSAGES].includes(kind) && isJson);

/** The places that the other fields of a log can go to, or nothing if there is no choice. */
export function fieldPlaces(kind: string, isJson: boolean, now: string): [string, string][] {
  const none: [string, string] = ['none', 'Leave them out'];
  const beside = 'Next to the text';
  if (FLAT.includes(kind)) return [['usual', beside], none];
  if (kind === 'postgres') return [['usual', 'In the column attributes'], none];
  if (kind === 'logscale') return [['usual', 'In attributes'], none];
  if (kind === 'splunk_hec' && !isJson) return [['usual', 'As indexed fields'], none];
  if (kind === 'loki' && !isJson) {
    return [
      ['usual', 'Leave them out'],
      [METADATA, 'With each line, as structured metadata'],
    ];
  }
  const isLine = LINES.includes(kind);
  if (!OBJECTS.includes(kind) && !(isJson && (isLine || MESSAGES.includes(kind)))) return [];
  const all: [string, string][] = isLine
    ? [['usual', beside], ['attributes', 'In an object called attributes']]
    : [['usual', 'In an object called attributes'], ['.', beside]];
  if (kind === 'loki') all.push([METADATA, 'With each line, as structured metadata']);
  const isOwn = ![...all.map(([place]) => place), '.', 'attributes', METADATA, 'none'].includes(now);
  return isOwn ? [...all, [now, `In an object called ${now}`], none] : [...all, none];
}

/** The table that ClickHouse needs. Nothing when names or columns are not the usual ones. */
export function clickhouseTable(name: string, look: Look): string {
  if (hasOwnColumns('clickhouse', look) || look.time) return '';
  const columns = [
    'timestamp_ns UInt64',
    'severity_num UInt8',
    'severity LowCardinality(String)',
    'service LowCardinality(String)',
    'body String',
    ...(['usual', 'none'].includes(look.fields) ? [] : [`${look.fields} Map(String, String)`]),
  ];
  return `CREATE TABLE ${name} (\n  ${columns.join(',\n  ')}\n) ENGINE = MergeTree\nORDER BY (service, timestamp_ns);`;
}

const toLines = (pairs: unknown): string =>
  isTable(pairs as TomlTable)
    ? Object.entries(pairs as TomlTable)
        .map(([name, value]) => `${name} = ${String(value)}`)
        .join('\n')
    : '';

const linesIn = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

/** The first line that is not `name = value`. */
export const wrongLine = (text: string): string | undefined =>
  linesIn(text).find((line) => line.indexOf('=') < 1);

function pairsIn(text: string): [string, string][] {
  return linesIn(text).flatMap((line): [string, string][] => {
    const at = line.indexOf('=');
    return at < 1 ? [] : [[line.slice(0, at).trim(), line.slice(at + 1).trim()]];
  });
}

/** What `entry` says. */
export function lookOf(entry: TomlTable): Look {
  const { attributes_field: fields, names, labels, source, sourcetype, time_format: time, resource_field: resource } = entry;
  const text = (v: unknown) => (typeof v === 'string' ? v : '');
  const place = typeof fields === 'string' ? fields.trim() || 'none' : 'usual';
  return {
    fields: place,
    names: toLines(names),
    labels: toLines(labels),
    source: text(source),
    sourcetype: text(sourcetype),
    resource: text(resource).trim(),
    time: text(time).trim() === 'iso' ? '' : text(time).trim(),
    isUpToToken: [source, sourcetype].some((v) => typeof v === 'string' && !v.trim()),
  };
}

/** The lines for the settings of a destination. */
export function lookLines(kind: string, isJson: boolean, look: Look): string[] {
  const quoted = JSON.stringify;
  const lines: string[] = [];
  const add = (key: string, text: string) => {
    const pairs = pairsIn(text).map(([name, value]) => `${quoted(name)} = ${quoted(value)}`);
    if (pairs.length > 0) lines.push(`${key} = { ${pairs.join(', ')} }`);
  };
  if (needsColumn(kind)) {
    const isSet = !['usual', 'none', ''].includes(look.fields);
    if (isSet) lines.push(`attributes_field = ${quoted(look.fields)}`);
  } else if (
    look.fields !== 'usual' &&
    fieldPlaces(kind, isJson, look.fields).some(([place]) => place === look.fields)
  ) {
    lines.push(`attributes_field = ${quoted(look.fields === 'none' ? '' : look.fields)}`);
  }
  if (look.resource && isObject(kind, isJson)) lines.push(`resource_field = ${quoted(look.resource)}`);
  if (takesNames(kind, isJson, look)) add('names', look.names);
  if (look.time && isObject(kind, isJson)) lines.push(`time_format = ${quoted(look.time)}`);
  if (kind === 'loki') add('labels', look.labels);
  if (kind === 'splunk_hec') {
    for (const key of ['sourcetype', 'source'] as const) {
      const text = look[key].trim();
      if (text || look.isUpToToken) lines.push(`${key} = ${quoted(text)}`);
    }
  }
  return lines;
}
