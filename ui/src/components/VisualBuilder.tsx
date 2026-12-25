import { For, Show, createEffect, createSignal } from 'solid-js';

// ============================================================================
// Public Types & Props
// ============================================================================

export type PiiAction = 'mask' | 'sha256_hash' | 'ff1_encrypt' | 'drop_field';
export type NormalizationSchema = 'ocsf' | 'ecs' | 'cim';

export type TomlScalar = string | number | boolean;
export type TomlValue =
  | TomlScalar
  | TomlValue[]
  | { [key: string]: TomlValue };

export interface PiiModel {
  enabled: boolean;
  default_action: PiiAction;
  detect_email: boolean;
  detect_ssn: boolean;
  detect_credit_card: boolean;
  detect_jwt: boolean;
  detect_ipv4: boolean;
  detect_phone: boolean;
  extra: Record<string, TomlValue>;
}

export interface LogsModel {
  enabled: boolean;
  fold_window: string;
  extra: Record<string, TomlValue>;
}

export interface RouteModel {
  id: number;
  name: string;
  filter: string;
  pipeline: string;
  output: string;
  final_route: boolean;
}

export interface StepModel {
  id: number;
  type: string;
  source?: string;
  headers?: string[];
  delimiter?: string;
  expr?: string;
  drop_on_false?: boolean;
  fields?: string[];
  from?: string;
  to?: string;
  field?: string;
  value?: string;
  schema?: NormalizationSchema;
  rate?: number;
  key_field?: string;
  target_field?: string;
  ip_field?: string;
  pod_field?: string;
  namespace_field?: string;
  prefix?: string;
  include_labels?: string[];
  conn?: string;
  target?: string;
  max_items?: number;
  name?: string;
  window_ms?: number;
  value_field?: string;
  group_by?: string[];
  end_field?: string;
  end_value?: string;
  /** Preserved fields for advanced TransformStep variants not in the core dropdown. */
  extra?: Record<string, TomlValue>;
}

export interface PipelineModel {
  id: number;
  name: string;
  steps: StepModel[];
}

export interface VisualModel {
  hasPiiSection: boolean;
  hasLogsSection: boolean;
  hasPipelinesSection: boolean;
  pii: PiiModel;
  logs: LogsModel;
  pipelinesEnabled: boolean;
  routes: RouteModel[];
  pipelines: PipelineModel[];
  extraPipelines: Record<string, TomlValue>;
  extraSections: Array<{ header: string; lines: string[] }>;
  parseError: string | null;
}

export interface VisualBuilderProps {
  toml: () => string;
  onChangeToml: (nextToml: string) => void;
  onRunPreview: () => void;
}

// ============================================================================
// Constants (Verified against src/pii.rs, src/config.rs, src/pipeline.rs)
// ============================================================================

const PII_ACTIONS: ReadonlyArray<{ value: PiiAction; label: string }> = [
  { value: 'mask', label: 'Mask' },
  { value: 'sha256_hash', label: 'SHA-256 Hash' },
  { value: 'ff1_encrypt', label: 'FF1 Encrypt' },
  { value: 'drop_field', label: 'Drop Field' },
];

type PiiDetectorKey =
  | 'detect_email'
  | 'detect_ssn'
  | 'detect_credit_card'
  | 'detect_jwt'
  | 'detect_ipv4'
  | 'detect_phone';

const PII_DETECTORS: ReadonlyArray<{ key: PiiDetectorKey; label: string }> = [
  { key: 'detect_email', label: 'Email' },
  { key: 'detect_ssn', label: 'SSN' },
  { key: 'detect_credit_card', label: 'Credit Card' },
  { key: 'detect_jwt', label: 'JWT' },
  { key: 'detect_ipv4', label: 'IPv4' },
  { key: 'detect_phone', label: 'Phone' },
];

const FOLD_WINDOWS = ['2s', '5s', '10s', '30s'] as const;

const OUTPUT_SUGGESTIONS = [
  'null',
  'siem',
  'secops',
  'clickhouse',
  'opensearch',
  'cloudwatch_logs',
  'gcp_logging',
  'azure_monitor',
  'otlp_grpc',
  's3_cold',
  'default',
] as const;

const CORE_STEP_TYPES: ReadonlyArray<{
  value: string;
  label: string;
  group: string;
}> = [
  { value: 'parse_json', label: 'parse_json — Parse JSON', group: 'Parse' },
  { value: 'parse_kv', label: 'parse_kv — Parse logfmt / KV', group: 'Parse' },
  { value: 'parse_syslog', label: 'parse_syslog — Parse Syslog', group: 'Parse' },
  { value: 'parse_csv', label: 'parse_csv — Parse CSV', group: 'Parse' },
  { value: 'filter', label: 'filter — Conditional Gate', group: 'Route & Drop' },
  { value: 'sample', label: 'sample — 1-in-N Hash Sample', group: 'Route & Drop' },
  { value: 'drop_event', label: 'drop_event — Drop Event', group: 'Route & Drop' },
  { value: 'drop_fields', label: 'drop_fields — Drop Fields', group: 'Shape' },
  { value: 'keep_fields', label: 'keep_fields — Keep Only Fields', group: 'Shape' },
  { value: 'rename', label: 'rename — Rename Field', group: 'Shape' },
  { value: 'copy_field', label: 'copy_field — Copy Field', group: 'Shape' },
  { value: 'set', label: 'set — Set Field Value', group: 'Shape' },
  { value: 'eval', label: 'eval — Hallow-QL Expression', group: 'Shape' },
  { value: 'unwind', label: 'unwind — Unwind JSON Array', group: 'Shape' },
  { value: 'window_aggregate', label: 'window_aggregate — Tumbling Rollup', group: 'Aggregate' },
  { value: 'correlate', label: 'correlate — Session Correlator', group: 'Aggregate' },
  { value: 'redact_pii', label: 'redact_pii — Run PII Firewall', group: 'Comply' },
  { value: 'normalize_schema', label: 'normalize_schema — OCSF / ECS / CIM', group: 'Comply' },
  { value: 'enrich_k8s', label: 'enrich_k8s — Kubernetes Pod Metadata', group: 'Enrich' },
  { value: 'enrich_cloud_meta', label: 'enrich_cloud_meta — Cloud Instance Meta', group: 'Enrich' },
  { value: 'enrich_redis', label: 'enrich_redis — Redis External Cache', group: 'Enrich' },
  { value: 'enrich_http', label: 'enrich_http — HTTP JSON External Cache', group: 'Enrich' },
  { value: 'serialize_json', label: 'serialize_json — Serialize JSON', group: 'Encode' },
  { value: 'serialize_kv', label: 'serialize_kv — Serialize logfmt', group: 'Encode' },
];

const CORE_STEP_GROUPS = ['Parse', 'Route & Drop', 'Shape', 'Aggregate', 'Comply', 'Enrich', 'Encode'] as const;
const CORE_STEP_SET = new Set(CORE_STEP_TYPES.map((s) => s.value));

const KNOWN_PII_KEYS = new Set([
  'enabled',
  'default_action',
  'detect_email',
  'detect_ssn',
  'detect_credit_card',
  'detect_jwt',
  'detect_ipv4',
  'detect_phone',
]);

const KNOWN_LOGS_KEYS = new Set(['enabled', 'fold_window']);

let nextEntityId = 1;
function allocId(): number {
  const id = nextEntityId;
  nextEntityId += 1;
  return id;
}

function defaultPii(): PiiModel {
  return {
    enabled: false,
    default_action: 'mask',
    detect_email: true,
    detect_ssn: true,
    detect_credit_card: true,
    detect_jwt: true,
    detect_ipv4: false,
    detect_phone: false,
    extra: {},
  };
}

function defaultLogs(): LogsModel {
  return {
    enabled: true,
    fold_window: '5s',
    extra: {},
  };
}

function makeDefaultStep(type: string, id = allocId()): StepModel {
  switch (type) {
    case 'parse_json':
    case 'parse_kv':
    case 'parse_syslog':
      return { id, type, source: '' };
    case 'parse_csv':
      return { id, type, source: '', headers: ['col1', 'col2'], delimiter: ',' };
    case 'filter':
      return { id, type, expr: 'true', drop_on_false: true };
    case 'drop_fields':
    case 'keep_fields':
      return { id, type, fields: ['debug_blob'] };
    case 'rename':
    case 'copy_field':
      return { id, type, from: 'old_field', to: 'new_field' };
    case 'set':
      return { id, type, field: 'env', value: 'prod' };
    case 'eval':
      return { id, type, field: 'normalized_svc', expr: 'lower(trim(service))' };
    case 'unwind':
      return { id, type, field: 'records', target: 'record', max_items: 64 };
    case 'window_aggregate':
      return {
        id,
        type,
        name: 'latency_rollup',
        window_ms: 60000,
        value_field: 'latency_ms',
        group_by: ['service'],
      };
    case 'correlate':
      return {
        id,
        type,
        key_field: 'trace_id',
        window_ms: 30000,
        end_field: 'status',
        end_value: 'closed',
      };
    case 'redact_pii':
    case 'drop_event':
      return { id, type };
    case 'normalize_schema':
      return { id, type, schema: 'ocsf' };
    case 'sample':
      return { id, type, rate: 10, key_field: '' };
    case 'serialize_json':
    case 'serialize_kv':
      return { id, type, target_field: '' };
    case 'enrich_k8s':
      return {
        id,
        type,
        ip_field: 'pod_ip',
        pod_field: '',
        namespace_field: '',
        prefix: 'k8s.',
        include_labels: ['app'],
      };
    case 'enrich_cloud_meta':
      return { id, type, prefix: 'cloud.' };
    case 'enrich_redis':
      return { id, type, conn: 'session_cache', key_field: 'user_id', prefix: 'user.' };
    case 'enrich_http':
      return { id, type, conn: 'asset_api', key_field: 'host', prefix: 'asset.' };
    default:
      return { id, type };
  }
}

// ============================================================================
// Zero-Dependency TOML Tokenizer / Parser (Tailored for HallowConfig)
// ============================================================================

function stripTomlComment(line: string): string {
  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inBasic) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inBasic = false;
      }
      continue;
    }
    if (inLiteral) {
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') {
      inBasic = true;
    } else if (ch === "'") {
      inLiteral = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function delimiterDelta(text: string): number {
  let delta = 0;
  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inBasic) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inBasic = false;
      }
      continue;
    }
    if (inLiteral) {
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') {
      inBasic = true;
    } else if (ch === "'") {
      inLiteral = true;
    } else if (ch === '[' || ch === '{') {
      delta += 1;
    } else if (ch === ']' || ch === '}') {
      delta -= 1;
    }
  }
  return delta;
}

class TomlValueParser {
  private readonly src: string;
  private pos = 0;

  constructor(src: string) {
    this.src = src;
  }

  private skipWs(): void {
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        this.pos += 1;
      } else if (ch === '#') {
        while (this.pos < this.src.length && this.src[this.pos] !== '\n') {
          this.pos += 1;
        }
      } else {
        break;
      }
    }
  }

  parseFullValue(): TomlValue {
    this.skipWs();
    const val = this.parseValue();
    this.skipWs();
    if (this.pos < this.src.length) {
      throw new Error(`unexpected trailing TOML token near "${this.src.slice(this.pos, this.pos + 24)}"`);
    }
    return val;
  }

  private parseValue(): TomlValue {
    this.skipWs();
    if (this.pos >= this.src.length) {
      throw new Error('unexpected end of TOML value');
    }
    const ch = this.src[this.pos];
    if (ch === '"') return this.parseBasicString();
    if (ch === "'") return this.parseLiteralString();
    if (ch === '[') return this.parseArray();
    if (ch === '{') return this.parseInlineTable();

    const start = this.pos;
    while (this.pos < this.src.length && !/[\s,\]}#]/.test(this.src[this.pos])) {
      this.pos += 1;
    }
    const raw = this.src.slice(start, this.pos);
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    const cleaned = raw.replace(/_/g, '');
    if (/^[+-]?\d+$/.test(cleaned)) return Number.parseInt(cleaned, 10);
    if (/^[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(cleaned)) {
      const n = Number.parseFloat(cleaned);
      if (Number.isFinite(n)) return n;
    }
    throw new Error(`unsupported TOML literal "${raw}"`);
  }

  private parseBasicString(): string {
    if (this.src.startsWith('"""', this.pos)) {
      this.pos += 3;
      if (this.src[this.pos] === '\r') this.pos += 1;
      if (this.src[this.pos] === '\n') this.pos += 1;
      let out = '';
      while (this.pos < this.src.length) {
        if (this.src.startsWith('"""', this.pos)) {
          this.pos += 3;
          return out;
        }
        out += this.readEscapedChar();
      }
      throw new Error('unterminated multi-line basic string');
    }
    this.pos += 1;
    let out = '';
    while (this.pos < this.src.length) {
      const ch = this.src[this.pos];
      if (ch === '"') {
        this.pos += 1;
        return out;
      }
      out += this.readEscapedChar();
    }
    throw new Error('unterminated string literal');
  }

  private readEscapedChar(): string {
    const ch = this.src[this.pos];
    if (ch !== '\\') {
      this.pos += 1;
      return ch;
    }
    this.pos += 1;
    const esc = this.src[this.pos];
    this.pos += 1;
    switch (esc) {
      case 'b':
        return '\b';
      case 't':
        return '\t';
      case 'n':
        return '\n';
      case 'f':
        return '\f';
      case 'r':
        return '\r';
      case '"':
        return '"';
      case '\\':
        return '\\';
      case 'u': {
        const hex = this.src.slice(this.pos, this.pos + 4);
        this.pos += 4;
        return String.fromCharCode(Number.parseInt(hex, 16));
      }
      case 'U': {
        const hex = this.src.slice(this.pos, this.pos + 8);
        this.pos += 8;
        return String.fromCodePoint(Number.parseInt(hex, 16));
      }
      default:
        return esc ?? '';
    }
  }

  private parseLiteralString(): string {
    if (this.src.startsWith("'''", this.pos)) {
      this.pos += 3;
      if (this.src[this.pos] === '\r') this.pos += 1;
      if (this.src[this.pos] === '\n') this.pos += 1;
      const end = this.src.indexOf("'''", this.pos);
      if (end === -1) throw new Error('unterminated multi-line literal string');
      const out = this.src.slice(this.pos, end);
      this.pos = end + 3;
      return out;
    }
    this.pos += 1;
    const end = this.src.indexOf("'", this.pos);
    if (end === -1) throw new Error('unterminated literal string');
    const out = this.src.slice(this.pos, end);
    this.pos = end + 1;
    return out;
  }

  private parseArray(): TomlValue[] {
    this.pos += 1; // [
    const items: TomlValue[] = [];
    while (this.pos < this.src.length) {
      this.skipWs();
      if (this.src[this.pos] === ']') {
        this.pos += 1;
        return items;
      }
      items.push(this.parseValue());
      this.skipWs();
      if (this.src[this.pos] === ',') {
        this.pos += 1;
      } else if (this.src[this.pos] !== ']') {
        throw new Error('expected "," or "]" in TOML array');
      }
    }
    throw new Error('unterminated TOML array');
  }

  private parseInlineTable(): { [key: string]: TomlValue } {
    this.pos += 1; // {
    const obj: { [key: string]: TomlValue } = {};
    while (this.pos < this.src.length) {
      this.skipWs();
      if (this.src[this.pos] === '}') {
        this.pos += 1;
        return obj;
      }
      const key = this.parseKey();
      this.skipWs();
      if (this.src[this.pos] !== '=') {
        throw new Error(`expected "=" after key "${key}" in inline table`);
      }
      this.pos += 1;
      obj[key] = this.parseValue();
      this.skipWs();
      if (this.src[this.pos] === ',') {
        this.pos += 1;
      } else if (this.src[this.pos] !== '}') {
        throw new Error('expected "," or "}" in TOML inline table');
      }
    }
    throw new Error('unterminated TOML inline table');
  }

  private parseKey(): string {
    this.skipWs();
    const ch = this.src[this.pos];
    if (ch === '"') return this.parseBasicString();
    if (ch === "'") return this.parseLiteralString();
    const start = this.pos;
    while (this.pos < this.src.length && /[A-Za-z0-9_.-]/.test(this.src[this.pos])) {
      this.pos += 1;
    }
    const key = this.src.slice(start, this.pos);
    if (!key) throw new Error('expected key in TOML inline table');
    return key;
  }
}

function splitAssignment(stmt: string): { key: string; rawVal: string } | null {
  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  for (let i = 0; i < stmt.length; i += 1) {
    const ch = stmt[i];
    if (inBasic) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inBasic = false;
      }
      continue;
    }
    if (inLiteral) {
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') {
      inBasic = true;
    } else if (ch === "'") {
      inLiteral = true;
    } else if (ch === '=') {
      return {
        key: stmt.slice(0, i).trim(),
        rawVal: stmt.slice(i + 1).trim(),
      };
    }
  }
  return null;
}

function isPlainObject(v: TomlValue | undefined): v is { [key: string]: TomlValue } {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asString(v: TomlValue | undefined, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}

function asBool(v: TomlValue | undefined, fallback = false): boolean {
  return typeof v === 'boolean' ? v : fallback;
}

function asStringArray(v: TomlValue | undefined): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === 'string');
}

function parsePiiAction(v: TomlValue | undefined): PiiAction {
  if (typeof v !== 'string') return 'mask';
  const norm = v.trim().toLowerCase();
  if (norm === 'sha256_hash' || norm === 'hash') return 'sha256_hash';
  if (norm === 'ff1_encrypt' || norm === 'encrypt') return 'ff1_encrypt';
  if (norm === 'drop_field') return 'drop_field';
  return 'mask';
}

function parseNormSchema(v: TomlValue | undefined): NormalizationSchema {
  if (typeof v === 'string') {
    const norm = v.trim().toLowerCase();
    if (norm === 'ecs') return 'ecs';
    if (norm === 'cim') return 'cim';
  }
  return 'ocsf';
}

function parseStepObject(obj: { [key: string]: TomlValue }): StepModel {
  const id = allocId();
  const type = asString(obj.type, 'parse_json');
  const rest: Record<string, TomlValue> = {};
  for (const [k, val] of Object.entries(obj)) {
    if (k !== 'type') rest[k] = val;
  }

  switch (type) {
    case 'parse_json':
    case 'parse_kv':
    case 'parse_syslog': {
      const source = asString(rest.source);
      delete rest.source;
      return {
        id,
        type,
        source,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'parse_csv': {
      const source = asString(rest.source);
      const headers = asStringArray(rest.headers);
      const delim = asString(rest.delimiter, ',');
      delete rest.source;
      delete rest.headers;
      delete rest.delimiter;
      return {
        id,
        type,
        source,
        headers,
        delimiter: delim.length > 0 ? delim[0] : ',',
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'filter': {
      const expr = asString(rest.expr, 'true');
      const drop_on_false = asBool(rest.drop_on_false, false);
      delete rest.expr;
      delete rest.drop_on_false;
      return {
        id,
        type,
        expr,
        drop_on_false,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'drop_fields':
    case 'keep_fields': {
      const fields = asStringArray(rest.fields);
      delete rest.fields;
      return {
        id,
        type,
        fields,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'rename':
    case 'copy_field': {
      const from = asString(rest.from);
      const to = asString(rest.to);
      delete rest.from;
      delete rest.to;
      return {
        id,
        type,
        from,
        to,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'set': {
      const field = asString(rest.field);
      const value = asString(rest.value);
      delete rest.field;
      delete rest.value;
      return {
        id,
        type,
        field,
        value,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'eval': {
      const field = asString(rest.field);
      const expr = asString(rest.expr);
      delete rest.field;
      delete rest.expr;
      return {
        id,
        type,
        field,
        expr,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'unwind': {
      const field = asString(rest.field);
      const target = asString(rest.target);
      const rawMax = rest.max_items;
      const max_items =
        typeof rawMax === 'number' && Number.isFinite(rawMax) ? Math.max(1, Math.round(rawMax)) : 64;
      delete rest.field;
      delete rest.target;
      delete rest.max_items;
      return {
        id,
        type,
        field,
        target,
        max_items,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'window_aggregate': {
      const name = asString(rest.name);
      const rawWin = rest.window_ms;
      const window_ms =
        typeof rawWin === 'number' && Number.isFinite(rawWin) ? Math.max(1, Math.round(rawWin)) : 60000;
      const value_field = asString(rest.value_field);
      const group_by = asStringArray(rest.group_by);
      delete rest.name;
      delete rest.window_ms;
      delete rest.value_field;
      delete rest.group_by;
      return {
        id,
        type,
        name,
        window_ms,
        value_field,
        group_by,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'correlate': {
      const key_field = asString(rest.key_field);
      const rawWin = rest.window_ms;
      const window_ms =
        typeof rawWin === 'number' && Number.isFinite(rawWin) ? Math.max(1, Math.round(rawWin)) : 30000;
      const end_field = asString(rest.end_field);
      const end_value = asString(rest.end_value);
      delete rest.key_field;
      delete rest.window_ms;
      delete rest.end_field;
      delete rest.end_value;
      return {
        id,
        type,
        key_field,
        window_ms,
        end_field,
        end_value,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'redact_pii':
    case 'drop_event':
      return {
        id,
        type,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    case 'normalize_schema': {
      const schema = parseNormSchema(rest.schema);
      delete rest.schema;
      return {
        id,
        type,
        schema,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'sample': {
      const rawRate = rest.rate;
      const rateNum = typeof rawRate === 'number' && Number.isFinite(rawRate) ? rawRate : 10;
      const rate = Math.max(1, Math.round(rateNum));
      const key_field = asString(rest.key_field);
      delete rest.rate;
      delete rest.key_field;
      return {
        id,
        type,
        rate,
        key_field,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'serialize_json':
    case 'serialize_kv': {
      const target_field = asString(rest.target_field);
      delete rest.target_field;
      return {
        id,
        type,
        target_field,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'enrich_k8s': {
      const ip_field = asString(rest.ip_field);
      const pod_field = asString(rest.pod_field);
      const namespace_field = asString(rest.namespace_field);
      const prefix = asString(rest.prefix, 'k8s.');
      const include_labels = asStringArray(rest.include_labels);
      delete rest.ip_field;
      delete rest.pod_field;
      delete rest.namespace_field;
      delete rest.prefix;
      delete rest.include_labels;
      return {
        id,
        type,
        ip_field,
        pod_field,
        namespace_field,
        prefix,
        include_labels,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'enrich_cloud_meta': {
      const prefix = asString(rest.prefix, 'cloud.');
      delete rest.prefix;
      return {
        id,
        type,
        prefix,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    case 'enrich_redis':
    case 'enrich_http': {
      const conn = asString(rest.conn);
      const key_field = asString(rest.key_field);
      const prefix = asString(rest.prefix);
      delete rest.conn;
      delete rest.key_field;
      delete rest.prefix;
      return {
        id,
        type,
        conn,
        key_field,
        prefix,
        ...(Object.keys(rest).length > 0 ? { extra: rest } : {}),
      };
    }
    default:
      return {
        id,
        type,
        extra: rest,
      };
  }
}

export function parseVisualModel(toml: string): VisualModel {
  const model: VisualModel = {
    hasPiiSection: false,
    hasLogsSection: false,
    hasPipelinesSection: false,
    pii: defaultPii(),
    logs: defaultLogs(),
    pipelinesEnabled: false,
    routes: [],
    pipelines: [],
    extraPipelines: {},
    extraSections: [],
    parseError: null,
  };

  const lines = toml.split(/\r?\n/);
  let currentSection = '';
  let currentRoute: RouteModel | null = null;
  let currentPipeline: PipelineModel | null = null;
  let extraBlock: { header: string; lines: string[] } | null = null;

  const commitExtra = () => {
    if (extraBlock) {
      // Trim trailing blank lines for deterministic output
      while (extraBlock.lines.length > 0 && extraBlock.lines[extraBlock.lines.length - 1].trim() === '') {
        extraBlock.lines.pop();
      }
      model.extraSections.push(extraBlock);
      extraBlock = null;
    }
  };

  let i = 0;
  try {
    while (i < lines.length) {
      const rawLine = lines[i];
      const noComment = stripTomlComment(rawLine).trim();

      if (noComment === '') {
        if (extraBlock) extraBlock.lines.push(rawLine);
        i += 1;
        continue;
      }

      if (noComment.startsWith('[[')) {
        const end = noComment.indexOf(']]');
        if (end === -1) throw new Error(`malformed array table header: "${noComment}"`);
        commitExtra();
        const header = noComment.slice(2, end).trim();
        currentSection = `[[${header}]]`;
        currentRoute = null;
        currentPipeline = null;

        if (header === 'pipelines.routes') {
          model.hasPipelinesSection = true;
          currentRoute = {
            id: allocId(),
            name: '',
            filter: 'true',
            pipeline: '',
            output: 'default',
            final_route: true,
          };
          model.routes.push(currentRoute);
        } else if (header === 'pipelines.pipelines') {
          model.hasPipelinesSection = true;
          currentPipeline = {
            id: allocId(),
            name: '',
            steps: [],
          };
          model.pipelines.push(currentPipeline);
        } else {
          extraBlock = { header: currentSection, lines: [] };
        }
        i += 1;
        continue;
      }

      if (noComment.startsWith('[')) {
        const end = noComment.indexOf(']');
        if (end === -1) throw new Error(`malformed table header: "${noComment}"`);
        commitExtra();
        const header = noComment.slice(1, end).trim();
        currentSection = `[${header}]`;
        currentRoute = null;
        currentPipeline = null;

        if (header === 'pii') {
          model.hasPiiSection = true;
        } else if (header === 'logs') {
          model.hasLogsSection = true;
        } else if (header === 'pipelines') {
          model.hasPipelinesSection = true;
        } else {
          extraBlock = { header: currentSection, lines: [] };
        }
        i += 1;
        continue;
      }

      if (extraBlock) {
        extraBlock.lines.push(rawLine);
        i += 1;
        continue;
      }

      if (currentSection === '') {
        throw new Error(`unexpected top-level statement outside section: "${noComment}"`);
      }

      // Accumulate multi-line arrays / inline tables
      let stmt = noComment;
      let balance = delimiterDelta(noComment);
      while (balance > 0 && i + 1 < lines.length) {
        i += 1;
        const nextPart = stripTomlComment(lines[i]).trim();
        if (nextPart !== '') {
          stmt += `\n${nextPart}`;
          balance += delimiterDelta(nextPart);
        }
      }
      if (balance !== 0) {
        throw new Error(`unbalanced brackets or braces in "${stmt.slice(0, 48)}"`);
      }

      const assigned = splitAssignment(stmt);
      if (!assigned) {
        throw new Error(`expected key = value near "${stmt.slice(0, 48)}"`);
      }
      const val = new TomlValueParser(assigned.rawVal).parseFullValue();
      const { key } = assigned;

      if (currentSection === '[pii]') {
        if (KNOWN_PII_KEYS.has(key)) {
          switch (key) {
            case 'enabled':
              model.pii.enabled = asBool(val, false);
              break;
            case 'default_action':
              model.pii.default_action = parsePiiAction(val);
              break;
            case 'detect_email':
              model.pii.detect_email = asBool(val, true);
              break;
            case 'detect_ssn':
              model.pii.detect_ssn = asBool(val, true);
              break;
            case 'detect_credit_card':
              model.pii.detect_credit_card = asBool(val, true);
              break;
            case 'detect_jwt':
              model.pii.detect_jwt = asBool(val, true);
              break;
            case 'detect_ipv4':
              model.pii.detect_ipv4 = asBool(val, false);
              break;
            case 'detect_phone':
              model.pii.detect_phone = asBool(val, false);
              break;
          }
        } else {
          model.pii.extra[key] = val;
        }
      } else if (currentSection === '[logs]') {
        if (KNOWN_LOGS_KEYS.has(key)) {
          if (key === 'enabled') model.logs.enabled = asBool(val, true);
          if (key === 'fold_window') model.logs.fold_window = asString(val, '5s');
        } else {
          model.logs.extra[key] = val;
        }
      } else if (currentSection === '[pipelines]') {
        if (key === 'enabled') {
          model.pipelinesEnabled = asBool(val, false);
        } else {
          model.extraPipelines[key] = val;
        }
      } else if (currentRoute) {
        switch (key) {
          case 'name':
            currentRoute.name = asString(val);
            break;
          case 'filter':
            currentRoute.filter = asString(val, 'true');
            break;
          case 'pipeline':
            currentRoute.pipeline = asString(val);
            break;
          case 'output':
            currentRoute.output = asString(val, 'default');
            break;
          case 'final_route':
            currentRoute.final_route = asBool(val, true);
            break;
        }
      } else if (currentPipeline) {
        if (key === 'name') {
          currentPipeline.name = asString(val);
        } else if (key === 'steps' && Array.isArray(val)) {
          currentPipeline.steps = val
            .filter(isPlainObject)
            .map((obj) => parseStepObject(obj));
        }
      }

      i += 1;
    }
    commitExtra();
  } catch (err) {
    model.parseError = err instanceof Error ? err.message : String(err);
  }

  return model;
}

// ============================================================================
// Deterministic TOML Serializer (Strict HallowConfig / deny_unknown_fields)
// ============================================================================

function formatTomlString(s: string): string {
  // Prefer literal single quotes when the string contains double quotes (e.g. filter expressions)
  if (s.includes('"') && !s.includes("'") && !/[\r\n\t]/.test(s)) {
    return `'${s}'`;
  }
  const escaped = s
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
  return `"${escaped}"`;
}

function formatTomlKey(k: string): string {
  return /^[A-Za-z0-9_-]+$/.test(k) ? k : formatTomlString(k);
}

function formatTomlValue(v: TomlValue): string {
  if (typeof v === 'string') return formatTomlString(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return Number.isFinite(v) ? String(v) : '0';
  if (Array.isArray(v)) {
    return `[${v.map((item) => formatTomlValue(item)).join(', ')}]`;
  }
  const entries = Object.entries(v).map(([k, val]) => `${formatTomlKey(k)} = ${formatTomlValue(val)}`);
  return `{ ${entries.join(', ')} }`;
}

function formatStepToml(step: StepModel): string {
  const parts: string[] = [`type = ${formatTomlString(step.type)}`];
  const pushStrIfNonEmpty = (k: string, val: string | undefined) => {
    if (val && val.length > 0) parts.push(`${k} = ${formatTomlString(val)}`);
  };

  switch (step.type) {
    case 'parse_json':
    case 'parse_kv':
    case 'parse_syslog':
      pushStrIfNonEmpty('source', step.source);
      break;
    case 'parse_csv':
      pushStrIfNonEmpty('source', step.source);
      parts.push(`headers = ${formatTomlValue(step.headers ?? [])}`);
      if (step.delimiter && step.delimiter !== ',' && step.delimiter.length > 0) {
        parts.push(`delimiter = ${formatTomlString(step.delimiter[0])}`);
      }
      break;
    case 'filter':
      parts.push(`expr = ${formatTomlString(step.expr ?? 'true')}`);
      if (step.drop_on_false) {
        parts.push('drop_on_false = true');
      }
      break;
    case 'drop_fields':
    case 'keep_fields':
      parts.push(`fields = ${formatTomlValue(step.fields ?? [])}`);
      break;
    case 'rename':
    case 'copy_field':
      parts.push(`from = ${formatTomlString(step.from ?? '')}`);
      parts.push(`to = ${formatTomlString(step.to ?? '')}`);
      break;
    case 'set':
      parts.push(`field = ${formatTomlString(step.field ?? '')}`);
      parts.push(`value = ${formatTomlString(step.value ?? '')}`);
      break;
    case 'eval':
      parts.push(`field = ${formatTomlString(step.field ?? '')}`);
      parts.push(`expr = ${formatTomlString(step.expr ?? '')}`);
      break;
    case 'unwind':
      parts.push(`field = ${formatTomlString(step.field ?? '')}`);
      pushStrIfNonEmpty('target', step.target);
      if (step.max_items && step.max_items !== 64) {
        parts.push(`max_items = ${Math.max(1, Math.round(step.max_items))}`);
      }
      break;
    case 'window_aggregate':
      parts.push(`name = ${formatTomlString(step.name ?? '')}`);
      parts.push(`window_ms = ${Math.max(1, Math.round(step.window_ms ?? 60000))}`);
      parts.push(`value_field = ${formatTomlString(step.value_field ?? '')}`);
      if (step.group_by && step.group_by.length > 0) {
        parts.push(`group_by = ${formatTomlValue(step.group_by)}`);
      }
      break;
    case 'correlate':
      parts.push(`key_field = ${formatTomlString(step.key_field ?? '')}`);
      parts.push(`window_ms = ${Math.max(1, Math.round(step.window_ms ?? 30000))}`);
      pushStrIfNonEmpty('end_field', step.end_field);
      pushStrIfNonEmpty('end_value', step.end_value);
      break;
    case 'redact_pii':
    case 'drop_event':
      break;
    case 'normalize_schema':
      parts.push(`schema = ${formatTomlString(step.schema ?? 'ocsf')}`);
      break;
    case 'sample': {
      const rate = Math.max(1, Math.round(step.rate ?? 10));
      parts.push(`rate = ${rate}`);
      pushStrIfNonEmpty('key_field', step.key_field);
      break;
    }
    case 'serialize_json':
    case 'serialize_kv':
      pushStrIfNonEmpty('target_field', step.target_field);
      break;
    case 'enrich_k8s':
      pushStrIfNonEmpty('ip_field', step.ip_field);
      pushStrIfNonEmpty('pod_field', step.pod_field);
      pushStrIfNonEmpty('namespace_field', step.namespace_field);
      if (step.prefix && step.prefix !== 'k8s.') {
        parts.push(`prefix = ${formatTomlString(step.prefix)}`);
      }
      if (step.include_labels && step.include_labels.length > 0) {
        parts.push(`include_labels = ${formatTomlValue(step.include_labels)}`);
      }
      break;
    case 'enrich_cloud_meta':
      if (step.prefix && step.prefix !== 'cloud.') {
        parts.push(`prefix = ${formatTomlString(step.prefix)}`);
      }
      break;
    case 'enrich_redis':
    case 'enrich_http':
      parts.push(`conn = ${formatTomlString(step.conn ?? '')}`);
      parts.push(`key_field = ${formatTomlString(step.key_field ?? '')}`);
      pushStrIfNonEmpty('prefix', step.prefix);
      break;
    default:
      break;
  }

  if (step.extra) {
    for (const [k, val] of Object.entries(step.extra)) {
      parts.push(`${formatTomlKey(k)} = ${formatTomlValue(val)}`);
    }
  }

  return `{ ${parts.join(', ')} }`;
}

export function serializeVisualModel(m: VisualModel): string {
  const blocks: string[] = [];

  const shouldEmitPii = m.hasPiiSection || m.pii.enabled || Object.keys(m.pii.extra).length > 0;
  if (shouldEmitPii) {
    const lines = [
      '[pii]',
      `enabled = ${m.pii.enabled}`,
      `default_action = ${formatTomlString(m.pii.default_action)}`,
      `detect_email = ${m.pii.detect_email}`,
      `detect_ssn = ${m.pii.detect_ssn}`,
      `detect_credit_card = ${m.pii.detect_credit_card}`,
      `detect_jwt = ${m.pii.detect_jwt}`,
    ];
    if (m.pii.detect_ipv4) lines.push('detect_ipv4 = true');
    if (m.pii.detect_phone) lines.push('detect_phone = true');
    for (const [k, val] of Object.entries(m.pii.extra)) {
      lines.push(`${formatTomlKey(k)} = ${formatTomlValue(val)}`);
    }
    blocks.push(lines.join('\n'));
  }

  const shouldEmitLogs = m.hasLogsSection || Object.keys(m.logs.extra).length > 0;
  if (shouldEmitLogs) {
    const lines = [
      '[logs]',
      `enabled = ${m.logs.enabled}`,
      `fold_window = ${formatTomlString(m.logs.fold_window || '5s')}`,
    ];
    for (const [k, val] of Object.entries(m.logs.extra)) {
      lines.push(`${formatTomlKey(k)} = ${formatTomlValue(val)}`);
    }
    blocks.push(lines.join('\n'));
  }

  const shouldEmitPipelines =
    m.hasPipelinesSection ||
    m.pipelinesEnabled ||
    m.routes.length > 0 ||
    m.pipelines.length > 0 ||
    Object.keys(m.extraPipelines).length > 0;

  if (shouldEmitPipelines) {
    const pLines = ['[pipelines]', `enabled = ${m.pipelinesEnabled}`];
    for (const [k, val] of Object.entries(m.extraPipelines)) {
      pLines.push(`${formatTomlKey(k)} = ${formatTomlValue(val)}`);
    }
    blocks.push(pLines.join('\n'));

    for (const r of m.routes) {
      const rLines = [
        '[[pipelines.routes]]',
        `name = ${formatTomlString(r.name)}`,
        `filter = ${formatTomlString(r.filter)}`,
        `pipeline = ${formatTomlString(r.pipeline)}`,
        `output = ${formatTomlString(r.output || 'default')}`,
      ];
      if (!r.final_route) rLines.push('final_route = false');
      blocks.push(rLines.join('\n'));
    }

    for (const p of m.pipelines) {
      const stepLines = p.steps.map((s) => `  ${formatStepToml(s)}`);
      const plLines = ['[[pipelines.pipelines]]', `name = ${formatTomlString(p.name)}`];
      if (stepLines.length === 0) {
        plLines.push('steps = []');
      } else {
        plLines.push('steps = [', stepLines.join(',\n'), ']');
      }
      blocks.push(plLines.join('\n'));
    }
  }

  for (const sec of m.extraSections) {
    blocks.push([sec.header, ...sec.lines].join('\n'));
  }

  return blocks.length > 0 ? `${blocks.join('\n\n')}\n` : '';
}

// ============================================================================
// Small Helper Component for Smooth Comma-Separated Lists
// ============================================================================

function CommaListInput(props: {
  id: string;
  label: string;
  placeholder: string;
  values: () => string[];
  onChange: (next: string[]) => void;
  onRunPreview: () => void;
}) {
  const [draft, setDraft] = createSignal(props.values().join(', '));
  const [focused, setFocused] = createSignal(false);

  createEffect(() => {
    const ext = props.values().join(', ');
    if (!focused()) {
      setDraft(ext);
    }
  });

  return (
    <input
      id={props.id}
      type="text"
      class="input mono"
      aria-label={props.label}
      placeholder={props.placeholder}
      value={draft()}
      onFocus={() => setFocused(true)}
      onBlur={() => {
        setFocused(false);
        setDraft(props.values().join(', '));
      }}
      onInput={(e) => {
        const raw = e.currentTarget.value;
        setDraft(raw);
        const parsed = raw
          .split(',')
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        props.onChange(parsed);
      }}
      onKeyDown={(e) => {
        if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
          e.preventDefault();
          props.onRunPreview();
        }
      }}
    />
  );
}

// ============================================================================
// Main VisualBuilder Component
// ============================================================================

export default function VisualBuilder(props: VisualBuilderProps) {
  const initialToml = props.toml();
  const initialModel = parseVisualModel(initialToml);
  let lastEmittedToml: string | null = initialToml;
  const [model, setModel] = createSignal<VisualModel>(initialModel);
  const [selectedPipelineId, setSelectedPipelineId] = createSignal<number | null>(
    initialModel.pipelines[0]?.id ?? null,
  );

  createEffect(() => {
    const incoming = props.toml();
    if (incoming === lastEmittedToml) return;
    lastEmittedToml = incoming;
    const parsed = parseVisualModel(incoming);
    setModel(parsed);
    const curSel = selectedPipelineId();
    if (parsed.pipelines.length === 0) {
      setSelectedPipelineId(null);
    } else if (!parsed.pipelines.some((p) => p.id === curSel)) {
      setSelectedPipelineId(parsed.pipelines[0].id);
    }
  });

  function commit(next: VisualModel) {
    setModel(next);
    const serialized = serializeVisualModel(next);
    lastEmittedToml = serialized;
    props.onChangeToml(serialized);
  }

  function handleShortcut(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      props.onRunPreview();
    }
  }

  // ---------- PII & Logs Mutators ----------

  function updatePii(patch: Partial<PiiModel>) {
    const cur = model();
    commit({
      ...cur,
      hasPiiSection: true,
      pii: { ...cur.pii, ...patch },
    });
  }

  function updateLogs(patch: Partial<LogsModel>) {
    const cur = model();
    commit({
      ...cur,
      hasLogsSection: true,
      logs: { ...cur.logs, ...patch },
    });
  }

  const foldWindowOptions = () => {
    const cur = model().logs.fold_window;
    const opts: string[] = [...FOLD_WINDOWS];
    if (cur && !opts.includes(cur)) opts.push(cur);
    return opts;
  };

  // ---------- Route Mutators ----------

  function togglePipelinesEnabled(enabled: boolean) {
    const cur = model();
    commit({
      ...cur,
      hasPipelinesSection: true,
      pipelinesEnabled: enabled,
    });
  }

  function addRoute() {
    const cur = model();
    let pipelines = cur.pipelines;
    let nextSel = selectedPipelineId();
    if (pipelines.length === 0) {
      const created: PipelineModel = {
        id: allocId(),
        name: 'main',
        steps: [makeDefaultStep('parse_json')],
      };
      pipelines = [created];
      nextSel = created.id;
    }
    const targetPipeline =
      pipelines.find((p) => p.id === nextSel)?.name ?? pipelines[0].name;
    const newRoute: RouteModel = {
      id: allocId(),
      name: `route-${cur.routes.length + 1}`,
      filter: 'true',
      pipeline: targetPipeline,
      output: 'siem',
      final_route: true,
    };
    setSelectedPipelineId(nextSel);
    commit({
      ...cur,
      hasPipelinesSection: true,
      pipelinesEnabled: true,
      pipelines,
      routes: [...cur.routes, newRoute],
    });
  }

  function updateRoute(id: number, patch: Partial<RouteModel>) {
    const cur = model();
    commit({
      ...cur,
      routes: cur.routes.map((r) => (r.id === id ? { ...r, ...patch } : r)),
    });
  }

  function moveRoute(index: number, delta: -1 | 1) {
    const cur = model();
    const target = index + delta;
    if (target < 0 || target >= cur.routes.length) return;
    const next = [...cur.routes];
    [next[index], next[target]] = [next[target], next[index]];
    commit({ ...cur, routes: next });
  }

  function removeRoute(id: number) {
    const cur = model();
    commit({
      ...cur,
      routes: cur.routes.filter((r) => r.id !== id),
    });
  }

  // ---------- Pipeline Mutators ----------

  const activePipeline = () => {
    const cur = model();
    const sel = selectedPipelineId();
    return cur.pipelines.find((p) => p.id === sel) ?? cur.pipelines[0] ?? null;
  };

  function addPipeline() {
    const cur = model();
    const existing = new Set(cur.pipelines.map((p) => p.name));
    let n = cur.pipelines.length + 1;
    let name = `pipeline_${n}`;
    while (existing.has(name)) {
      n += 1;
      name = `pipeline_${n}`;
    }
    const created: PipelineModel = {
      id: allocId(),
      name,
      steps: [makeDefaultStep('parse_json')],
    };
    setSelectedPipelineId(created.id);
    commit({
      ...cur,
      hasPipelinesSection: true,
      pipelinesEnabled: true,
      pipelines: [...cur.pipelines, created],
    });
  }

  function renamePipeline(id: number, nextName: string) {
    const cur = model();
    const target = cur.pipelines.find((p) => p.id === id);
    if (!target) return;
    const oldName = target.name;
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) => (p.id === id ? { ...p, name: nextName } : p)),
      routes: cur.routes.map((r) =>
        r.pipeline === oldName ? { ...r, pipeline: nextName } : r,
      ),
    });
  }

  function removePipeline(id: number) {
    const cur = model();
    const remaining = cur.pipelines.filter((p) => p.id !== id);
    setSelectedPipelineId(remaining[0]?.id ?? null);
    commit({
      ...cur,
      pipelines: remaining,
    });
  }

  // ---------- Step Mutators ----------

  function addStep(pipelineId: number) {
    const cur = model();
    const step = makeDefaultStep('drop_fields');
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) =>
        p.id === pipelineId ? { ...p, steps: [...p.steps, step] } : p,
      ),
    });
  }

  function replaceStepType(pipelineId: number, stepId: number, nextType: string) {
    const cur = model();
    const replacement = makeDefaultStep(nextType, stepId);
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) =>
        p.id === pipelineId
          ? {
              ...p,
              steps: p.steps.map((s) => (s.id === stepId ? replacement : s)),
            }
          : p,
      ),
    });
  }

  function updateStep(pipelineId: number, stepId: number, patch: Partial<StepModel>) {
    const cur = model();
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) =>
        p.id === pipelineId
          ? {
              ...p,
              steps: p.steps.map((s) => (s.id === stepId ? { ...s, ...patch } : s)),
            }
          : p,
      ),
    });
  }

  function moveStep(pipelineId: number, index: number, delta: -1 | 1) {
    const cur = model();
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) => {
        if (p.id !== pipelineId) return p;
        const target = index + delta;
        if (target < 0 || target >= p.steps.length) return p;
        const steps = [...p.steps];
        [steps[index], steps[target]] = [steps[target], steps[index]];
        return { ...p, steps };
      }),
    });
  }

  function removeStep(pipelineId: number, stepId: number) {
    const cur = model();
    commit({
      ...cur,
      pipelines: cur.pipelines.map((p) =>
        p.id === pipelineId
          ? { ...p, steps: p.steps.filter((s) => s.id !== stepId) }
          : p,
      ),
    });
  }

  const pipelineNames = () => model().pipelines.map((p) => p.name);

  return (
    <div class="vb-root">
      <Show when={model().parseError}>
        {(err) => (
          <div class="vb-error" role="alert">
            <span>
              Unable to parse current TOML: <strong>{err()}</strong>. Fix syntax in Policy TOML or
              start from a clean builder state.
            </span>
            <button
              type="button"
              class="btn btn-xs"
              onClick={() =>
                commit({
                  hasPiiSection: true,
                  hasLogsSection: false,
                  hasPipelinesSection: false,
                  pii: { ...defaultPii(), enabled: true },
                  logs: defaultLogs(),
                  pipelinesEnabled: false,
                  routes: [],
                  pipelines: [],
                  extraPipelines: {},
                  extraSections: [],
                  parseError: null,
                })
              }
            >
              Reset Builder
            </button>
          </div>
        )}
      </Show>

      {/* 1. Compliance & Folding Bar */}
      <section class="panel vb-section" aria-label="Compliance and log folding">
        <div class="panel-head">
          <div class="row">
            <span class={`dot ${model().pii.enabled ? 'dot-ok' : 'dot-muted'}`} />
            <span class="panel-title">Compliance &amp; Folding</span>
          </div>
          <div class="row">
            <span class="muted">Live TOML sync</span>
            <button
              type="button"
              class="btn btn-xs btn-primary"
              onClick={() => props.onRunPreview()}
            >
              Run Preview
            </button>
          </div>
        </div>

        <div class="panel-body">
          <div class="between">
            <div class="row">
              <label class="vb-toggle" for="vb-pii-enabled">
                <input
                  id="vb-pii-enabled"
                  type="checkbox"
                  checked={model().pii.enabled}
                  onChange={(e) => updatePii({ enabled: e.currentTarget.checked })}
                />
                <span>PII Firewall</span>
              </label>

              <label for="vb-pii-action" class="sr-only">
                Default PII action
              </label>
              <select
                id="vb-pii-action"
                class="select"
                value={model().pii.default_action}
                onChange={(e) =>
                  updatePii({ default_action: e.currentTarget.value as PiiAction })
                }
              >
                <For each={PII_ACTIONS}>
                  {(opt) => <option value={opt.value}>{opt.label}</option>}
                </For>
              </select>
            </div>

            <div class="row" role="group" aria-label="PII detectors">
              <For each={PII_DETECTORS}>
                {(det) => (
                  <button
                    type="button"
                    class="vb-chip"
                    aria-pressed={model().pii[det.key]}
                    onClick={() => updatePii({ [det.key]: !model().pii[det.key] })}
                  >
                    {det.label}
                  </button>
                )}
              </For>
            </div>
          </div>

          <div class="between">
            <div class="row">
              <label class="vb-toggle" for="vb-logs-enabled">
                <input
                  id="vb-logs-enabled"
                  type="checkbox"
                  checked={model().logs.enabled}
                  onChange={(e) => updateLogs({ enabled: e.currentTarget.checked })}
                />
                <span>Drain Log Folding</span>
              </label>

              <label for="vb-fold-window" class="muted">
                Window
              </label>
              <select
                id="vb-fold-window"
                class="select"
                value={model().logs.fold_window}
                onChange={(e) => updateLogs({ fold_window: e.currentTarget.value })}
              >
                <For each={foldWindowOptions()}>
                  {(w) => <option value={w}>{w}</option>}
                </For>
              </select>
            </div>

            <div class="row">
              <label class="vb-toggle" for="vb-pipelines-enabled">
                <input
                  id="vb-pipelines-enabled"
                  type="checkbox"
                  checked={model().pipelinesEnabled}
                  onChange={(e) => togglePipelinesEnabled(e.currentTarget.checked)}
                />
                <span>Pipelines Active</span>
              </label>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Routes ([[pipelines.routes]]) */}
      <section class="panel vb-section" aria-label="Routes">
        <div class="panel-head">
          <div class="row">
            <span class="panel-title">Routes</span>
            <span class="tag">{model().routes.length}</span>
          </div>
          <button type="button" class="btn btn-xs" onClick={addRoute}>
            + Add Route
          </button>
        </div>

        <div class="panel-body">
          <datalist id="vb-output-list">
            <For each={OUTPUT_SUGGESTIONS}>{(o) => <option value={o} />}</For>
          </datalist>

          <Show
            when={model().routes.length > 0}
            fallback={
              <div class="empty">
                No routes configured. Events pass directly to PII &amp; Drain folding unless a route
                matches.
              </div>
            }
          >
            <For each={model().routes}>
              {(route, idx) => {
                const isOrphan = () =>
                  route.pipeline.trim() === '' || !pipelineNames().includes(route.pipeline);
                return (
                  <div class="vb-card">
                    <div class="between">
                      <div class="row">
                        <span class="vb-step-idx">#{idx() + 1}</span>
                        <span class="tag tag-info">→ {route.output || 'default'}</span>
                        <Show when={isOrphan()}>
                          <span class="tag tag-danger">Unknown pipeline</span>
                        </Show>
                      </div>
                      <div class="vb-actions">
                        <button
                          type="button"
                          class="btn btn-xs btn-ghost"
                          aria-label={`Move route ${route.name || idx() + 1} up`}
                          disabled={idx() === 0}
                          onClick={() => moveRoute(idx(), -1)}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs btn-ghost"
                          aria-label={`Move route ${route.name || idx() + 1} down`}
                          disabled={idx() === model().routes.length - 1}
                          onClick={() => moveRoute(idx(), 1)}
                        >
                          ↓
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs btn-danger"
                          aria-label={`Remove route ${route.name || idx() + 1}`}
                          onClick={() => removeRoute(route.id)}
                        >
                          Remove
                        </button>
                      </div>
                    </div>

                    <div class="vb-grid-2">
                      <div class="field">
                        <label for={`vb-route-name-${route.id}`}>Route Name</label>
                        <input
                          id={`vb-route-name-${route.id}`}
                          class="input mono"
                          type="text"
                          value={route.name}
                          placeholder="drop-healthchecks"
                          onInput={(e) => updateRoute(route.id, { name: e.currentTarget.value })}
                          onKeyDown={handleShortcut}
                        />
                      </div>
                      <div class="field">
                        <label for={`vb-route-output-${route.id}`}>Output Destination</label>
                        <input
                          id={`vb-route-output-${route.id}`}
                          class="input mono"
                          type="text"
                          list="vb-output-list"
                          value={route.output}
                          placeholder="null | siem | secops | clickhouse"
                          onInput={(e) => updateRoute(route.id, { output: e.currentTarget.value })}
                          onKeyDown={handleShortcut}
                        />
                      </div>
                    </div>

                    <div class="vb-grid-2">
                      <div class="field">
                        <label for={`vb-route-filter-${route.id}`}>Filter Expression</label>
                        <input
                          id={`vb-route-filter-${route.id}`}
                          class="input mono"
                          type="text"
                          value={route.filter}
                          placeholder='body contains "/healthz" || severity >= 17'
                          onInput={(e) => updateRoute(route.id, { filter: e.currentTarget.value })}
                          onKeyDown={handleShortcut}
                        />
                      </div>
                      <div class="field">
                        <label for={`vb-route-pipe-${route.id}`}>Target Pipeline</label>
                        <select
                          id={`vb-route-pipe-${route.id}`}
                          class="select mono"
                          value={route.pipeline}
                          onChange={(e) =>
                            updateRoute(route.id, { pipeline: e.currentTarget.value })
                          }
                        >
                          <Show when={isOrphan() && route.pipeline !== ''}>
                            <option value={route.pipeline}>{route.pipeline} (missing)</option>
                          </Show>
                          <Show when={model().pipelines.length === 0}>
                            <option value="">No pipelines</option>
                          </Show>
                          <For each={model().pipelines}>
                            {(p) => <option value={p.name}>{p.name}</option>}
                          </For>
                        </select>
                      </div>
                    </div>
                  </div>
                );
              }}
            </For>
          </Show>
        </div>
      </section>

      {/* 3. Pipelines ([[pipelines.pipelines]]) */}
      <section class="panel vb-section" aria-label="Pipelines">
        <div class="panel-head">
          <div class="row">
            <span class="panel-title">Pipelines</span>
            <span class="tag">{model().pipelines.length}</span>
          </div>
          <div class="row">
            <button type="button" class="btn btn-xs" onClick={addPipeline}>
              + New Pipeline
            </button>
            <Show when={activePipeline()}>
              {(ap) => (
                <button
                  type="button"
                  class="btn btn-xs btn-danger"
                  onClick={() => removePipeline(ap().id)}
                >
                  Remove Pipeline
                </button>
              )}
            </Show>
          </div>
        </div>

        <div class="panel-body">
          <Show
            when={model().pipelines.length > 0}
            fallback={
              <div class="empty">
                No pipelines defined. Click <strong>+ New Pipeline</strong> to build an ordered
                transform chain.
              </div>
            }
          >
            <div class="vb-tabs" role="tablist" aria-label="Pipeline definitions">
              <For each={model().pipelines}>
                {(p) => (
                  <button
                    type="button"
                    role="tab"
                    class="seg-btn"
                    aria-selected={activePipeline()?.id === p.id}
                    onClick={() => setSelectedPipelineId(p.id)}
                  >
                    {p.name || '(unnamed)'} ({p.steps.length})
                  </button>
                )}
              </For>
            </div>

            <Show when={activePipeline()}>
              {(pl) => (
                <>
                  <div class="between">
                    <div class="field" style="flex: 1 1 180px">
                      <label for={`vb-pipe-name-${pl().id}`}>Pipeline Name</label>
                      <input
                        id={`vb-pipe-name-${pl().id}`}
                        class="input mono"
                        type="text"
                        value={pl().name}
                        placeholder="clean_siem"
                        onInput={(e) => renamePipeline(pl().id, e.currentTarget.value)}
                        onKeyDown={handleShortcut}
                      />
                    </div>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onClick={() => addStep(pl().id)}
                    >
                      + Add Step
                    </button>
                  </div>

                  <Show
                    when={pl().steps.length > 0}
                    fallback={
                      <div class="empty">
                        Empty pipeline. Click <strong>+ Add Step</strong> to append a transform.
                      </div>
                    }
                  >
                    <For each={pl().steps}>
                      {(step, sIdx) => (
                        <>
                          <Show when={sIdx() > 0}>
                            <div class="vb-flow-connector" aria-hidden="true">
                              ↓
                            </div>
                          </Show>
                          <div class="vb-card">
                            <div class="vb-step-row">
                              <span class="vb-step-idx">{sIdx() + 1}</span>
                              <label for={`vb-step-type-${step.id}`} class="sr-only">
                                Step {sIdx() + 1} type
                              </label>
                              <select
                                id={`vb-step-type-${step.id}`}
                                class="select mono"
                                value={step.type}
                                onChange={(e) =>
                                  replaceStepType(pl().id, step.id, e.currentTarget.value)
                                }
                              >
                                <For each={CORE_STEP_GROUPS}>
                                  {(grp) => (
                                    <optgroup label={grp}>
                                      <For each={CORE_STEP_TYPES.filter((t) => t.group === grp)}>
                                        {(t) => <option value={t.value}>{t.label}</option>}
                                      </For>
                                    </optgroup>
                                  )}
                                </For>
                                <Show when={!CORE_STEP_SET.has(step.type)}>
                                  <optgroup label="Advanced (preserved)">
                                    <option value={step.type}>{step.type}</option>
                                  </optgroup>
                                </Show>
                              </select>
                              <div class="vb-actions">
                                <button
                                  type="button"
                                  class="btn btn-xs btn-ghost"
                                  aria-label={`Move step ${sIdx() + 1} up`}
                                  disabled={sIdx() === 0}
                                  onClick={() => moveStep(pl().id, sIdx(), -1)}
                                >
                                  ↑
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs btn-ghost"
                                  aria-label={`Move step ${sIdx() + 1} down`}
                                  disabled={sIdx() === pl().steps.length - 1}
                                  onClick={() => moveStep(pl().id, sIdx(), 1)}
                                >
                                  ↓
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs btn-danger"
                                  aria-label={`Remove step ${sIdx() + 1}`}
                                  onClick={() => removeStep(pl().id, step.id)}
                                >
                                  ×
                                </button>
                              </div>
                            </div>

                            {/* Step-specific parameter controls */}
                            <Show
                              when={
                                step.type === 'parse_json' ||
                                step.type === 'parse_kv' ||
                                step.type === 'parse_syslog'
                              }
                            >
                              <div class="field">
                                <label for={`vb-src-${step.id}`}>
                                  Source Field (optional, defaults to body)
                                </label>
                                <input
                                  id={`vb-src-${step.id}`}
                                  class="input mono"
                                  type="text"
                                  value={step.source ?? ''}
                                  placeholder="body"
                                  onInput={(e) =>
                                    updateStep(pl().id, step.id, { source: e.currentTarget.value })
                                  }
                                  onKeyDown={handleShortcut}
                                />
                              </div>
                            </Show>

                            <Show when={step.type === 'parse_csv'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-csv-hdr-${step.id}`}>
                                    Headers (comma-separated)
                                  </label>
                                  <CommaListInput
                                    id={`vb-csv-hdr-${step.id}`}
                                    label="CSV headers"
                                    placeholder="ts, level, msg"
                                    values={() => step.headers ?? []}
                                    onChange={(headers) =>
                                      updateStep(pl().id, step.id, { headers })
                                    }
                                    onRunPreview={props.onRunPreview}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-csv-delim-${step.id}`}>
                                    Delimiter (1 char)
                                  </label>
                                  <input
                                    id={`vb-csv-delim-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    maxLength={1}
                                    value={step.delimiter ?? ','}
                                    placeholder=","
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        delimiter: e.currentTarget.value || ',',
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'filter'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-flt-expr-${step.id}`}>Filter Expression</label>
                                  <input
                                    id={`vb-flt-expr-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.expr ?? ''}
                                    placeholder='severity >= 13 || body contains "error"'
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { expr: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <span class="muted">When false</span>
                                  <label class="vb-toggle" for={`vb-flt-drop-${step.id}`}>
                                    <input
                                      id={`vb-flt-drop-${step.id}`}
                                      type="checkbox"
                                      checked={Boolean(step.drop_on_false)}
                                      onChange={(e) =>
                                        updateStep(pl().id, step.id, {
                                          drop_on_false: e.currentTarget.checked,
                                        })
                                      }
                                    />
                                    <span>
                                      Drop event (<code>drop_on_false</code>)
                                    </span>
                                  </label>
                                </div>
                              </div>
                            </Show>

                            <Show
                              when={step.type === 'drop_fields' || step.type === 'keep_fields'}
                            >
                              <div class="field">
                                <label for={`vb-flds-${step.id}`}>
                                  Fields (comma-separated)
                                </label>
                                <CommaListInput
                                  id={`vb-flds-${step.id}`}
                                  label="Fields list"
                                  placeholder="debug_blob, raw_headers"
                                  values={() => step.fields ?? []}
                                  onChange={(fields) => updateStep(pl().id, step.id, { fields })}
                                  onRunPreview={props.onRunPreview}
                                />
                              </div>
                            </Show>

                            <Show when={step.type === 'rename' || step.type === 'copy_field'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-from-${step.id}`}>From Field</label>
                                  <input
                                    id={`vb-from-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.from ?? ''}
                                    placeholder="src_ip"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { from: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-to-${step.id}`}>To Field</label>
                                  <input
                                    id={`vb-to-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.to ?? ''}
                                    placeholder="client.ip"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { to: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'set'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-set-field-${step.id}`}>Field</label>
                                  <input
                                    id={`vb-set-field-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.field ?? ''}
                                    placeholder="env"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { field: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-set-val-${step.id}`}>
                                    Value (literal or &#36;&#123;field&#125;)
                                  </label>
                                  <input
                                    id={`vb-set-val-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.value ?? ''}
                                    placeholder="prod"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { value: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'eval'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-eval-field-${step.id}`}>Target Field</label>
                                  <input
                                    id={`vb-eval-field-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.field ?? ''}
                                    placeholder="normalized_svc"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { field: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-eval-expr-${step.id}`}>Hallow-QL Expression</label>
                                  <input
                                    id={`vb-eval-expr-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.expr ?? ''}
                                    placeholder='lower(trim(service)) + ":" + sha256(user_id)'
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { expr: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'unwind'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-unw-field-${step.id}`}>Array Field</label>
                                  <input
                                    id={`vb-unw-field-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.field ?? ''}
                                    placeholder="records"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { field: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-unw-tgt-${step.id}`}>Item Target Field</label>
                                  <input
                                    id={`vb-unw-tgt-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.target ?? ''}
                                    placeholder="record"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { target: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'window_aggregate'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-win-name-${step.id}`}>Metric Prefix</label>
                                  <input
                                    id={`vb-win-name-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.name ?? ''}
                                    placeholder="latency_rollup"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, { name: e.currentTarget.value })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-win-val-${step.id}`}>Numeric Value Field</label>
                                  <input
                                    id={`vb-win-val-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.value_field ?? ''}
                                    placeholder="latency_ms"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        value_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-win-ms-${step.id}`}>Window (ms)</label>
                                  <input
                                    id={`vb-win-ms-${step.id}`}
                                    class="input mono"
                                    type="number"
                                    min="100"
                                    step="1000"
                                    value={step.window_ms ?? 60000}
                                    onInput={(e) => {
                                      const n = Number.parseInt(e.currentTarget.value, 10);
                                      updateStep(pl().id, step.id, {
                                        window_ms: Number.isFinite(n) && n >= 1 ? n : 60000,
                                      });
                                    }}
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-win-grp-${step.id}`}>Group By Fields</label>
                                  <CommaListInput
                                    id={`vb-win-grp-${step.id}`}
                                    label="Window group by fields"
                                    placeholder="service, region"
                                    values={() => step.group_by ?? []}
                                    onChange={(group_by) =>
                                      updateStep(pl().id, step.id, { group_by })
                                    }
                                    onRunPreview={props.onRunPreview}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'correlate'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-cor-key-${step.id}`}>Session Key Field</label>
                                  <input
                                    id={`vb-cor-key-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.key_field ?? ''}
                                    placeholder="trace_id"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        key_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-cor-ms-${step.id}`}>Inactivity Window (ms)</label>
                                  <input
                                    id={`vb-cor-ms-${step.id}`}
                                    class="input mono"
                                    type="number"
                                    min="100"
                                    step="1000"
                                    value={step.window_ms ?? 30000}
                                    onInput={(e) => {
                                      const n = Number.parseInt(e.currentTarget.value, 10);
                                      updateStep(pl().id, step.id, {
                                        window_ms: Number.isFinite(n) && n >= 1 ? n : 30000,
                                      });
                                    }}
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-cor-ef-${step.id}`}>End Marker Field</label>
                                  <input
                                    id={`vb-cor-ef-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.end_field ?? ''}
                                    placeholder="status"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        end_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-cor-ev-${step.id}`}>End Marker Value</label>
                                  <input
                                    id={`vb-cor-ev-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.end_value ?? ''}
                                    placeholder="closed"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        end_value: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show when={step.type === 'normalize_schema'}>
                              <div class="field">
                                <label for={`vb-schema-${step.id}`}>Target Schema</label>
                                <select
                                  id={`vb-schema-${step.id}`}
                                  class="select mono"
                                  value={step.schema ?? 'ocsf'}
                                  onChange={(e) =>
                                    updateStep(pl().id, step.id, {
                                      schema: e.currentTarget.value as NormalizationSchema,
                                    })
                                  }
                                >
                                  <option value="ocsf">ocsf — Open Cybersecurity Schema</option>
                                  <option value="ecs">ecs — Elastic Common Schema</option>
                                  <option value="cim">cim — Splunk CIM</option>
                                </select>
                              </div>
                            </Show>

                            <Show when={step.type === 'sample'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-samp-rate-${step.id}`}>
                                    Rate (keep 1 in N events)
                                  </label>
                                  <input
                                    id={`vb-samp-rate-${step.id}`}
                                    class="input mono"
                                    type="number"
                                    min="1"
                                    step="1"
                                    value={step.rate ?? 10}
                                    onInput={(e) => {
                                      const n = Number.parseInt(e.currentTarget.value, 10);
                                      updateStep(pl().id, step.id, {
                                        rate: Number.isFinite(n) && n >= 1 ? n : 1,
                                      });
                                    }}
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-samp-key-${step.id}`}>
                                    Key Field (optional)
                                  </label>
                                  <input
                                    id={`vb-samp-key-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    value={step.key_field ?? ''}
                                    placeholder="trace_id"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        key_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                            </Show>

                            <Show
                              when={
                                step.type === 'serialize_json' || step.type === 'serialize_kv'
                              }
                            >
                              <div class="field">
                                <label for={`vb-ser-tgt-${step.id}`}>
                                  Target Field (optional, defaults to body)
                                </label>
                                <input
                                  id={`vb-ser-tgt-${step.id}`}
                                  class="input mono"
                                  type="text"
                                  value={step.target_field ?? ''}
                                  placeholder="body"
                                  onInput={(e) =>
                                    updateStep(pl().id, step.id, {
                                      target_field: e.currentTarget.value,
                                    })
                                  }
                                  onKeyDown={handleShortcut}
                                />
                              </div>
                            </Show>

                            <Show when={step.type === 'enrich_k8s'}>
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-k8s-ip-${step.id}`}>Pod IP Field</label>
                                  <input
                                    id={`vb-k8s-ip-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.ip_field ?? ''}
                                    placeholder="pod_ip"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        ip_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-k8s-pod-${step.id}`}>Pod Name Field</label>
                                  <input
                                    id={`vb-k8s-pod-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.pod_field ?? ''}
                                    placeholder="pod_name"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        pod_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-k8s-ns-${step.id}`}>Namespace Field</label>
                                  <input
                                    id={`vb-k8s-ns-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.namespace_field ?? ''}
                                    placeholder="namespace"
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        namespace_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-k8s-pfx-${step.id}`}>Field Prefix</label>
                                  <input
                                    id={`vb-k8s-pfx-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.prefix ?? 'k8s.'}
                                    placeholder="k8s."
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        prefix: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                              <div class="field">
                                <label for={`vb-k8s-lbl-${step.id}`}>
                                  Include Pod Labels (comma-separated, or <code>*</code>)
                                </label>
                                <CommaListInput
                                  id={`vb-k8s-lbl-${step.id}`}
                                  label="Kubernetes labels"
                                  placeholder="app, team, *"
                                  values={() => step.include_labels ?? []}
                                  onChange={(include_labels) =>
                                    updateStep(pl().id, step.id, { include_labels })
                                  }
                                  onRunPreview={props.onRunPreview}
                                />
                              </div>
                            </Show>

                            <Show when={step.type === 'enrich_cloud_meta'}>
                              <div class="field">
                                <label for={`vb-cloud-pfx-${step.id}`}>Field Prefix</label>
                                <input
                                  id={`vb-cloud-pfx-${step.id}`}
                                  class="input mono"
                                  type="text"
                                  autocorrect="off"
                                  autocapitalize="none"
                                  spellcheck={false}
                                  value={step.prefix ?? 'cloud.'}
                                  placeholder="cloud."
                                  onInput={(e) =>
                                    updateStep(pl().id, step.id, {
                                      prefix: e.currentTarget.value,
                                    })
                                  }
                                  onKeyDown={handleShortcut}
                                />
                              </div>
                            </Show>

                            <Show
                              when={step.type === 'enrich_redis' || step.type === 'enrich_http'}
                            >
                              <div class="vb-grid-2">
                                <div class="field">
                                  <label for={`vb-ae-conn-${step.id}`}>
                                    {step.type === 'enrich_redis'
                                      ? 'Redis Connector Name'
                                      : 'HTTP Connector Name'}
                                  </label>
                                  <input
                                    id={`vb-ae-conn-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.conn ?? ''}
                                    placeholder={
                                      step.type === 'enrich_redis' ? 'session_cache' : 'asset_api'
                                    }
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        conn: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                                <div class="field">
                                  <label for={`vb-ae-key-${step.id}`}>Lookup Key Field</label>
                                  <input
                                    id={`vb-ae-key-${step.id}`}
                                    class="input mono"
                                    type="text"
                                    autocorrect="off"
                                    autocapitalize="none"
                                    spellcheck={false}
                                    value={step.key_field ?? ''}
                                    placeholder={
                                      step.type === 'enrich_redis' ? 'user_id' : 'host'
                                    }
                                    onInput={(e) =>
                                      updateStep(pl().id, step.id, {
                                        key_field: e.currentTarget.value,
                                      })
                                    }
                                    onKeyDown={handleShortcut}
                                  />
                                </div>
                              </div>
                              <div class="field">
                                <label for={`vb-ae-pfx-${step.id}`}>
                                  Target Field Prefix (optional)
                                </label>
                                <input
                                  id={`vb-ae-pfx-${step.id}`}
                                  class="input mono"
                                  type="text"
                                  autocorrect="off"
                                  autocapitalize="none"
                                  spellcheck={false}
                                  value={step.prefix ?? ''}
                                  placeholder={step.type === 'enrich_redis' ? 'user.' : 'asset.'}
                                  onInput={(e) =>
                                    updateStep(pl().id, step.id, {
                                      prefix: e.currentTarget.value,
                                    })
                                  }
                                  onKeyDown={handleShortcut}
                                />
                              </div>
                            </Show>

                            <Show when={step.type === 'redact_pii'}>
                              <span class="muted">
                                Runs Hallow&apos;s single-pass PII firewall using the{' '}
                                <code>[pii]</code> rules above.
                              </span>
                            </Show>

                            <Show when={step.type === 'drop_event'}>
                              <span class="muted">
                                Marks matching events dropped and halts remaining steps.
                              </span>
                            </Show>

                            <Show when={!CORE_STEP_SET.has(step.type)}>
                              <span class="muted">
                                Advanced step preserved verbatim — edit parameters in{' '}
                                <strong>Policy TOML</strong>.
                              </span>
                            </Show>
                          </div>
                        </>
                      )}
                    </For>
                  </Show>
                </>
              )}
            </Show>
          </Show>
        </div>
      </section>
    </div>
  );
}
