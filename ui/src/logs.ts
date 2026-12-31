import type {
  CapturedEvent,
  ColdAlertRule,
  SavedLakeQuery,
  SearchHit,
  SearchStatsRow,
  SearchTimechartBucket,
} from './api.ts';
import { startNs } from './stored.ts';

export type TimeRangeId = 'live' | '15m' | '1h' | '24h' | '7d' | 'custom';

export interface TimeOption {
  id: TimeRangeId;
  title: string;
  minutes: number;
}

/** Time choices in the top bar. */
export const LOG_TIMES: readonly TimeOption[] = [
  { id: 'live', title: 'Live', minutes: 0 },
  { id: '15m', title: 'Last 15 minutes', minutes: 15 },
  { id: '1h', title: 'Last hour', minutes: 60 },
  { id: '24h', title: 'Last 24 hours', minutes: 24 * 60 },
  { id: '7d', title: 'Last 7 days', minutes: 7 * 24 * 60 },
  { id: 'custom', title: 'Own times', minutes: 0 },
];

export interface QueryPreset {
  id: string;
  label: string;
  signal: 'logs' | 'traces' | 'metrics' | 'all';
  query: string;
}

/** Ready-made search queries that people can try with one click. */
export const PIPE_PRESETS: readonly QueryPreset[] = [
  {
    id: 'stats_p95',
    label: 'Slowest services',
    signal: 'traces',
    query:
      'signal=traces | stats count(), avg(duration_ms), p95(duration_ms) by service | sort -count | limit 20',
  },
  {
    id: 'timechart_1m',
    label: 'Logs per minute',
    signal: 'logs',
    query: '| timechart span=1m count() by service',
  },
  {
    id: 'error_spike',
    label: 'Errors by service',
    signal: 'logs',
    query:
      'severity>=ERROR | timechart span=1m count() by service | stats count() by service | sort -count | limit 20',
  },
  {
    id: 'metrics_avg',
    label: 'Metric averages',
    signal: 'metrics',
    query:
      'signal=metrics | stats count(), avg(metric_value), max(metric_value) by metric | sort -avg_metric_value | limit 20',
  },
];

export const CONDITION_OP_SYMBOLS: Record<ColdAlertRule['condition_op'], string> = {
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  eq: '=',
};

export const SERIES_COLORS = [
  'var(--series-0)',
  'var(--series-1)',
  'var(--series-2)',
  'var(--series-3)',
  'var(--series-4)',
  'var(--series-5)',
  'var(--series-6)',
] as const;

const MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
] as const;

const SHORT_MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;

const pad2 = (v: number): string => String(v).padStart(2, '0');
const pad3 = (v: number): string => String(v).padStart(3, '0');

/** Start and end of a search, in nanoseconds and milliseconds. */
export interface TimeBounds {
  fromNs?: string;
  toNs?: string;
  fromMs?: number;
  toMs?: number;
  error?: string;
}

/** Converts a chosen time range into nanosecond bounds for `/api/v1/search`. */
export function timeBoundsNs(
  range: TimeRangeId,
  nowMs: number,
  customFrom = '',
  customTo = '',
): TimeBounds {
  if (range === 'live') return {};
  if (range === 'custom') {
    const fromRaw = customFrom.trim();
    const toRaw = customTo.trim();
    const fromMs = fromRaw ? Date.parse(fromRaw) : undefined;
    const toMs = toRaw ? Date.parse(toRaw) : undefined;
    if (fromRaw && (fromMs === undefined || !Number.isFinite(fromMs))) {
      return { error: 'Enter a valid start time.' };
    }
    if (toRaw && (toMs === undefined || !Number.isFinite(toMs))) {
      return { error: 'Enter a valid end time.' };
    }
    if (fromMs !== undefined && toMs !== undefined && fromMs > toMs) {
      return { error: 'Start time must be before end time.' };
    }
    return {
      fromMs,
      toMs,
      fromNs: fromMs !== undefined ? `${Math.round(fromMs)}000000` : undefined,
      toNs: toMs !== undefined ? `${Math.round(toMs)}000000` : undefined,
    };
  }
  const opt = LOG_TIMES.find((t) => t.id === range);
  if (!opt || opt.minutes <= 0) return {};
  return {
    fromMs: Math.round(nowMs - opt.minutes * 60_000),
    toMs: Math.round(nowMs),
    fromNs: startNs(nowMs, opt.minutes),
  };
}

/** Formats milliseconds for a `<input type="datetime-local">` field in local time. */
export function toLocalInputValue(ms: number): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

/** Short UTC clock time (`10:42`), with day and month when the span covers more than a day. */
export function fmtClockNs(ns: number, includeDate = false): string {
  if (!Number.isFinite(ns) || ns <= 0) return '';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '';
  const hhmm = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
  if (!includeDate) return hhmm;
  return `${d.getUTCDate()} ${SHORT_MONTHS[d.getUTCMonth()]}, ${hhmm}`;
}

/** Full readable UTC timestamp, like `31 December 2026, 10:42:36.118`. */
export function fmtFullDateTimeNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '—';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '—';
  const date = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  const time = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}.${pad3(d.getUTCMilliseconds())}`;
  return `${date}, ${time}`;
}

/** UTC `HH:MM:SS` for the timechart X-axis. */
export function fmtAxisTimeNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '';
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
}

/** UTC `HH:MM:SS` for alert last-run timestamps. */
export function fmtTimeMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return 'Never';
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return 'Never';
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
}

/** Formats numbers in stats tables and alert conditions. */
export function fmtStatValue(v: number): string {
  if (!Number.isFinite(v)) return '—';
  if (Math.abs(v - Math.round(v)) < 1e-6) {
    return Math.round(v).toLocaleString('en-US');
  }
  if (Math.abs(v) >= 1000) {
    return v.toLocaleString('en-US', { maximumFractionDigits: 1 });
  }
  return v.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
}

const groupedNum = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
const shortNum = (n: number): string =>
  n >= 100 ? groupedNum.format(n) : String(Number(n.toPrecision(2)));

/** Plain-English count: `"12 million logs"`, `"1 log"`, `"4,200 logs"`. */
export function fmtLogCount(n: number, noun = 'log', plural = 'logs'): string {
  if (!Number.isFinite(n) || n <= 0) return `0 ${plural}`;
  if (n === 1) return `1 ${noun}`;
  if (n >= 1e9) return `${shortNum(n / 1e9)} billion ${plural}`;
  if (n >= 1e6) return `${shortNum(n / 1e6)} million ${plural}`;
  return `${groupedNum.format(Math.round(n))} ${plural}`;
}

/** Round a chart maximum up so that it and its half are easy to read. */
export function niceMax(v: number, least = 4): number {
  if (v <= least) return least;
  const mag = 10 ** Math.floor(Math.log10(v));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * mag >= v) ?? 10;
  return step * mag;
}

// ============================================================================
// Unified log entries (live stream and full copy)
// ============================================================================

export interface LogEntry {
  key: string;
  source: 'live' | 'search';
  timestampNs: number;
  signal: string;
  service: string;
  severity: number;
  severityText: string;
  statusCode: number;
  body: string;
  rawBytes: number;
  attributes: Record<string, string>;
  worker?: string;
  group?: string;
  traceId?: string;
  spanId?: string;
  spanName?: string;
  durationNs?: number;
  metricName?: string;
  metricValue?: number | null;
  sourceFile?: string;
}

function parseAttributesJson(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '{}') return {};
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (v === null || v === undefined) continue;
      out[k] = typeof v === 'string' ? v : JSON.stringify(v);
    }
    return out;
  } catch {
    return {};
  }
}

export function entryFromLive(ev: CapturedEvent): LogEntry {
  return {
    key: `live:${ev.worker ?? ''}:${ev.seq}:${ev.timestamp_ns}`,
    source: 'live',
    timestampNs: ev.timestamp_ns,
    signal: ev.signal || 'logs',
    service: ev.service || '',
    severity: ev.severity,
    severityText: '',
    statusCode: 0,
    body: ev.body ?? '',
    rawBytes: ev.raw_bytes,
    attributes: ev.attributes ?? {},
    worker: ev.worker,
    group: ev.group,
  };
}

export function entryFromHit(hit: SearchHit, index: number): LogEntry {
  return {
    key: `hit:${index}:${hit.timestamp_ns}:${hit.service_name}:${hit.span_id}`,
    source: 'search',
    timestampNs: hit.timestamp_ns,
    signal: hit.signal || 'logs',
    service: hit.service_name || '',
    severity: hit.severity_number,
    severityText: hit.severity_text || '',
    statusCode: hit.status_code,
    body: hit.body ?? '',
    rawBytes: (hit.body ?? '').length,
    attributes: parseAttributesJson(hit.attributes_json || ''),
    traceId: hit.trace_id || undefined,
    spanId: hit.span_id || undefined,
    spanName: hit.span_name || undefined,
    durationNs: hit.duration_ns || undefined,
    metricName: hit.metric_name || undefined,
    metricValue: hit.metric_value,
    sourceFile: hit.source_file || undefined,
  };
}

/** Converts any log entry into the shape expected by the Rules preview. */
export function toCapturedEvent(entry: LogEntry): CapturedEvent {
  return {
    seq: 0,
    timestamp_ns: entry.timestampNs,
    signal: entry.signal,
    service: entry.service,
    severity: entry.severity,
    body: entry.body || entry.spanName || entry.metricName || '',
    raw_bytes: entry.rawBytes,
    attributes: entry.attributes,
    worker: entry.worker,
    group: entry.group,
  };
}

export interface SeverityInfo {
  label: string;
  level: 'danger' | 'warn' | 'normal';
  queryExpr: string;
}

/** Sentence-case severity label and tone for a log, trace or metric. */
export function severityInfo(
  entry: Pick<LogEntry, 'signal' | 'severity' | 'severityText' | 'statusCode'>,
): SeverityInfo {
  if (entry.signal === 'traces') {
    return entry.statusCode === 2
      ? { label: 'Error', level: 'danger', queryExpr: 'status=error' }
      : { label: 'OK', level: 'normal', queryExpr: '' };
  }
  if (entry.signal === 'metrics') {
    return { label: 'Metric', level: 'normal', queryExpr: '' };
  }
  if (entry.severity >= 21) return { label: 'Fatal', level: 'danger', queryExpr: 'severity>=FATAL' };
  if (entry.severity >= 17) return { label: 'Error', level: 'danger', queryExpr: 'severity>=ERROR' };
  if (entry.severity >= 13) return { label: 'Warning', level: 'warn', queryExpr: 'severity>=WARN' };
  if (entry.severity >= 9) return { label: 'Info', level: 'normal', queryExpr: 'severity>=INFO' };
  return { label: 'Debug', level: 'normal', queryExpr: 'severity>=DEBUG' };
}

/** Single-line mono preview shown in the dense list. */
export function linePreview(entry: LogEntry): string {
  if (entry.signal === 'traces') {
    const name = entry.spanName || entry.body || '(span)';
    if (entry.durationNs && entry.durationNs > 0) {
      return `${name}  ${(entry.durationNs / 1_000_000).toFixed(1)} ms`;
    }
    return name;
  }
  if (entry.signal === 'metrics') {
    const name = entry.metricName || entry.body || '(metric)';
    return entry.metricValue !== null && entry.metricValue !== undefined
      ? `${name}=${entry.metricValue}`
      : name;
  }
  return entry.body.replace(/\s+/g, ' ').trim();
}

// ============================================================================
// Field extraction for the side panel
// ============================================================================

export interface LogField {
  key: string;
  value: string;
  /** Filter added to the search box on click. Empty for display-only fields. */
  filterExpr: string;
}

const KV_PAIR_RE =
  /(?:^|\s)([A-Za-z_][A-Za-z0-9_.:-]*)=("((?:\\.|[^"\\])*)"|'([^']*)'|([^\s,;]+))/g;

/** Extracts key-value pairs from a JSON or logfmt/key=value log body. */
export function parseBodyFields(body: string): [string, string][] {
  const trimmed = body.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed) as unknown;
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        const out: [string, string][] = [];
        for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
          if (v === null || v === undefined) continue;
          out.push([k, typeof v === 'string' ? v : JSON.stringify(v)]);
        }
        return out;
      }
    } catch {
      // Fall back to key=value scanning
    }
  }
  const out: [string, string][] = [];
  const seen = new Set<string>();
  KV_PAIR_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = KV_PAIR_RE.exec(trimmed)) !== null) {
    const key = match[1];
    if (seen.has(key)) continue;
    const rawVal =
      match[3] !== undefined
        ? match[3].replace(/\\(["\\])/g, '$1')
        : (match[4] ?? match[5] ?? '');
    if (rawVal === '') continue;
    seen.add(key);
    out.push([key, rawVal]);
  }
  return out;
}

/** Ordered list of fields shown in the right-hand side panel. */
export function fieldsOf(entry: LogEntry): LogField[] {
  const fields: LogField[] = [];
  const seen = new Set<string>();
  const add = (key: string, value: string, filterExpr: string) => {
    const k = key.trim();
    if (!k || value === '' || seen.has(k.toLowerCase())) return;
    seen.add(k.toLowerCase());
    fields.push({ key: k, value, filterExpr });
  };

  for (const [k, v] of Object.entries(entry.attributes)) {
    add(k, v, formatFieldTerm(k, v));
  }
  for (const [k, v] of parseBodyFields(entry.body)) {
    add(k, v, formatFieldTerm(k, v));
  }
  if (entry.service) {
    add('service', entry.service, formatFieldTerm('service', entry.service));
  }
  if (entry.signal === 'logs') {
    const sev = severityInfo(entry);
    add('level', sev.label.toLowerCase(), sev.queryExpr);
  }
  if (entry.traceId) {
    add('trace_id', entry.traceId, formatFieldTerm('trace_id', entry.traceId));
  }
  if (entry.spanName) {
    add('span_name', entry.spanName, formatFieldTerm('span_name', entry.spanName));
  }
  if (entry.spanId) {
    add('span_id', entry.spanId, '');
  }
  if (entry.signal === 'traces' && entry.durationNs && entry.durationNs > 0) {
    add('duration', `${(entry.durationNs / 1_000_000).toFixed(2)} ms`, '');
  }
  if (entry.signal === 'metrics' && entry.metricName) {
    add('metric', entry.metricName, formatFieldTerm('metric', entry.metricName));
    if (entry.metricValue !== null && entry.metricValue !== undefined) {
      add('value', String(entry.metricValue), '');
    }
  }
  if (entry.worker) {
    add('machine', entry.group ? `${entry.worker} (${entry.group})` : entry.worker, '');
  }
  if (entry.sourceFile) {
    add('file', entry.sourceFile, '');
  }
  return fields;
}

// ============================================================================
// Query building, splitting and live filtering
// ============================================================================

const PIPE_STAGE_RE =
  /^\|\s*(stats|timechart|sort|limit|where|top|rare|head|tail|fields|eval|dedup|rename|table|rex|count)\b/i;

const PREDICATE_RE = /^([A-Za-z_][A-Za-z0-9_.:-]*)(!=|>=|<=|!~|=|>|<|~)(.*)$/;

const SAFE_BARE_VAL_RE = /^[A-Za-z0-9_./:*@-]+$/;

/** Escapes special regular-expression characters so text matches literally. */
export function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Keeps a valid regular expression as-is, and escapes broken syntax so searches do not fail. */
function safeRegex(text: string): string {
  try {
    new RegExp(text);
    return text;
  } catch {
    return escapeRegex(text);
  }
}

/** Formats a `key=value` search term, quoting values with spaces or punctuation. */
export function formatFieldTerm(key: string, value: string): string {
  const cleanKey = key.trim();
  if (SAFE_BARE_VAL_RE.test(value)) return `${cleanKey}=${value}`;
  const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `${cleanKey}="${escaped}"`;
}

/** Finds the byte index of the first pipe stage outside quotes, or -1. */
function findPipeStage(input: string): number {
  let quote = '';
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i += 1;
      } else if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '|' && PIPE_STAGE_RE.test(input.slice(i))) {
      return i;
    }
  }
  return -1;
}

interface SearchToken {
  raw: string;
  quoted: boolean;
  unquoted: string;
}

function tokenizeFilter(head: string): SearchToken[] {
  const tokens: SearchToken[] = [];
  let i = 0;
  const n = head.length;
  while (i < n) {
    while (i < n && /\s/.test(head[i])) i += 1;
    if (i >= n) break;
    const start = i;
    if (head[i] === '"' || head[i] === "'") {
      const q = head[i];
      i += 1;
      let inner = '';
      while (i < n && head[i] !== q) {
        if (head[i] === '\\' && q === '"' && i + 1 < n) {
          inner += head[i + 1];
          i += 2;
        } else {
          inner += head[i];
          i += 1;
        }
      }
      if (i < n && head[i] === q) i += 1;
      tokens.push({ raw: head.slice(start, i), quoted: true, unquoted: inner });
      continue;
    }
    let quote = '';
    while (i < n) {
      const ch = head[i];
      if (quote) {
        if (ch === '\\' && quote === '"') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = '';
        i += 1;
        continue;
      }
      if (/\s/.test(ch)) break;
      if (ch === '"' || ch === "'") quote = ch;
      i += 1;
    }
    const raw = head.slice(start, i);
    tokens.push({ raw, quoted: false, unquoted: raw });
  }
  return tokens;
}

/** Adds a filter expression before any pipe stages, skipping duplicates. */
export function addFieldToQuery(current: string, expr: string): string {
  const term = expr.trim();
  if (!term) return current;
  const trimmed = current.trim();
  if (!trimmed) return term;
  const pipeIdx = findPipeStage(trimmed);
  const head = pipeIdx >= 0 ? trimmed.slice(0, pipeIdx).trim() : trimmed;
  const tail = pipeIdx >= 0 ? trimmed.slice(pipeIdx).trim() : '';
  const existing = tokenizeFilter(head).map((t) => t.raw);
  if (existing.includes(term)) return trimmed;
  const nextHead = head ? `${head} ${term}` : term;
  return tail ? `${nextHead} ${tail}` : nextHead;
}

export interface SplitSearch {
  /** Field predicates and pipe stages for `/api/v1/search`'s `query`. */
  query: string;
  /** Plain text or regular expression for `/api/v1/search`'s `body_regex`. */
  bodyRegex: string;
}

/** Splits free-form search bar input into structured `query` and `body_regex`. */
export function splitSearchInput(raw: string): SplitSearch {
  const trimmed = raw.trim();
  if (!trimmed) return { query: '', bodyRegex: '' };

  const pipeIdx = findPipeStage(trimmed);
  const head = pipeIdx >= 0 ? trimmed.slice(0, pipeIdx).trim() : trimmed;
  const tail = pipeIdx >= 0 ? trimmed.slice(pipeIdx).trim() : '';

  const tokens = tokenizeFilter(head);
  const hasPredicate = tokens.some((t) => !t.quoted && PREDICATE_RE.test(t.raw));

  const queryParts: string[] = [];
  const bareTokens: SearchToken[] = [];

  for (const tok of tokens) {
    const isPred = !tok.quoted && PREDICATE_RE.test(tok.raw);
    const isBool = hasPredicate && !tok.quoted && /^(?:AND|OR|NOT)$/i.test(tok.raw);
    if (isPred || isBool) {
      queryParts.push(tok.raw);
    } else {
      bareTokens.push(tok);
    }
  }

  const queryHead = queryParts.join(' ');
  const query = [queryHead, tail].filter(Boolean).join(' ');

  if (bareTokens.length === 0) return { query, bodyRegex: '' };
  if (bareTokens.every((t) => !t.quoted)) {
    return { query, bodyRegex: safeRegex(bareTokens.map((t) => t.raw).join(' ')) };
  }
  const parts = bareTokens.map((t) => (t.quoted ? escapeRegex(t.unquoted) : safeRegex(t.raw)));
  return { query, bodyRegex: parts.join('.*') };
}

/** The search as it is sent. Without an order of its own, the newest logs come first. */
export function withNewestFirst(query: string): string {
  return findPipeStage(query) >= 0 ? query : `${query} | sort -timestamp`.trim();
}

/** Lengths of time that the search can count logs in, in seconds */
const SPANS: [name: string, seconds: number][] = [
  ['10s', 10],
  ['30s', 30],
  ['1m', 60],
  ['5m', 300],
  ['15m', 900],
  ['30m', 1800],
  ['1h', 3600],
  ['6h', 21_600],
  ['1d', 86_400],
];
const MOST_BARS = 90;

/** What to ask for, to count all logs that a search finds over its time. */
export function countSearch(
  raw: string,
  fromMs: number,
  toMs: number,
): SplitSearch & { spanMs: number } {
  const pipe = findPipeStage(raw.trim());
  const { query, bodyRegex } = splitSearchInput(pipe >= 0 ? raw.trim().slice(0, pipe) : raw);
  const seconds = Math.max(1, (toMs - fromMs) / 1000);
  const [name, span] = SPANS.find(([, s]) => seconds / s <= MOST_BARS) ?? SPANS[SPANS.length - 1];
  return {
    query: `${query} | timechart span=${name} count() by severity`.trim(),
    bodyRegex,
    spanMs: span * 1000,
  };
}

export interface LivePredicate {
  key: string;
  op: string;
  value: string;
}

export interface ParsedLiveInput {
  service: string;
  severity: number;
  signal: string;
  text: string;
  predicates: LivePredicate[];
}

function unquoteVal(v: string): string {
  if (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))) {
    return v.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  return v;
}

function parseSeverityValue(raw: string): number {
  const upper = raw.trim().toUpperCase();
  if (upper === 'FATAL') return 21;
  if (upper === 'ERROR' || upper === 'ERR') return 17;
  if (upper === 'WARN' || upper === 'WARNING') return 13;
  if (upper === 'INFO') return 9;
  if (upper === 'DEBUG' || upper === 'TRACE') return 1;
  const num = Number(upper);
  return Number.isFinite(num) && num > 0 ? num : 0;
}

/** Translates the search bar into live-stream filters and client-side field predicates. */
export function parseLiveInput(raw: string): ParsedLiveInput {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { service: '', severity: 0, signal: '', text: '', predicates: [] };
  }
  const pipeIdx = findPipeStage(trimmed);
  const head = pipeIdx >= 0 ? trimmed.slice(0, pipeIdx).trim() : trimmed;
  const tokens = tokenizeFilter(head);

  let service = '';
  let severity = 0;
  let signal = '';
  const predicates: LivePredicate[] = [];
  const bareTokens: SearchToken[] = [];

  for (const tok of tokens) {
    const match = !tok.quoted ? PREDICATE_RE.exec(tok.raw) : null;
    if (match) {
      const key = match[1];
      const op = match[2];
      const value = unquoteVal(match[3]);
      const lower = key.toLowerCase();
      if (lower === 'service' && op === '=') {
        service = value;
      } else if ((lower === 'severity' || lower === 'level') && (op === '>=' || op === '=')) {
        const parsed = parseSeverityValue(value);
        if (parsed > 0) severity = parsed;
      } else if (lower === 'signal' && op === '=' && (value === 'logs' || value === 'traces')) {
        signal = value;
      } else if (value !== '') {
        predicates.push({ key, op, value });
      }
    } else if (!tok.quoted && /^(?:AND|OR)$/i.test(tok.raw) && (service || severity || predicates.length > 0)) {
      // Skip boolean connector in live mode
    } else {
      bareTokens.push(tok);
    }
  }

  let text = '';
  if (bareTokens.length > 0) {
    text = bareTokens.every((t) => !t.quoted)
      ? safeRegex(bareTokens.map((t) => t.raw).join(' '))
      : bareTokens.map((t) => (t.quoted ? escapeRegex(t.unquoted) : safeRegex(t.raw))).join('.*');
  }

  return { service, severity, signal, text, predicates };
}

function wildcardMatches(actual: string, pattern: string): boolean {
  const a = actual.toLowerCase();
  const p = pattern.toLowerCase();
  if (!p.includes('*')) return a === p;
  const re = new RegExp(`^${p.split('*').map(escapeRegex).join('.*')}$`);
  return re.test(a);
}

/** Evaluates extra `field=value` predicates on a live log entry. */
export function matchesLivePredicates(
  entry: LogEntry,
  predicates: readonly LivePredicate[],
): boolean {
  if (predicates.length === 0) return true;
  let bodyFields: Map<string, string> | null = null;
  const valueOf = (key: string): string | undefined => {
    const lower = key.toLowerCase();
    for (const [k, v] of Object.entries(entry.attributes)) {
      if (k.toLowerCase() === lower) return v;
    }
    if (!bodyFields) {
      bodyFields = new Map(parseBodyFields(entry.body).map(([k, v]) => [k.toLowerCase(), v]));
    }
    return bodyFields.get(lower);
  };

  for (const pred of predicates) {
    const actual = valueOf(pred.key);
    if (pred.op === '!=') {
      if (actual !== undefined && wildcardMatches(actual, pred.value)) return false;
      continue;
    }
    if (actual === undefined) return false;
    if (pred.op === '=') {
      if (!wildcardMatches(actual, pred.value)) return false;
    } else if (pred.op === '~') {
      if (!new RegExp(safeRegex(pred.value), 'i').test(actual)) return false;
    } else if (pred.op === '!~') {
      if (new RegExp(safeRegex(pred.value), 'i').test(actual)) return false;
    } else {
      const aNum = Number(actual);
      const bNum = Number(pred.value);
      if (!Number.isFinite(aNum) || !Number.isFinite(bNum)) return false;
      if (pred.op === '>' && !(aNum > bNum)) return false;
      if (pred.op === '>=' && !(aNum >= bNum)) return false;
      if (pred.op === '<' && !(aNum < bNum)) return false;
      if (pred.op === '<=' && !(aNum <= bNum)) return false;
    }
  }
  return true;
}

/** Builds a "Show logs like this" search from an entry's service and leading text. */
export function similarQuery(entry: Pick<LogEntry, 'service' | 'body' | 'signal' | 'spanName' | 'metricName'>): string {
  const parts: string[] = [];
  if (entry.service.trim()) {
    parts.push(formatFieldTerm('service', entry.service.trim()));
  }
  const sourceText =
    entry.signal === 'traces'
      ? (entry.spanName || entry.body || '')
      : entry.signal === 'metrics'
        ? (entry.metricName || entry.body || '')
        : (entry.body || '');
  const clean = sourceText.replace(/\s+/g, ' ').trim();
  if (clean) {
    let prefix = clean.slice(0, 42);
    if (clean.length > 42) {
      const lastSpace = prefix.lastIndexOf(' ');
      if (lastSpace >= 12) prefix = prefix.slice(0, lastSpace);
    }
    prefix = prefix.trim();
    if (prefix) {
      const escaped = prefix.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      parts.push(`"${escaped}"`);
    }
  }
  return parts.join(' ');
}

// ============================================================================
// Small histogram over time (errors in red at bottom, rest grey)
// ============================================================================

export interface HistogramBar {
  startNs: number;
  endNs: number;
  total: number;
  errors: number;
}

export interface HistogramModel {
  bars: HistogramBar[];
  maxTotal: number;
  startNs: number;
  endNs: number;
}

/** Buckets log entries across time for the compact top histogram. */
export function buildHistogram(
  entries: readonly LogEntry[],
  bucketCount = 60,
  rangeStartMs?: number,
  rangeEndMs?: number,
): HistogramModel {
  const count = Math.max(1, Math.round(bucketCount));
  let minNs = Number.POSITIVE_INFINITY;
  let maxNs = 0;

  for (const e of entries) {
    if (Number.isFinite(e.timestampNs) && e.timestampNs > 0) {
      if (e.timestampNs < minNs) minNs = e.timestampNs;
      if (e.timestampNs > maxNs) maxNs = e.timestampNs;
    }
  }

  const startFromRange =
    rangeStartMs !== undefined && Number.isFinite(rangeStartMs) ? rangeStartMs * 1_000_000 : undefined;
  const endFromRange =
    rangeEndMs !== undefined && Number.isFinite(rangeEndMs) ? rangeEndMs * 1_000_000 : undefined;

  let startNsVal = startFromRange ?? (Number.isFinite(minNs) ? minNs : 0);
  let endNsVal = endFromRange ?? maxNs;

  if (Number.isFinite(minNs) && (startNsVal === 0 || minNs < startNsVal)) startNsVal = minNs;
  if (maxNs > endNsVal) endNsVal = maxNs;
  if (endNsVal <= startNsVal) endNsVal = startNsVal + 1_000_000_000;

  const span = endNsVal - startNsVal;
  const step = span / count;
  const bars: HistogramBar[] = Array.from({ length: count }, (_, i) => ({
    startNs: Math.round(startNsVal + i * step),
    endNs: Math.round(startNsVal + (i + 1) * step),
    total: 0,
    errors: 0,
  }));

  for (const e of entries) {
    if (!Number.isFinite(e.timestampNs) || e.timestampNs <= 0) continue;
    const rawIdx = Math.floor(((e.timestampNs - startNsVal) / span) * count);
    const idx = Math.max(0, Math.min(count - 1, rawIdx));
    bars[idx].total += 1;
    if (severityInfo(e).level === 'danger') {
      bars[idx].errors += 1;
    }
  }

  const maxTotal = bars.reduce((m, b) => Math.max(m, b.total), 0);
  return { bars, maxTotal, startNs: startNsVal, endNs: endNsVal };
}

/** The same from counts that the search made over all logs it found. */
export function histogramFrom(
  counts: readonly SearchTimechartBucket[],
  spanMs: number,
  fromMs: number,
  toMs: number,
): HistogramModel {
  const spanNs = spanMs * 1_000_000;
  const first = Math.floor((fromMs * 1_000_000) / spanNs) * spanNs;
  const bars: HistogramBar[] = [];
  for (let start = first; start < toMs * 1_000_000 && bars.length < 2 * MOST_BARS; start += spanNs) {
    bars.push({ startNs: start, endNs: start + spanNs, total: 0, errors: 0 });
  }
  for (const c of counts) {
    const bar = bars[Math.round((c.bucket_start_ns - first) / spanNs)];
    if (!bar) continue;
    bar.total += c.count;
    if (/^(error|fatal)/i.test(c.series)) bar.errors += c.count;
  }
  const maxTotal = bars.reduce((m, b) => Math.max(m, b.total), 0);
  return { bars, maxTotal, startNs: fromMs * 1_000_000, endNs: toMs * 1_000_000 };
}

// ============================================================================
// Multi-series timechart & stats table helpers
// ============================================================================

export interface StatsColumns {
  groupCols: string[];
  valueCols: string[];
  showStandaloneCount: boolean;
}

export function getStatsColumns(rows: readonly SearchStatsRow[]): StatsColumns {
  const groupCols: string[] = [];
  const valueCols: string[] = [];
  const seenGroup = new Set<string>();
  const seenVal = new Set<string>();
  for (const row of rows) {
    for (const k of Object.keys(row.group_keys ?? {})) {
      if (!seenGroup.has(k)) {
        seenGroup.add(k);
        groupCols.push(k);
      }
    }
    for (const k of Object.keys(row.values ?? {})) {
      if (!seenVal.has(k)) {
        seenVal.add(k);
        valueCols.push(k);
      }
    }
  }
  return { groupCols, valueCols, showStandaloneCount: !seenVal.has('count') };
}

export interface TimechartBar {
  x: number;
  y: number;
  w: number;
  h: number;
  fill: string;
  bucket: SearchTimechartBucket;
}

export interface TimechartModel {
  x0: number;
  x1: number;
  y0: number;
  y1: number;
  yMid: number;
  yMax: number;
  midVal: number;
  timestamps: number[];
  series: string[];
  seriesColor: (name: string) => string;
  bars: TimechartBar[];
  xTicks: { x: number; label: string }[];
}

export function buildTimechartModel(
  raw: readonly SearchTimechartBucket[],
  mode: 'stacked' | 'grouped',
): TimechartModel | null {
  if (raw.length === 0) return null;

  const tsSet = new Set<number>();
  const seriesSet = new Set<string>();
  const cellMap = new Map<string, SearchTimechartBucket>();

  for (const item of raw) {
    tsSet.add(item.bucket_start_ns);
    const s = item.series || 'all';
    seriesSet.add(s);
    cellMap.set(`${item.bucket_start_ns}\0${s}`, item);
  }

  const timestamps = Array.from(tsSet).sort((a, b) => a - b);
  const series = Array.from(seriesSet).sort();
  const seriesColor = (name: string) => {
    const idx = series.indexOf(name);
    return SERIES_COLORS[Math.max(0, idx)] ?? 'var(--noise)';
  };

  let maxVal = 0;
  for (const ts of timestamps) {
    if (mode === 'stacked') {
      let stackTotal = 0;
      for (const s of series) {
        const b = cellMap.get(`${ts}\0${s}`);
        if (b) stackTotal += Math.max(0, b.value);
      }
      if (stackTotal > maxVal) maxVal = stackTotal;
    } else {
      for (const s of series) {
        const b = cellMap.get(`${ts}\0${s}`);
        if (b && Math.max(0, b.value) > maxVal) maxVal = Math.max(0, b.value);
      }
    }
  }

  const yMax = niceMax(maxVal);
  const x0 = 48;
  const x1 = 908;
  const y0 = 12;
  const y1 = 166;
  const plotW = x1 - x0;
  const plotH = y1 - y0;
  const slotW = plotW / Math.max(1, timestamps.length);
  const groupPad = Math.min(10, slotW * 0.16);
  const availW = Math.max(4, slotW - groupPad * 2);

  const bars: TimechartBar[] = [];
  timestamps.forEach((ts, ti) => {
    const slotX = x0 + ti * slotW + groupPad;
    if (mode === 'stacked') {
      const barW = Math.min(48, availW);
      const bx = slotX + (availW - barW) / 2;
      let cumH = 0;
      for (const s of series) {
        const b = cellMap.get(`${ts}\0${s}`);
        if (!b) continue;
        const v = Math.max(0, b.value);
        const bh = v > 0 ? Math.max(2, (v / yMax) * plotH) : 0;
        if (bh <= 0) continue;
        const by = Math.max(y0, y1 - cumH - bh);
        bars.push({
          x: bx,
          y: by,
          w: barW,
          h: Math.min(bh, y1 - by),
          fill: seriesColor(s),
          bucket: b,
        });
        cumH += bh;
      }
    } else {
      const subGap = series.length > 1 ? 2 : 0;
      const subW = Math.min(
        36,
        Math.max(3, (availW - subGap * (series.length - 1)) / Math.max(1, series.length)),
      );
      const totalGroupW = subW * series.length + subGap * (series.length - 1);
      const startX = slotX + (availW - totalGroupW) / 2;
      series.forEach((s, si) => {
        const b = cellMap.get(`${ts}\0${s}`);
        if (!b) return;
        const v = Math.max(0, b.value);
        const bh = v > 0 ? Math.max(2, (v / yMax) * plotH) : 0;
        if (bh <= 0) return;
        bars.push({
          x: startX + si * (subW + subGap),
          y: y1 - bh,
          w: subW,
          h: bh,
          fill: seriesColor(s),
          bucket: b,
        });
      });
    }
  });

  const tickIndices: number[] = [];
  if (timestamps.length <= 5) {
    for (let i = 0; i < timestamps.length; i += 1) tickIndices.push(i);
  } else {
    for (let k = 0; k <= 4; k += 1) {
      tickIndices.push(Math.round((k / 4) * (timestamps.length - 1)));
    }
  }
  const xTicks = tickIndices.map((idx) => ({
    x: x0 + idx * slotW + slotW / 2,
    label: fmtAxisTimeNs(timestamps[idx]),
  }));

  return {
    x0,
    x1,
    y0,
    y1,
    yMid: (y0 + y1) / 2,
    yMax,
    midVal: yMax / 2,
    timestamps,
    series,
    seriesColor,
    bars,
    xTicks,
  };
}

// ============================================================================
// CSV and JSON export
// ============================================================================

export function escapeCsvCell(raw: unknown): string {
  if (raw === null || raw === undefined) return '';
  const str = String(raw);
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

export function toRfc4180Csv(
  headers: readonly string[],
  rows: readonly (readonly unknown[])[],
): string {
  const lines: string[] = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function safeIsoFilenameTimestamp(now = new Date()): string {
  return `${now.toISOString().replace(/[:.]/g, '-').slice(0, 19)}Z`;
}

export function buildStatsExport(
  rows: readonly SearchStatsRow[],
  format: 'csv' | 'json',
): string {
  const cols = getStatsColumns(rows);
  const headers = [
    ...cols.groupCols,
    ...(cols.showStandaloneCount ? ['count'] : []),
    ...cols.valueCols,
  ];
  if (format === 'csv') {
    const csvRows = rows.map((row) => [
      ...cols.groupCols.map((k) => row.group_keys?.[k] ?? ''),
      ...(cols.showStandaloneCount ? [row.count] : []),
      ...cols.valueCols.map((k) => (k in (row.values ?? {}) ? row.values[k] : '')),
    ]);
    return toRfc4180Csv(headers, csvRows);
  }
  const objects = rows.map((row) => {
    const obj: Record<string, string | number | null> = {};
    for (const k of cols.groupCols) obj[k] = row.group_keys?.[k] ?? '';
    if (cols.showStandaloneCount) obj.count = row.count;
    for (const k of cols.valueCols) {
      obj[k] = k in (row.values ?? {}) ? row.values[k] : null;
    }
    return obj;
  });
  return `${JSON.stringify(objects, null, 2)}\n`;
}

const ENTRY_CSV_HEADERS = [
  'timestamp_ns',
  'timestamp_utc',
  'service',
  'severity',
  'body',
  'trace_id',
  'span_name',
  'duration_ms',
  'metric_name',
  'metric_value',
  'file',
] as const;

export function buildEntriesExport(
  entries: readonly LogEntry[],
  format: 'csv' | 'json',
): string {
  const mapped = entries.map((entry) => {
    const tsUtc =
      Number.isFinite(entry.timestampNs) && entry.timestampNs > 0
        ? new Date(Math.floor(entry.timestampNs / 1_000_000)).toISOString()
        : '';
    const sev =
      entry.signal === 'logs'
        ? entry.severityText || severityInfo(entry).label
        : entry.severityText || (entry.signal === 'traces' ? (entry.statusCode === 2 ? 'Error' : 'OK') : '');
    const durationMs =
      entry.durationNs && entry.durationNs > 0
        ? Number((entry.durationNs / 1_000_000).toFixed(3))
        : null;
    return {
      timestamp_ns: entry.timestampNs,
      timestamp_utc: tsUtc,
      service: entry.service,
      severity: sev,
      body: entry.body,
      trace_id: entry.traceId ?? '',
      span_name: entry.spanName ?? '',
      duration_ms: durationMs,
      metric_name: entry.metricName ?? '',
      metric_value: entry.metricValue ?? null,
      file: entry.sourceFile ?? '',
    };
  });

  if (format === 'csv') {
    const rows = mapped.map((m) => [
      m.timestamp_ns,
      m.timestamp_utc,
      m.service,
      m.severity,
      m.body,
      m.trace_id,
      m.span_name,
      m.duration_ms ?? '',
      m.metric_name,
      m.metric_value ?? '',
      m.file,
    ]);
    return toRfc4180Csv(ENTRY_CSV_HEADERS, rows);
  }
  return `${JSON.stringify(mapped, null, 2)}\n`;
}

// ============================================================================
// Alert validation and saved query storage helpers
// ============================================================================

export interface AlertFormInput {
  name: string;
  source: string;
  metricField: string;
  threshold: string;
  intervalSecs: string;
  lookbackSecs: string;
  cooldownSecs: string;
  notifyUrl: string;
}

/** Validates the fields of an alert rule form. Empty object means all valid. */
export function validateAlertInput(input: AlertFormInput): Record<string, string> {
  const errs: Record<string, string> = {};
  if (!input.name.trim()) errs.name = 'Enter a name for this alert.';
  if (!input.source.trim()) {
    errs.source = 'Enter where the full copy is stored (file, s3, gs or az address).';
  }
  if (!input.metricField.trim()) {
    errs.metric_field = 'Choose what to measure, for example rows_matched or count.';
  }
  const threshRaw = input.threshold.trim();
  if (!threshRaw || !Number.isFinite(Number(threshRaw))) {
    errs.threshold = 'Enter a number.';
  }
  const intervalVal = Number(input.intervalSecs.trim());
  if (!input.intervalSecs.trim() || !Number.isFinite(intervalVal) || intervalVal < 1) {
    errs.interval_secs = 'Use at least 1 second.';
  }
  const lookbackVal = Number(input.lookbackSecs.trim());
  if (!input.lookbackSecs.trim() || !Number.isFinite(lookbackVal) || lookbackVal < 1) {
    errs.lookback_secs = 'Use at least 1 second.';
  }
  const cooldownVal = Number(input.cooldownSecs.trim());
  if (!input.cooldownSecs.trim() || !Number.isFinite(cooldownVal) || cooldownVal < 0) {
    errs.cooldown_secs = 'Use 0 or more.';
  }
  const urlRaw = input.notifyUrl.trim();
  if (urlRaw) {
    try {
      const parsed = new URL(urlRaw);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        errs.notify_url = 'The address must start with http:// or https://.';
      }
    } catch {
      errs.notify_url = 'Enter a full web address.';
    }
  }
  return errs;
}

export function shortUrlPreview(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '—';
  try {
    const parsed = new URL(trimmed);
    const path = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    return `${parsed.host}${path}`;
  } catch {
    return trimmed;
  }
}

export function isPipeError(err: string | null): boolean {
  if (!err) return false;
  const lower = err.toLowerCase();
  return (
    lower.includes('pipe') ||
    lower.includes('stats') ||
    lower.includes('timechart') ||
    lower.includes('sort') ||
    lower.includes('predicate') ||
    lower.includes('limit')
  );
}

const SAVED_QUERIES_STORAGE_KEY = 'hallow_saved_queries_v1';

export function readLocalSavedQueries(): SavedLakeQuery[] {
  try {
    if (typeof localStorage === 'undefined') return [];
    const raw = localStorage.getItem(SAVED_QUERIES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is SavedLakeQuery =>
        Boolean(item) &&
        typeof item === 'object' &&
        typeof (item as SavedLakeQuery).id === 'string' &&
        typeof (item as SavedLakeQuery).name === 'string',
    );
  } catch {
    return [];
  }
}

export function writeLocalSavedQueries(queries: SavedLakeQuery[]): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(SAVED_QUERIES_STORAGE_KEY, JSON.stringify(queries));
  } catch {
    // Ignore restricted storage contexts
  }
}
