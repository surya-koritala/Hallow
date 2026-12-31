import type { NewKind } from './newKinds';
import type { Asked } from './types';

export type Role = 'machine' | 'viewer' | 'operator' | 'editor' | 'admin';

export interface PasskeyInfo {
  id: string;
  name: string;
  created_ns: number;
  last_used_ns: number;
}

/** What the sign-in page knows before anyone signed in. */
export interface AuthOptions {
  /** No sign-in: everyone is an admin. */
  open: boolean;
  /** People can sign in with a name and password. */
  password: boolean;
  /** Whether at least one passkey exists in the system. */
  passkeys?: boolean;
  /** One button for each company login. */
  company: { name: string; path: string }[];
  signed_in: string | null;
  must_change: boolean;
  /** This session started from a one-time sign-in link. */
  via_link?: boolean;
  /** Whether the signed-in person already has a passkey. */
  has_passkey?: boolean;
  /** Whether the signed-in person currently has a password set. */
  has_password?: boolean;
}

export interface Person {
  name: string;
  role: Role;
  groups: string[];
  company: boolean;
  disabled: boolean;
  must_change: boolean;
  created_ns: number;
  last_seen_ns: number;
  has_password?: boolean;
  passkeys?: PasskeyInfo[];
}

export interface AccessKey {
  id: string;
  name: string;
  role: Role;
  groups: string[];
  created_by: string;
  created_ns: number;
  expires_ns: number;
  last_used_ns: number;
}

export interface WhoAmI {
  subject: string;
  role: Role;
  auth_method: string;
  groups: string[];
  mode: 'leader' | 'standalone';
  saml_enabled?: boolean;
  mtls_enabled?: boolean;
  jwt_enabled?: boolean;
  crypto_provider?: string;
}

export interface OverviewStats {
  mode: 'leader' | 'standalone';
  version: string;
  workers_total: number;
  workers_healthy: number;
  /** Someone stopped them. */
  workers_stopped?: number;
  workers_stale: number;
  groups_total: number;
  active_alerts: number;
  logs_ingested: number;
  spans_ingested: number;
  /** They went to the archive alone, because they are like others before them */
  logs_held_back: number;
  traces_dropped: number;
  pii_redactions: number;
  /** The same for each kind, such as "email". Machines before 0.31 do not say it. */
  pii_by_kind?: Record<string, number>;
  dest_events_sent: number;
  dest_failures: number;
  dest_dlq_written: number;
  /** Everything that arrived, including logs that rules dropped */
  events_received: number;
  /** Dropped by rules, held back or sampled out, or no destination asks for it */
  events_removed: number;
  hot_reduction_pct: number;
}

export interface CapturedEvent {
  seq: number;
  timestamp_ns: number;
  signal: string;
  service: string;
  severity: number;
  body: string;
  raw_bytes: number;
  attributes: Record<string, string>;
  /** Where it is from, on a leader. */
  worker?: string;
  group?: string;
}

export interface PreviewInputEvent {
  service: string;
  severity: number;
  body: string;
  fields?: Record<string, string>;
}

export interface PreviewEventDiff {
  index: number;
  dropped: boolean;
  matched_any_route: boolean;
  outputs: string[];
  before_bytes: number;
  after_bytes: number;
  before_service: string;
  after_service: string;
  before_severity: number;
  after_severity: number;
  before_body: string;
  after_body: string;
  before_fields: Record<string, string>;
  after_fields: Record<string, string>;
  pii_redactions: number;
  tape_load_ns: number;
  pipeline_ns: number;
  pii_ns: number;
  total_ns: number;
}

export interface PreviewReport {
  events_in: number;
  events_out: number;
  events_dropped: number;
  drop_pct: number;
  bytes_in: number;
  bytes_out: number;
  bytes_saved_pct: number;
  pii_redactions_total: number;
  avg_tape_load_ns: number;
  avg_pipeline_ns: number;
  avg_pii_ns: number;
  avg_total_ns: number;
  estimated_single_core_eps: number;
  cost_per_gb_usd: number;
  daily_gb: number;
  estimated_annual_savings_usd: number;
  diffs: PreviewEventDiff[];
}

export interface StoppedDestination {
  group: string;
  name: string;
  kind: string;
  endpoint: string;
}

export interface DestinationRow {
  worker_id: string;
  /** On a leader */
  group?: string;
  admin_url: string;
  name: string;
  kind: string;
  endpoint?: string;
  resource?: string;
  compression?: string;
  dlq_uri?: string;
  events_sent: number;
  batches_sent: number;
  bytes_sent: number;
  failures: number;
  /** How long nothing has got through. 0 = it works. */
  failing_ms: number;
  /** Logs it did not want */
  refused: number;
  /** Logs that are gone */
  lost: number;
  /** Logs that it did not get, because they are like others before them */
  held_back: number;
  /** What it said the last time something went wrong */
  problem: string;
  dlq_written: number;
  dlq_replayed: number;
  failovers: number;
}

/** Whether the machines of a group store all their logs. Only those can hold some back. */
export interface ArchiveUse {
  /** Empty when there are no groups */
  name: string;
  machines: number;
  keep_all: number;
}

export interface Destinations {
  destinations: DestinationRow[];
  stopped: StoppedDestination[];
  groups: ArchiveUse[];
}

/** Logs that only differ in their numbers, ids and times. */
export interface LogPattern {
  pattern: string;
  service: string;
  severity: number;
  /** The start of its first log */
  text: string;
  logs: number;
  sent: number;
  machines: number;
}

export interface LogPatterns {
  patterns: LogPattern[];
  machines: number;
  /** Those with a destination that only gets new logs */
  machines_on: number;
  /** Those of them that hold logs back now, because their archive takes everything */
  machines_safe: number;
}

/** The types of logs that machines found, such as nginx */
export interface LogTypes {
  types: { name: string; logs: number; machines: number }[];
  /** Logs of no known type, and those that fit more than one */
  unknown: number;
  unclear: number;
  /** Logs that look like a type, which nobody confirmed. Older machines do not say. */
  asked?: Asked[];
  /** Logs of no known type that may get a name */
  new?: NewKind[];
  /** The types that come with Hallow */
  names?: { id: string; name: string }[];
  known_types: number;
  machines: number;
  machines_on: number;
}

export interface ConnectionTestResult {
  reachable: boolean;
  latency_ms: number;
  status_code: number;
  protocol: string;
  message: string;
  /** The machine that tried it. Nothing when the answer is from the one that we are connected to. */
  tested_by?: string;
  /** Whether a test log arrived. Machines before 0.29 only look whether there is an answer. */
  delivered?: boolean;
}

export interface CollectorDryRunReport {
  ok: boolean;
  preset: string;
  effective_auth_mode: string;
  effective_pagination_mode: string;
  status_code: number;
  latency_ms: number;
  records_found: number;
  samples: string[];
  next_cursor: string | null;
  error: string | null;
  tested_by?: string;
}

export interface BundleMeta {
  version: number;
  sha256: string;
  signed: boolean;
  author: string;
  description: string;
  created_ns: number;
  config_toml?: string;
}

export interface WorkerGroup {
  name: string;
  description: string;
  active_version: number;
  previous_version: number;
  canary_version: number;
  canary_pct: number;
  worker_count: number;
  bundles: BundleMeta[];
}

export interface WorkerRow {
  worker_id: string;
  group: string;
  /** `stopped` = someone stopped it. `stale` = it does not report and did not say why. */
  status: 'healthy' | 'stale' | 'stopped';
  hallow_version: string;
  admin_url: string;
  applied_version: number;
  target_version: number;
  canary_assigned: boolean;
  last_seen_age_ms: number;
  logs_ingested: number;
  spans_ingested: number;
  pii_redactions: number;
  dest_events_sent: number;
  dest_failures: number;
  dest_dlq_written: number;
  cpu_shards: number;
  last_reload_error: string;
  /** Where it is with the version of the leader */
  upgrade: { state: 'done' | 'busy' | 'waiting' | 'blocked' | 'failed'; why: string };
}

/** How the machines of a group change to the version of the leader. */
export interface GroupUpgrade {
  group: string;
  state: 'none' | 'running' | 'stopped' | 'done';
  done: number;
  busy: number;
  waiting: number;
  /** They cannot change by themselves */
  blocked: number;
  failed: number;
  by: string;
  started_ms: number;
  stopped_ms: number;
  /** The machine that did not work. Empty when a person stopped it */
  machine: string;
  why: string;
}

export interface Upgrades {
  version: string;
  groups: GroupUpgrade[];
}

export interface AuditEntry {
  seq: number;
  timestamp_ns: number;
  actor: string;
  role: string;
  action: string;
  resource: string;
  outcome: string;
  details: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyReport {
  valid: boolean;
  entries_checked: number;
  head_hash: string;
  broken_at_seq: number | null;
  error: string | null;
}

export interface AuditQueryResponse {
  valid: boolean;
  entries_checked: number;
  head_hash: string;
  entries: AuditEntry[];
}

/** Something that is wrong, or was. */
export interface AlertEvent {
  id: string;
  problem: 'machine' | 'destination' | 'refused' | 'lost' | 'settings' | 'upgrade' | 'loop';
  severity: 'critical' | 'warning';
  status: 'open' | 'fixed';
  group: string;
  /** Empty when it is about machines */
  destination: string;
  machines: string[];
  title: string;
  detail: string;
  since_ms: number;
  ended_ms: number;
  muted_until_ms: number | null;
  muted_by: string | null;
}

export type ChannelKind = 'slack' | 'teams' | 'pagerduty' | 'alertmanager' | 'webhook';

/** Where messages about problems go. */
export interface AlertChannel {
  id: string;
  name: string;
  kind: ChannelKind;
  address: string;
  /** Empty = all groups */
  groups: string[];
  /** It is in the settings file of the leader, so it cannot be changed here. */
  from_file: boolean;
  sent_ms: number;
  error: string;
}

/** Numbers of the past. `null` where nothing was measured. */
export interface HistoryChart {
  from_ms: number;
  /** Where the last point ends. It may be shorter than the others. */
  to_ms: number;
  step_ms: number;
  received: (number | null)[];
  removed: (number | null)[];
  sent: (number | null)[];
  bytes: (number | null)[];
  lost: (number | null)[];
}

/** What one agent did, or how often a service called a model or a tool. */
export interface AgentUse {
  /** Empty on a machine that runs on its own */
  group: string;
  service: string;
  kind: 'agent' | 'model' | 'tool';
  name: string;
  calls: number;
  failed: number;
  /** Tokens. The cached ones are part of the input. */
  input: number;
  cached: number;
  output: number;
  cost_usd: number;
  time_ms: number;
  /** How often a tool was called again and again with the same input */
  loops: number;
}

export interface AgentsReport {
  machines: number;
  /** How many of them count what agents do */
  machines_on: number;
  /** Repeated text is sent once. Otherwise it is only counted. */
  send_once: boolean;
  /** Text that agents sent, and how much of it they had sent before */
  bytes: number;
  repeated: number;
  uses: AgentUse[];
  /** Only a leader keeps the past. */
  chart?: {
    from_ms: number;
    to_ms: number;
    step_ms: number;
    input: (number | null)[];
    output: (number | null)[];
    cost_usd: (number | null)[];
  };
}

/** What a model costs, in dollars per million tokens */
export interface ModelPrice {
  model: string;
  input: number;
  cached_input?: number | null;
  output: number;
}

export interface GitOpsStatus {
  enabled: boolean;
  provider: string;
  repo: string;
  branch: string;
  group: string;
  state: string;
  remote_blob_sha: string;
  remote_content_sha256: string;
  local_sha256: string;
  active_version: number;
  last_sync_ns: number;
  last_error: string;
}

export interface SearchHit {
  signal: string;
  timestamp_ns: number;
  service_name: string;
  severity_number: number;
  severity_text: string;
  trace_id: string;
  span_id: string;
  span_name: string;
  duration_ns: number;
  status_code: number;
  body: string;
  attributes_json: string;
  source_file: string;
  metric_name?: string;
  metric_value?: number | null;
}

export interface SearchBucket {
  key: string;
  count: number;
  min_ts_ns: number;
  max_ts_ns: number;
}

export interface SearchStatsRow {
  group_keys: Record<string, string>;
  values: Record<string, number>;
  count: number;
}

export interface SearchTimechartBucket {
  bucket_start_ns: number;
  series: string;
  count: number;
  value: number;
}

export interface SearchReport {
  files_scanned: number;
  files_pruned: number;
  rows_scanned: number;
  rows_matched: number;
  total_hits_returned: number;
  truncated: boolean;
  elapsed_ms: number;
  distributed: boolean;
  workers_queried: number;
  hits: SearchHit[];
  buckets: SearchBucket[];
  stats_rows: SearchStatsRow[];
  timeline: SearchTimechartBucket[];
  /** What to know about the result */
  notes?: string[];
}

export interface SavedLakeQuery {
  id: string;
  name: string;
  query: string;
  source: string;
  signal: 'logs' | 'traces' | 'metrics';
  distributed: boolean;
  created_at_ms: number;
}

export interface ColdAlertRule {
  id: string;
  name: string;
  enabled: boolean;
  source: string;
  signal: 'logs' | 'traces' | 'metrics';
  query: string;
  distributed: boolean;
  interval_secs: number;
  lookback_secs: number;
  metric_field: string;
  condition_op: 'gt' | 'gte' | 'lt' | 'lte' | 'eq';
  threshold: number;
  cooldown_secs: number;
  notify_kind: 'webhook' | 'slack' | 'pagerduty';
  notify_url: string;
  has_token: boolean;
  last_run_ms: number;
  last_value: number;
  last_status: 'pending' | 'ok' | 'firing' | 'error';
  last_error: string;
  last_fired_ms: number;
  fire_count: number;
}

export interface ColdAlertEvaluation {
  rule_id: string;
  rule_name: string;
  status: 'ok' | 'firing' | 'error';
  observed_value: number;
  threshold: number;
  rows_matched: number;
  notified: boolean;
  cooldown_suppressed: boolean;
  error: string;
  evaluated_at_ms: number;
}

export interface OpAmpAgentRow {
  instance_uid: string;
  status: 'healthy' | 'stale';
  last_seen_ns: number;
  last_seen_age_ms: number;
  sequence_num: number;
  service_name: string;
  service_version: string;
  host_name: string;
  os_type: string;
  host_arch: string;
  capabilities: number;
  healthy: boolean;
  health_status: string;
  last_error: string;
  remote_config_status: 'unset' | 'applied' | 'applying' | 'failed' | 'unknown';
  remote_config_error: string;
  last_remote_config_hash: string;
  effective_config_bytes: number;
  attributes: Record<string, string>;
}

export interface PipelineTestCaseResult {
  name: string;
  passed: boolean;
  dropped: boolean;
  final_service: string;
  final_severity: number;
  final_body: string;
  route_output: string | null;
  matched_destinations: string[];
  pii_redactions: number;
  failures: string[];
  final_fields?: Record<string, string>;
}

export interface PipelineTestSuiteReport {
  total: number;
  passed: number;
  failed: number;
  all_passed: boolean;
  elapsed_ms: number;
  cases: PipelineTestCaseResult[];
}

const TOKEN_STORAGE_KEY = 'hallow_console_token';

export function getAuthToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function setAuthToken(tok: string): void {
  try {
    if (tok.trim()) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, tok.trim());
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore restricted storage contexts
  }
}

/** An answer from Hallow that says no. */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** Sent when an answer says that nobody is signed in any more. */
export const SIGNED_OUT = 'hallow:signed-out';

function apiRequest(path: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  // Other sites cannot send this, so they cannot use the session of this browser.
  headers.set('X-Hallow-Console', '1');
  const tok = getAuthToken();
  if (tok && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${tok}`);
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return fetch(path, { ...init, headers });
}

/** Read events as they come. Unlike EventSource this can send the headers that sign us in. */
export async function openStream(
  path: string,
  signal: AbortSignal,
  onEvent: (data: string, name: string) => void,
): Promise<void> {
  const res = await apiRequest(path, { signal });
  if (!res.ok || !res.body) await readAnswer(path, res);
  if (!res.body) return;
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let rest = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    const events = (rest + value).split('\n\n');
    rest = events.pop() ?? '';
    for (const event of events) {
      const values = (field: string) =>
        event
          .split('\n')
          .filter((line) => line.startsWith(field))
          .map((line) => line.slice(field.length).trimStart());
      const data = values('data:');
      if (data.length > 0) onEvent(data.join('\n'), values('event:')[0] ?? 'message');
    }
  }
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  return readAnswer(path, await apiRequest(path, init));
}

async function readAnswer<T>(path: string, res: Response): Promise<T> {
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { error: text || `HTTP ${res.status}` };
  }
  if (!res.ok) {
    const errObj = parsed as { error?: string } | null;
    if (res.status === 401 && !path.startsWith('/api/v1/auth/')) {
      window.dispatchEvent(new Event(SIGNED_OUT));
    }
    throw new ApiError(errObj?.error ?? `HTTP ${res.status}`, res.status);
  }
  return parsed as T;
}

export function fmtNumber(n: number): string {
  if (!Number.isFinite(n)) return '0';
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString();
}

export function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let idx = 0;
  let v = bytes;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx += 1;
  }
  return `${v.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function fmtUsd(n: number): string {
  if (!Number.isFinite(n)) return '$0';
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: 0,
  }).format(n);
}

export function severityLabel(sev: number): { label: string; tone: string } {
  if (sev >= 21) return { label: 'FATAL', tone: 'danger' };
  if (sev >= 17) return { label: 'ERROR', tone: 'danger' };
  if (sev >= 13) return { label: 'WARN', tone: 'warn' };
  if (sev >= 9) return { label: 'INFO', tone: 'info' };
  return { label: 'DEBUG', tone: 'muted' };
}

export function fmtTimestampNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '—';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '—';
  const pad2 = (v: number) => String(v).padStart(2, '0');
  const pad3 = (v: number) => String(v).padStart(3, '0');
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}.${pad3(d.getUTCMilliseconds())}`;
}

export function fmtDateTimeNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '—';
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

export function fmtDateTimeMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

/** "3 minutes", or nothing for less than one. */
export function fmtSpanMs(ms: number): string {
  const units: [number, string][] = [
    [86_400_000, 'day'],
    [3_600_000, 'hour'],
    [60_000, 'minute'],
  ];
  for (const [size, name] of units) {
    const n = Math.floor(ms / size);
    if (n >= 1) return `${n} ${name}${n === 1 ? '' : 's'}`;
  }
  return '';
}

/** "3 minutes ago", for times when the exact second does not matter. */
export function fmtAgoNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return 'Never';
  const span = fmtSpanMs(Date.now() - ns / 1e6);
  return span ? `${span} ago` : 'Just now';
}

export function fmtAgeMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1_000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ${Math.floor((ms % 60_000) / 1000)}s`;
  return `${Math.floor(ms / 3_600_000)}h`;
}
