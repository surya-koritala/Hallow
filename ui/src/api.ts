export interface WhoAmI {
  subject: string;
  role: 'viewer' | 'operator' | 'editor' | 'admin';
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
  workers_stale: number;
  groups_total: number;
  active_alerts: number;
  logs_ingested: number;
  spans_ingested: number;
  logs_folded: number;
  traces_dropped: number;
  pii_redactions: number;
  dest_events_sent: number;
  dest_failures: number;
  dest_dlq_written: number;
  /** Everything that arrived, including logs that rules dropped */
  events_received: number;
  /** Dropped by rules, folded away (minus the summaries sent instead) or sampled out */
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
}

export interface CaptureSnapshot {
  active: boolean;
  subscribers: number;
  total_captured: number;
  events: CapturedEvent[];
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

export interface DestinationRow {
  worker_id: string;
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
  dlq_written: number;
  dlq_replayed: number;
  failovers: number;
}

export interface ConnectionTestResult {
  reachable: boolean;
  latency_ms: number;
  status_code: number;
  protocol: string;
  message: string;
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
  status: 'healthy' | 'stale';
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

export interface AlertEvent {
  key: string;
  severity: string;
  worker_id: string;
  group: string;
  message: string;
  fired_ns: number;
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

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers ?? {});
  const tok = getAuthToken();
  if (tok && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${tok}`);
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { error: text || `HTTP ${res.status}` };
  }
  if (!res.ok) {
    const errObj = parsed as { error?: string } | null;
    throw new Error(errObj?.error ?? `HTTP ${res.status}`);
  }
  return parsed as T;
}

async function errorText(res: Response): Promise<string> {
  const text = await res.text();
  try {
    return (JSON.parse(text) as { error?: string }).error ?? text;
  } catch {
    return text || `HTTP ${res.status}`;
  }
}

/** Reads a stream of server events until `signal` stops it. EventSource cannot send the token. */
export async function openStream(
  path: string,
  signal: AbortSignal,
  onEvent: (data: string) => void,
): Promise<void> {
  const tok = getAuthToken();
  const res = await fetch(path, {
    signal,
    headers: tok ? { Authorization: `Bearer ${tok}` } : {},
  });
  if (!res.ok) throw new Error(await errorText(res));
  if (!res.body) return;
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let rest = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    const events = (rest + value).split('\n\n');
    rest = events.pop() ?? '';
    for (const event of events) {
      const data = event
        .split('\n')
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).trimStart());
      if (data.length > 0) onEvent(data.join('\n'));
    }
  }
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

export function fmtAgeMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1_000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ${Math.floor((ms % 60_000) / 1000)}s`;
  return `${Math.floor(ms / 3_600_000)}h`;
}
