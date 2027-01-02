import type { ConnectionTestResult } from './api.ts';
import type { Change, Settings } from './changes.ts';
import { edited } from './connections.ts';
import {
  isTable,
  readToml,
  tablesIn,
  writeToml,
  type TomlTable,
  type TomlValue,
} from './toml.ts';

/** A source that is switched on in the settings. */
export interface ActiveSource {
  /** Stable key for lists and URLs, unique within a group */
  key: string;
  /** Connector id in the catalog, such as `src_syslog` or `src_col_okta` */
  connectorId: string;
  /** Table name under `[sources]`, `collectors` for `[[sources.collectors]]`, or `ingress` */
  section: string;
  /** Display name */
  name: string;
  /** Short address, port, path or target summary */
  address: string;
  /** Machine group name on a leader, empty on a single machine */
  group: string;
  /** Collector `name` in `[[sources.collectors]]`, when `section === 'collectors'` */
  collectorName?: string;
  /** Its name under `[sources.more]`, when it is not the first of its kind */
  more?: string;
  /** Raw settings table for opening in the form */
  raw: TomlTable;
}

/** Where a source is in the settings */
type Target = Pick<ActiveSource, 'section' | 'collectorName' | 'more'>;

/** Whether the full copy is switched on and where it writes. */
export interface FullCopyInfo {
  enabled: boolean;
  destination: string;
  icon: string;
}

/** Counts from one refresh, used to compute logs a second. */
export interface RateSnapshot {
  ts: number;
  events: Record<string, number>;
}

const str = (v: TomlValue | undefined): string => (typeof v === 'string' ? v.trim() : '');

const listStr = (v: TomlValue | undefined): string[] =>
  Array.isArray(v) ? v.map(str).filter(Boolean) : [];

const PRESETS: Record<string, { id: string; name: string }> = {
  okta_system_log: { id: 'src_col_okta', name: 'Okta' },
  crowdstrike_falcon: { id: 'src_col_crowdstrike', name: 'CrowdStrike Falcon' },
  m365_entra: { id: 'src_col_m365', name: 'Microsoft 365 and Entra ID' },
  github_audit: { id: 'src_col_github', name: 'GitHub' },
  wiz: { id: 'src_col_wiz', name: 'Wiz' },
  palo_alto: { id: 'src_col_palo_alto', name: 'Palo Alto Networks' },
  salesforce: { id: 'src_col_salesforce', name: 'Salesforce' },
  workday: { id: 'src_col_workday', name: 'Workday' },
  cloudflare: { id: 'src_col_cloudflare', name: 'Cloudflare' },
};

const SECTIONS: Record<string, { id: string; name: string }> = {
  files: { id: 'src_files', name: 'Log files' },
  syslog: { id: 'src_syslog', name: 'Syslog' },
  prometheus_scrape: { id: 'src_prometheus_scrape', name: 'Prometheus' },
  host_metrics: { id: 'src_host_metrics', name: 'Host metrics' },
  journald: { id: 'src_journald', name: 'systemd journal' },
  k8s_events: { id: 'src_k8s_events', name: 'Kubernetes events' },
  cloudwatch_logs: { id: 'src_cloudwatch_logs', name: 'Amazon CloudWatch Logs' },
  unix_socket: { id: 'src_unix_socket', name: 'Unix socket' },
  kafka: { id: 'src_kafka', name: 'Apache Kafka' },
  beats: { id: 'src_beats', name: 'Elastic Beats' },
  kinesis: { id: 'src_kinesis', name: 'Amazon Kinesis Data Streams' },
  pubsub: { id: 'src_pubsub', name: 'Pub/Sub' },
  event_hubs: { id: 'src_event_hubs', name: 'Azure Event Hubs' },
  nats: { id: 'src_nats', name: 'NATS' },
  metrics_line: { id: 'src_metrics_line', name: 'InfluxDB and Graphite' },
  gelf: { id: 'src_gelf', name: 'GELF' },
  snmp: { id: 'src_snmp', name: 'SNMP traps' },
  windows_events: { id: 'src_windows_events', name: 'Windows Event Log' },
  fluent: { id: 'src_fluent', name: 'Fluentd and Fluent Bit' },
  statsd: { id: 'src_statsd', name: 'StatsD' },
  splunk_s2s: { id: 'src_splunk_s2s', name: 'Splunk forwarders' },
  netflow: { id: 'src_netflow', name: 'NetFlow and IPFIX' },
  s3_sqs: { id: 'src_s3_sqs', name: 'Amazon S3 with SQS' },
  evtx: { id: 'src_evtx', name: 'Windows event files' },
};

/** Port number when an address listens on every interface, such as `0.0.0.0:5514`. */
function wildcardPort(addr: string): string | undefined {
  const m = /^(?:0\.0\.0\.0|\[::\]|\*)?:(\d+)$/.exec(addr.trim());
  return m?.[1];
}

/** Shows a listen address as `port 5514` when it binds all interfaces. */
export function formatAddr(addr: string): string {
  const trimmed = addr.trim();
  if (!trimmed) return '';
  const port = wildcardPort(trimmed);
  return port ? `port ${port}` : trimmed;
}

/** Formats one or more listen addresses, grouping plain ports as `ports 4317 and 4318`. */
export function formatPorts(addrs: string[]): string {
  const clean = addrs.map((a) => a.trim()).filter(Boolean);
  if (clean.length === 0) return '';
  const ports = clean.map(wildcardPort);
  if (ports.every((p): p is string => Boolean(p))) {
    const unique = [...new Set(ports)];
    if (unique.length === 1) return `port ${unique[0]}`;
    if (unique.length === 2) return `ports ${unique[0]} and ${unique[1]}`;
    return `ports ${unique.slice(0, -1).join(', ')} and ${unique[unique.length - 1]}`;
  }
  return clean.map(formatAddr).join(', ');
}

function summarizeList(items: string[], unit: string): string {
  if (items.length === 0) return '';
  if (items.length === 1) return items[0];
  if (items.length === 2 && items[0].length + items[1].length < 44) {
    return `${items[0]}, ${items[1]}`;
  }
  return `${items[0]} (+${items.length - 1} more ${unit})`;
}

function sourceAddress(section: string, t: TomlTable): string {
  switch (section) {
    case 'files':
      return summarizeList(listStr(t.paths), 'paths');
    case 'syslog':
      return formatPorts([str(t.tcp_addr), str(t.udp_addr)]);
    case 'http':
      return formatAddr(str(t.addr));
    case 'prometheus_scrape': {
      const urls = tablesIn(t.targets)
        .map((target) => str(target.url))
        .filter(Boolean);
      if (urls.length > 0) return summarizeList(urls, 'targets');
      return t.kubernetes_sd === true ? 'Kubernetes pods' : '';
    }
    case 'host_metrics':
      return str(t.host_root) || 'This machine';
    case 'journald': {
      const units = listStr(t.units);
      return units.length > 0 ? summarizeList(units, 'units') : str(t.directory) || 'System journal';
    }
    case 'k8s_events':
      return str(t.namespace) ? `namespace ${str(t.namespace)}` : str(t.api_url) || 'All namespaces';
    case 'cloudwatch_logs':
      return [str(t.log_group_name), str(t.region)].filter(Boolean).join(', ');
    case 'unix_socket':
      return str(t.path);
    case 'kafka': {
      const brokers = summarizeList(listStr(t.brokers), 'brokers');
      const topics = listStr(t.topics).join(', ');
      return [brokers, topics].filter(Boolean).join(' ');
    }
    case 'beats':
    case 'fluent':
      return formatAddr(str(t.addr));
    case 'kinesis':
      return [str(t.stream_name), str(t.region)].filter(Boolean).join(', ');
    case 'pubsub':
      return str(t.subscription);
    case 'event_hubs':
      return [str(t.namespace), str(t.event_hub)].filter(Boolean).join(' / ');
    case 'nats':
      return [str(t.addr), listStr(t.subjects).join(', ')].filter(Boolean).join(' ');
    case 'metrics_line':
      return formatPorts([str(t.http_addr), str(t.graphite_tcp_addr)]);
    case 'gelf':
      return formatPorts([str(t.udp_addr), str(t.tcp_addr), str(t.http_addr)]);
    case 'snmp':
    case 'netflow':
      return formatAddr(str(t.udp_addr));
    case 'statsd':
      return formatPorts([str(t.udp_addr), str(t.tcp_addr)]);
    case 's3_sqs':
      return str(t.sqs_queue_url);
    case 'evtx':
      return summarizeList(listStr(t.paths), 'paths');
    case 'windows_events':
      return listStr(t.channels).join(', ');
    default:
      return formatAddr(str(t.addr) || str(t.endpoint) || str(t.url));
  }
}

function httpSourceKind(t: TomlTable): { id: string; name: string } {
  if (str(t.splunk_hec_token_env) || str(t.splunk_hec_token)) {
    return { id: 'src_splunk_hec', name: 'Splunk forwarders' };
  }
  if (str(t.datadog_api_key_env) || str(t.datadog_api_key)) {
    return { id: 'src_datadog', name: 'Datadog Agent' };
  }
  return { id: 'src_wef', name: 'Windows events' };
}

/** Extracts every source that is switched on in `from`. */
export function sourcesIn(from: Settings, groupName = ''): ActiveSource[] {
  let root: TomlTable;
  try {
    root = readToml(from.config_toml);
  } catch {
    return [];
  }
  const found: ActiveSource[] = [];
  const prefix = groupName ? `${groupName}:` : '';

  if (isTable(root.ingress) && root.ingress.enabled !== false) {
    const addr = formatPorts([str(root.ingress.grpc_addr), str(root.ingress.http_addr)]);
    if (addr || root.ingress.enabled === true) {
      found.push({
        key: `${prefix}ingress`,
        connectorId: 'src_otlp',
        section: 'ingress',
        name: 'OpenTelemetry',
        address: addr || 'ports 4317 and 4318',
        group: groupName,
        raw: root.ingress,
      });
    }
  }

  const sources = isTable(root.sources) ? root.sources : {};
  const named = Object.entries(isTable(sources.more) ? sources.more : {});
  for (const [more, table] of [[undefined, sources] as const, ...named]) {
    for (const [section, value] of Object.entries(isTable(table) ? table : {})) {
      if (section === 'collectors' || section === 'more') continue;
      if (!isTable(value) || value.enabled !== true) continue;
      const meta =
        section === 'http'
          ? httpSourceKind(value)
          : (SECTIONS[section] ?? { id: `src_${section}`, name: section.replaceAll('_', ' ') });
      found.push({
        key: `${prefix}${section}${more === undefined ? '' : `.${more}`}`,
        connectorId: meta.id,
        section,
        name: more === undefined ? meta.name : `${meta.name} ${more}`,
        address: sourceAddress(section, value),
        group: groupName,
        ...(more === undefined ? {} : { more }),
        raw: value,
      });
    }
  }

  for (const [idx, col] of tablesIn(sources.collectors).entries()) {
    if (col.enabled === false) continue;
    const preset = str(col.preset);
    const meta = PRESETS[preset] ?? { id: 'src_col_okta', name: preset || 'Collector' };
    const colName = str(col.name) || meta.name;
    found.push({
      key: `${prefix}collector:${colName || idx}`,
      connectorId: meta.id,
      section: 'collectors',
      name: colName,
      address: str(col.url),
      group: groupName,
      collectorName: str(col.name) || colName,
      raw: col,
    });
  }

  return found;
}

/** Reads whether the full copy is switched on and which storage icon fits it. */
export function fullCopyIn(from: Settings): FullCopyInfo {
  try {
    const root = readToml(from.config_toml);
    const tap = isTable(root.cold_tap) ? root.cold_tap : undefined;
    const enabled = tap?.enabled === true;
    const destination = str(tap?.destination);
    const icon = !destination || destination.startsWith('s3://') ? 's3_lake' : 'object_storage';
    return { enabled, destination, icon };
  } catch {
    return { enabled: false, destination: '', icon: 's3_lake' };
  }
}

/** Kinds that a machine has only once */
const ONLY_ONE = ['ingress', 'collectors', 'host_metrics', 'journald', 'k8s_events'];
/** Addresses with a usual value, which the first source of the kind may have */
const ADDRESSES: Record<string, string[]> = {
  syslog: ['udp_addr', 'tcp_addr'],
  statsd: ['udp_addr', 'tcp_addr'],
  gelf: ['udp_addr', 'tcp_addr', 'http_addr'],
  metrics_line: ['http_addr', 'graphite_tcp_addr'],
};

/** Adds one more source of a kind under a name. `null` when it is the first and needs none. */
export function withOneMore(
  now: Settings,
  section: string,
  name: string,
  entry: TomlTable,
): Change | null {
  const settings = readToml(now.config_toml);
  const sources = isTable(settings.sources) ? { ...settings.sources } : {};
  const first = sources[section];
  if (ONLY_ONE.includes(section) || !isTable(first) || first.enabled !== true) return null;
  // Splunk and Datadog can share one port.
  if (section === 'http' && str(first.addr) === str(entry.addr)) return null;
  const more = isTable(sources.more) ? { ...sources.more } : {};
  const plain = name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 56) || section;
  let free = plain;
  for (let n = 2; isTable(more[free]) && section in (more[free] as TomlTable); n += 1) {
    free = `${plain}-${n}`;
  }
  const closed = (ADDRESSES[section] ?? []).filter((key) => !(key in entry));
  const own: TomlTable = { ...entry, ...Object.fromEntries(closed.map((key) => [key, ''])) };
  const place = str(own.checkpoint_path);
  if (place) own.checkpoint_path = place.replace(/(\.[^./\\]+)?$/, `-${free}$1`);
  const others = more[free];
  more[free] = { ...(isTable(others) ? others : {}), [section]: own };
  settings.sources = { ...sources, more };
  return { mode: 'replace', config_toml: writeToml(now.config_toml, settings) };
}

/** The table with the source, and what puts a changed one back */
function tableOf(sources: TomlTable, more?: string): [TomlTable, (table: TomlTable) => void] {
  if (more === undefined) return [sources, (table) => Object.assign(sources, table)];
  const all = isTable(sources.more) ? sources.more : {};
  const table = isTable(all[more]) ? { ...all[more] } : {};
  return [
    table,
    (next) => {
      sources.more = { ...all, [more]: next };
    },
  ];
}

/** Switches an active source on or off in `now`, keeping its other settings. */
export function sourceSwitched(
  now: Settings,
  target: Target,
  on: boolean,
): Change {
  const settings = readToml(now.config_toml);
  const sources = isTable(settings.sources) ? { ...settings.sources } : {};
  if (target.section === 'collectors') {
    const list = tablesIn(sources.collectors).map((c) =>
      str(c.name) === (target.collectorName ?? '') ? { ...c, enabled: on } : c,
    );
    sources.collectors = list;
  } else {
    const [table, put] = tableOf(sources, target.more);
    const current = isTable(table[target.section]) ? table[target.section] : {};
    put({ ...table, [target.section]: { ...(current as TomlTable), enabled: on } });
  }
  settings.sources = sources;
  return { mode: 'replace', config_toml: writeToml(now.config_toml, settings) };
}

/** Saves an edited source or collector table into `now`, preserving unknown keys and comments. */
export function withSource(
  now: Settings,
  target: Target,
  before: TomlTable,
  after: TomlTable,
): Change {
  const settings = readToml(now.config_toml);
  const sources = isTable(settings.sources) ? { ...settings.sources } : {};
  if (target.section === 'collectors') {
    const list = tablesIn(sources.collectors);
    const wanted = target.collectorName ?? '';
    const idx = list.findIndex((c) => str(c.name) === wanted);
    const nextList =
      idx >= 0
        ? list.map((c, i) => (i === idx ? edited(c, before, after) : c))
        : [...list, after];
    sources.collectors = nextList;
  } else {
    const [table, put] = tableOf(sources, target.more);
    const existing = isTable(table[target.section]) ? (table[target.section] as TomlTable) : {};
    put({ ...table, [target.section]: edited(existing, before, after) });
  }
  settings.sources = sources;
  return { mode: 'replace', config_toml: writeToml(now.config_toml, settings) };
}

/**
 * Logs a second for each connection, from the difference of two refreshes.
 * Returns `null` when there is no earlier sample or a counter went down after a restart.
 */
export function ratesFrom(
  prev: RateSnapshot | null,
  next: RateSnapshot,
): Record<string, number | null> {
  const out: Record<string, number | null> = {};
  const dt = prev ? (next.ts - prev.ts) / 1000 : 0;
  for (const [id, events] of Object.entries(next.events)) {
    const before = prev?.events[id];
    if (dt <= 0 || before === undefined || events < before) {
      out[id] = null;
    } else {
      out[id] = (events - before) / dt;
    }
  }
  return out;
}

function shortCount(n: number): string {
  if (!Number.isFinite(n)) return '0';
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return Math.round(n).toLocaleString('en-US');
}

/** Formats the "Logs a second" cell: live rate when measured, or count sent before two refreshes. */
export function rateCell(
  rate: number | null | undefined,
  events: number,
  stopped: boolean,
): { text: string; title: string } {
  if (stopped) return { text: '–', title: 'Stopped' };
  if (rate !== null && rate !== undefined && Number.isFinite(rate)) {
    const text =
      rate < 0.05
        ? '0'
        : rate >= 10
          ? Math.round(rate).toLocaleString('en-US')
          : rate.toFixed(1);
    return { text, title: `${text} logs a second` };
  }
  if (events > 0) {
    return {
      text: shortCount(events),
      title: `${events.toLocaleString('en-US')} sent so far`,
    };
  }
  return { text: '0', title: '0 logs a second' };
}

/** Formats what a connection test found out in plain English. */
export function formatLastTest(
  res: ConnectionTestResult,
  resourceName = '',
): { ok: boolean; title: string; text: string } {
  const from = res.tested_by ? ` from ${res.tested_by}` : '';
  const seconds =
    res.latency_ms >= 100
      ? `${(res.latency_ms / 1000).toFixed(1)} seconds`
      : `${Math.max(1, Math.round(res.latency_ms))} ms`;
  if (res.protocol === 'error') {
    return { ok: false, title: `Was not tested${from}`, text: res.message };
  }
  if (res.delivered === true) {
    const where = resourceName.trim() ? ` in ${resourceName.trim()}` : '';
    return {
      ok: true,
      title: `Worked${from}`,
      text: `A test log arrived${where} after ${seconds}.`,
    };
  }
  if (res.delivered === false) {
    return { ok: false, title: `Did not work${from}`, text: res.message };
  }
  if (res.reachable) {
    return {
      ok: true,
      title: `Answered${from}`,
      text: `Reached after ${seconds}. ${res.message}`.trim(),
    };
  }
  return { ok: false, title: `Cannot be reached${from}`, text: res.message };
}
