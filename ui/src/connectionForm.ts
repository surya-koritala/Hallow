import {
  edited,
  waitingIn,
  waitingLines,
  type Connection,
  type Waiting,
  type Which,
} from './connections.ts';
import { USUAL, lookLines, lookOf, wrongLine, type Look } from './shape.ts';
import { isTable, readToml, tablesIn, type TomlTable, type TomlValue } from './toml.ts';

/** Structural subset of ConnectorInfo so this pure module stays independent of TSX. */
export interface ConnectorShape {
  id: string;
  name: string;
  category: 'destination' | 'source';
  protocol: string;
  defaultEndpoint: string;
  defaultCompression: string;
  defaultAuthMode: string;
  defaultTokenEnv: string;
  resourceLabel?: string;
  defaultResource?: string;
  databaseLabel?: string;
  defaultDatabase?: string;
  defaultRegion?: string;
  hasRegion?: boolean;
  isKafka?: boolean;
  isSyslog?: boolean;
  isColdLake?: boolean;
  hasWireFormat?: boolean;
  hasTlsProxy?: boolean;
  collectorPreset?: string;
  defaultOAuthTokenUrl?: string;
  kind?: string;
  authHeader?: string;
  headers?: { name: string; label: string; value: string }[];
  userLabel?: string;
  awsService?: string;
  signIn?: string[];
  secretHint?: string;
  messages?: 'json' | 'text';
  hasTls?: boolean;
}

export type ClickHouseFormat = 'json_each_row' | 'row_binary' | 'arrow_stream';
export type SaslMechanism =
  | ''
  | 'PLAIN'
  | 'SCRAM-SHA-256'
  | 'SCRAM-SHA-512'
  | 'OAUTHBEARER'
  | 'AWS_MSK_IAM';
export type ContainerLogFormat = 'auto' | 'none' | 'cri' | 'docker';
export type CertMode = 'usual' | 'ca_file' | 'pinned';
export type DestinationTab = 'connection' | 'what' | 'fields' | 'down' | 'advanced';
export type SourceTab = 'connection' | 'advanced';

export interface FormValues {
  connName: string;
  endpoint: string;
  database: string;
  resource: string;
  cloudRegion: string;
  authMode: string;
  tokenEnv: string;
  hasStoredSecret: boolean;
  replacingSecret: boolean;
  secretMode: 'env' | 'direct';
  directSecret: string;
  saslMechanism: SaslMechanism;
  saslUsername: string;
  tlsProxyUrl: string;
  certMode: CertMode;
  caFile: string;
  trustedCertSha256: string;
  compression: string;
  wireFormat: ClickHouseFormat;
  dlqUri: string;
  waiting: Waiting;
  space: string;
  syslogProto: 'tcp' | 'udp';
  gelfPort: GelfPort;
  pollIntervalMs: number;
  oauthTokenUrl: string;
  oauthClientId: string;
  oauthClientSecretEnv: string;
  oauthScope: string;
  oauthTokenEnv: string;
  awsRoleArn: string;
  dryRunToken: string;
  which: Which['only'];
  onlyNew: boolean;
  services: string;
  output: string;
  kept: '' | 'settings' | 'machines';
  messages: string;
  tls: boolean;
  redisType: string;
  storageEndpoint: string;
  headers: Record<string, string>;
  look: Look;
  promK8sSd: boolean;
  containerLogFormat: ContainerLogFormat;
  tailWorkers: number;
  unixSocketMode: 'stream' | 'dgram';
  journaldMaxPriority: number;
  checkpointPath: string;
  winReadExisting: boolean;
  winIncludeMessage: boolean;
  winIncludeXml: boolean;
  hmCpu: boolean;
  hmMem: boolean;
  hmLoad: boolean;
  hmDisk: boolean;
  hmNet: boolean;
}

export type GelfPort = 'udp' | 'tcp' | 'http';

export const SIGN_IN: [string, string][] = [
  ['none', 'None'],
  ['auto', 'Automatic (cloud role or environment)'],
  ['bearer', 'Bearer token'],
  ['api_key', 'API key'],
  ['splunk', 'Splunk token'],
  ['basic', 'Name and password'],
  ['aws_sigv4', 'AWS signature'],
];

export const WAITING_OPTIONS: [Waiting, string][] = [
  ['disk', 'They wait on the disk of the machine'],
  ['always', 'Every log is on the disk first, so a crash loses nothing'],
  ['slow', 'Senders have to wait'],
  ['drop', 'New logs are thrown away'],
];

export const DISK_SPACE = ['1GiB', '5GiB', '20GiB', '64GiB'];

/** What a test does, where it is not a log. */
export const TEST_NOTES: Record<string, string> = {
  slack: 'Sends one test message with these settings.',
  pagerduty: 'Checks the key. Nobody gets a call.',
  datadog_series: 'Sends one test metric with these settings.',
  prom_remote_write: 'Sends one test metric with these settings.',
};

/** Addresses in the catalog that are only examples are not filled in. */
const EXAMPLE = /127\.0\.0\.1|\.internal|example|(my|your|org|acct|dcr)-|org\.my\.|T000|-bucket|tenant/;

const str = (v: TomlValue | undefined): string => (typeof v === 'string' ? v : '');
const num = (v: TomlValue | undefined, fallback: number): number =>
  typeof v === 'number' && Number.isFinite(v) ? v : fallback;
const q = (s: string): string => JSON.stringify(s);

export const kindOf = (c: ConnectorShape): string => c.kind ?? c.id;

/** The setting for what the tool calls index, topic or table. */
export const resourceKey = (c: ConnectorShape): string => {
  if (['splunk_hec', 'elastic_bulk', 'opensearch', 'gcp_logging'].includes(c.id)) return 'index';
  const topics = ['kinesis', 'nats', 'cloudwatch_logs', 'redis', 'firehose'];
  return c.isKafka || topics.includes(c.id) ? 'topic' : 'table';
};

export const databaseKey = (c: ConnectorShape): string =>
  c.id === 'cloudwatch_logs' ? 'index' : 'database';

/** What one log is there. */
export const eachIn = (c: ConnectorShape): string => {
  if (['object_storage', 'loki'].includes(c.id)) return 'Each line';
  return ['splunk_hec', 'cloudwatch_logs'].includes(kindOf(c)) ? 'Each event' : 'Each message';
};

export function defaultIntervalFor(id: string): number {
  if (id === 'src_prometheus_scrape') return 15000;
  if (id === 'src_host_metrics') return 10000;
  if (id === 'src_k8s_events') return 5000;
  if (id === 'src_cloudwatch_logs') return 2000;
  return 60000;
}

export function regionAddress(c: ConnectorShape, region: string): string {
  if (!c.awsService) return '';
  return `https://${c.awsService}.${region.trim() || 'us-east-1'}.amazonaws.com`;
}

export function endpointLabel(c: ConnectorShape): string {
  if (c.isKafka) return 'Brokers, separated by commas';
  if (c.isColdLake) return 'Storage address (s3, gs, az or file)';
  if (c.id === 'src_files') return 'File paths, separated by commas';
  if (c.id === 'src_windows_events') return 'Channels, separated by commas';
  if (c.id === 'src_host_metrics') return 'Host root folder (optional), for example /hostfs';
  if (c.id === 'src_journald') return 'Journal folder (optional), for example /var/log/journal';
  if (c.id === 'src_unix_socket') return 'Socket path';
  if (c.id === 'src_k8s_events') return 'Kubernetes API address';
  if (c.id === 'src_prometheus_scrape') return 'Address to read from';
  if (c.id === 'src_cloudwatch_logs' || c.awsService) return 'Custom address (optional)';
  if (c.id === 'object_storage') return 'Bucket and folder (s3, gs, az or file)';
  if (c.id === 'sqs') return 'URL of the queue';
  if (c.id === 'databricks') return 'Zerobus ingest address';
  return 'Address';
}

export function resourceDisplayLabel(c: ConnectorShape): string {
  if (c.id === 'src_files') return 'File that remembers the position';
  if (c.id === 'src_journald') return 'Units, separated by commas';
  if (c.id === 'src_metrics_line') return 'Graphite TCP address (optional)';
  return c.resourceLabel ?? '';
}

export function endpointRequired(c: ConnectorShape): boolean {
  return (
    !c.awsService &&
    c.id !== 'src_host_metrics' &&
    c.id !== 'src_journald' &&
    c.id !== 'src_cloudwatch_logs'
  );
}

export function showPollInterval(c: ConnectorShape): boolean {
  return (
    Boolean(c.collectorPreset) ||
    c.id === 'src_prometheus_scrape' ||
    c.id === 'src_host_metrics' ||
    c.id === 'src_k8s_events' ||
    c.id === 'src_cloudwatch_logs'
  );
}

export function showSourceTokenEnv(c: ConnectorShape, saslMechanism: SaslMechanism): boolean {
  if (c.category !== 'source' || c.collectorPreset) return false;
  if (c.id === 'src_kafka' && (saslMechanism === 'OAUTHBEARER' || saslMechanism === 'AWS_MSK_IAM')) {
    return false;
  }
  return [
    'src_prometheus_scrape',
    'src_k8s_events',
    'src_cloudwatch_logs',
    'src_kafka',
    'src_splunk_hec',
    'src_datadog',
    'src_kinesis',
    'src_pubsub',
    'src_event_hubs',
    'src_nats',
    'src_wef',
  ].includes(c.id);
}

export function showTlsProxyField(c: ConnectorShape): boolean {
  return Boolean(c.hasTlsProxy || c.collectorPreset);
}

export function canApplyLive(c: ConnectorShape): boolean {
  if (c.isColdLake) return false;
  if (c.category === 'source') return c.id !== 'src_otlp';
  return true;
}

export function signInOptions(c: ConnectorShape, authMode: string): [string, string][] {
  if (c.isKafka || c.id === 'databricks') return [];
  const known = c.signIn;
  return SIGN_IN.filter(([id]) => !known || known.includes(id) || id === authMode);
}

export function hasUserField(c: ConnectorShape, authMode: string): boolean {
  return !c.isKafka && c.id !== 'databricks' && ['basic', 'aws_sigv4'].includes(authMode);
}

export function kafkaHasUser(saslMechanism: SaslMechanism, saslUsername: string): boolean {
  return (
    ['PLAIN', 'SCRAM-SHA-256', 'SCRAM-SHA-512'].includes(saslMechanism) || saslUsername !== ''
  );
}

export function hasSecretField(
  c: ConnectorShape,
  authMode: string,
  saslMechanism: SaslMechanism,
  saslUsername: string,
): boolean {
  if (c.id === 'databricks') return false;
  if (c.isKafka) return kafkaHasUser(saslMechanism, saslUsername);
  return authMode !== 'none' && !(authMode === 'auto' && c.signIn);
}

export function secretLabel(c: ConnectorShape, authMode: string, direct = false): string {
  if (authMode === 'aws_sigv4' || (c.id === 'object_storage' && authMode === 'basic')) {
    return direct ? 'Secret access key' : 'Environment variable with the secret access key';
  }
  if (authMode === 'basic' || c.isKafka) {
    return direct ? 'Password' : 'Environment variable with the password';
  }
  if (authMode === 'splunk') {
    return direct ? 'Token' : 'Environment variable with the token';
  }
  if (authMode === 'api_key') {
    return direct ? 'API key' : 'Environment variable with the API key';
  }
  return direct ? 'Token or secret' : 'Environment variable with the secret';
}

export function canBeOnlyNew(which: Which['only']): boolean {
  return !['errors', 'kept'].includes(which);
}

export function chosenWhich(v: FormValues): Which {
  return {
    only: v.which,
    names: { services: v.services, output: v.output }[v.which as string] ?? '',
    onlyNew: canBeOnlyNew(v.which) && v.onlyNew,
  };
}

/** Blank/default form values for adding a new connector. */
export function defaultForm(info: ConnectorShape): FormValues {
  const isExample = Boolean(info.awsService) || EXAMPLE.test(info.defaultEndpoint);
  return {
    connName: `${info.id.replace(/^src_/, '').replaceAll('_', '-')}-prod`,
    endpoint: isExample ? '' : info.defaultEndpoint,
    database: info.defaultDatabase ?? 'default',
    resource: info.defaultResource ?? '',
    cloudRegion: info.defaultRegion ?? 'us-east-1',
    authMode: info.defaultAuthMode,
    tokenEnv: info.defaultTokenEnv,
    hasStoredSecret: false,
    replacingSecret: false,
    secretMode: 'env',
    directSecret: '',
    saslMechanism: '',
    saslUsername: '',
    tlsProxyUrl: '',
    certMode: 'usual',
    caFile: '',
    trustedCertSha256: '',
    compression: info.defaultCompression,
    wireFormat: 'json_each_row',
    dlqUri: '',
    waiting: 'disk',
    space: DISK_SPACE[1],
    syslogProto: 'tcp',
    gelfPort: 'udp',
    pollIntervalMs: defaultIntervalFor(info.id),
    oauthTokenUrl: info.id === 'databricks' ? '' : (info.defaultOAuthTokenUrl ?? ''),
    oauthClientId: '',
    oauthClientSecretEnv: info.id === 'databricks' ? 'DATABRICKS_CLIENT_SECRET' : '',
    oauthScope: '',
    oauthTokenEnv: '',
    awsRoleArn: '',
    dryRunToken: '',
    which: 'all',
    onlyNew: false,
    services: '',
    output: '',
    kept: '',
    messages: info.messages ?? '',
    tls: false,
    redisType: 'list',
    storageEndpoint: '',
    headers: Object.fromEntries((info.headers ?? []).map((h) => [h.name, h.value])),
    look: { ...USUAL },
    promK8sSd: false,
    containerLogFormat: 'auto',
    tailWorkers: 0,
    unixSocketMode: 'stream',
    journaldMaxPriority: 7,
    checkpointPath: info.id === 'src_journald' ? '/var/lib/hallow/journald.cursor' : '',
    winReadExisting: false,
    winIncludeMessage: true,
    winIncludeXml: false,
    hmCpu: true,
    hmMem: true,
    hmLoad: true,
    hmDisk: true,
    hmNet: true,
  };
}

/** What a machine reports about a connection that only its own file has. */
export function reportedEntry(c: Connection, info: ConnectorShape): TomlTable {
  const { resource = '', compression = '', dlq_uri = '' } = c.machines[0] ?? {};
  const entry: TomlTable = { endpoint: c.endpoint, compression, dlq_uri };
  const parts =
    info.id === 'gcp_logging'
      ? resource.match(/^projects\/([^/]+)\/logs\/(.+)$/)
      : info.id === 'cloudwatch_logs'
        ? resource.match(/^(.*)\/([^/]+)$/)
        : info.databaseLabel
          ? resource.match(/^([^.]+)\.(.+)$/)
          : null;
  if (parts) entry[databaseKey(info)] = parts[1];
  entry[resourceKey(info)] = parts ? parts[2] : resource;
  if (info.isKafka) entry.brokers = c.endpoint.split(',');
  return entry;
}

/** Fills form state from a destination settings table. */
export function formFromDestination(
  info: ConnectorShape,
  name: string,
  e: TomlTable,
  logs: Which,
  kept: '' | 'settings' | 'machines',
): FormValues {
  const base = defaultForm(info);
  const sent = isTable(e.extra_headers) ? e.extra_headers : {};
  const byLower = Object.fromEntries(
    Object.entries(sent).map(([k, v]) => [k.toLowerCase(), str(v)]),
  );
  const tlsTable = isTable(e.tls) ? e.tls : {};
  const trusted = str(tlsTable.trusted_cert_sha256);
  const caFile = str(tlsTable.ca_path);
  const certMode: CertMode = trusted ? 'pinned' : caFile ? 'ca_file' : 'usual';
  const envSecret = str(e.password_env) || str(e.token_env);
  const inlineSecret = Boolean(str(e.token) || str(e.password));
  const hasStoredSecret = inlineSecret && !envSecret;
  return {
    ...base,
    connName: name,
    endpoint: Array.isArray(e.brokers) ? e.brokers.map(str).join(', ') : str(e.endpoint),
    database: str(e[databaseKey(info)]),
    resource: str(e[resourceKey(info)]),
    cloudRegion: str(e.region),
    authMode: str(e.auth_mode) || 'auto',
    tokenEnv: envSecret,
    hasStoredSecret,
    replacingSecret: false,
    secretMode: hasStoredSecret ? 'direct' : 'env',
    directSecret: '',
    saslMechanism: str(e.sasl_mechanism) as SaslMechanism,
    saslUsername: str(e.username),
    oauthTokenUrl: str(e.oauth_token_url),
    oauthClientId: str(e.oauth_client_id),
    oauthClientSecretEnv: str(e.oauth_client_secret_env),
    oauthScope: str(e.oauth_scope),
    oauthTokenEnv: str(e.oauth_token_env),
    awsRoleArn: str(e.aws_role_arn),
    tlsProxyUrl: str(tlsTable.proxy_url),
    certMode,
    caFile,
    trustedCertSha256: trusted,
    compression: str(e.compression) || (kindOf(info) === 'sumo_logic' ? 'gzip' : 'none'),
    wireFormat: (str(e.format) || 'json_each_row') as ClickHouseFormat,
    messages: str(e.format).toLowerCase() || (info.messages ?? ''),
    tls: e.tls_enabled === true,
    redisType: str(e.redis_type) || 'list',
    storageEndpoint: str(e.storage_endpoint),
    headers: Object.fromEntries(
      (info.headers ?? []).map((h) => [h.name, byLower[h.name.toLowerCase()] ?? '']),
    ),
    look: lookOf(e),
    syslogProto: str(e.syslog_protocol) === 'udp' ? 'udp' : 'tcp',
    dlqUri: str(e.dlq_uri),
    waiting: waitingIn(e),
    space: str(e.wal_max_bytes) || DISK_SPACE[0],
    kept,
    which: logs.only,
    onlyNew: logs.onlyNew,
    services: logs.only === 'services' ? logs.names : '',
    output: logs.only === 'output' ? logs.names : '',
  };
}

/** Fills form state from a source settings table. */
export function formFromSource(info: ConnectorShape, e: TomlTable): FormValues {
  const base = defaultForm(info);
  const tlsTable = isTable(e.tls) ? e.tls : {};
  const proxy = str(tlsTable.proxy_url);

  if (info.collectorPreset) {
    return {
      ...base,
      connName: str(e.name) || base.connName,
      endpoint: str(e.url),
      pollIntervalMs: num(e.interval_ms, 60000),
      oauthTokenUrl: str(e.oauth_token_url) || base.oauthTokenUrl,
      oauthClientId: str(e.oauth_client_id),
      tokenEnv: str(e.oauth_client_secret_env) || str(e.token_env),
      tlsProxyUrl: proxy,
    };
  }
  switch (info.id) {
    case 'src_otlp':
      return { ...base, endpoint: str(e.grpc_addr) || '0.0.0.0:4317' };
    case 'src_prometheus_scrape': {
      const target = tablesIn(e.targets)[0] ?? {};
      return {
        ...base,
        connName: str(target.service) || base.connName,
        endpoint: str(target.url),
        resource: str(target.job),
        tokenEnv: str(target.bearer_token_env),
        pollIntervalMs: num(e.scrape_interval_ms, 15000),
        promK8sSd: e.kubernetes_sd === true,
        tlsProxyUrl: proxy,
      };
    }
    case 'src_files':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: Array.isArray(e.paths) ? e.paths.map(str).join(', ') : '',
        containerLogFormat: (str(e.container_log_format) || 'auto') as ContainerLogFormat,
        tailWorkers: num(e.tail_workers, 0),
        resource: str(e.checkpoint_path),
      };
    case 'src_host_metrics':
      return {
        ...base,
        connName: str(e.service) || base.connName,
        endpoint: str(e.host_root),
        pollIntervalMs: num(e.interval_ms, 10000),
        hmCpu: e.collect_cpu !== false,
        hmMem: e.collect_memory !== false,
        hmLoad: e.collect_load !== false,
        hmDisk: e.collect_disk !== false,
        hmNet: e.collect_network !== false,
      };
    case 'src_journald':
      return {
        ...base,
        connName: str(e.service) || base.connName,
        endpoint: str(e.directory),
        resource: Array.isArray(e.units) ? e.units.map(str).join(', ') : '',
        journaldMaxPriority: num(e.max_priority, 7),
        checkpointPath: str(e.checkpoint_path),
      };
    case 'src_k8s_events':
      return {
        ...base,
        connName: str(e.service) || base.connName,
        endpoint: str(e.api_url),
        resource: str(e.namespace),
        pollIntervalMs: num(e.poll_interval_ms, 5000),
        tokenEnv: str(e.bearer_token_env),
        tlsProxyUrl: proxy,
      };
    case 'src_cloudwatch_logs':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.endpoint),
        resource: str(e.log_group_name),
        cloudRegion: str(e.region) || 'us-east-1',
        pollIntervalMs: num(e.poll_interval_ms, 2000),
        tokenEnv: str(e.secret_access_key_env),
        tlsProxyUrl: proxy,
      };
    case 'src_unix_socket':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.path),
        unixSocketMode: str(e.mode) === 'dgram' ? 'dgram' : 'stream',
      };
    case 'src_kafka':
      return {
        ...base,
        connName: str(e.consumer_group) || base.connName,
        endpoint: Array.isArray(e.brokers) ? e.brokers.map(str).join(', ') : '',
        resource: Array.isArray(e.topics) ? e.topics.map(str).join(', ') : '',
        saslMechanism: str(e.sasl_mechanism) as SaslMechanism,
        saslUsername: str(e.sasl_username),
        tokenEnv: str(e.sasl_password_env),
        oauthTokenUrl: str(e.oauth_token_url),
        oauthClientId: str(e.oauth_client_id),
        oauthClientSecretEnv: str(e.oauth_client_secret_env),
        oauthScope: str(e.oauth_scope),
        oauthTokenEnv: str(e.oauth_token_env),
        cloudRegion: str(e.aws_region) || 'us-east-1',
        awsRoleArn: str(e.aws_role_arn),
        tlsProxyUrl: proxy,
      };
    case 'src_syslog': {
      const hasUdpOnly = Boolean(str(e.udp_addr)) && !str(e.tcp_addr);
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        syslogProto: hasUdpOnly ? 'udp' : 'tcp',
        endpoint: hasUdpOnly ? str(e.udp_addr) : str(e.tcp_addr) || str(e.udp_addr),
      };
    }
    case 'src_splunk_hec':
      return { ...base, endpoint: str(e.addr), tokenEnv: str(e.splunk_hec_token_env) };
    case 'src_datadog':
      return { ...base, endpoint: str(e.addr), tokenEnv: str(e.datadog_api_key_env) };
    case 'src_wef':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.addr),
        tokenEnv: str(e.bearer_token_env),
      };
    case 'src_beats':
    case 'src_fluent':
      return { ...base, connName: str(e.default_service) || base.connName, endpoint: str(e.addr) };
    case 'src_kinesis':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.endpoint),
        resource: str(e.stream_name),
        cloudRegion: str(e.region) || 'us-east-1',
        tokenEnv: str(e.secret_access_key_env),
        tlsProxyUrl: proxy,
      };
    case 'src_pubsub':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.endpoint),
        resource: str(e.subscription),
        tokenEnv: str(e.bearer_token_env),
        tlsProxyUrl: proxy,
      };
    case 'src_event_hubs':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.namespace),
        resource: str(e.event_hub),
        tokenEnv: str(e.connection_string_env),
        tlsProxyUrl: proxy,
      };
    case 'src_nats':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.addr),
        resource: Array.isArray(e.subjects) ? e.subjects.map(str).join(', ') : '',
        tokenEnv: str(e.auth_token_env),
        tlsProxyUrl: proxy,
      };
    case 'src_metrics_line':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.http_addr),
        resource: str(e.graphite_tcp_addr),
      };
    case 'src_gelf':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        gelfPort: str(e.udp_addr) ? 'udp' : str(e.tcp_addr) ? 'tcp' : str(e.http_addr) ? 'http' : 'udp',
        endpoint: str(e.udp_addr) || str(e.tcp_addr) || str(e.http_addr),
      };
    case 'src_snmp':
      return {
        ...base,
        connName: str(e.default_service) || base.connName,
        endpoint: str(e.udp_addr),
      };
    case 'src_windows_events':
      return {
        ...base,
        connName: str(e.service_name) || base.connName,
        endpoint: Array.isArray(e.channels) ? e.channels.map(str).join(', ') : '',
        resource: str(e.query) || '*',
        winReadExisting: e.read_existing === true,
        winIncludeMessage: e.include_message !== false,
        winIncludeXml: e.include_xml === true,
        checkpointPath: str(e.checkpoint_path),
      };
    default:
      return base;
  }
}

/** Generates the settings snippet for any destination or source form. */
export function buildToml(c: ConnectorShape, v: FormValues, editing: boolean): string {
  const name = v.connName.trim() || (c.category === 'source' ? 'source-prod' : 'connection-prod');
  const ep = v.endpoint.trim() || c.defaultEndpoint;
  const comp = v.compression;
  const dlq = v.dlqUri.trim();
  const tok = v.tokenEnv.trim();
  const proxy = v.tlsProxyUrl.trim();
  const reg = v.cloudRegion.trim();

  if (c.isColdLake) {
    return `# A full copy of everything, in Parquet files (${c.name})
[cold_tap]
enabled = true
destination = ${q(ep)}
# Files wait here until the storage has them, so a crash or an outage loses nothing.
spool_dir = "/var/lib/hallow/archive"
`;
  }

  if (c.category === 'source') {
    return buildSourceToml(c, v, name, ep, tok, proxy, reg);
  }

  const lines: string[] = [
    `# ${c.name} (${c.protocol.replaceAll(' · ', ', ')})`,
    '[destinations]',
    'enabled = true',
    '',
    '[[destinations.destinations]]',
    `name = ${q(name)}`,
    `kind = ${q(kindOf(c))}`,
  ];

  const isDatabricks = c.id === 'databricks';
  const isTokenAuth =
    isDatabricks ||
    (Boolean(c.isKafka) && (v.saslMechanism === 'OAUTHBEARER' || v.saslMechanism === 'AWS_MSK_IAM'));

  if (c.isKafka) {
    const brokers = ep
      .split(',')
      .map((b) => b.trim())
      .filter(Boolean)
      .map(q)
      .join(', ');
    lines.push(`brokers = [${brokers}]`);
    lines.push(`topic = ${q(v.resource.trim() || 'hallow-events')}`);
    if (v.saslMechanism) lines.push(`sasl_mechanism = ${q(v.saslMechanism)}`);
    if (v.saslMechanism === 'OAUTHBEARER') {
      if (v.oauthTokenUrl.trim()) lines.push(`oauth_token_url = ${q(v.oauthTokenUrl.trim())}`);
      if (v.oauthClientId.trim()) lines.push(`oauth_client_id = ${q(v.oauthClientId.trim())}`);
      if (v.oauthClientSecretEnv.trim()) {
        lines.push(`oauth_client_secret_env = ${q(v.oauthClientSecretEnv.trim())}`);
      }
      if (v.oauthScope.trim()) lines.push(`oauth_scope = ${q(v.oauthScope.trim())}`);
      if (v.oauthTokenEnv.trim()) lines.push(`oauth_token_env = ${q(v.oauthTokenEnv.trim())}`);
    } else if (v.saslMechanism === 'AWS_MSK_IAM') {
      lines.push(`region = ${q(reg || 'us-east-1')}`);
      if (v.awsRoleArn.trim()) lines.push(`aws_role_arn = ${q(v.awsRoleArn.trim())}`);
    } else if (v.saslUsername.trim()) {
      lines.push(`username = ${q(v.saslUsername.trim())}`);
    }
  } else if (v.endpoint.trim() || !c.awsService) {
    lines.push(`endpoint = ${q(ep)}`);
  }
  if (c.id === 'object_storage' && v.storageEndpoint.trim()) {
    lines.push(`storage_endpoint = ${q(v.storageEndpoint.trim())}`);
  }
  if (c.hasRegion && reg && !(c.isKafka && v.saslMechanism === 'AWS_MSK_IAM')) {
    lines.push(`region = ${q(reg)}`);
  }
  if (c.databaseLabel && v.database.trim()) {
    lines.push(`${databaseKey(c)} = ${q(v.database.trim())}`);
  }
  if (c.resourceLabel && v.resource.trim() && !c.isKafka) {
    lines.push(`${resourceKey(c)} = ${q(v.resource.trim())}`);
  }
  if (isDatabricks) {
    const tokenUrl = v.oauthTokenUrl.trim() || (!editing ? (c.defaultOAuthTokenUrl ?? '') : '');
    if (tokenUrl) lines.push(`oauth_token_url = ${q(tokenUrl)}`);
    if (v.oauthClientId.trim()) lines.push(`oauth_client_id = ${q(v.oauthClientId.trim())}`);
    if (v.oauthClientSecretEnv.trim()) {
      lines.push(`oauth_client_secret_env = ${q(v.oauthClientSecretEnv.trim())}`);
    }
    if (v.oauthScope.trim()) lines.push(`oauth_scope = ${q(v.oauthScope.trim())}`);
  }
  if (c.hasWireFormat && v.wireFormat !== 'json_each_row') {
    lines.push(`format = ${q(v.wireFormat)}`);
  }
  if (c.messages && v.messages && v.messages !== c.messages) {
    lines.push(`format = ${q(v.messages)}`);
  }
  if (c.id === 'redis' && v.redisType !== 'list') {
    lines.push(`redis_type = ${q(v.redisType)}`);
  }
  if (c.isSyslog) {
    lines.push(`syslog_protocol = ${q(v.syslogProto)}`);
  }
  if (c.hasTls && v.tls) {
    lines.push('tls_enabled = true');
  }
  if (!isTokenAuth && v.authMode !== 'auto') {
    lines.push(`auth_mode = ${q(v.authMode)}`);
  }
  if (v.authMode === 'api_key' && c.authHeader) {
    lines.push(`auth_header = ${q(c.authHeader)}`);
  }
  if (hasUserField(c, v.authMode) && v.saslUsername.trim()) {
    lines.push(`username = ${q(v.saslUsername.trim())}`);
  }
  const secretAllowed =
    !isTokenAuth && hasSecretField(c, v.authMode, v.saslMechanism, v.saslUsername);
  if (secretAllowed && (!v.hasStoredSecret || v.replacingSecret)) {
    const isPassword = v.authMode === 'basic' || Boolean(c.isKafka);
    if (v.secretMode === 'direct' && v.directSecret.trim()) {
      lines.push(`${isPassword ? 'password' : 'token'} = ${q(v.directSecret.trim())}`);
    } else if (v.secretMode === 'env' && tok) {
      lines.push(`${isPassword ? 'password_env' : 'token_env'} = ${q(tok)}`);
    }
  }
  if (comp && (comp !== 'none' || kindOf(c) === 'sumo_logic')) {
    lines.push(`compression = ${q(comp)}`);
  }
  lines.push(...waitingLines(v.waiting, v.space));
  if (dlq) {
    lines.push(`dlq_uri = ${q(dlq)}`);
  }
  const tlsParts: string[] = [];
  if (proxy) tlsParts.push(`proxy_url = ${q(proxy)}`);
  if (v.certMode === 'ca_file' && v.caFile.trim()) {
    tlsParts.push(`ca_path = ${q(v.caFile.trim())}`);
  }
  if (v.certMode === 'pinned' && v.trustedCertSha256.trim()) {
    tlsParts.push(`trusted_cert_sha256 = ${q(v.trustedCertSha256.trim())}`);
  }
  if (tlsParts.length > 0) {
    lines.push(`tls = { ${tlsParts.join(', ')} }`);
  }
  const sent = (c.headers ?? []).filter((h) => v.headers[h.name]?.trim());
  if (sent.length > 0) {
    const each = sent.map((h) => `${q(h.name)} = ${q(v.headers[h.name].trim())}`);
    lines.push(`extra_headers = { ${each.join(', ')} }`);
  }
  lines.push(...lookLines(kindOf(c), v.messages === 'json', v.look));
  return `${lines.join('\n')}\n`;
}

function buildSourceToml(
  c: ConnectorShape,
  v: FormValues,
  name: string,
  ep: string,
  tok: string,
  proxy: string,
  reg: string,
): string {
  if (c.collectorPreset) {
    const lines: string[] = [
      `# ${c.name}`,
      '[[sources.collectors]]',
      `name = ${q(name)}`,
      'enabled = true',
      `preset = ${q(c.collectorPreset)}`,
      `url = ${q(ep)}`,
      `interval_ms = ${Math.max(1000, Math.round(v.pollIntervalMs || 60000))}`,
    ];
    if (v.authMode === 'oauth2_client_credentials') {
      if (v.oauthTokenUrl.trim()) lines.push(`oauth_token_url = ${q(v.oauthTokenUrl.trim())}`);
      if (v.oauthClientId.trim()) lines.push(`oauth_client_id = ${q(v.oauthClientId.trim())}`);
      if (tok) lines.push(`oauth_client_secret_env = ${q(tok)}`);
    } else if (tok) {
      lines.push(`token_env = ${q(tok)}`);
    }
    lines.push(`default_service = ${q(name)}`);
    if (proxy) lines.push(`tls = { proxy_url = ${q(proxy)} }`);
    return `${lines.join('\n')}\n`;
  }

  switch (c.id) {
    case 'src_otlp':
      return `# OpenTelemetry receiver
[ingress]
grpc_addr = ${q(ep)}
http_addr = "0.0.0.0:4318"
`;
    case 'src_prometheus_scrape': {
      const every = Math.max(200, Math.round(v.pollIntervalMs || 15000));
      const lines = [
        '# Prometheus pull scraper',
        '[sources.prometheus_scrape]',
        'enabled = true',
        `scrape_interval_ms = ${every}`,
        // (a server gets 5 seconds, and never more than there is between two times)
        ...(every < 5000 ? [`scrape_timeout_ms = ${every}`] : []),
        `kubernetes_sd = ${v.promK8sSd}`,
      ];
      if (proxy) lines.push('', '[sources.prometheus_scrape.tls]', `proxy_url = ${q(proxy)}`);
      lines.push(
        '',
        '[[sources.prometheus_scrape.targets]]',
        `url = ${q(ep)}`,
        `job = ${q(v.resource.trim() || name)}`,
        `service = ${q(name)}`,
      );
      if (tok) lines.push(`bearer_token_env = ${q(tok)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_files': {
      const rawPaths = v.endpoint.trim() || c.defaultEndpoint;
      const pathsToml = rawPaths
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean)
        .map(q)
        .join(', ');
      const readers = Math.max(0, Math.min(16, Math.round(v.tailWorkers || 0)));
      const lines = [
        '# Local log files and container logs',
        '[sources.files]',
        'enabled = true',
        `paths = [${pathsToml}]`,
        `container_log_format = ${q(v.containerLogFormat)}`,
        `tail_workers = ${readers}`,
        `default_service = ${q(name)}`,
      ];
      if (v.resource.trim()) lines.push(`checkpoint_path = ${q(v.resource.trim())}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_host_metrics': {
      const lines = [
        '# Host metrics',
        '[sources.host_metrics]',
        'enabled = true',
        `interval_ms = ${Math.max(250, Math.round(v.pollIntervalMs || 10000))}`,
      ];
      if (v.endpoint.trim()) lines.push(`host_root = ${q(v.endpoint.trim())}`);
      lines.push(
        `service = ${q(name)}`,
        `collect_cpu = ${v.hmCpu}`,
        `collect_memory = ${v.hmMem}`,
        `collect_load = ${v.hmLoad}`,
        `collect_disk = ${v.hmDisk}`,
        `collect_network = ${v.hmNet}`,
      );
      return `${lines.join('\n')}\n`;
    }
    case 'src_journald': {
      const units = v.resource
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);
      const lines = [
        '# systemd journal',
        '[sources.journald]',
        'enabled = true',
        `service = ${q(name)}`,
        `max_priority = ${Math.max(0, Math.min(7, v.journaldMaxPriority))}`,
      ];
      if (v.endpoint.trim()) lines.push(`directory = ${q(v.endpoint.trim())}`);
      if (units.length > 0) lines.push(`units = [${units.map(q).join(', ')}]`);
      if (v.checkpointPath.trim()) lines.push(`checkpoint_path = ${q(v.checkpointPath.trim())}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_k8s_events': {
      const lines = [
        '# Kubernetes events',
        '[sources.k8s_events]',
        'enabled = true',
        `api_url = ${q(ep)}`,
        `poll_interval_ms = ${Math.max(500, Math.round(v.pollIntervalMs || 5000))}`,
        `service = ${q(name)}`,
      ];
      if (v.resource.trim()) lines.push(`namespace = ${q(v.resource.trim())}`);
      if (tok) lines.push(`bearer_token_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.k8s_events.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_cloudwatch_logs': {
      const lines = [
        '# Amazon CloudWatch Logs',
        '[sources.cloudwatch_logs]',
        'enabled = true',
        `log_group_name = ${q(v.resource.trim() || '/aws/lambda/checkout')}`,
        `region = ${q(reg || 'us-east-1')}`,
        `poll_interval_ms = ${Math.max(50, Math.round(v.pollIntervalMs || 2000))}`,
        `default_service = ${q(name)}`,
      ];
      if (v.endpoint.trim()) lines.push(`endpoint = ${q(v.endpoint.trim())}`);
      if (tok) lines.push(`secret_access_key_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.cloudwatch_logs.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_unix_socket':
      return `# Unix domain socket
[sources.unix_socket]
enabled = true
path = ${q(ep)}
mode = ${q(v.unixSocketMode)}
default_service = ${q(name)}
unlink_existing = true
`;
    case 'src_kafka': {
      const brokers = ep
        .split(',')
        .map((b) => b.trim())
        .filter(Boolean)
        .map(q)
        .join(', ');
      const topics = (v.resource.trim() || 'raw-logs')
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean)
        .map(q)
        .join(', ');
      const lines = [
        '# Apache Kafka source',
        '[sources.kafka]',
        'enabled = true',
        `brokers = [${brokers}]`,
        `topics = [${topics}]`,
        `consumer_group = ${q(name)}`,
      ];
      if (v.saslMechanism) lines.push(`sasl_mechanism = ${q(v.saslMechanism)}`);
      if (v.saslMechanism === 'OAUTHBEARER') {
        if (v.oauthTokenUrl.trim()) lines.push(`oauth_token_url = ${q(v.oauthTokenUrl.trim())}`);
        if (v.oauthClientId.trim()) lines.push(`oauth_client_id = ${q(v.oauthClientId.trim())}`);
        if (v.oauthClientSecretEnv.trim()) {
          lines.push(`oauth_client_secret_env = ${q(v.oauthClientSecretEnv.trim())}`);
        }
        if (v.oauthScope.trim()) lines.push(`oauth_scope = ${q(v.oauthScope.trim())}`);
        if (v.oauthTokenEnv.trim()) lines.push(`oauth_token_env = ${q(v.oauthTokenEnv.trim())}`);
      } else if (v.saslMechanism === 'AWS_MSK_IAM') {
        lines.push(`aws_region = ${q(reg || 'us-east-1')}`);
        if (v.awsRoleArn.trim()) lines.push(`aws_role_arn = ${q(v.awsRoleArn.trim())}`);
      } else {
        if (v.saslUsername.trim()) lines.push(`sasl_username = ${q(v.saslUsername.trim())}`);
        if (tok) lines.push(`sasl_password_env = ${q(tok)}`);
      }
      if (proxy) lines.push('', '[sources.kafka.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_syslog':
      // (without an address, Hallow would open the usual port of the other one too)
      return `# Syslog receiver
[sources.syslog]
enabled = true
${v.syslogProto}_addr = ${q(ep)}
${v.syslogProto === 'udp' ? 'tcp' : 'udp'}_addr = ""
default_service = ${q(name)}
`;
    case 'src_splunk_hec':
      return `# Splunk HEC receiver
[sources.http]
enabled = true
addr = ${q(ep)}${tok ? `\nsplunk_hec_token_env = ${q(tok)}` : ''}
`;
    case 'src_datadog':
      return `# Datadog Agent receiver
[sources.http]
enabled = true
addr = ${q(ep)}${tok ? `\ndatadog_api_key_env = ${q(tok)}` : ''}
`;
    case 'src_beats':
      return `# Elastic Beats receiver
[sources.beats]
enabled = true
addr = ${q(ep)}
default_service = ${q(name)}
`;
    case 'src_kinesis': {
      const lines = [
        '# Amazon Kinesis Data Streams',
        '[sources.kinesis]',
        'enabled = true',
        `stream_name = ${q(v.resource.trim() || 'app-telemetry')}`,
        `region = ${q(reg || 'us-east-1')}`,
        `endpoint = ${q(ep)}`,
        `default_service = ${q(name)}`,
      ];
      if (tok) lines.push(`secret_access_key_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.kinesis.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_pubsub': {
      const lines = [
        '# Google Cloud Pub/Sub',
        '[sources.pubsub]',
        'enabled = true',
        `subscription = ${q(v.resource.trim() || 'projects/my-proj/subscriptions/hallow-sub')}`,
        `endpoint = ${q(ep)}`,
        `default_service = ${q(name)}`,
      ];
      if (tok) lines.push(`bearer_token_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.pubsub.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_event_hubs': {
      const lines = [
        '# Azure Event Hubs',
        '[sources.event_hubs]',
        'enabled = true',
        `namespace = ${q(ep)}`,
        `event_hub = ${q(v.resource.trim() || 'telemetry')}`,
        `default_service = ${q(name)}`,
      ];
      if (tok) lines.push(`connection_string_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.event_hubs.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_nats': {
      const subjects = (v.resource.trim() || 'app.logs.>')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map(q)
        .join(', ');
      const lines = [
        '# NATS subscriber',
        '[sources.nats]',
        'enabled = true',
        `addr = ${q(ep)}`,
        `subjects = [${subjects}]`,
        `default_service = ${q(name)}`,
      ];
      if (tok) lines.push(`auth_token_env = ${q(tok)}`);
      if (proxy) lines.push('', '[sources.nats.tls]', `proxy_url = ${q(proxy)}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_metrics_line': {
      const graphite = v.resource.trim();
      return `# InfluxDB and Graphite
[sources.metrics_line]
enabled = true
http_addr = ${q(ep)}${graphite ? `\ngraphite_tcp_addr = ${q(graphite)}` : ''}
default_service = ${q(name)}
`;
    }
    case 'src_gelf':
      return `# GELF receiver
[sources.gelf]
enabled = true
${v.gelfPort}_addr = ${q(ep)}
default_service = ${q(name)}
`;
    case 'src_snmp':
      return `# SNMP traps receiver
[sources.snmp]
enabled = true
udp_addr = ${q(ep)}
default_service = ${q(name)}
`;
    case 'src_windows_events': {
      const channelsToml = (v.endpoint.trim() || c.defaultEndpoint)
        .split(',')
        .map((ch) => ch.trim())
        .filter(Boolean)
        .map(q)
        .join(', ');
      const lines = [
        '# Windows Event Log',
        '[sources.windows_events]',
        'enabled = true',
        `channels = [${channelsToml}]`,
        `query = ${q(v.resource.trim() || '*')}`,
        `read_existing = ${v.winReadExisting}`,
        `include_message = ${v.winIncludeMessage}`,
        `include_xml = ${v.winIncludeXml}`,
        `service_name = ${q(name)}`,
      ];
      if (v.checkpointPath.trim()) lines.push(`checkpoint_path = ${q(v.checkpointPath.trim())}`);
      return `${lines.join('\n')}\n`;
    }
    case 'src_wef':
      return `# Windows events receiver
[sources.http]
enabled = true
addr = ${q(ep)}${tok ? `\nbearer_token_env = ${q(tok)}` : ''}
default_service = ${q(name)}
`;
    default:
      return `# Fluent receiver
[sources.fluent]
enabled = true
addr = ${q(ep)}
default_service = ${q(name)}
`;
  }
}

/** Extracts the destination entry from generated settings text. */
export function destinationEntryFrom(toml: string): TomlTable {
  const { destinations } = readToml(toml);
  return (isTable(destinations) && tablesIn(destinations.destinations)[0]) || {};
}

/** Extracts the source or collector entry from generated settings text. */
export function sourceEntryFrom(toml: string, section: string): TomlTable {
  const root = readToml(toml);
  if (section === 'ingress') return isTable(root.ingress) ? root.ingress : {};
  const sources = isTable(root.sources) ? root.sources : {};
  if (section === 'collectors') return tablesIn(sources.collectors)[0] ?? {};
  return isTable(sources[section]) ? (sources[section] as TomlTable) : {};
}

/**
 * Prometheus reads from a list of places and the form shows the first. The others stay as they are, and
 * so does what the form has no field for.
 */
export function withAllTargets(
  raw: TomlTable,
  before: TomlTable,
  after: TomlTable,
): [before: TomlTable, after: TomlTable] {
  const all = tablesIn(raw.targets);
  if (all.length === 0) return [before, after];
  const was = tablesIn(before.targets)[0] ?? {};
  const now = tablesIn(after.targets)[0] ?? {};
  return [
    { ...before, targets: all },
    { ...after, targets: [edited(all[0], was, now), ...all.slice(1)] },
  ];
}

/** The section key under `[sources]` for a source connector id. */
export function sectionForSource(c: ConnectorShape): string {
  if (c.collectorPreset) return 'collectors';
  if (c.id === 'src_otlp') return 'ingress';
  if (c.id === 'src_splunk_hec' || c.id === 'src_datadog' || c.id === 'src_wef') return 'http';
  return c.id.replace(/^src_/, '');
}

/** Validates the form before review, reporting which tab and field needs attention. */
export function validateForm(
  c: ConnectorShape,
  v: FormValues,
): { message: string; fieldId: string; tab: DestinationTab } | null {
  if (endpointRequired(c) && !v.endpoint.trim()) {
    return { message: 'Enter an address first', fieldId: 'cs-ep', tab: 'connection' };
  }
  if (c.id === 'databricks') {
    const parts = v.resource.trim().split('.');
    if (parts.length !== 3 || parts.some((p) => !p)) {
      return {
        message: 'Enter a table prefix with three parts: catalog.schema.prefix',
        fieldId: 'cs-res',
        tab: 'connection',
      };
    }
    if (!v.oauthTokenUrl.trim()) {
      return {
        message: 'Enter the workspace address first',
        fieldId: 'cs-dbx-oauth-url',
        tab: 'connection',
      };
    }
    if (!v.oauthClientId.trim()) {
      return {
        message: 'Enter the OAuth client ID first',
        fieldId: 'cs-dbx-oauth-cid',
        tab: 'connection',
      };
    }
    if (!v.oauthClientSecretEnv.trim()) {
      return {
        message: 'Enter the environment variable with the client secret first',
        fieldId: 'cs-dbx-oauth-sec',
        tab: 'connection',
      };
    }
  }
  if (c.category === 'destination' && !c.isColdLake) {
    const logs = chosenWhich(v);
    if ((logs.only === 'services' || logs.only === 'output') && !logs.names.trim()) {
      return {
        message: logs.only === 'services' ? 'Name a service first' : 'Choose an output first',
        fieldId: 'cs-which-names',
        tab: 'what',
      };
    }
    for (const key of ['names', 'labels'] as const) {
      const wrong = wrongLine(v.look[key]);
      if (wrong) {
        return {
          message: `"${wrong}" needs a name, = and a value`,
          fieldId: `cs-${key}`,
          tab: 'fields',
        };
      }
    }
  }
  return null;
}
