import { For, Show, createMemo, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  type CollectorDryRunReport,
  type ConnectionTestResult,
  type DestinationRow,
} from '../api';
import {
  CONNECTOR_CATALOG,
  ConnectorIcon,
  getConnectorInfo,
  type ConnectorInfo,
} from '../components/ConnectorIcon';
import { TomlCodeView } from '../components/CodeView';

interface ConnectionsViewProps {
  mode: () => 'leader' | 'standalone';
  destinations: () => DestinationRow[];
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenDlq: (dest: string, worker: string) => void;
  onOpenColdReplay: () => void;
  onApplyToFleet: (toml: string, desc: string) => void;
}

type ClickHouseFormat = 'json_each_row' | 'row_binary' | 'arrow_stream';
type SaslMechanism =
  | ''
  | 'PLAIN'
  | 'SCRAM-SHA-256'
  | 'SCRAM-SHA-512'
  | 'OAUTHBEARER'
  | 'AWS_MSK_IAM';
type ContainerLogFormat = 'auto' | 'none' | 'cri' | 'docker';

export default function ConnectionsView(props: ConnectionsViewProps) {
  const [catalogTab, setCatalogTab] = createSignal<'destination' | 'source'>('destination');
  const [search, setSearch] = createSignal('');
  const [inlineProbes, setInlineProbes] = createSignal<Record<string, ConnectionTestResult>>({});
  const [testingKey, setTestingKey] = createSignal<string | null>(null);

  let destTabBtn: HTMLButtonElement | undefined;
  let sourceTabBtn: HTMLButtonElement | undefined;

  // Settings Modal state
  let settingsDialogRef: HTMLDialogElement | undefined;
  const [activeConnector, setActiveConnector] = createSignal<ConnectorInfo>(CONNECTOR_CATALOG[0]);
  const [connName, setConnName] = createSignal('clickhouse-prod');
  const [endpoint, setEndpoint] = createSignal('http://127.0.0.1:8123');
  const [database, setDatabase] = createSignal('default');
  const [resource, setResource] = createSignal('hallow_logs');
  const [cloudRegion, setCloudRegion] = createSignal('us-east-1');
  const [authMode, setAuthMode] = createSignal('auto');
  const [tokenEnv, setTokenEnv] = createSignal('CLICKHOUSE_PASSWORD');
  const [saslMechanism, setSaslMechanism] = createSignal<SaslMechanism>('');
  const [saslUsername, setSaslUsername] = createSignal('');
  const [tlsProxyUrl, setTlsProxyUrl] = createSignal('');
  const [compression, setCompression] = createSignal('zstd');
  const [wireFormat, setWireFormat] = createSignal<ClickHouseFormat>('json_each_row');
  const [dlqUri, setDlqUri] = createSignal('file:///var/lib/hallow/dlq');
  const [syslogProto, setSyslogProto] = createSignal<'tcp' | 'udp'>('tcp');
  const [pollIntervalMs, setPollIntervalMs] = createSignal(60000);
  const [oauthTokenUrl, setOauthTokenUrl] = createSignal('');
  const [oauthClientId, setOauthClientId] = createSignal('');
  const [oauthClientSecretEnv, setOauthClientSecretEnv] = createSignal('');
  const [oauthScope, setOauthScope] = createSignal('');
  const [oauthTokenEnv, setOauthTokenEnv] = createSignal('');
  const [awsRoleArn, setAwsRoleArn] = createSignal('');
  const [dryRunToken, setDryRunToken] = createSignal('');

  // v0.20–v0.24 Edge & File source fields
  const [promK8sSd, setPromK8sSd] = createSignal(false);
  const [containerLogFormat, setContainerLogFormat] = createSignal<ContainerLogFormat>('auto');
  const [tailWorkers, setTailWorkers] = createSignal(0);
  const [unixSocketMode, setUnixSocketMode] = createSignal<'stream' | 'dgram'>('stream');
  const [journaldMaxPriority, setJournaldMaxPriority] = createSignal(7);
  const [checkpointPath, setCheckpointPath] = createSignal('');
  const [hmCpu, setHmCpu] = createSignal(true);
  const [hmMem, setHmMem] = createSignal(true);
  const [hmLoad, setHmLoad] = createSignal(true);
  const [hmDisk, setHmDisk] = createSignal(true);
  const [hmNet, setHmNet] = createSignal(true);

  const [collectorTesting, setCollectorTesting] = createSignal(false);
  const [collectorReport, setCollectorReport] = createSignal<CollectorDryRunReport | null>(null);
  const [modalTesting, setModalTesting] = createSignal(false);
  const [modalProbe, setModalProbe] = createSignal<ConnectionTestResult | null>(null);
  const [applyingLive, setApplyingLive] = createSignal(false);

  onMount(() => {
    if (settingsDialogRef && !('closedBy' in HTMLDialogElement.prototype)) {
      let downOutside = false;
      const outside = (e: PointerEvent) => {
        const r = settingsDialogRef!.getBoundingClientRect();
        return (
          e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom
        );
      };
      settingsDialogRef.addEventListener('pointerdown', (e) => {
        downOutside = outside(e);
      });
      settingsDialogRef.addEventListener('pointerup', (e) => {
        if (downOutside && outside(e)) settingsDialogRef!.close();
      });
    }
  });

  function onCatalogTabKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next =
        e.key === 'Home'
          ? 'destination'
          : e.key === 'End'
            ? 'source'
            : catalogTab() === 'destination'
              ? 'source'
              : 'destination';
      setCatalogTab(next);
      if (next === 'destination') destTabBtn?.focus();
      else sourceTabBtn?.focus();
    }
  }

  const destCount = CONNECTOR_CATALOG.filter((c) => c.category === 'destination').length;
  const sourceCount = CONNECTOR_CATALOG.filter((c) => c.category === 'source').length;

  const filteredCatalog = createMemo(() => {
    const q = search().trim().toLowerCase();
    return CONNECTOR_CATALOG.filter((c) => {
      if (c.category !== catalogTab()) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.id.toLowerCase().includes(q) ||
        c.protocol.toLowerCase().includes(q) ||
        c.summary.toLowerCase().includes(q)
      );
    });
  });

  function defaultIntervalFor(id: string): number {
    if (id === 'src_prometheus_scrape') return 15000;
    if (id === 'src_host_metrics') return 10000;
    if (id === 'src_k8s_events') return 5000;
    if (id === 'src_cloudwatch_logs') return 2000;
    return 60000;
  }

  function openCatalogSettings(info: ConnectorInfo) {
    setActiveConnector(info);
    setConnName(`${info.id.replace(/^src_/, '')}-prod`);
    setEndpoint(info.defaultEndpoint);
    setDatabase(info.defaultDatabase ?? 'default');
    setResource(info.defaultResource ?? '');
    setCloudRegion(info.defaultRegion ?? 'us-east-1');
    setAuthMode(info.defaultAuthMode);
    setTokenEnv(info.defaultTokenEnv);
    setSaslMechanism('');
    setSaslUsername('');
    setOauthTokenUrl(info.defaultOAuthTokenUrl ?? '');
    setOauthClientId('');
    setOauthClientSecretEnv('');
    setOauthScope('');
    setOauthTokenEnv('');
    setAwsRoleArn('');
    setTlsProxyUrl('');
    setCompression(info.defaultCompression);
    setWireFormat('json_each_row');
    setDlqUri('');
    setSyslogProto('tcp');
    setPollIntervalMs(defaultIntervalFor(info.id));
    setOauthTokenUrl(info.defaultOAuthTokenUrl ?? '');
    setOauthClientId('');
    setOauthClientSecretEnv('');
    setOauthScope('');
    setOauthTokenEnv('');
    setAwsRoleArn('');
    setDryRunToken('');
    setPromK8sSd(false);
    setContainerLogFormat('auto');
    setTailWorkers(0);
    setUnixSocketMode('stream');
    setJournaldMaxPriority(7);
    setCheckpointPath(info.id === 'src_journald' ? '/var/lib/hallow/journald.cursor' : '');
    setHmCpu(true);
    setHmMem(true);
    setHmLoad(true);
    setHmDisk(true);
    setHmNet(true);
    setCollectorReport(null);
    setModalProbe(null);
    settingsDialogRef?.showModal();
  }

  function openActiveDestSettings(d: DestinationRow) {
    const info = getConnectorInfo(d.kind);
    setActiveConnector(info);
    setConnName(d.name);
    setEndpoint(d.endpoint && d.endpoint.trim() ? d.endpoint : info.defaultEndpoint);
    if (info.id === 'gcp_logging' && d.resource) {
      const m = d.resource.match(/^projects\/([^/]+)\/logs\/(.+)$/);
      if (m) {
        setDatabase(m[1]);
        setResource(m[2]);
      } else {
        setDatabase(info.defaultDatabase ?? 'my-gcp-project');
        setResource(d.resource);
      }
    } else if (info.id === 'cloudwatch_logs' && d.resource && d.resource.includes('/')) {
      const lastSlash = d.resource.lastIndexOf('/');
      setDatabase(d.resource.slice(0, lastSlash) || info.defaultDatabase || '/hallow/prod');
      setResource(d.resource.slice(lastSlash + 1) || info.defaultResource || 'hallow-${service}');
    } else if (info.databaseLabel && d.resource && d.resource.includes('.')) {
      const [db, tbl] = d.resource.split('.', 2);
      setDatabase(db || info.defaultDatabase || 'default');
      setResource(tbl || info.defaultResource || '');
    } else {
      setDatabase(info.defaultDatabase ?? 'default');
      setResource(d.resource && d.resource.trim() ? d.resource : (info.defaultResource ?? ''));
    }
    setCloudRegion(info.defaultRegion ?? 'us-east-1');
    setAuthMode(info.defaultAuthMode);
    setTokenEnv(info.defaultTokenEnv);
    setSaslMechanism('');
    setSaslUsername('');
    setOauthTokenUrl(info.defaultOAuthTokenUrl ?? '');
    setOauthClientId('');
    setOauthClientSecretEnv('');
    setOauthScope('');
    setOauthTokenEnv('');
    setAwsRoleArn('');
    setTlsProxyUrl('');
    setCompression(d.compression && d.compression.trim() ? d.compression : info.defaultCompression);
    setWireFormat('json_each_row');
    setDlqUri(d.dlq_uri ?? '');
    setModalProbe(null);
    settingsDialogRef?.showModal();
  }

  async function runInlineProbe(d: DestinationRow) {
    const info = getConnectorInfo(d.kind);
    const ep = d.endpoint?.trim() || info.defaultEndpoint;
    const key = `${d.worker_id}:${d.name}`;
    setTestingKey(key);
    try {
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify({ kind: d.kind, endpoint: ep }),
      });
      setInlineProbes((prev) => ({ ...prev, [key]: res }));
      props.onNotify(
        res.reachable ? `${d.name}: ${res.message}` : `${d.name} unreachable: ${res.message}`,
        !res.reachable,
      );
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setTestingKey(null);
    }
  }

  async function runCollectorDryRun() {
    const info = activeConnector();
    const ep = endpoint().trim();
    if (!ep) {
      props.onNotify('Enter a SaaS collector endpoint URL first', true);
      return;
    }
    setCollectorTesting(true);
    setCollectorReport(null);
    try {
      const payload: Record<string, unknown> = {
        name: connName().trim() || info.collectorPreset || 'collector',
        preset: info.collectorPreset ?? 'generic_rest',
        url: ep,
        auth_mode: authMode(),
        max_records: 5,
      };
      const tok = dryRunToken().trim();
      const env = tokenEnv().trim();
      if (authMode() === 'oauth2_client_credentials') {
        payload.oauth_token_url = oauthTokenUrl().trim();
        payload.oauth_client_id = oauthClientId().trim();
        if (tok) payload.oauth_client_secret = tok;
        else if (env) payload.oauth_client_secret_env = env;
      } else if (tok) {
        payload.token = tok;
      } else if (env) {
        payload.token_env = env;
      }
      const res = await apiFetch<CollectorDryRunReport>('/api/v1/collectors/test', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setCollectorReport(res);
    } catch (err) {
      setCollectorReport({
        ok: false,
        preset: info.collectorPreset ?? 'generic_rest',
        effective_auth_mode: authMode(),
        effective_pagination_mode: 'auto',
        status_code: 0,
        latency_ms: 0,
        records_found: 0,
        samples: [],
        next_cursor: null,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setCollectorTesting(false);
    }
  }

  async function runModalProbe() {
    const info = activeConnector();
    const ep = endpoint().trim();
    if (!ep) {
      props.onNotify('Enter an endpoint or broker address first', true);
      return;
    }
    setModalTesting(true);
    setModalProbe(null);
    try {
      const kind = info.id === 'redpanda' ? 'kafka' : info.id.replace(/^src_/, '');
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify({ kind, endpoint: ep }),
      });
      setModalProbe(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setModalProbe({
        reachable: false,
        latency_ms: 0,
        status_code: 0,
        protocol: 'error',
        message: msg,
      });
    } finally {
      setModalTesting(false);
    }
  }

  const generatedToml = createMemo(() => {
    const c = activeConnector();
    const name = connName().trim() || 'sink-prod';
    const ep = endpoint().trim() || c.defaultEndpoint;
    const comp = compression();
    const dlq = dlqUri().trim();
    const tok = tokenEnv().trim();
    const proxy = tlsProxyUrl().trim();
    const reg = cloudRegion().trim();

    if (c.isColdLake) {
      return `# Lossless Parquet Cold Archive (${c.name})
[cold_tap]
enabled = true
destination = "${ep}"
zstd_level = 3
max_rows = 65536
`;
    }

    if (c.category === 'source') {
      if (c.collectorPreset) {
        const lines: string[] = [
          `# ${c.name} Turnkey SaaS Collector (${c.protocol})`,
          '[[sources.collectors]]',
          `name = "${name}"`,
          'enabled = true',
          `preset = "${c.collectorPreset}"`,
          `url = "${ep}"`,
          `interval_ms = ${Math.max(1000, Math.round(pollIntervalMs() || 60000))}`,
        ];
        if (authMode() === 'oauth2_client_credentials') {
          if (oauthTokenUrl().trim()) lines.push(`oauth_token_url = "${oauthTokenUrl().trim()}"`);
          if (oauthClientId().trim()) lines.push(`oauth_client_id = "${oauthClientId().trim()}"`);
          if (tok) lines.push(`oauth_client_secret_env = "${tok}"`);
        } else if (tok) {
          lines.push(`token_env = "${tok}"`);
        }
        lines.push(`default_service = "${name}"`);
        if (proxy) {
          lines.push(`tls = { proxy_url = "${proxy}" }`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_otlp') {
        return `# OpenTelemetry OTLP gRPC & HTTP Receiver
[ingress]
grpc_addr = "${ep}"
http_addr = "0.0.0.0:4318"
`;
      }
      if (c.id === 'src_prometheus_scrape') {
        const lines = [
          '# Prometheus 0.0.4 & OpenMetrics 1.0 Pull Scraper',
          '[sources.prometheus_scrape]',
          'enabled = true',
          `scrape_interval_ms = ${Math.max(200, Math.round(pollIntervalMs() || 15000))}`,
          `kubernetes_sd = ${promK8sSd()}`,
        ];
        if (proxy) {
          lines.push('', '[sources.prometheus_scrape.tls]', `proxy_url = "${proxy}"`);
        }
        lines.push(
          '',
          '[[sources.prometheus_scrape.targets]]',
          `url = "${ep}"`,
          `job = "${resource().trim() || name}"`,
          `service = "${name}"`,
        );
        if (tok) {
          lines.push(`bearer_token_env = "${tok}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_files') {
        const rawPaths = endpoint().trim() || c.defaultEndpoint;
        const pathsToml = rawPaths
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean)
          .map((p) => `"${p}"`)
          .join(', ');
        const workers = Math.max(0, Math.min(16, Math.round(tailWorkers() || 0)));
        const lines = [
          '# Local Log Files & Kubernetes Container Logs Tailer',
          '[sources.files]',
          'enabled = true',
          `paths = [${pathsToml}]`,
          `container_log_format = "${containerLogFormat()}"`,
          `tail_workers = ${workers}`,
          `default_service = "${name}"`,
        ];
        if (resource().trim()) {
          lines.push(`checkpoint_path = "${resource().trim()}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_host_metrics') {
        const lines = [
          '# OS /proc Host Metrics Collector',
          '[sources.host_metrics]',
          'enabled = true',
          `interval_ms = ${Math.max(250, Math.round(pollIntervalMs() || 10000))}`,
        ];
        if (endpoint().trim()) {
          lines.push(`host_root = "${endpoint().trim()}"`);
        }
        lines.push(
          `service = "${name}"`,
          `collect_cpu = ${hmCpu()}`,
          `collect_memory = ${hmMem()}`,
          `collect_load = ${hmLoad()}`,
          `collect_disk = ${hmDisk()}`,
          `collect_network = ${hmNet()}`,
        );
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_journald') {
        const units = resource()
          .split(',')
          .map((u) => u.trim())
          .filter(Boolean);
        const lines = [
          '# Linux systemd-journald JSON Stream Collector',
          '[sources.journald]',
          'enabled = true',
          `service = "${name}"`,
          `max_priority = ${Math.max(0, Math.min(7, journaldMaxPriority()))}`,
        ];
        if (endpoint().trim()) {
          lines.push(`directory = "${endpoint().trim()}"`);
        }
        if (units.length > 0) {
          lines.push(`units = [${units.map((u) => `"${u}"`).join(', ')}]`);
        }
        if (checkpointPath().trim()) {
          lines.push(`checkpoint_path = "${checkpointPath().trim()}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_k8s_events') {
        const lines = [
          '# Kubernetes EventList API Collector (FIFO Dedup)',
          '[sources.k8s_events]',
          'enabled = true',
          `api_url = "${ep}"`,
          `poll_interval_ms = ${Math.max(500, Math.round(pollIntervalMs() || 5000))}`,
          `service = "${name}"`,
        ];
        if (resource().trim()) {
          lines.push(`namespace = "${resource().trim()}"`);
        }
        if (tok) {
          lines.push(`bearer_token_env = "${tok}"`);
        }
        if (proxy) {
          lines.push('', '[sources.k8s_events.tls]', `proxy_url = "${proxy}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_cloudwatch_logs') {
        const lines = [
          '# AWS CloudWatch Logs Pull Source (Pure-Rust SigV4 FilterLogEvents)',
          '[sources.cloudwatch_logs]',
          'enabled = true',
          `log_group_name = "${resource().trim() || '/aws/lambda/checkout'}"`,
          `region = "${reg || 'us-east-1'}"`,
          `poll_interval_ms = ${Math.max(50, Math.round(pollIntervalMs() || 2000))}`,
          `default_service = "${name}"`,
        ];
        if (endpoint().trim()) {
          lines.push(`endpoint = "${endpoint().trim()}"`);
        }
        if (tok) {
          lines.push(`secret_access_key_env = "${tok}"`);
        }
        if (proxy) {
          lines.push('', '[sources.cloudwatch_logs.tls]', `proxy_url = "${proxy}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_unix_socket') {
        return `# Local Unix Domain Socket Listener (${unixSocketMode().toUpperCase()})
[sources.unix_socket]
enabled = true
path = "${ep}"
mode = "${unixSocketMode()}"
default_service = "${name}"
unlink_existing = true
`;
      }
      if (c.id === 'src_kafka') {
        const brokers = ep
          .split(',')
          .map((b) => `"${b.trim()}"`)
          .filter(Boolean)
          .join(', ');
        const lines = [
          '# Apache Kafka / Redpanda Consumer Source',
          '[sources.kafka]',
          'enabled = true',
          `brokers = [${brokers}]`,
          `topics = ["${resource().trim() || 'raw-logs'}"]`,
          `consumer_group = "${name}"`,
        ];
        const mech = saslMechanism();
        if (mech) {
          lines.push(`sasl_mechanism = "${mech}"`);
        }
        if (mech === 'OAUTHBEARER') {
          if (oauthTokenUrl().trim()) lines.push(`oauth_token_url = "${oauthTokenUrl().trim()}"`);
          if (oauthClientId().trim()) lines.push(`oauth_client_id = "${oauthClientId().trim()}"`);
          if (oauthClientSecretEnv().trim()) {
            lines.push(`oauth_client_secret_env = "${oauthClientSecretEnv().trim()}"`);
          }
          if (oauthScope().trim()) lines.push(`oauth_scope = "${oauthScope().trim()}"`);
          if (oauthTokenEnv().trim()) lines.push(`oauth_token_env = "${oauthTokenEnv().trim()}"`);
        } else if (mech === 'AWS_MSK_IAM') {
          lines.push(`aws_region = "${reg || 'us-east-1'}"`);
          if (awsRoleArn().trim()) lines.push(`aws_role_arn = "${awsRoleArn().trim()}"`);
        } else {
          if (saslUsername().trim()) {
            lines.push(`sasl_username = "${saslUsername().trim()}"`);
          }
          if (tok) {
            lines.push(`sasl_password_env = "${tok}"`);
          }
        }
        if (proxy) {
          lines.push('', '[sources.kafka.tls]', `proxy_url = "${proxy}"`);
        }
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_syslog') {
        return `# Syslog RFC 3164 / 5424 Receiver
[sources.syslog]
enabled = true
${syslogProto()}_addr = "${ep}"
default_service = "${name}"
`;
      }
      if (c.id === 'src_splunk_hec') {
        return `# Splunk HEC Compatible HTTP Receiver
[sources.http]
enabled = true
addr = "${ep}"${tok ? `\nsplunk_hec_token_env = "${tok}"` : ''}
`;
      }
      if (c.id === 'src_datadog') {
        return `# Datadog Agent Intake Receiver
[sources.http]
enabled = true
addr = "${ep}"${tok ? `\ndatadog_api_key_env = "${tok}"` : ''}
`;
      }
      if (c.id === 'src_beats') {
        return `# Elastic Beats / Lumberjack v2 Receiver
[sources.beats]
enabled = true
addr = "${ep}"
default_service = "${name}"
`;
      }
      if (c.id === 'src_kinesis') {
        const lines = [
          '# AWS Kinesis Data Streams Consumer (Pure-Rust SigV4)',
          '[sources.kinesis]',
          'enabled = true',
          `stream_name = "${resource().trim() || 'app-telemetry'}"`,
          `region = "${reg || 'us-east-1'}"`,
          `endpoint = "${ep}"`,
          `default_service = "${name}"`,
        ];
        if (tok) lines.push(`secret_access_key_env = "${tok}"`);
        if (proxy) lines.push('', '[sources.kinesis.tls]', `proxy_url = "${proxy}"`);
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_pubsub') {
        const lines = [
          '# Google Cloud Pub/Sub Pull Consumer',
          '[sources.pubsub]',
          'enabled = true',
          `subscription = "${resource().trim() || 'projects/my-proj/subscriptions/hallow-sub'}"`,
          `endpoint = "${ep}"`,
          `default_service = "${name}"`,
        ];
        if (tok) lines.push(`bearer_token_env = "${tok}"`);
        if (proxy) lines.push('', '[sources.pubsub.tls]', `proxy_url = "${proxy}"`);
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_event_hubs') {
        const lines = [
          '# Azure Event Hubs Consumer (Kafka TLS SASL/PLAIN)',
          '[sources.event_hubs]',
          'enabled = true',
          `namespace = "${ep}"`,
          `event_hub = "${resource().trim() || 'telemetry'}"`,
          `default_service = "${name}"`,
        ];
        if (tok) lines.push(`connection_string_env = "${tok}"`);
        if (proxy) lines.push('', '[sources.event_hubs.tls]', `proxy_url = "${proxy}"`);
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_nats') {
        const lines = [
          '# NATS / JetStream Subscriber (Zero-Downtime Hot-Reloadable)',
          '[sources.nats]',
          'enabled = true',
          `addr = "${ep}"`,
          `subjects = ["${resource().trim() || 'app.logs.>'}"]`,
          `default_service = "${name}"`,
        ];
        if (tok) lines.push(`auth_token_env = "${tok}"`);
        if (proxy) lines.push('', '[sources.nats.tls]', `proxy_url = "${proxy}"`);
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_metrics_line') {
        const graphite = resource().trim();
        return `# InfluxDB Line Protocol (/write, /api/v2/write) & Graphite Plaintext
[sources.metrics_line]
enabled = true
http_addr = "${ep}"${graphite ? `\ngraphite_tcp_addr = "${graphite}"` : ''}
default_service = "${name}"
`;
      }
      if (c.id === 'src_gelf') {
        return `# GELF (Graylog Extended Log Format) Receiver
[sources.gelf]
enabled = true
udp_addr = "${ep}"
default_service = "${name}"
`;
      }
      if (c.id === 'src_snmp') {
        return `# SNMP Traps v1 / v2c (ASN.1 BER UDP Receiver)
[sources.snmp]
enabled = true
udp_addr = "${ep}"
default_service = "${name}"
`;
      }
      if (c.id === 'src_wef') {
        return `# Windows Event Forwarding (HTTP /wef & WinRM SOAP)
[sources.http]
enabled = true
addr = "${ep}"${tok ? `\nbearer_token_env = "${tok}"` : ''}
default_service = "${name}"
`;
      }
      return `# Fluent Forward MessagePack Receiver
[sources.fluent]
enabled = true
addr = "${ep}"
default_service = "${name}"
`;
    }

    // Destinations
    const kind = c.id === 'redpanda' ? 'kafka' : c.id;
    const lines: string[] = [
      `# ${c.name} (${c.protocol})`,
      '[destinations]',
      'enabled = true',
      '',
      '[[destinations.destinations]]',
      `name = "${name}"`,
      `kind = "${kind}"`,
      'enabled = true',
    ];

    const isKafkaTokenAuth =
      c.isKafka && (saslMechanism() === 'OAUTHBEARER' || saslMechanism() === 'AWS_MSK_IAM');

    if (c.isKafka) {
      const brokers = ep
        .split(',')
        .map((b) => `"${b.trim()}"`)
        .filter(Boolean)
        .join(', ');
      lines.push(`brokers = [${brokers}]`);
      lines.push(`topic = "${resource().trim() || 'hallow-events'}"`);
      const mech = saslMechanism();
      if (mech) {
        lines.push(`sasl_mechanism = "${mech}"`);
      }
      if (mech === 'OAUTHBEARER') {
        if (oauthTokenUrl().trim()) lines.push(`oauth_token_url = "${oauthTokenUrl().trim()}"`);
        if (oauthClientId().trim()) lines.push(`oauth_client_id = "${oauthClientId().trim()}"`);
        if (oauthClientSecretEnv().trim()) {
          lines.push(`oauth_client_secret_env = "${oauthClientSecretEnv().trim()}"`);
        }
        if (oauthScope().trim()) lines.push(`oauth_scope = "${oauthScope().trim()}"`);
        if (oauthTokenEnv().trim()) lines.push(`oauth_token_env = "${oauthTokenEnv().trim()}"`);
      } else if (mech === 'AWS_MSK_IAM') {
        lines.push(`region = "${reg || 'us-east-1'}"`);
        if (awsRoleArn().trim()) lines.push(`aws_role_arn = "${awsRoleArn().trim()}"`);
      } else if (saslUsername().trim()) {
        lines.push(`username = "${saslUsername().trim()}"`);
      }
    } else {
      lines.push(`endpoint = "${ep}"`);
    }

    if (c.hasRegion && reg && !(c.isKafka && saslMechanism() === 'AWS_MSK_IAM')) {
      lines.push(`region = "${reg}"`);
    }

    if (c.id === 'cloudwatch_logs') {
      if (database().trim()) lines.push(`index = "${database().trim()}"`);
      if (resource().trim()) lines.push(`topic = "${resource().trim()}"`);
    } else if (c.id === 'gcp_logging') {
      if (database().trim()) lines.push(`database = "${database().trim()}"`);
      if (resource().trim()) lines.push(`index = "${resource().trim()}"`);
    } else {
      if (c.databaseLabel && database().trim()) {
        lines.push(`database = "${database().trim()}"`);
      }
      if (c.resourceLabel && resource().trim() && !c.isKafka) {
        const key =
          c.id === 'splunk_hec' || c.id === 'elastic_bulk' || c.id === 'opensearch'
            ? 'index'
            : c.id === 'kinesis' || c.id === 'nats'
              ? 'topic'
              : 'table';
        lines.push(`${key} = "${resource().trim()}"`);
      }
    }

    if (c.hasWireFormat && wireFormat() !== 'json_each_row') {
      lines.push(`format = "${wireFormat()}"`);
    }
    if (c.isSyslog) {
      lines.push(`syslog_protocol = "${syslogProto()}"`);
    }
    if (!isKafkaTokenAuth && authMode() && authMode() !== 'none') {
      lines.push(`auth_mode = "${authMode()}"`);
    }
    if (!isKafkaTokenAuth && tok) {
      const key =
        authMode() === 'basic' || (c.isKafka && saslMechanism()) ? 'password_env' : 'token_env';
      lines.push(`${key} = "${tok}"`);
    }
    if (comp && comp !== 'none') {
      lines.push(`compression = "${comp}"`);
    }
    lines.push('on_backpressure = "block"');
    lines.push('max_retries = 3');
    if (dlq) {
      lines.push(`dlq_uri = "${dlq}"`);
    }
    if (proxy) {
      lines.push(`tls = { proxy_url = "${proxy}" }`);
    }
    return `${lines.join('\n')}\n`;
  });

  const canApplyLive = () => {
    const c = activeConnector();
    if (c.isColdLake) return false;
    if (c.category === 'source') return c.id !== 'src_otlp';
    return true;
  };

  async function applyConnectionLive() {
    const c = activeConnector();
    if (!canApplyLive()) {
      downloadToml();
      return;
    }
    setApplyingLive(true);
    try {
      const res = await apiFetch<{ applied: boolean; version?: number }>('/api/v1/config/apply', {
        method: 'POST',
        body: JSON.stringify({
          config_toml: generatedToml(),
          merge_destinations: true,
          group: 'default',
          description: `Configure ${c.name} (${connName().trim() || c.id})`,
          canary_pct: 100,
        }),
      });
      settingsDialogRef?.close();
      props.onNotify(
        res.version
          ? `Applied ${connName()} live across fleet (bundle v${res.version})`
          : `Applied ${connName()} live with zero downtime`,
      );
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setApplyingLive(false);
    }
  }

  function downloadToml() {
    const blob = new Blob([generatedToml()], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${connName().trim() || 'hallow-connector'}.toml`;
    a.click();
    URL.revokeObjectURL(url);
    props.onNotify(`Downloaded ${a.download}`);
  }

  const endpointLabel = () => {
    const c = activeConnector();
    if (c.isKafka) return 'Bootstrap Brokers (comma-separated)';
    if (c.isColdLake) return 'Object Store URI (s3://, gs://, az://, file://)';
    if (c.id === 'src_files') return 'File Paths / Globs (comma-separated)';
    if (c.id === 'src_host_metrics') return 'Host Root Prefix (optional, e.g. /hostfs)';
    if (c.id === 'src_journald') return 'Journal Directory (optional, e.g. /var/log/journal)';
    if (c.id === 'src_unix_socket') return 'Unix Socket Path';
    if (c.id === 'src_k8s_events') return 'Kubernetes API Server URL';
    if (c.id === 'src_prometheus_scrape') return 'Scrape Target URL';
    if (c.id === 'src_cloudwatch_logs') return 'Custom Endpoint URL (optional)';
    return 'Endpoint URL or Host:Port';
  };

  const endpointRequired = () => {
    const id = activeConnector().id;
    return id !== 'src_host_metrics' && id !== 'src_journald' && id !== 'src_cloudwatch_logs';
  };

  const showPollInterval = () => {
    const c = activeConnector();
    return (
      Boolean(c.collectorPreset) ||
      c.id === 'src_prometheus_scrape' ||
      c.id === 'src_host_metrics' ||
      c.id === 'src_k8s_events' ||
      c.id === 'src_cloudwatch_logs'
    );
  };

  const showSourceTokenEnv = () => {
    const c = activeConnector();
    if (c.category !== 'source' || c.collectorPreset) return false;
    if (
      c.id === 'src_kafka' &&
      (saslMechanism() === 'OAUTHBEARER' || saslMechanism() === 'AWS_MSK_IAM')
    ) {
      return false;
    }
    return (
      c.id === 'src_prometheus_scrape' ||
      c.id === 'src_k8s_events' ||
      c.id === 'src_cloudwatch_logs' ||
      c.id === 'src_kafka' ||
      c.id === 'src_splunk_hec' ||
      c.id === 'src_datadog' ||
      c.id === 'src_kinesis' ||
      c.id === 'src_pubsub' ||
      c.id === 'src_event_hubs' ||
      c.id === 'src_nats' ||
      c.id === 'src_wef'
    );
  };

  const showTlsProxyField = () => {
    const c = activeConnector();
    return Boolean(c.hasTlsProxy || c.collectorPreset);
  };

  return (
    <>
      <div class="between">
        <span class="muted">
          Manage external sources &amp; sinks, verify live connectivity, and replay DLQ or Parquet archives.
        </span>
        <div class="row">
          <button type="button" class="btn" onClick={() => props.onOpenDlq('', '')}>
            Replay DLQ
          </button>
          <button type="button" class="btn" onClick={() => props.onOpenColdReplay()}>
            Cold Parquet Replay
          </button>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => openCatalogSettings(CONNECTOR_CATALOG[0])}
          >
            + Add Connection
          </button>
        </div>
      </div>

      {/* Active Connected Sinks */}
      <section class="panel">
        <div class="panel-head">
          <div class="row">
            <h2 id="active-conns-heading" class="panel-title">
              Active Connections ({props.destinations().length})
            </h2>
            <span class="muted">Live telemetry delivery pools reported by workers</span>
          </div>
        </div>
        <div
          tabindex="0"
          role="region"
          aria-labelledby="active-conns-heading"
          class="table-region"
        >
          <table>
            <thead>
              <tr>
                <th scope="col">Connection</th>
                <th scope="col">Endpoint &amp; Target</th>
                <th scope="col">Worker</th>
                <th scope="col">Delivered</th>
                <th scope="col">Health &amp; DLQ</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              <Show
                when={props.destinations().length > 0}
                fallback={
                  <tr>
                    <td colspan="6" class="empty">
                      No active destination connectors configured yet. Choose a connector from the catalog below to generate and test its configuration.
                    </td>
                  </tr>
                }
              >
                <For each={props.destinations()}>
                  {(d) => {
                    const info = getConnectorInfo(d.kind);
                    const probeKey = `${d.worker_id}:${d.name}`;
                    const probe = () => inlineProbes()[probeKey];
                    return (
                      <tr>
                        <th scope="row">
                          <div class="conn-cell">
                            <ConnectorIcon kind={d.kind} size={24} />
                            <div class="conn-cell-meta">
                              <span class="conn-cell-name">{d.name}</span>
                              <span class="conn-cell-sub">{info.name}</span>
                            </div>
                          </div>
                        </th>
                        <td>
                          <div class="conn-cell-meta">
                            <span class="num" style="font-size: 11.5px">
                              {d.endpoint || info.defaultEndpoint}
                            </span>
                            <div class="row" style="gap: 5px; margin-block-start: 2px">
                              <Show when={d.resource}>
                                <span class="tag">{d.resource}</span>
                              </Show>
                              <Show when={d.compression && d.compression !== 'none'}>
                                <span class="tag tag-info">{d.compression}</span>
                              </Show>
                              <Show when={probe()}>
                                {(pr) => (
                                  <span
                                    class={`tag ${pr().reachable ? 'tag-ok' : 'tag-danger'}`}
                                  >
                                    {pr().reachable ? `● ${pr().latency_ms} ms` : '✕ Unreachable'}
                                  </span>
                                )}
                              </Show>
                            </div>
                          </div>
                        </td>
                        <td
                          class="num muted"
                          style="max-inline-size: 120px; overflow: hidden; text-overflow: ellipsis"
                          title={d.worker_id}
                        >
                          {d.worker_id}
                        </td>
                        <td class="num">
                          <div>{fmtNumber(d.events_sent)} ev</div>
                          <div class="muted" style="font-size: 11px">
                            {fmtBytes(d.bytes_sent)}
                          </div>
                        </td>
                        <td class="num">
                          <div class="row-nowrap">
                            <span class={d.failures > 0 ? 'tag tag-danger' : 'tag tag-ok'}>
                              {d.failures === 0 ? 'Healthy' : `${d.failures} err`}
                            </span>
                            <Show when={d.dlq_written > 0}>
                              <span class="tag tag-warn">DLQ {d.dlq_written}</span>
                            </Show>
                          </div>
                        </td>
                        <td>
                          <div class="row-nowrap">
                            <button
                              type="button"
                              class="btn btn-xs"
                              disabled={testingKey() === probeKey}
                              onClick={() => void runInlineProbe(d)}
                            >
                              {testingKey() === probeKey ? 'Testing…' : 'Test'}
                            </button>
                            <button
                              type="button"
                              class="btn btn-xs"
                              onClick={() => openActiveDestSettings(d)}
                            >
                              Settings
                            </button>
                            <button
                              type="button"
                              class="btn btn-xs btn-ghost"
                              onClick={() =>
                                props.onOpenDlq(
                                  d.name,
                                  d.worker_id === 'local' ? '' : d.worker_id,
                                )
                              }
                            >
                              DLQ
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  }}
                </For>
              </Show>
            </tbody>
          </table>
        </div>
      </section>

      {/* External Connectors Catalog (Sources & Destinations) */}
      <section class="panel">
        <div class="panel-head" style="padding-block-end: 0; align-items: flex-end">
          <div class="row" style="gap: 14px; align-items: flex-end">
            <h2 class="panel-title" style="padding-block-end: 10px">
              Connector Integrations
            </h2>
            <div
              class="nav-tabs"
              role="tablist"
              aria-label="Connector direction"
              style="border-block-end: 0"
              onKeyDown={onCatalogTabKeyDown}
            >
              <button
                ref={destTabBtn}
                id="conn-tab-dest"
                type="button"
                role="tab"
                class="nav-tab"
                aria-selected={catalogTab() === 'destination'}
                aria-controls="conn-panel-catalog"
                tabindex={catalogTab() === 'destination' ? 0 : -1}
                onClick={() => setCatalogTab('destination')}
              >
                <span>Destinations</span>
                <span class="nav-tab-badge">{destCount}</span>
              </button>
              <button
                ref={sourceTabBtn}
                id="conn-tab-source"
                type="button"
                role="tab"
                class="nav-tab"
                aria-selected={catalogTab() === 'source'}
                aria-controls="conn-panel-catalog"
                tabindex={catalogTab() === 'source' ? 0 : -1}
                onClick={() => setCatalogTab('source')}
              >
                <span>Sources</span>
                <span class="nav-tab-badge">{sourceCount}</span>
              </button>
            </div>
          </div>

          <search style="padding-block-end: 8px">
            <label for="conn-search" class="sr-only">
              Search connectors
            </label>
            <input
              id="conn-search"
              type="search"
              class="input"
              style="min-inline-size: 256px"
              placeholder="Search connectors (OpenSearch, CloudWatch…)"
              autocomplete="off"
              autocorrect="off"
              autocapitalize="none"
              spellcheck={false}
              value={search()}
              onInput={(e) => setSearch(e.currentTarget.value)}
            />
          </search>
        </div>

        <div
          id="conn-panel-catalog"
          role="tabpanel"
          aria-labelledby={catalogTab() === 'destination' ? 'conn-tab-dest' : 'conn-tab-source'}
          class="conn-grid"
        >
          <Show
            when={filteredCatalog().length > 0}
            fallback={
              <div class="empty" style="grid-column: 1 / -1">
                No connectors match "{search()}".
              </div>
            }
          >
            <For each={filteredCatalog()}>
              {(c) => (
                <article class="conn-card">
                  <div class="conn-card-top">
                    <div class="row" style="gap: 10px; min-inline-size: 0; flex-wrap: nowrap">
                      <ConnectorIcon kind={c.id} size={28} />
                      <div class="conn-cell-meta">
                        <h3 class="conn-card-title">{c.name}</h3>
                        <span class="conn-card-proto">{c.protocol}</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onClick={() => openCatalogSettings(c)}
                    >
                      Configure
                    </button>
                  </div>
                  <p class="conn-card-desc">{c.summary}</p>
                </article>
              )}
            </For>
          </Show>
        </div>
      </section>

      {/* Interactive Connection Settings Modal */}
      <dialog
        ref={settingsDialogRef}
        class="dlg-wide"
        aria-labelledby="dlg-conn-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div class="dlg-head between">
          <div class="row" style="gap: 10px">
            <ConnectorIcon kind={activeConnector().id} size={28} />
            <div>
              <h1 id="dlg-conn-title" class="conn-dlg-title">
                {activeConnector().name} Settings
              </h1>
              <div class="muted">{activeConnector().protocol}</div>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs"
            aria-label="Close settings"
            onClick={() => settingsDialogRef?.close()}
          >
            ×
          </button>
        </div>

        <div class="dlg-conn-split">
          {/* Left: Structured Connector Form */}
          <div class="dlg-conn-form">
            <div class="two-col">
              <div class="field">
                <label for="cs-name">
                  Connection Name <span aria-hidden="true">*</span>
                </label>
                <input
                  id="cs-name"
                  name="name"
                  class="input mono"
                  required
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  value={connName()}
                  onInput={(e) => setConnName(e.currentTarget.value)}
                />
              </div>

              <Show
                when={activeConnector().category === 'destination' && !activeConnector().isColdLake}
                fallback={
                  <Show when={showPollInterval()}>
                    <div class="field">
                      <label for="cs-src-interval">
                        {activeConnector().id === 'src_prometheus_scrape'
                          ? 'Scrape Interval (ms)'
                          : 'Poll / Scrape Interval (ms)'}
                      </label>
                      <input
                        id="cs-src-interval"
                        name="interval_ms"
                        class="input mono"
                        type="number"
                        min="200"
                        step="500"
                        value={pollIntervalMs()}
                        onInput={(e) =>
                          setPollIntervalMs(Number.parseInt(e.currentTarget.value, 10) || 5000)
                        }
                      />
                    </div>
                  </Show>
                }
              >
                <div class="field">
                  <label for="cs-comp">Compression</label>
                  <select
                    id="cs-comp"
                    name="compression"
                    class="select"
                    value={compression()}
                    onChange={(e) => setCompression(e.currentTarget.value)}
                  >
                    <option value="none">None</option>
                    <option value="zstd">Zstd (recommended)</option>
                    <option value="gzip">Gzip</option>
                    <option value="snappy">Snappy (PromRW)</option>
                  </select>
                </div>
              </Show>
            </div>

            <div class="field">
              <label for="cs-ep">
                {endpointLabel()}{' '}
                <Show when={endpointRequired()}>
                  <span aria-hidden="true">*</span>
                </Show>
              </label>
              <input
                id="cs-ep"
                name="endpoint"
                class="input mono"
                required={endpointRequired()}
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder={activeConnector().defaultEndpoint}
                value={endpoint()}
                onInput={(e) => setEndpoint(e.currentTarget.value)}
              />
            </div>

            <Show when={activeConnector().databaseLabel || activeConnector().resourceLabel}>
              <div class="two-col">
                <Show when={activeConnector().databaseLabel}>
                  <div class="field">
                    <label for="cs-db">{activeConnector().databaseLabel}</label>
                    <input
                      id="cs-db"
                      name="database"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={database()}
                      onInput={(e) => setDatabase(e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={activeConnector().resourceLabel}>
                  <div class="field">
                    <label for="cs-res">{activeConnector().resourceLabel}</label>
                    <input
                      id="cs-res"
                      name="resource"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={resource()}
                      onInput={(e) => setResource(e.currentTarget.value)}
                    />
                  </div>
                </Show>
              </div>
            </Show>

            {/* Cloud Region (OpenSearch SigV4, CloudWatch Logs, Kinesis) */}
            <Show when={activeConnector().hasRegion}>
              <div class="field">
                <label for="cs-region">AWS Region</label>
                <input
                  id="cs-region"
                  name="region"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder="us-east-1"
                  value={cloudRegion()}
                  onInput={(e) => setCloudRegion(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* ClickHouse Wire Payload Format (JSONEachRow / RowBinary / ArrowStream) */}
            <Show when={activeConnector().hasWireFormat}>
              <fieldset class="field" style="border: 0; padding: 0; margin: 0">
                <legend style="font-size: 11px; font-weight: 500; color: var(--text-secondary); margin-block-end: 6px">
                  Wire Payload Format
                </legend>
                <div class="row" style="gap: 12px">
                  <label class="row" for="cs-fmt-json" style="gap: 6px; cursor: pointer">
                    <input
                      id="cs-fmt-json"
                      type="radio"
                      name="wire_format"
                      value="json_each_row"
                      checked={wireFormat() === 'json_each_row'}
                      onChange={() => setWireFormat('json_each_row')}
                    />
                    <span>JSONEachRow</span>
                  </label>
                  <label class="row" for="cs-fmt-bin" style="gap: 6px; cursor: pointer">
                    <input
                      id="cs-fmt-bin"
                      type="radio"
                      name="wire_format"
                      value="row_binary"
                      checked={wireFormat() === 'row_binary'}
                      onChange={() => setWireFormat('row_binary')}
                    />
                    <span>RowBinary</span>
                  </label>
                  <label class="row" for="cs-fmt-arrow" style="gap: 6px; cursor: pointer">
                    <input
                      id="cs-fmt-arrow"
                      type="radio"
                      name="wire_format"
                      value="arrow_stream"
                      checked={wireFormat() === 'arrow_stream'}
                      onChange={() => setWireFormat('arrow_stream')}
                    />
                    <span>ArrowStream (IPC)</span>
                  </label>
                </div>
              </fieldset>
            </Show>

            {/* Kafka / Redpanda SASL Mechanism (PLAIN / SCRAM / OAUTHBEARER / AWS_MSK_IAM) */}
            <Show when={activeConnector().isKafka}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-sasl-mech">SASL Mechanism</label>
                  <select
                    id="cs-sasl-mech"
                    name="sasl_mechanism"
                    class="select"
                    value={saslMechanism()}
                    onChange={(e) => setSaslMechanism(e.currentTarget.value as SaslMechanism)}
                  >
                    <option value="">None / Default (PLAIN if creds set)</option>
                    <option value="PLAIN">PLAIN</option>
                    <option value="SCRAM-SHA-256">SCRAM-SHA-256</option>
                    <option value="SCRAM-SHA-512">SCRAM-SHA-512</option>
                    <option value="OAUTHBEARER">OAUTHBEARER (OAuth2 / OIDC)</option>
                    <option value="AWS_MSK_IAM">AWS_MSK_IAM (SigV4 IAM)</option>
                  </select>
                </div>

                <Show
                  when={
                    saslMechanism() !== 'OAUTHBEARER' && saslMechanism() !== 'AWS_MSK_IAM'
                  }
                >
                  <div class="field">
                    <label for="cs-sasl-user">SASL Username</label>
                    <input
                      id="cs-sasl-user"
                      name="sasl_username"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="hallow-client"
                      value={saslUsername()}
                      onInput={(e) => setSaslUsername(e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={saslMechanism() === 'AWS_MSK_IAM'}>
                  <div class="field">
                    <label for="cs-msk-region">AWS Region</label>
                    <input
                      id="cs-msk-region"
                      name="region"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="us-east-1"
                      value={cloudRegion()}
                      onInput={(e) => setCloudRegion(e.currentTarget.value)}
                    />
                  </div>
                </Show>
              </div>

              <Show when={saslMechanism() === 'OAUTHBEARER'}>
                <div class="field">
                  <label for="cs-kafka-oauth-url">OAuth2 Token URL</label>
                  <input
                    id="cs-kafka-oauth-url"
                    name="oauth_token_url"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="https://idp.example.com/oauth2/token"
                    value={oauthTokenUrl()}
                    onInput={(e) => setOauthTokenUrl(e.currentTarget.value)}
                  />
                </div>
                <div class="two-col">
                  <div class="field">
                    <label for="cs-kafka-oauth-cid">OAuth2 Client ID</label>
                    <input
                      id="cs-kafka-oauth-cid"
                      name="oauth_client_id"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="hallow-kafka-client"
                      value={oauthClientId()}
                      onInput={(e) => setOauthClientId(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="cs-kafka-oauth-sec">OAuth2 Client Secret Env Var</label>
                    <input
                      id="cs-kafka-oauth-sec"
                      name="oauth_client_secret_env"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="KAFKA_OAUTH_CLIENT_SECRET"
                      value={oauthClientSecretEnv()}
                      onInput={(e) => setOauthClientSecretEnv(e.currentTarget.value)}
                    />
                  </div>
                </div>
                <div class="two-col">
                  <div class="field">
                    <label for="cs-kafka-oauth-scope">OAuth2 Scope (optional)</label>
                    <input
                      id="cs-kafka-oauth-scope"
                      name="oauth_scope"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="kafka:produce"
                      value={oauthScope()}
                      onInput={(e) => setOauthScope(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="cs-kafka-oauth-tok">Static Bearer Token Env Var (optional)</label>
                    <input
                      id="cs-kafka-oauth-tok"
                      name="oauth_token_env"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="KAFKA_OAUTH_TOKEN"
                      value={oauthTokenEnv()}
                      onInput={(e) => setOauthTokenEnv(e.currentTarget.value)}
                    />
                  </div>
                </div>
              </Show>

              <Show when={saslMechanism() === 'AWS_MSK_IAM'}>
                <div class="field">
                  <label for="cs-msk-role-arn">AWS IAM Role ARN (optional STS AssumeRole)</label>
                  <input
                    id="cs-msk-role-arn"
                    name="aws_role_arn"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="arn:aws:iam::123456789012:role/hallow-msk"
                    value={awsRoleArn()}
                    onInput={(e) => setAwsRoleArn(e.currentTarget.value)}
                  />
                </div>
              </Show>
            </Show>

            {/* File Tail (`[sources.files]`) container_log_format & tail_workers */}
            <Show when={activeConnector().id === 'src_files'}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-files-fmt">Container Log Format</label>
                  <select
                    id="cs-files-fmt"
                    name="container_log_format"
                    class="select"
                    value={containerLogFormat()}
                    onChange={(e) =>
                      setContainerLogFormat(e.currentTarget.value as ContainerLogFormat)
                    }
                  >
                    <option value="auto">auto (Detect CRI / Docker / Raw)</option>
                    <option value="cri">cri (containerd / CRI-O)</option>
                    <option value="docker">docker (JSON-file envelope)</option>
                    <option value="none">none (Raw plaintext lines)</option>
                  </select>
                </div>
                <div class="field">
                  <label for="cs-files-workers">Tail Workers (0 = auto, 1–16 parallel)</label>
                  <input
                    id="cs-files-workers"
                    name="tail_workers"
                    class="input mono"
                    type="number"
                    min="0"
                    max="16"
                    value={tailWorkers()}
                    onInput={(e) =>
                      setTailWorkers(
                        Math.max(0, Math.min(16, Number.parseInt(e.currentTarget.value, 10) || 0)),
                      )
                    }
                  />
                </div>
              </div>
            </Show>

            {/* Prometheus Pull Scraper Kubernetes SD Toggle */}
            <Show when={activeConnector().id === 'src_prometheus_scrape'}>
              <label class="vb-toggle" for="cs-prom-k8s">
                <input
                  id="cs-prom-k8s"
                  type="checkbox"
                  checked={promK8sSd()}
                  onChange={(e) => setPromK8sSd(e.currentTarget.checked)}
                />
                <span>Enable Kubernetes Pod Annotation SD (<code>prometheus.io/scrape</code>)</span>
              </label>
            </Show>

            {/* OS /proc Host Metrics Subsystem Toggles */}
            <Show when={activeConnector().id === 'src_host_metrics'}>
              <fieldset class="field" style="border: 0; padding: 0; margin: 0">
                <legend style="font-size: 11px; font-weight: 500; color: var(--text-secondary); margin-block-end: 6px">
                  Host Subsystems
                </legend>
                <div class="row" style="gap: 10px">
                  <label class="vb-toggle" for="cs-hm-cpu">
                    <input
                      id="cs-hm-cpu"
                      type="checkbox"
                      checked={hmCpu()}
                      onChange={(e) => setHmCpu(e.currentTarget.checked)}
                    />
                    <span>CPU</span>
                  </label>
                  <label class="vb-toggle" for="cs-hm-mem">
                    <input
                      id="cs-hm-mem"
                      type="checkbox"
                      checked={hmMem()}
                      onChange={(e) => setHmMem(e.currentTarget.checked)}
                    />
                    <span>Memory</span>
                  </label>
                  <label class="vb-toggle" for="cs-hm-load">
                    <input
                      id="cs-hm-load"
                      type="checkbox"
                      checked={hmLoad()}
                      onChange={(e) => setHmLoad(e.currentTarget.checked)}
                    />
                    <span>Load</span>
                  </label>
                  <label class="vb-toggle" for="cs-hm-disk">
                    <input
                      id="cs-hm-disk"
                      type="checkbox"
                      checked={hmDisk()}
                      onChange={(e) => setHmDisk(e.currentTarget.checked)}
                    />
                    <span>Disk</span>
                  </label>
                  <label class="vb-toggle" for="cs-hm-net">
                    <input
                      id="cs-hm-net"
                      type="checkbox"
                      checked={hmNet()}
                      onChange={(e) => setHmNet(e.currentTarget.checked)}
                    />
                    <span>Network</span>
                  </label>
                </div>
              </fieldset>
            </Show>

            {/* systemd-journald Priority & Checkpoint */}
            <Show when={activeConnector().id === 'src_journald'}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-j-prio">Max Syslog Priority (0–7)</label>
                  <select
                    id="cs-j-prio"
                    class="select"
                    value={String(journaldMaxPriority())}
                    onChange={(e) => setJournaldMaxPriority(Number(e.currentTarget.value))}
                  >
                    <option value="7">7 — DEBUG (All)</option>
                    <option value="6">6 — INFO+</option>
                    <option value="4">4 — WARN+</option>
                    <option value="3">3 — ERR+</option>
                    <option value="2">2 — CRIT+</option>
                  </select>
                </div>
                <div class="field">
                  <label for="cs-j-ckpt">Cursor Checkpoint Path</label>
                  <input
                    id="cs-j-ckpt"
                    class="input mono"
                    placeholder="/var/lib/hallow/journald.cursor"
                    value={checkpointPath()}
                    onInput={(e) => setCheckpointPath(e.currentTarget.value)}
                  />
                </div>
              </div>
            </Show>

            {/* Unix Domain Socket Mode */}
            <Show when={activeConnector().id === 'src_unix_socket'}>
              <div class="field">
                <label for="cs-unix-mode">Socket Mode</label>
                <select
                  id="cs-unix-mode"
                  class="select"
                  value={unixSocketMode()}
                  onChange={(e) =>
                    setUnixSocketMode(e.currentTarget.value === 'dgram' ? 'dgram' : 'stream')
                  }
                >
                  <option value="stream">stream (SOCK_STREAM, newline-delimited)</option>
                  <option value="dgram">dgram (SOCK_DGRAM, 1 datagram = 1 event)</option>
                </select>
              </div>
            </Show>

            {/* Syslog Transport Protocol */}
            <Show when={activeConnector().isSyslog}>
              <div class="field">
                <label for="cs-syslog-proto">Transport Protocol</label>
                <select
                  id="cs-syslog-proto"
                  class="select"
                  value={syslogProto()}
                  onChange={(e) =>
                    setSyslogProto(e.currentTarget.value === 'udp' ? 'udp' : 'tcp')
                  }
                >
                  <option value="tcp">TCP (RFC 6587 / TLS)</option>
                  <option value="udp">UDP (Datagram)</option>
                </select>
              </div>
            </Show>

            {/* Non-collector Source Secret Env Var */}
            <Show when={showSourceTokenEnv()}>
              <div class="field">
                <label for="cs-src-tok">
                  {activeConnector().isKafka
                    ? 'SASL Password Env Variable'
                    : 'Secret / Token Env Variable (optional)'}
                </label>
                <input
                  id="cs-src-tok"
                  name="src_token_env"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={activeConnector().defaultTokenEnv || 'SECRET_TOKEN'}
                  value={tokenEnv()}
                  onInput={(e) => setTokenEnv(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* SaaS Scheduled Collector Fields + Live Dry-Run */}
            <Show when={Boolean(activeConnector().collectorPreset)}>
              <div class="field">
                <label for="cs-col-env">
                  {authMode() === 'oauth2_client_credentials'
                    ? 'Client Secret Env Var'
                    : 'API Token Env Var'}
                </label>
                <input
                  id="cs-col-env"
                  name="token_env"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  value={tokenEnv()}
                  onInput={(e) => setTokenEnv(e.currentTarget.value)}
                />
              </div>

              <Show when={authMode() === 'oauth2_client_credentials'}>
                <div class="two-col">
                  <div class="field">
                    <label for="cs-oauth-url">OAuth2 Token URL</label>
                    <input
                      id="cs-oauth-url"
                      name="oauth_token_url"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={oauthTokenUrl()}
                      onInput={(e) => setOauthTokenUrl(e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="cs-oauth-cid">OAuth2 Client ID</label>
                    <input
                      id="cs-oauth-cid"
                      name="oauth_client_id"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="client-id"
                      value={oauthClientId()}
                      onInput={(e) => setOauthClientId(e.currentTarget.value)}
                    />
                  </div>
                </div>
              </Show>

              <div class="field">
                <label for="cs-col-dry-tok">
                  Dry-Run Test Token / Secret (optional, never written to TOML)
                </label>
                <input
                  id="cs-col-dry-tok"
                  name="dry_run_token"
                  class="input mono"
                  type="password"
                  autocomplete="off"
                  placeholder="Optional ephemeral token for live dry-run preview"
                  value={dryRunToken()}
                  onInput={(e) => setDryRunToken(e.currentTarget.value)}
                />
              </div>

              <div class="probe-box">
                <div class="between">
                  <span class="panel-title">Live Collector Dry-Run (1 Page)</span>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={collectorTesting()}
                    onClick={() => void runCollectorDryRun()}
                  >
                    {collectorTesting() ? 'Fetching…' : 'Test Collector'}
                  </button>
                </div>
                <div role="status" aria-live="polite" class="probe-status">
                  <Show
                    when={collectorReport()}
                    fallback={
                      <span class="muted">
                        Fetches 1 live sample page via <code>POST /api/v1/collectors/test</code> without mutating checkpoints.
                      </span>
                    }
                  >
                    {(rep) => (
                      <div style="display: grid; gap: 6px; inline-size: 100%">
                        <div class="row" style="gap: 7px; flex-wrap: wrap">
                          <span class={`dot ${rep().ok ? 'dot-ok' : 'dot-danger'}`} />
                          <span
                            class="num"
                            style={{ color: rep().ok ? 'var(--ok)' : 'var(--danger)' }}
                          >
                            {rep().ok
                              ? `HTTP ${rep().status_code} · ${rep().records_found} records (${rep().latency_ms} ms)`
                              : rep().error || `HTTP ${rep().status_code}`}
                          </span>
                          <Show when={rep().next_cursor}>
                            <span class="tag tag-info">cursor detected</span>
                          </Show>
                        </div>
                        <Show when={rep().samples.length > 0}>
                          <pre
                            class="code-box"
                            style="max-block-size: 120px; font-size: 11px"
                          >
                            {rep().samples[0]}
                          </pre>
                        </Show>
                      </div>
                    )}
                  </Show>
                </div>
              </div>
            </Show>

            {/* Destination Auth, Secret Env & DLQ */}
            <Show when={!activeConnector().isColdLake && activeConnector().category === 'destination'}>
              <Show
                when={
                  !(
                    activeConnector().isKafka &&
                    (saslMechanism() === 'OAUTHBEARER' || saslMechanism() === 'AWS_MSK_IAM')
                  )
                }
              >
                <div class="two-col">
                  <div class="field">
                    <label for="cs-auth">Authentication Mode</label>
                    <select
                      id="cs-auth"
                      name="auth_mode"
                      class="select"
                      value={authMode()}
                      onChange={(e) => setAuthMode(e.currentTarget.value)}
                    >
                      <option value="none">None (VPC / Local)</option>
                      <option value="auto">Auto (IAM / Managed Identity / Env)</option>
                      <option value="bearer">Bearer Token / OAuth2</option>
                      <option value="api_key">API Key Header</option>
                      <option value="splunk">Splunk HEC Token</option>
                      <option value="basic">HTTP Basic Auth</option>
                      <option value="aws_sigv4">AWS SigV4 (OpenSearch / CloudWatch / Kinesis)</option>
                    </select>
                  </div>

                  <div class="field">
                    <label for="cs-tok">
                      {activeConnector().isKafka && saslMechanism()
                        ? 'SASL Password Env Var'
                        : 'Secret Env Variable'}
                    </label>
                    <input
                      id="cs-tok"
                      name="token_env"
                      class="input mono"
                      placeholder="DD_API_KEY"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={tokenEnv()}
                      onInput={(e) => setTokenEnv(e.currentTarget.value)}
                    />
                  </div>
                </div>
              </Show>

              <div class="field">
                <label for="cs-dlq">Dead-Letter Queue URI (optional)</label>
                <input
                  id="cs-dlq"
                  name="dlq_uri"
                  class="input mono"
                  placeholder="file:///var/lib/hallow/dlq or s3://bucket/dlq"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  value={dlqUri()}
                  onInput={(e) => setDlqUri(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* Outbound TLS & Corporate Forward Proxy (`tls.proxy_url`) */}
            <Show when={showTlsProxyField()}>
              <div class="field">
                <label for="cs-tls-proxy">
                  Corporate HTTP Proxy URL (<code>tls.proxy_url</code>, optional)
                </label>
                <input
                  id="cs-tls-proxy"
                  name="proxy_url"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder='http://proxy.corp:8080 (empty = HTTPS_PROXY env, "none" = bypass)'
                  value={tlsProxyUrl()}
                  onInput={(e) => setTlsProxyUrl(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* Live Connectivity Verification */}
            <Show when={!activeConnector().isColdLake && activeConnector().category === 'destination'}>
              <div class="probe-box">
                <div class="between">
                  <span class="panel-title">Live Connectivity Probe</span>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={modalTesting()}
                    onClick={() => void runModalProbe()}
                  >
                    {modalTesting() ? 'Probing…' : 'Test Connection'}
                  </button>
                </div>
                <div role="status" aria-live="polite" class="probe-status">
                  <Show
                    when={modalProbe()}
                    fallback={
                      <span class="muted">
                        Runs a live TCP/HTTP handshake from Hallow to verify reachability and latency.
                      </span>
                    }
                  >
                    {(pr) => (
                      <div class="row" style="gap: 7px">
                        <span class={`dot ${pr().reachable ? 'dot-ok' : 'dot-danger'}`} />
                        <span
                          class="num"
                          style={{
                            color: pr().reachable ? 'var(--ok)' : 'var(--danger)',
                          }}
                        >
                          {pr().reachable ? 'Reachable' : 'Connection failed'}
                        </span>
                        <span class="muted">·</span>
                        <span class="num muted">{pr().message}</span>
                      </div>
                    )}
                  </Show>
                </div>
              </div>
            </Show>
          </div>

          {/* Right: Live Syntax-Highlighted TOML Preview */}
          <div class="dlg-conn-preview">
            <div class="between">
              <span class="panel-title">Generated hallow.toml</span>
              <span class="tag">{activeConnector().category}</span>
            </div>
            <TomlCodeView code={generatedToml()} copyable maxHeight="360px" />
            <div class="muted" style="line-height: 1.5">
              Append this block to <code>hallow.toml</code> and run{' '}
              <code>hallow run --config hallow.toml</code>, or hot-reload via{' '}
              <code>POST /-/reload</code> with zero dropped events.
            </div>
          </div>
        </div>

        <div class="dlg-foot">
          <button
            type="button"
            class="btn"
            autofocus
            onClick={() => settingsDialogRef?.close()}
          >
            Close
          </button>
          <button type="button" class="btn" onClick={downloadToml}>
            Download .toml
          </button>
          <Show when={props.mode() === 'leader'}>
            <button
              type="button"
              class="btn"
              onClick={() => {
                props.onApplyToFleet(
                  generatedToml(),
                  `Configure ${activeConnector().name} (${connName()})`,
                );
                settingsDialogRef?.close();
              }}
            >
              Stage Canary…
            </button>
          </Show>
          <Show when={canApplyLive()}>
            <button
              type="button"
              class="btn btn-primary"
              disabled={applyingLive()}
              onClick={() => void applyConnectionLive()}
            >
              {applyingLive() ? 'Applying…' : 'Save & Apply Live'}
            </button>
          </Show>
        </div>
      </dialog>
    </>
  );
}
