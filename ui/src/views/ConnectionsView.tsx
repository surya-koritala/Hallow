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

export default function ConnectionsView(props: ConnectionsViewProps) {
  const [catalogTab, setCatalogTab] = createSignal<'destination' | 'source'>('destination');
  const [search, setSearch] = createSignal('');
  const [inlineProbes, setInlineProbes] = createSignal<Record<string, ConnectionTestResult>>({});
  const [testingKey, setTestingKey] = createSignal<string | null>(null);

  // Settings Modal state
  let settingsDialogRef: HTMLDialogElement | undefined;
  const [activeConnector, setActiveConnector] = createSignal<ConnectorInfo>(CONNECTOR_CATALOG[0]);
  const [connName, setConnName] = createSignal('clickhouse-prod');
  const [endpoint, setEndpoint] = createSignal('http://127.0.0.1:8123');
  const [database, setDatabase] = createSignal('default');
  const [resource, setResource] = createSignal('hallow_logs');
  const [authMode, setAuthMode] = createSignal('auto');
  const [tokenEnv, setTokenEnv] = createSignal('CLICKHOUSE_PASSWORD');
  const [compression, setCompression] = createSignal('zstd');
  const [wireFormat, setWireFormat] = createSignal<'json_each_row' | 'row_binary'>('json_each_row');
  const [dlqUri, setDlqUri] = createSignal('file:///var/lib/hallow/dlq');
  const [syslogProto, setSyslogProto] = createSignal<'tcp' | 'udp'>('tcp');
  const [pollIntervalMs, setPollIntervalMs] = createSignal(60000);
  const [oauthTokenUrl, setOauthTokenUrl] = createSignal('');
  const [oauthClientId, setOauthClientId] = createSignal('');
  const [dryRunToken, setDryRunToken] = createSignal('');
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
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      settingsDialogRef.addEventListener('pointerdown', (e) => {
        downOutside = outside(e);
      });
      settingsDialogRef.addEventListener('pointerup', (e) => {
        if (downOutside && outside(e)) settingsDialogRef!.close();
      });
    }
  });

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

  function openCatalogSettings(info: ConnectorInfo) {
    setActiveConnector(info);
    setConnName(`${info.id.replace(/^src_/, '')}-prod`);
    setEndpoint(info.defaultEndpoint);
    setDatabase(info.defaultDatabase ?? 'default');
    setResource(info.defaultResource ?? '');
    setAuthMode(info.defaultAuthMode);
    setTokenEnv(info.defaultTokenEnv);
    setCompression(info.defaultCompression);
    setWireFormat('json_each_row');
    setDlqUri('');
    setSyslogProto('tcp');
    setPollIntervalMs(60000);
    setOauthTokenUrl(info.defaultOAuthTokenUrl ?? '');
    setOauthClientId('');
    setDryRunToken('');
    setCollectorReport(null);
    setModalProbe(null);
    settingsDialogRef?.showModal();
  }

  function openActiveDestSettings(d: DestinationRow) {
    const info = getConnectorInfo(d.kind);
    setActiveConnector(info);
    setConnName(d.name);
    setEndpoint(d.endpoint && d.endpoint.trim() ? d.endpoint : info.defaultEndpoint);
    if (info.databaseLabel && d.resource && d.resource.includes('.')) {
      const [db, tbl] = d.resource.split('.', 2);
      setDatabase(db || info.defaultDatabase || 'default');
      setResource(tbl || info.defaultResource || '');
    } else {
      setDatabase(info.defaultDatabase ?? 'default');
      setResource(d.resource && d.resource.trim() ? d.resource : info.defaultResource ?? '');
    }
    setAuthMode(info.defaultAuthMode);
    setTokenEnv(info.defaultTokenEnv);
    setCompression(d.compression && d.compression.trim() ? d.compression : info.defaultCompression);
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
        res.reachable
          ? `${d.name}: ${res.message}`
          : `${d.name} unreachable: ${res.message}`,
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
        return `${lines.join('\n')}\n`;
      }
      if (c.id === 'src_otlp') {
        return `# OpenTelemetry OTLP gRPC & HTTP Receiver
[ingress]
grpc_addr = "${ep}"
http_addr = "0.0.0.0:4318"
`;
      }
      if (c.id === 'src_kafka') {
        const brokers = ep
          .split(',')
          .map((b) => `"${b.trim()}"`)
          .filter(Boolean)
          .join(', ');
        return `# Apache Kafka / Redpanda Consumer Source
[sources.kafka]
enabled = true
brokers = [${brokers}]
topics = ["${resource().trim() || 'raw-logs'}"]
consumer_group = "${name}"
`;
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
        return `# AWS Kinesis Data Streams Consumer (Pure-Rust SigV4)
[sources.kinesis]
enabled = true
stream_name = "${resource().trim() || 'app-telemetry'}"
region = "us-east-1"
endpoint = "${ep}"${tok ? `\nsecret_access_key_env = "${tok}"` : ''}
default_service = "${name}"
`;
      }
      if (c.id === 'src_pubsub') {
        return `# Google Cloud Pub/Sub Pull Consumer
[sources.pubsub]
enabled = true
subscription = "${resource().trim() || 'projects/my-proj/subscriptions/hallow-sub'}"
endpoint = "${ep}"${tok ? `\nbearer_token_env = "${tok}"` : ''}
default_service = "${name}"
`;
      }
      if (c.id === 'src_event_hubs') {
        return `# Azure Event Hubs Consumer (Kafka TLS SASL/PLAIN)
[sources.event_hubs]
enabled = true
namespace = "${ep}"
event_hub = "${resource().trim() || 'telemetry'}"${tok ? `\nconnection_string_env = "${tok}"` : ''}
default_service = "${name}"
`;
      }
      if (c.id === 'src_nats') {
        return `# NATS / JetStream Subscriber (Zero-Downtime Hot-Reloadable)
[sources.nats]
enabled = true
addr = "${ep}"
subjects = ["${resource().trim() || 'app.logs.>'}"]${tok ? `\nauth_token_env = "${tok}"` : ''}
default_service = "${name}"
`;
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

    if (c.isKafka) {
      const brokers = ep
        .split(',')
        .map((b) => `"${b.trim()}"`)
        .filter(Boolean)
        .join(', ');
      lines.push(`brokers = [${brokers}]`);
      lines.push(`topic = "${resource().trim() || 'hallow-events'}"`);
    } else {
      lines.push(`endpoint = "${ep}"`);
    }

    if (c.databaseLabel && database().trim()) {
      lines.push(`database = "${database().trim()}"`);
    }
    if (c.resourceLabel && resource().trim() && !c.isKafka) {
      const key =
        c.id === 'splunk_hec' || c.id === 'elastic_bulk'
          ? 'index'
          : c.id === 'kinesis' || c.id === 'nats'
            ? 'topic'
            : 'table';
      lines.push(`${key} = "${resource().trim()}"`);
    }
    if (c.hasWireFormat && wireFormat() === 'row_binary') {
      lines.push('format = "row_binary"');
    }
    if (c.isSyslog) {
      lines.push(`syslog_protocol = "${syslogProto()}"`);
    }
    if (authMode() && authMode() !== 'none') {
      lines.push(`auth_mode = "${authMode()}"`);
    }
    if (tok) {
      const key = authMode() === 'basic' ? 'password_env' : 'token_env';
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
      const res = await apiFetch<{ applied: boolean; version?: number }>(
        '/api/v1/config/apply',
        {
          method: 'POST',
          body: JSON.stringify({
            config_toml: generatedToml(),
            merge_destinations: true,
            group: 'default',
            description: `Configure ${c.name} (${connName().trim() || c.id})`,
            canary_pct: 100,
          }),
        },
      );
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

  return (
    <>
      <div class="between">
        <span class="muted">
          Manage external sources &amp; sinks, verify live connectivity, and replay DLQ or Parquet archives.
        </span>
        <div class="row">
          <button
            type="button"
            class="btn"
            onClick={() => props.onOpenDlq('', '')}
          >
            Replay DLQ
          </button>
          <button
            type="button"
            class="btn"
            onClick={() => props.onOpenColdReplay()}
          >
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
            <h2 class="panel-title">Active Connections ({props.destinations().length})</h2>
            <span class="muted">Live telemetry delivery pools reported by workers</span>
          </div>
        </div>
        <div class="table-wrap">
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
                                    {pr().reachable
                                      ? `● ${pr().latency_ms} ms`
                                      : '✕ Unreachable'}
                                  </span>
                                )}
                              </Show>
                            </div>
                          </div>
                        </td>
                        <td class="num muted" style="max-inline-size: 120px; overflow: hidden; text-overflow: ellipsis" title={d.worker_id}>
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
                            <span
                              class={d.failures > 0 ? 'tag tag-danger' : 'tag tag-ok'}
                            >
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
        <div class="panel-head">
          <div class="row">
            <h2 class="panel-title">Connector Integrations</h2>
            <div class="segmented" role="tablist" aria-label="Connector direction">
              <button
                type="button"
                role="tab"
                class="seg-btn"
                aria-selected={catalogTab() === 'destination'}
                onClick={() => setCatalogTab('destination')}
              >
                Destinations ({destCount})
              </button>
              <button
                type="button"
                role="tab"
                class="seg-btn"
                aria-selected={catalogTab() === 'source'}
                onClick={() => setCatalogTab('source')}
              >
                Sources ({sourceCount})
              </button>
            </div>
          </div>

          <search>
            <label for="conn-search" class="sr-only">
              Search connectors
            </label>
            <input
              id="conn-search"
              type="search"
              class="input"
              style="min-inline-size: 256px"
              placeholder="Search connectors (Kafka, Splunk…)"
              autocomplete="off"
              autocorrect="off"
              autocapitalize="none"
              spellcheck={false}
              value={search()}
              onInput={(e) => setSearch(e.currentTarget.value)}
            />
          </search>
        </div>

        <div class="conn-grid">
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
            </div>

            <div class="field">
              <label for="cs-ep">
                {activeConnector().isKafka
                  ? 'Bootstrap Brokers (comma-separated)'
                  : activeConnector().isColdLake
                    ? 'Object Store URI (s3://, gs://, az://, file://)'
                    : 'Endpoint URL or Host:Port'}{' '}
                <span aria-hidden="true">*</span>
              </label>
              <input
                id="cs-ep"
                name="endpoint"
                class="input mono"
                required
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

            <Show when={activeConnector().hasWireFormat}>
              <fieldset class="field" style="border: 0; padding: 0; margin: 0">
                <legend style="font-size: 12px; color: var(--text-secondary); margin-block-end: 6px">
                  Wire Payload Format
                </legend>
                <div class="row" style="gap: 14px">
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
                    <span>RowBinary (LEB128 native)</span>
                  </label>
                </div>
              </fieldset>
            </Show>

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

            <Show when={Boolean(activeConnector().collectorPreset)}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-col-interval">Poll Interval (ms)</label>
                  <input
                    id="cs-col-interval"
                    name="interval_ms"
                    class="input mono"
                    type="number"
                    min="1000"
                    step="1000"
                    value={pollIntervalMs()}
                    onInput={(e) =>
                      setPollIntervalMs(Number.parseInt(e.currentTarget.value, 10) || 60000)
                    }
                  />
                </div>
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
                            class="mono"
                            style="margin: 0; padding: 8px; border-radius: 6px; background: var(--bg-surface); font-size: 11px; max-block-size: 120px; overflow: auto; white-space: pre-wrap; word-break: break-word"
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

            <Show when={!activeConnector().isColdLake && activeConnector().category === 'destination'}>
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
                    <option value="auto">Auto</option>
                    <option value="bearer">Bearer Token</option>
                    <option value="api_key">API Key Header</option>
                    <option value="splunk">Splunk HEC Token</option>
                    <option value="basic">HTTP Basic Auth</option>
                    <option value="aws_sigv4">AWS SigV4 (Kinesis)</option>
                    <option value="event_hubs_sas">Azure Event Hubs SAS</option>
                  </select>
                </div>

                <div class="field">
                  <label for="cs-tok">Secret Env Variable</label>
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
                        <span
                          class={`dot ${pr().reachable ? 'dot-ok' : 'dot-danger'}`}
                        />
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
            <TomlCodeView code={generatedToml()} copyable maxHeight="340px" />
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
