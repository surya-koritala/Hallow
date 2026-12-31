import { For, Show, createEffect, createMemo, createSignal, on, onMount } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  type ArchiveUse,
  type CollectorDryRunReport,
  type ConnectionTestResult,
} from '../api';
import {
  CONNECTOR_CATALOG,
  ConnectorIcon,
  getConnectorInfo,
  iconOf,
  type ConnectorInfo,
} from '../components/ConnectorIcon';
import {
  askChange,
  asked,
  group,
  groups,
  loadGroups,
  loadSettings,
  machinesText,
  setGroup,
  type Change,
  type Settings,
} from '../changes';
import {
  KEPT,
  healthText,
  edited,
  entryIn,
  outputsIn,
  switched,
  waitingIn,
  waitingLines,
  whichLogs,
  whichText,
  withEntry,
  withWhich,
  type Connection,
  type Waiting,
  type Which,
} from '../connections';
import {
  USUAL,
  clickhouseTable,
  fieldPlaces,
  isObject,
  lookLines,
  lookOf,
  needsColumn,
  takesNames,
  wrongLine,
  type Look,
} from '../shape';
import { readToml, isTable, tablesIn, type TomlTable, type TomlValue } from '../toml';
import { CopyButton, TomlCodeView } from '../components/CodeView';
import LogTypesPanel from '../components/LogTypesPanel';
import PatternsPanel from '../components/PatternsPanel';
import { toolOf, type Tool } from '../quick';
import { can, needs } from '../session';

interface ConnectionsViewProps {
  mode: () => 'leader' | 'standalone';
  connections: () => Connection[];
  archives: () => ArchiveUse[];
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenDlq: (dest: string, group: string) => void;
  onOpenStored: () => void;
  onConnect: (tool: Tool) => void;
  /** The tool and address that the full form should open with, if someone comes from elsewhere. */
  fullForm: { id: string; address: string } | null;
  onFullFormOpen: () => void;
}

/** The setting for what the tool calls index, topic or table. */
const resourceKey = (c: ConnectorInfo): string => {
  if (['splunk_hec', 'elastic_bulk', 'opensearch', 'gcp_logging'].includes(c.id)) return 'index';
  const topics = ['kinesis', 'nats', 'cloudwatch_logs', 'redis', 'firehose'];
  return c.isKafka || topics.includes(c.id) ? 'topic' : 'table';
};
const kindOf = (c: ConnectorInfo): string => c.kind ?? c.id;

/** What one log is there. */
const eachIn = (c: ConnectorInfo): string => {
  if (['object_storage', 'loki'].includes(c.id)) return 'Each line';
  return ['splunk_hec', 'cloudwatch_logs'].includes(kindOf(c)) ? 'Each event' : 'Each message';
};
const databaseKey = (c: ConnectorInfo): string =>
  c.id === 'cloudwatch_logs' ? 'index' : 'database';

const str = (v: TomlValue | undefined): string => (typeof v === 'string' ? v : '');

/** What a test does, where it is not a log. */
const TESTS: Record<string, string> = {
  slack: 'Sends one test message with these settings.',
  pagerduty: 'Checks the key. Nobody gets a call.',
  datadog_series: 'Sends one test metric with these settings.',
  prom_remote_write: 'Sends one test metric with these settings.',
};

const SIGN_IN = [
  ['none', 'None'],
  ['auto', 'Automatic (cloud role or environment)'],
  ['bearer', 'Bearer token'],
  ['api_key', 'API key'],
  ['splunk', 'Splunk token'],
  ['basic', 'Name and password'],
  ['aws_sigv4', 'AWS signature'],
];

const WAITING: [Waiting, string][] = [
  ['disk', 'They wait on the disk of the machine'],
  ['always', 'Every log is on the disk first, so a crash loses nothing'],
  ['slow', 'Senders have to wait'],
  ['drop', 'New logs are thrown away'],
];
const DISK_SPACE = ['1GiB', '5GiB', '20GiB', '64GiB'];

/** Addresses in the catalog that are only examples are not filled in. */
const EXAMPLE = /127\.0\.0\.1|\.internal|example|(my|your|org|acct|dcr)-|org\.my\.|T000|-bucket|tenant/;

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

  let searchBox: HTMLInputElement | undefined;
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
  const [waiting, setWaiting] = createSignal<Waiting>('disk');
  const [space, setSpace] = createSignal(DISK_SPACE[1]);
  const [syslogProto, setSyslogProto] = createSignal<'tcp' | 'udp'>('tcp');
  const [pollIntervalMs, setPollIntervalMs] = createSignal(60000);
  const [oauthTokenUrl, setOauthTokenUrl] = createSignal('');
  const [oauthClientId, setOauthClientId] = createSignal('');
  const [oauthClientSecretEnv, setOauthClientSecretEnv] = createSignal('');
  const [oauthScope, setOauthScope] = createSignal('');
  const [oauthTokenEnv, setOauthTokenEnv] = createSignal('');
  const [awsRoleArn, setAwsRoleArn] = createSignal('');
  const [dryRunToken, setDryRunToken] = createSignal('');
  const [which, setWhich] = createSignal<Which['only']>('all');
  const [onlyNew, setOnlyNew] = createSignal(false);
  const [services, setServices] = createSignal('');
  const [output, setOutput] = createSignal('');
  const [messages, setMessages] = createSignal('');
  const [tls, setTls] = createSignal(false);
  const [redisType, setRedisType] = createSignal('list');
  const [storageEndpoint, setStorageEndpoint] = createSignal('');
  const [headers, setHeaders] = createSignal<Record<string, string>>({});
  const [look, setLook] = createSignal<Look>(USUAL);
  const isJson = () => messages() === 'json';
  const places = () => fieldPlaces(kindOf(activeConnector()), isJson(), look().fields);
  const changeLook = <K extends keyof Look>(key: K, value: Look[K]) =>
    setLook((now) => ({ ...now, [key]: value }));
  const resourceField = (label: string, example: string) => (
    <div class="field" style="margin-block-start: 8px">
      <label for="cs-resource">{label}</label>
      <input
        id="cs-resource"
        class="input mono"
        autocorrect="off"
        autocapitalize="none"
        spellcheck={false}
        placeholder={example}
        value={look().resource}
        onInput={(e) => changeLook('resource', e.currentTarget.value.trim())}
      />
      <p class="muted">If empty, they are with the other fields.</p>
    </div>
  );
  /** The name of the connection that the form was opened for. Empty for a new one. */
  const [editing, setEditing] = createSignal('');
  /** Who has routes that the form cannot show. */
  const [kept, setKept] = createSignal<'' | 'settings' | 'machines'>('');
  /** Outputs that the rules have now. */
  const [outputs, setOutputs] = createSignal<string[]>([]);

  // v0.20–v0.24 Edge & File source fields
  const [promK8sSd, setPromK8sSd] = createSignal(false);
  const [containerLogFormat, setContainerLogFormat] = createSignal<ContainerLogFormat>('auto');
  const [tailWorkers, setTailWorkers] = createSignal(0);
  const [unixSocketMode, setUnixSocketMode] = createSignal<'stream' | 'dgram'>('stream');
  const [journaldMaxPriority, setJournaldMaxPriority] = createSignal(7);
  const [checkpointPath, setCheckpointPath] = createSignal('');
  const [winReadExisting, setWinReadExisting] = createSignal(false);
  const [winIncludeMessage, setWinIncludeMessage] = createSignal(true);
  const [winIncludeXml, setWinIncludeXml] = createSignal(false);
  const [hmCpu, setHmCpu] = createSignal(true);
  const [hmMem, setHmMem] = createSignal(true);
  const [hmLoad, setHmLoad] = createSignal(true);
  const [hmDisk, setHmDisk] = createSignal(true);
  const [hmNet, setHmNet] = createSignal(true);

  const [collectorTesting, setCollectorTesting] = createSignal(false);
  const [collectorReport, setCollectorReport] = createSignal<CollectorDryRunReport | null>(null);
  const [modalTesting, setModalTesting] = createSignal(false);
  const [modalProbe, setModalProbe] = createSignal<ConnectionTestResult | null>(null);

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
        c.id.includes(q) ||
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

  /** The connection that the form changes, and the form before a change. */
  const [opened, setOpened] = createSignal<{
    name: string;
    entry: TomlTable;
    form: TomlTable;
    logs: Which;
  } | null>(null);

  function openCatalogSettings(info: ConnectorInfo) {
    resetForm(info);
    settingsDialogRef?.showModal();
    void loadGroups().catch(() => {});
    // Only for the list of outputs
    loadSettings().then(
      (from) => setOutputs(outputsIn(from)),
      () => setOutputs([]),
    );
  }

  onMount(() =>
    createEffect(() => {
      const wanted = props.fullForm;
      if (!wanted) return;
      openCatalogSettings(getConnectorInfo(wanted.id));
      if (wanted.address) setEndpoint(wanted.address);
      props.onFullFormOpen();
    }),
  );

  function setUp(c: ConnectorInfo) {
    const tool = toolOf(c.id);
    if (tool) props.onConnect(tool);
    else openCatalogSettings(c);
  }

  /** Errors are always sent, and what the form cannot show stays as it is. */
  const canBeOnlyNew = () => !['errors', 'kept'].includes(which());
  const chosen = (): Which => ({
    only: which(),
    names: { services: services(), output: output() }[which() as string] ?? '',
    onlyNew: canBeOnlyNew() && onlyNew(),
  });

  /** What to know before only new logs are sent. */
  const archiveNote = () => {
    const at = props.archives().filter((g) => !editing() || !g.name || g.name === group());
    const machines = at.reduce((sum, g) => sum + g.machines, 0);
    const others = machines - at.reduce((sum, g) => sum + g.keep_all, 0);
    if (others === 0) return '';
    const who = leader() ? `${others} of ${machines} machines` : 'This machine';
    const verb = others === 1 ? 'does' : 'do';
    return `${who} ${verb} not store all logs yet, so everything is still sent from there.`;
  };

  function resetForm(info: ConnectorInfo) {
    setOpened(null);
    setActiveConnector(info);
    setConnName(`${info.id.replace(/^src_/, '').replaceAll('_', '-')}-prod`);
    const isExample = Boolean(info.awsService) || EXAMPLE.test(info.defaultEndpoint);
    setEndpoint(isExample ? '' : info.defaultEndpoint);
    setDatabase(info.defaultDatabase ?? 'default');
    setResource(info.defaultResource ?? '');
    setCloudRegion(info.defaultRegion ?? 'us-east-1');
    setAuthMode(info.defaultAuthMode);
    setTokenEnv(info.defaultTokenEnv);
    setSaslMechanism('');
    setSaslUsername('');
    setOauthTokenUrl(info.id === 'databricks' ? '' : (info.defaultOAuthTokenUrl ?? ''));
    setOauthClientId('');
    setOauthClientSecretEnv(info.id === 'databricks' ? 'DATABRICKS_CLIENT_SECRET' : '');
    setOauthScope('');
    setOauthTokenEnv('');
    setAwsRoleArn('');
    setTlsProxyUrl('');
    setCompression(info.defaultCompression);
    setMessages(info.messages ?? '');
    setTls(false);
    setRedisType('list');
    setStorageEndpoint('');
    setHeaders(Object.fromEntries((info.headers ?? []).map((h) => [h.name, h.value])));
    setLook(USUAL);
    setWireFormat('json_each_row');
    setDlqUri('');
    setWaiting('disk');
    setSpace(DISK_SPACE[1]);
    setSyslogProto('tcp');
    setPollIntervalMs(defaultIntervalFor(info.id));
    setDryRunToken('');
    setWhich('all');
    setOnlyNew(false);
    setServices('');
    setOutput('');
    setKept('');
    setEditing('');
    setPromK8sSd(false);
    setContainerLogFormat('auto');
    setTailWorkers(0);
    setUnixSocketMode('stream');
    setJournaldMaxPriority(7);
    setCheckpointPath(info.id === 'src_journald' ? '/var/lib/hallow/journald.cursor' : '');
    setWinReadExisting(false);
    setWinIncludeMessage(true);
    setWinIncludeXml(false);
    setHmCpu(true);
    setHmMem(true);
    setHmLoad(true);
    setHmDisk(true);
    setHmNet(true);
    setCollectorReport(null);
    setModalProbe(null);
  }

  /** What a machine reports about a connection that only its own file has. */
  function reported(c: Connection, info: ConnectorInfo): TomlTable {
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

  async function openConnection(c: Connection) {
    const info = getConnectorInfo(c.kind, c.endpoint);
    try {
      if (c.group) setGroup(c.group);
      const from = await loadSettings();
      const known = entryIn(from, c.name);
      const e = known ?? reported(c, info);
      resetForm(info);
      setEditing(c.name);
      setConnName(c.name);
      setEndpoint(Array.isArray(e.brokers) ? e.brokers.map(str).join(', ') : str(e.endpoint));
      setDatabase(str(e[databaseKey(info)]));
      setResource(str(e[resourceKey(info)]));
      setCloudRegion(str(e.region));
      setAuthMode(str(e.auth_mode) || 'auto');
      setTokenEnv(str(e.password_env) || str(e.token_env));
      setSaslMechanism(str(e.sasl_mechanism) as SaslMechanism);
      setSaslUsername(str(e.username));
      setOauthTokenUrl(str(e.oauth_token_url));
      setOauthClientId(str(e.oauth_client_id));
      setOauthClientSecretEnv(str(e.oauth_client_secret_env));
      setOauthScope(str(e.oauth_scope));
      setOauthTokenEnv(str(e.oauth_token_env));
      setAwsRoleArn(str(e.aws_role_arn));
      setTlsProxyUrl(isTable(e.tls) ? str(e.tls.proxy_url) : '');
      setCompression(str(e.compression) || (kindOf(info) === 'sumo_logic' ? 'gzip' : 'none'));
      setWireFormat((str(e.format) || 'json_each_row') as ClickHouseFormat);
      setMessages(str(e.format).toLowerCase() || (info.messages ?? ''));
      setTls(e.tls_enabled === true);
      setRedisType(str(e.redis_type) || 'list');
      setStorageEndpoint(str(e.storage_endpoint));
      const sent = isTable(e.extra_headers) ? e.extra_headers : {};
      const byLower = Object.fromEntries(
        Object.entries(sent).map(([k, v]) => [k.toLowerCase(), str(v)]),
      );
      setHeaders(
        Object.fromEntries(
          (info.headers ?? []).map((h) => [h.name, byLower[h.name.toLowerCase()] ?? '']),
        ),
      );
      setLook(lookOf(e));
      setSyslogProto(str(e.syslog_protocol) === 'udp' ? 'udp' : 'tcp');
      setDlqUri(str(e.dlq_uri));
      setWaiting(waitingIn(e));
      setSpace(str(e.wal_max_bytes) || DISK_SPACE[0]);
      setOutputs(outputsIn(from));
      let logs = whichLogs(from, c.name);
      // The machines' own files can have routes too, which nobody here knows.
      if (!known) logs = { ...logs, only: logs.only === 'all' && leader() ? 'kept' : 'all' };
      if (logs.only === 'kept') setKept(known ? 'settings' : 'machines');
      setWhich(logs.only);
      setOnlyNew(logs.onlyNew);
      if (logs.only === 'services') setServices(logs.names);
      if (logs.only === 'output') setOutput(logs.names);
      if (known) setOpened({ name: c.name, entry: known, form: formEntry(), logs: chosen() });
      settingsDialogRef?.showModal();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  /** Stop sending to a place, or start again. */
  function toggle(c: Connection) {
    const stopped = c.machines.length === 0;
    if (c.group) setGroup(c.group);
    askChange({
      title: stopped ? `Send logs to ${c.name} again?` : `Stop sending logs to ${c.name}?`,
      change: (now) => switched(now, c.name, c.kind, stopped),
      description: `${stopped ? 'Started' : 'Stopped'} ${c.name}`,
      oneGroup: true,
    });
  }

  const leader = () => props.mode() === 'leader';

  /** Which logs each connection gets, where the settings here say so. */
  const [gets, setGets] = createSignal<Record<string, string>>({});
  const groupsHere = createMemo(() =>
    [...new Set(props.connections().map((c) => c.group))].sort().join('\n'),
  );
  createEffect(
    on([groupsHere, asked], async ([names, open]) => {
      if (open || props.connections().length === 0) return;
      const all: Record<string, string> = {};
      for (const name of names.split('\n')) {
        const from = await loadSettings(name).catch(() => null);
        for (const c of props.connections()) {
          if (from && c.group === name && entryIn(from, c.name)) {
            all[c.id] = whichText(whichLogs(from, c.name));
          }
        }
      }
      setGets(all);
    }),
  );

  const outcome = (res: ConnectionTestResult) => {
    if (res.protocol === 'error') return 'was not tested';
    if (res.delivered !== undefined) return res.delivered ? 'works' : 'does not work';
    return res.reachable ? 'answers' : 'cannot be reached';
  };

  async function runInlineProbe(c: Connection) {
    const key = c.id;
    setTestingKey(key);
    try {
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify({
          name: c.name,
          // (machines before 0.29 only look whether there is an answer)
          kind: c.kind,
          endpoint: c.endpoint || getConnectorInfo(c.kind).defaultEndpoint,
          group: c.group,
        }),
      });
      setInlineProbes((prev) => ({ ...prev, [key]: res }));
      const from = res.tested_by ? ` from ${res.tested_by}` : '';
      props.onNotify(`${c.name} ${outcome(res)}${from}: ${res.message}`, !res.reachable);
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
      props.onNotify('Enter an address first', true);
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
        group: group(),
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

  /** The address of an AWS service in the region that was chosen. */
  const regionAddress = () => {
    const { awsService } = activeConnector();
    if (!awsService) return '';
    return `https://${awsService}.${cloudRegion().trim() || 'us-east-1'}.amazonaws.com`;
  };

  async function runModalProbe() {
    const info = activeConnector();
    const ep = endpoint().trim() || regionAddress();
    if (!ep) {
      props.onNotify('Enter an address first', true);
      return;
    }
    setModalTesting(true);
    setModalProbe(null);
    try {
      if (!group()) await loadGroups();
      const was = opened();
      const entry = was ? edited(was.entry, was.form, formEntry()) : formEntry();
      const empty = { mode: props.mode(), version: 0, machines: 0, config_toml: '' };
      const settings = withEntry(empty, connName().trim() || info.id, entry).config_toml;
      const body = { kind: kindOf(info), endpoint: ep, group: group(), name: editing(), settings };
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify(body),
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

  /** The ways to sign in that this destination knows, and the one that it has now. */
  const signIn = () => {
    if (activeConnector().isKafka || activeConnector().id === 'databricks') return [];
    const known = activeConnector().signIn;
    return SIGN_IN.filter(([id]) => !known || known.includes(id) || id === authMode());
  };
  const hasUser = () =>
    !activeConnector().isKafka &&
    activeConnector().id !== 'databricks' &&
    ['basic', 'aws_sigv4'].includes(authMode());
  /** Kafka without a way to sign in needs no name either. */
  const kafkaHasUser = () =>
    ['PLAIN', 'SCRAM-SHA-256', 'SCRAM-SHA-512'].includes(saslMechanism()) || saslUsername() !== '';
  const hasSecret = () => {
    const c = activeConnector();
    if (c.id === 'databricks') return false;
    if (c.isKafka) return kafkaHasUser();
    // Some have nothing but a cloud role or the usual variables if it is automatic.
    return authMode() !== 'none' && !(authMode() === 'auto' && c.signIn);
  };
  const secretLabel = () => {
    const c = activeConnector();
    if (authMode() === 'aws_sigv4' || (c.id === 'object_storage' && authMode() === 'basic')) {
      return 'Environment variable with the secret access key';
    }
    return authMode() === 'basic' || c.isKafka
      ? 'Environment variable with the password'
      : 'Environment variable with the secret';
  };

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
      return `# A full copy of everything, in Parquet files (${c.name})
[cold_tap]
enabled = true
destination = "${ep}"
# Files wait here until the storage has them, so a crash or an outage loses nothing.
spool_dir = "/var/lib/hallow/archive"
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
          '# AWS CloudWatch Logs Pull Source (SigV4 FilterLogEvents)',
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
          '# AWS Kinesis Data Streams Consumer (SigV4)',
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
      if (c.id === 'src_windows_events') {
        const escToml = (s: string) => s.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
        const channelsToml = (endpoint().trim() || c.defaultEndpoint)
          .split(',')
          .map((ch) => ch.trim())
          .filter(Boolean)
          .map((ch) => `"${escToml(ch)}"`)
          .join(', ');
        const lines = [
          '# Live Windows Event Log Subscription',
          '[sources.windows_events]',
          'enabled = true',
          `channels = [${channelsToml}]`,
          `query = "${escToml(resource().trim() || '*')}"`,
          `read_existing = ${winReadExisting()}`,
          `include_message = ${winIncludeMessage()}`,
          `include_xml = ${winIncludeXml()}`,
          `service_name = "${escToml(name)}"`,
        ];
        if (checkpointPath().trim()) {
          lines.push(`checkpoint_path = "${escToml(checkpointPath().trim())}"`);
        }
        return `${lines.join('\n')}\n`;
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
    const lines: string[] = [
      `# ${c.name} (${c.protocol})`,
      '[destinations]',
      'enabled = true',
      '',
      '[[destinations.destinations]]',
      `name = "${name}"`,
      `kind = "${kindOf(c)}"`,
    ];

    const isDatabricks = c.id === 'databricks';
    const isTokenAuth =
      isDatabricks ||
      (c.isKafka && (saslMechanism() === 'OAUTHBEARER' || saslMechanism() === 'AWS_MSK_IAM'));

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
    } else if (endpoint().trim() || !c.awsService) {
      lines.push(`endpoint = "${ep}"`);
    }
    if (c.id === 'object_storage' && storageEndpoint().trim()) {
      lines.push(`storage_endpoint = "${storageEndpoint().trim()}"`);
    }

    if (c.hasRegion && reg && !(c.isKafka && saslMechanism() === 'AWS_MSK_IAM')) {
      lines.push(`region = "${reg}"`);
    }

    if (c.databaseLabel && database().trim()) {
      lines.push(`${databaseKey(c)} = "${database().trim()}"`);
    }
    if (c.resourceLabel && resource().trim() && !c.isKafka) {
      lines.push(`${resourceKey(c)} = "${resource().trim()}"`);
    }
    if (isDatabricks) {
      const tokenUrl = oauthTokenUrl().trim() || (!editing() ? (c.defaultOAuthTokenUrl ?? '') : '');
      if (tokenUrl) lines.push(`oauth_token_url = "${tokenUrl}"`);
      if (oauthClientId().trim()) lines.push(`oauth_client_id = "${oauthClientId().trim()}"`);
      if (oauthClientSecretEnv().trim()) {
        lines.push(`oauth_client_secret_env = "${oauthClientSecretEnv().trim()}"`);
      }
      if (oauthScope().trim()) lines.push(`oauth_scope = "${oauthScope().trim()}"`);
    }

    if (c.hasWireFormat && wireFormat() !== 'json_each_row') {
      lines.push(`format = "${wireFormat()}"`);
    }
    if (c.messages && messages() !== c.messages) {
      lines.push(`format = "${messages()}"`);
    }
    if (c.id === 'redis' && redisType() !== 'list') {
      lines.push(`redis_type = "${redisType()}"`);
    }
    if (c.isSyslog) {
      lines.push(`syslog_protocol = "${syslogProto()}"`);
    }
    if (c.hasTls && tls()) {
      lines.push('tls_enabled = true');
    }
    if (!isTokenAuth && authMode() !== 'auto') {
      lines.push(`auth_mode = "${authMode()}"`);
    }
    if (authMode() === 'api_key' && c.authHeader) {
      lines.push(`auth_header = "${c.authHeader}"`);
    }
    if (hasUser() && saslUsername().trim()) {
      lines.push(`username = "${saslUsername().trim()}"`);
    }
    if (!isTokenAuth && tok && hasSecret()) {
      const key =
        authMode() === 'basic' || c.isKafka ? 'password_env' : 'token_env';
      lines.push(`${key} = "${tok}"`);
    }
    if (comp && (comp !== 'none' || kindOf(c) === 'sumo_logic')) {
      lines.push(`compression = "${comp}"`);
    }
    lines.push(...waitingLines(waiting(), space()));
    if (dlq) {
      lines.push(`dlq_uri = "${dlq}"`);
    }
    if (proxy) {
      lines.push(`tls = { proxy_url = "${proxy}" }`);
    }
    const sent = (c.headers ?? []).filter((h) => headers()[h.name]?.trim());
    if (sent.length > 0) {
      const each = sent.map((h) => `"${h.name}" = "${headers()[h.name].trim()}"`);
      lines.push(`extra_headers = { ${each.join(', ')} }`);
    }
    lines.push(...lookLines(kindOf(c), isJson(), look()));
    return `${lines.join('\n')}\n`;
  });

  /** What the form says about a destination. */
  const hasWhich = () =>
    activeConnector().category === 'destination' && !activeConnector().isColdLake;

  /** The settings of the form, with the route for the logs that were chosen. */
  const shownToml = createMemo(() => {
    const text = generatedToml();
    const logs = chosen();
    const asksForAll = !logs.names.trim() && which() !== 'errors' && !logs.onlyNew;
    if (!hasWhich() || asksForAll) return text;
    const name = connName().trim();
    const from = { mode: props.mode(), version: 0, machines: 0, config_toml: text };
    return withWhich(from, name, name, logs).config_toml ?? text;
  });

  const formEntry = (): TomlTable => {
    const { destinations } = readToml(generatedToml());
    return (isTable(destinations) && tablesIn(destinations.destinations)[0]) || {};
  };

  const canApplyLive = () => {
    const c = activeConnector();
    if (c.isColdLake) return false;
    if (c.category === 'source') return c.id !== 'src_otlp';
    return true;
  };

  function reviewConnection() {
    const c = activeConnector();
    const name = connName().trim() || c.name;
    if (endpointRequired() && !endpoint().trim()) {
      document.getElementById('cs-ep')?.focus();
      props.onNotify('Enter an address first', true);
      return;
    }
    if (c.id === 'databricks') {
      const tableParts = resource().trim().split('.');
      if (tableParts.length !== 3 || tableParts.some((p) => !p)) {
        document.getElementById('cs-res')?.focus();
        props.onNotify('Enter a table prefix with three parts: catalog.schema.prefix', true);
        return;
      }
      if (!oauthTokenUrl().trim()) {
        document.getElementById('cs-dbx-oauth-url')?.focus();
        props.onNotify('Enter the workspace address first', true);
        return;
      }
      if (!oauthClientId().trim()) {
        document.getElementById('cs-dbx-oauth-cid')?.focus();
        props.onNotify('Enter the OAuth client ID first', true);
        return;
      }
      if (!oauthClientSecretEnv().trim()) {
        document.getElementById('cs-dbx-oauth-sec')?.focus();
        props.onNotify('Enter the environment variable with the client secret first', true);
        return;
      }
    }
    const logs = chosen();
    if ((logs.only === 'services' || logs.only === 'output') && !logs.names.trim()) {
      document.getElementById('cs-which-names')?.focus();
      props.onNotify(logs.only === 'services' ? 'Name a service first' : 'Choose an output first', true);
      return;
    }
    for (const key of ['names', 'labels'] as const) {
      const wrong = wrongLine(look()[key]);
      const input = document.getElementById(`cs-${key}`);
      if (wrong && input) {
        input.focus();
        props.onNotify(`"${wrong}" needs a name, = and a value`, true);
        return;
      }
    }
    const was = opened();
    const form = formEntry();
    const text = generatedToml();
    const change = (now: Settings): Change => {
      if (was) {
        const entry = edited(entryIn(now, was.name) ?? was.entry, was.form, form);
        const next = { ...now, config_toml: withEntry(now, was.name, entry).config_toml ?? '' };
        const same = JSON.stringify(was.logs) === JSON.stringify(logs);
        return withWhich(next, was.name, name, same ? KEPT : logs);
      }
      const before = whichLogs(now, name);
      const asBefore =
        ['all', 'kept'].includes(logs.only) &&
        before.only === 'all' &&
        before.onlyNew === logs.onlyNew;
      if (!hasWhich() || asBefore) return { config_toml: text, mode: 'add' };
      const next = { ...now, config_toml: withEntry(now, name, form).config_toml ?? '' };
      return withWhich(next, name, name, logs);
    };
    settingsDialogRef?.close();
    const old = editing();
    askChange({
      title: old
        ? `Change ${old}?`
        : c.category === 'source'
          ? `Collect from ${c.name}?`
          : `Send logs to ${c.name}?`,
      change,
      description: `${old ? 'Changed' : 'Added'} ${name}`,
      oneGroup: old !== '',
      back: () => settingsDialogRef?.showModal(),
    });
  }

  function downloadToml() {
    const blob = new Blob([shownToml()], { type: 'text/plain;charset=utf-8' });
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
  };

  const endpointRequired = () => {
    const { id, awsService } = activeConnector();
    return (
      !awsService &&
      id !== 'src_host_metrics' &&
      id !== 'src_journald' &&
      id !== 'src_cloudwatch_logs'
    );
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
          Where logs come from and where they go.
        </span>
        <div class="row">
          <button
            type="button"
            class="btn"
            disabled={!can('operator')}
            title={needs('operator')}
            onClick={() => props.onOpenDlq('', '')}
          >
            Send saved logs again
          </button>
          <button
            type="button"
            class="btn"
            disabled={!can('operator')}
            title={needs('operator')}
            onClick={() => props.onOpenStored()}
          >
            Send stored logs
          </button>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => {
              searchBox?.scrollIntoView({ block: 'center' });
              searchBox?.focus({ preventScroll: true });
            }}
          >
            Add connection
          </button>
        </div>
      </div>

      {/* Active Connected Sinks */}
      <section class="panel">
        <div class="panel-head">
          <h2 id="active-conns-heading" class="panel-title">
            Connected
          </h2>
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
                <th scope="col">Name</th>
                <th scope="col">Address</th>
                <Show when={leader()}>
                  <th scope="col">Group</th>
                </Show>
                <th scope="col">Sent</th>
                <th scope="col">Status</th>
                <th scope="col"><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              <Show
                when={props.connections().length > 0}
                fallback={
                  <tr>
                    <td colspan="6" class="empty">
                      Nothing is connected yet. Pick a tool below to set it up and test it.
                    </td>
                  </tr>
                }
              >
                <For each={props.connections()}>
                  {(d) => {
                    const info = getConnectorInfo(d.kind, d.endpoint);
                    const probe = () => inlineProbes()[d.id];
                    const about = () => d.machines[0];
                    const stopped = () => d.machines.length === 0;
                    return (
                      <tr>
                        <th scope="row">
                          <div class="conn-cell">
                            <ConnectorIcon kind={iconOf(d.kind, d.endpoint)} size={40} />
                            <div class="conn-cell-meta">
                              <span class="conn-cell-name">{d.name}</span>
                              <span class="conn-cell-sub">{info.name}</span>
                            </div>
                          </div>
                        </th>
                        <td>
                          <div class="conn-cell-meta">
                            <span class="num">
                              {d.endpoint || (stopped() ? 'In the machines’ own files' : info.defaultEndpoint)}
                            </span>
                            <div class="row" style="gap: 5px; margin-block-start: 2px">
                              <Show when={gets()[d.id]}>
                                {(text) => <span class="tag tag-info">{text()}</span>}
                              </Show>
                              <Show when={about()?.resource}>
                                <span class="tag">{about().resource}</span>
                              </Show>
                              <Show when={about()?.compression && about().compression !== 'none'}>
                                <span class="tag tag-info">{about().compression}</span>
                              </Show>
                              <Show when={probe()}>
                                {(pr) => (
                                  <span
                                    class={`tag ${pr().reachable ? 'tag-ok' : 'tag-danger'}`}
                                  >
                                    {pr().reachable ? (pr().delivered ? `Test log arrived in ${pr().latency_ms} ms` : `Reached in ${pr().latency_ms} ms`) : 'Does not work'}
                                  </span>
                                )}
                              </Show>
                            </div>
                          </div>
                        </td>
                        <Show when={leader()}>
                          <td title={d.machines.map((m) => m.worker_id).join(', ')}>
                            <div>{d.group}</div>
                            <Show when={!stopped()}>
                              <div class="muted">{machinesText(d.machines.length)}</div>
                            </Show>
                          </td>
                        </Show>
                        <td class="num">
                          <Show when={!stopped()}>
                            <div>{fmtNumber(d.events)}</div>
                            <div class="muted">{fmtBytes(d.bytes)}</div>
                            <Show when={d.heldBack > 0}>
                              <div class="muted">{fmtNumber(d.heldBack)} only stored</div>
                            </Show>
                          </Show>
                        </td>
                        <td class="num">
                          <div class="row-nowrap">
                            <Show when={!stopped()} fallback={<span class="tag">Stopped</span>}>
                              <span class={d.failing > 0 ? 'tag tag-danger' : 'tag tag-ok'}>
                                {healthText(d)}
                              </span>
                            </Show>
                            <Show when={d.lost > 0}>
                              <span class="tag tag-danger">{fmtNumber(d.lost)} lost</span>
                            </Show>
                            <Show when={d.waiting > 0}>
                              <span class="tag tag-warn">{fmtNumber(d.waiting)} set aside</span>
                            </Show>
                          </div>
                          <Show when={d.problem && (d.failing > 0 || d.lost > 0 || d.waiting > 0)}>
                            <div class="muted conn-problem">{d.problem}</div>
                          </Show>
                        </td>
                        <td>
                          <div class="row-nowrap">
                            <Show when={!stopped()}>
                              <button
                                type="button"
                                class="btn btn-xs"
                                disabled={!can('operator') || testingKey() === d.id}
                                title={needs('operator')}
                                onClick={() => void runInlineProbe(d)}
                              >
                                {testingKey() === d.id ? 'Testing…' : 'Test'}
                              </button>
                              <button
                                type="button"
                                class="btn btn-xs"
                                onClick={() => void openConnection(d)}
                              >
                                Settings
                              </button>
                            </Show>
                            <Show when={d.waiting > 0}>
                              <button
                                type="button"
                                class="btn btn-xs"
                                disabled={!can('operator')}
                                title={needs('operator')}
                                onClick={() => props.onOpenDlq(d.name, d.group)}
                              >
                                Send again
                              </button>
                            </Show>
                            <button
                              type="button"
                              class="btn btn-xs"
                              onClick={() => toggle(d)}
                            >
                              {stopped() ? 'Start' : 'Stop'}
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

      <PatternsPanel onLeader={leader()} />

      <LogTypesPanel onLeader={leader()} />

      {/* External Connectors Catalog (Sources & Destinations) */}
      <section class="panel">
        <h2 class="panel-title">All tools</h2>
        <div class="panel-head catalog-head">
          <div>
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

          <search>
            <label for="conn-search" class="sr-only">
              Search tools
            </label>
            <input
              ref={searchBox}
              id="conn-search"
              type="search"
              class="input"
              style="min-inline-size: 256px"
              placeholder="Search tools"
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
                No tool matches "{search()}".
              </div>
            }
          >
            <For each={filteredCatalog()}>
              {(c) => (
                <article class="conn-card">
                  <div class="conn-card-top">
                    <div class="row" style="gap: 16px; min-inline-size: 0; flex-wrap: nowrap">
                      <ConnectorIcon kind={c.id} size={44} />
                      <div class="conn-cell-meta">
                        <h3 class="conn-card-title">{c.name}</h3>
                        <p class="conn-card-desc">{c.summary}</p>
                      </div>
                    </div>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onClick={() => setUp(c)}
                    >
                      Set up
                    </button>
                  </div>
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
        <div class="dlg-head dlg-head-tool">
          <ConnectorIcon kind={activeConnector().id} size={40} />
          <div>
            <h1 id="dlg-conn-title" class="conn-dlg-title">
              {activeConnector().name}
            </h1>
            <div class="muted">
              {editing() && leader()
                ? `On the machines of ${group()}`
                : activeConnector().protocol.replaceAll(' · ', ', ')}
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
            <Show when={leader() && !editing() && groups().length > 1}>
              <div class="field">
                <label for="cs-group">On the machines of</label>
                <select
                  id="cs-group"
                  class="select"
                  onChange={(e) => {
                    setGroup(e.currentTarget.value);
                    setModalProbe(null);
                  }}
                >
                  <For each={groups()}>
                    {(g) => (
                      <option value={g.name} selected={g.name === group()}>
                        {g.name} ({machinesText(g.worker_count)})
                      </option>
                    )}
                  </For>
                </select>
              </div>
            </Show>
            <div class="two-col">
              <div class="field">
                <label for="cs-name">
                  Name <span aria-hidden="true">*</span>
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
                        Read every (ms)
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
                <Show when={activeConnector().defaultCompression}>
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
                    <Show when={activeConnector().id !== 'databricks'}>
                      <option value="zstd">Zstd (recommended)</option>
                    </Show>
                    <option value="gzip">Gzip</option>
                    <Show
                      when={
                        activeConnector().id !== 'object_storage' &&
                        activeConnector().id !== 'databricks'
                      }
                    >
                      <option value="snappy">Snappy</option>
                    </Show>
                  </select>
                </div>
                </Show>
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
                placeholder={regionAddress() || activeConnector().defaultEndpoint}
                value={endpoint()}
                onInput={(e) => setEndpoint(e.currentTarget.value)}
              />
              <Show when={activeConnector().id === 'sentinelone'}>
                <p class="muted">
                  Regions: <code>us1</code>, <code>ca1</code>, <code>eu1</code>, <code>ap1</code>,{' '}
                  <code>aps1</code>, <code>apse2</code>. SentinelOne drops logs that have a field named{' '}
                  <code>logfile</code>.
                </p>
              </Show>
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
                <label for="cs-region">AWS region</label>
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

            <Show when={activeConnector().id === 'object_storage'}>
              <div class="field">
                <label for="cs-storage">Address of S3-compatible storage (optional)</label>
                <input
                  id="cs-storage"
                  name="storage_endpoint"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder="https://minio.example.com"
                  value={storageEndpoint()}
                  onInput={(e) => setStorageEndpoint(e.currentTarget.value)}
                />
              </div>
            </Show>

            <Show when={activeConnector().headers}>
              <div class="two-col">
                <For each={activeConnector().headers}>
                  {(h) => (
                    <div class="field">
                      <label for={`cs-${h.name}`}>{h.label}</label>
                      <input
                        id={`cs-${h.name}`}
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        value={headers()[h.name] ?? ''}
                        onInput={(e) => {
                          const { value } = e.currentTarget;
                          setHeaders((all) => ({ ...all, [h.name]: value }));
                        }}
                      />
                    </div>
                  )}
                </For>
              </div>
            </Show>

            <Show when={activeConnector().messages}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-messages">{eachIn(activeConnector())}</label>
                  <select
                    id="cs-messages"
                    class="select"
                    value={messages()}
                    onChange={(e) => setMessages(e.currentTarget.value)}
                  >
                    <option value="json">The whole log as JSON</option>
                    <option value="text">Only the text of the log</option>
                  </select>
                </div>
                <Show when={activeConnector().id === 'redis'}>
                  <div class="field">
                    <label for="cs-redis-type">Kind of key</label>
                    <select
                      id="cs-redis-type"
                      class="select"
                      value={redisType()}
                      onChange={(e) => setRedisType(e.currentTarget.value)}
                    >
                      <option value="list">List</option>
                      <option value="stream">Stream</option>
                      <option value="channel">Channel (nothing is kept)</option>
                    </select>
                  </div>
                </Show>
              </div>
            </Show>

            <Show when={kindOf(activeConnector()) === 'splunk_hec'}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-sourcetype">Source type (optional)</label>
                  <input
                    id="cs-sourcetype"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder={look().isUpToToken ? 'as the token says' : 'hallow'}
                    value={look().sourcetype}
                    onInput={(e) => changeLook('sourcetype', e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="cs-source">Source (optional)</label>
                  <input
                    id="cs-source"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder={look().isUpToToken ? 'as the token says' : '${service}'}
                    value={look().source}
                    onInput={(e) => changeLook('source', e.currentTarget.value)}
                  />
                </div>
              </div>
              <Show when={activeConnector().id === 'splunk_hec'}>
                <label class="vb-toggle" for="cs-up-to-token">
                  <input
                    id="cs-up-to-token"
                    type="checkbox"
                    checked={look().isUpToToken}
                    onChange={(e) => changeLook('isUpToToken', e.currentTarget.checked)}
                  />
                  <span>If empty, use what is set for the token in Splunk</span>
                </label>
              </Show>
            </Show>

            <Show when={activeConnector().id === 'loki'}>
              <div class="field">
                <label for="cs-labels">Labels, one on each line</label>
                <textarea
                  id="cs-labels"
                  class="textarea mono"
                  rows="2"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={'service = ${service}\nlevel = ${severity}'}
                  value={look().labels}
                  onInput={(e) => changeLook('labels', e.currentTarget.value)}
                />
                <p class="muted">
                  Any field can be a label, such as <code>{'${host.name}'}</code>. Loki keeps a stream for
                  each different value, so choose fields with few.
                </p>
              </div>
            </Show>

            <Show when={places().length > 0}>
              <div class="field">
                <label for="cs-fields">Other fields of a log</label>
                <select
                  id="cs-fields"
                  class="select"
                  value={places().some(([place]) => place === look().fields) ? look().fields : 'usual'}
                  onChange={(e) => changeLook('fields', e.currentTarget.value)}
                >
                  <For each={places()}>{([place, label]) => <option value={place}>{label}</option>}</For>
                </select>
              </div>
            </Show>

            <Show when={needsColumn(kindOf(activeConnector()))}>
              <div class="field">
                <label for="cs-column">Column for the other fields (optional)</label>
                <input
                  id="cs-column"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder="attributes"
                  value={['usual', 'none'].includes(look().fields) ? '' : look().fields}
                  onInput={(e) => changeLook('fields', e.currentTarget.value.trim() || 'usual')}
                />
                <p class="muted">
                  The table must have it. Without one, those fields are not sent.
                  <Show when={kindOf(activeConnector()) === 'clickhouse'}>
                    {' '}
                    With a dot (<code>.</code>), each field goes into the column with its name.
                  </Show>
                </p>
              </div>
              {resourceField('Column for the service, machine and pod (optional)', 'ResourceAttributes')}
              <Show
                when={
                  kindOf(activeConnector()) === 'clickhouse' &&
                  clickhouseTable(`${database().trim() || 'default'}.${resource().trim() || 'hallow_logs'}`, look())
                }
              >
                {(sql) => (
                  <details>
                    <summary class="muted" style="cursor: pointer; font-size: 12px">
                      The table it needs
                    </summary>
                    <div class="secret" style="margin-block-start: 8px">
                      <pre>{sql()}</pre>
                      <CopyButton text={sql} label="Copy" />
                    </div>
                  </details>
                )}
              </Show>
            </Show>

            <Show when={takesNames(kindOf(activeConnector()), isJson(), look())}>
              <details open={look().names !== '' || look().time !== '' || look().resource !== ''}>
                <summary class="muted" style="cursor: pointer; font-size: 12px">
                  Names and time
                </summary>
                <Show when={isObject(kindOf(activeConnector()), isJson())}>
                  <div class="field" style="margin-block-start: 8px">
                    <label for="cs-time">Time</label>
                    <select
                      id="cs-time"
                      class="select"
                      value={look().time}
                      onChange={(e) => changeLook('time', e.currentTarget.value)}
                    >
                      <option value="">A date, such as 2026-12-29T08:12:34Z</option>
                      <option value="seconds">Seconds since 1970</option>
                      <option value="milliseconds">Milliseconds since 1970</option>
                    </select>
                  </div>
                  <Show when={!needsColumn(kindOf(activeConnector()))}>
                    {resourceField('Object for the service, machine and pod (optional)', 'resource')}
                  </Show>
                </Show>
                <div class="field" style="margin-block-start: 8px">
                  <label for="cs-names">Names, one on each line</label>
                  <textarea
                    id="cs-names"
                    class="textarea mono"
                    rows="3"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder={'text = message\nhost.name = host'}
                    value={look().names}
                    onInput={(e) => changeLook('names', e.currentTarget.value)}
                  />
                  <p class="muted">
                    For <code>time</code>, <code>service</code>, <code>severity</code>,{' '}
                    <code>severity_number</code>, <code>text</code> and any field. Without a new name it is left
                    out.
                  </p>
                </div>
              </details>
            </Show>

            {/* ClickHouse Data format (JSONEachRow / RowBinary / ArrowStream) */}
            <Show when={activeConnector().hasWireFormat}>
              <fieldset class="field" style="border: 0; padding: 0; margin: 0">
                <legend style="font-size: 11px; font-weight: 500; color: var(--text-secondary); margin-block-end: 6px">
                  Data format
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

            {/* Kafka / Redpanda Sign-in method (PLAIN / SCRAM / OAUTHBEARER / AWS_MSK_IAM) */}
            <Show when={activeConnector().isKafka}>
              <div class="two-col">
                <div class="field">
                  <label for="cs-sasl-mech">Sign-in</label>
                  <select
                    id="cs-sasl-mech"
                    name="sasl_mechanism"
                    class="select"
                    value={saslMechanism()}
                    onChange={(e) => setSaslMechanism(e.currentTarget.value as SaslMechanism)}
                  >
                    <option value="">None</option>
                    <option value="PLAIN">Name and password (PLAIN)</option>
                    <option value="SCRAM-SHA-256">Name and password (SCRAM-SHA-256)</option>
                    <option value="SCRAM-SHA-512">Name and password (SCRAM-SHA-512)</option>
                    <option value="OAUTHBEARER">OAuth (OAUTHBEARER)</option>
                    <option value="AWS_MSK_IAM">AWS role (MSK IAM)</option>
                  </select>
                </div>

                <Show when={kafkaHasUser()}>
                  <div class="field">
                    <label for="cs-sasl-user">User name</label>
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
                    <label for="cs-msk-region">AWS region</label>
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
                  <label for="cs-kafka-oauth-url">OAuth token address</label>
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
                    <label for="cs-kafka-oauth-cid">OAuth client ID</label>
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
                    <label for="cs-kafka-oauth-sec">Environment variable with the client secret</label>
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
                    <label for="cs-kafka-oauth-scope">OAuth scope (optional)</label>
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
                    <label for="cs-kafka-oauth-tok">Environment variable with a token (optional)</label>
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
                  <label for="cs-msk-role-arn">AWS role to use (optional)</label>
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
                  <label for="cs-files-fmt">Container log format</label>
                  <select
                    id="cs-files-fmt"
                    name="container_log_format"
                    class="select"
                    value={containerLogFormat()}
                    onChange={(e) =>
                      setContainerLogFormat(e.currentTarget.value as ContainerLogFormat)
                    }
                  >
                    <option value="auto">Detect automatically</option>
                    <option value="cri">containerd or CRI-O</option>
                    <option value="docker">Docker</option>
                    <option value="none">Plain text</option>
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
                <span>Find pods marked <code>prometheus.io/scrape</code></span>
              </label>
            </Show>

            {/* OS /proc Host Metrics Subsystem Toggles */}
            <Show when={activeConnector().id === 'src_host_metrics'}>
              <fieldset class="field" style="border: 0; padding: 0; margin: 0">
                <legend style="font-size: 11px; font-weight: 500; color: var(--text-secondary); margin-block-end: 6px">
                  What to measure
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
                  <label for="cs-j-prio">Severity</label>
                  <select
                    id="cs-j-prio"
                    class="select"
                    value={String(journaldMaxPriority())}
                    onChange={(e) => setJournaldMaxPriority(Number(e.currentTarget.value))}
                  >
                    <option value="7">Everything</option>
                    <option value="6">Info and above</option>
                    <option value="4">Warnings and errors</option>
                    <option value="3">Errors only</option>
                    <option value="2">Critical only</option>
                  </select>
                </div>
                <div class="field">
                  <label for="cs-j-ckpt">File that remembers the position</label>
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

            {/* Live Windows Event Log options */}
            <Show when={activeConnector().id === 'src_windows_events'}>
              <div class="field">
                <label for="cs-win-ckpt">File that remembers the position</label>
                <input
                  id="cs-win-ckpt"
                  class="input mono"
                  placeholder="C:\ProgramData\Hallow\windows-events.json"
                  value={checkpointPath()}
                  onInput={(e) => setCheckpointPath(e.currentTarget.value)}
                />
              </div>
              <div class="row" style="gap: 12px; flex-wrap: wrap">
                <label class="vb-toggle" for="cs-win-existing">
                  <input
                    id="cs-win-existing"
                    type="checkbox"
                    checked={winReadExisting()}
                    onChange={(e) => setWinReadExisting(e.currentTarget.checked)}
                  />
                  <span>Read existing events on first start</span>
                </label>
                <label class="vb-toggle" for="cs-win-msg">
                  <input
                    id="cs-win-msg"
                    type="checkbox"
                    checked={winIncludeMessage()}
                    onChange={(e) => setWinIncludeMessage(e.currentTarget.checked)}
                  />
                  <span>Format event message</span>
                </label>
                <label class="vb-toggle" for="cs-win-xml">
                  <input
                    id="cs-win-xml"
                    type="checkbox"
                    checked={winIncludeXml()}
                    onChange={(e) => setWinIncludeXml(e.currentTarget.checked)}
                  />
                  <span>Include raw XML</span>
                </label>
              </div>
            </Show>

            {/* Unix Domain Socket type */}
            <Show when={activeConnector().id === 'src_unix_socket'}>
              <div class="field">
                <label for="cs-unix-mode">Socket type</label>
                <select
                  id="cs-unix-mode"
                  class="select"
                  value={unixSocketMode()}
                  onChange={(e) =>
                    setUnixSocketMode(e.currentTarget.value === 'dgram' ? 'dgram' : 'stream')
                  }
                >
                  <option value="stream">Stream, one log per line</option>
                  <option value="dgram">dgram (SOCK_DGRAM, 1 datagram = 1 event)</option>
                </select>
              </div>
            </Show>

            {/* Syslog Protocol */}
            <Show when={activeConnector().isSyslog}>
              <div class="field">
                <label for="cs-syslog-proto">Protocol</label>
                <select
                  id="cs-syslog-proto"
                  class="select"
                  value={syslogProto()}
                  onChange={(e) =>
                    setSyslogProto(e.currentTarget.value === 'udp' ? 'udp' : 'tcp')
                  }
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
            </Show>

            {/* Non-collector Source Secret Env Var */}
            <Show when={showSourceTokenEnv()}>
              <div class="field">
                <label for="cs-src-tok">
                  {activeConnector().isKafka
                    ? 'SASL Password Env Variable'
                    : 'Environment variable with the secret (optional)'}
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
                    ? 'Environment variable with the client secret'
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
                    <label for="cs-oauth-url">OAuth token address</label>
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
                    <label for="cs-oauth-cid">OAuth client ID</label>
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
                  Token for this test only (never saved)
                </label>
                <input
                  id="cs-col-dry-tok"
                  name="dry_run_token"
                  class="input mono"
                  type="password"
                  autocomplete="off"
                  placeholder="Token"
                  value={dryRunToken()}
                  onInput={(e) => setDryRunToken(e.currentTarget.value)}
                />
              </div>

              <div class="probe-box">
                <div class="between">
                  <span class="panel-title">Test</span>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={!can('editor') || collectorTesting()}
                    title={needs('editor')}
                    onClick={() => void runCollectorDryRun()}
                  >
                    {collectorTesting() ? 'Reading…' : 'Test'}
                  </button>
                </div>
                <div role="status" aria-live="polite" class="probe-status">
                  <Show
                    when={collectorReport()}
                    fallback={
                      <span class="muted">
                        Reads one page of real data. Your saved position does not change.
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
                          <Show when={rep().tested_by}>
                            <span class="muted">from {rep().tested_by}</span>
                          </Show>
                          <Show when={rep().next_cursor}>
                            <span class="tag tag-info">More pages found</span>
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

            {/* Databricks Service Principal OAuth */}
            <Show when={activeConnector().id === 'databricks'}>
              <div class="field">
                <label for="cs-dbx-oauth-url">
                  Workspace address <span aria-hidden="true">*</span>
                </label>
                <input
                  id="cs-dbx-oauth-url"
                  name="oauth_token_url"
                  class="input mono"
                  required
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={
                    activeConnector().defaultOAuthTokenUrl ??
                    'https://your-workspace.cloud.databricks.com'
                  }
                  value={oauthTokenUrl()}
                  onInput={(e) => setOauthTokenUrl(e.currentTarget.value)}
                />
              </div>
              <div class="two-col">
                <div class="field">
                  <label for="cs-dbx-oauth-cid">
                    OAuth client ID <span aria-hidden="true">*</span>
                  </label>
                  <input
                    id="cs-dbx-oauth-cid"
                    name="oauth_client_id"
                    class="input mono"
                    required
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="service-principal-client-id"
                    value={oauthClientId()}
                    onInput={(e) => setOauthClientId(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="cs-dbx-oauth-sec">
                    Environment variable with the client secret <span aria-hidden="true">*</span>
                  </label>
                  <input
                    id="cs-dbx-oauth-sec"
                    name="oauth_client_secret_env"
                    class="input mono"
                    required
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="DATABRICKS_CLIENT_SECRET"
                    value={oauthClientSecretEnv()}
                    onInput={(e) => setOauthClientSecretEnv(e.currentTarget.value)}
                  />
                </div>
              </div>
              <div class="field">
                <label for="cs-dbx-oauth-scope">OAuth scope (optional)</label>
                <input
                  id="cs-dbx-oauth-scope"
                  name="oauth_scope"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder="zerobus"
                  value={oauthScope()}
                  onInput={(e) => setOauthScope(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* Destination Auth, Secret Env & DLQ */}
            <Show when={!activeConnector().isColdLake && activeConnector().category === 'destination'}>
              <Show
                when={
                  activeConnector().id !== 'databricks' &&
                  !(
                    activeConnector().isKafka &&
                    (saslMechanism() === 'OAUTHBEARER' || saslMechanism() === 'AWS_MSK_IAM')
                  )
                }
              >
                <div class="two-col">
                  <Show when={signIn().length > 1}>
                    <div class="field">
                      <label for="cs-auth">Sign-in</label>
                      <select
                        id="cs-auth"
                        name="auth_mode"
                        class="select"
                        onChange={(e) => setAuthMode(e.currentTarget.value)}
                      >
                        <For each={signIn()}>
                          {([id, text]) => (
                            <option value={id} selected={id === authMode()}>
                              {text}
                            </option>
                          )}
                        </For>
                      </select>
                    </div>
                  </Show>

                  <Show when={hasSecret()}>
                    <div class="field">
                      <label for="cs-tok">{secretLabel()}</label>
                      <input
                        id="cs-tok"
                        name="token_env"
                        class="input mono"
                        placeholder={activeConnector().defaultTokenEnv || 'SECRET_TOKEN'}
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        value={tokenEnv()}
                        onInput={(e) => setTokenEnv(e.currentTarget.value)}
                      />
                      <Show when={activeConnector().secretHint}>
                        <span class="muted">{activeConnector().secretHint}</span>
                      </Show>
                    </div>
                  </Show>
                </div>
              </Show>

              <Show when={hasUser()}>
                <div class="field">
                  <label for="cs-user">
                    {activeConnector().userLabel ??
                      (authMode() === 'aws_sigv4' ? 'Access key ID (optional)' : 'User name')}
                  </label>
                  <input
                    id="cs-user"
                    name="username"
                    class="input mono"
                    autocomplete="off"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    value={saslUsername()}
                    onInput={(e) => setSaslUsername(e.currentTarget.value)}
                  />
                </div>
              </Show>

              <Show when={activeConnector().hasTls && syslogProto() === 'tcp'}>
                <label class="vb-toggle" for="cs-tls">
                  <input
                    id="cs-tls"
                    type="checkbox"
                    checked={tls()}
                    onChange={(e) => setTls(e.currentTarget.checked)}
                  />
                  <span>Encrypt the connection (TLS)</span>
                </label>
              </Show>

              <div class="two-col">
                <div class="field">
                  <label for="cs-which">Which logs</label>
                  <select
                    id="cs-which"
                    class="select"
                    value={which()}
                    onChange={(e) => setWhich(e.currentTarget.value as Which['only'])}
                  >
                    <Show when={kept()}>
                      <option value="kept">
                        {kept() === 'machines' ? 'As the machines have it' : 'As the routes say now'}
                      </option>
                    </Show>
                    <option value="all">All logs</option>
                    <option value="errors">Only errors</option>
                    <option value="services">Only some services</option>
                    <option value="output">Only what a rule picks</option>
                  </select>
                </div>
                <Show when={which() === 'services'}>
                  <div class="field">
                    <label for="cs-which-names">Services, separated by commas</label>
                    <input
                      id="cs-which-names"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="checkout, pay*"
                      value={services()}
                      onInput={(e) => setServices(e.currentTarget.value)}
                    />
                  </div>
                </Show>
                <Show when={which() === 'output'}>
                  <div class="field">
                    <label for="cs-which-names">Output of the rule</label>
                    <input
                      id="cs-which-names"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      list="cs-outputs"
                      placeholder={outputs()[0] ?? 'siem'}
                      value={output()}
                      onInput={(e) => setOutput(e.currentTarget.value)}
                    />
                    <datalist id="cs-outputs">
                      <For each={outputs()}>{(name) => <option value={name} />}</For>
                    </datalist>
                  </div>
                </Show>
              </div>

              <Show when={canBeOnlyNew()}>
                <label class="choice">
                  <input
                    id="cs-only-new"
                    type="checkbox"
                    checked={onlyNew()}
                    onChange={(e) => setOnlyNew(e.currentTarget.checked)}
                  />
                  <span>
                    <strong>Send only what is new</strong>
                    <span class="muted">
                      The 1st, 10th and 100th log of a kind, and all warnings and errors. The rest
                      stays in your storage.
                    </span>
                  </span>
                </label>
                <Show when={onlyNew() && archiveNote()}>
                  <p class="note-warn">{archiveNote()}</p>
                </Show>
              </Show>

              <div class="two-col">
                <div class="field">
                  <label for="cs-waiting">When it is down or too slow</label>
                  <select
                    id="cs-waiting"
                    class="select"
                    onChange={(e) => setWaiting(e.currentTarget.value as Waiting)}
                  >
                    <For each={WAITING}>
                      {([id, text]) => (
                        <option value={id} selected={id === waiting()}>
                          {text}
                        </option>
                      )}
                    </For>
                  </select>
                </div>
                <Show when={waiting() === 'disk' || waiting() === 'always'}>
                  <div class="field">
                    <label for="cs-space">Disk space on each machine</label>
                    <select
                      id="cs-space"
                      class="select"
                      onChange={(e) => setSpace(e.currentTarget.value)}
                    >
                      <For each={[...new Set([space(), ...DISK_SPACE])]}>
                        {(size) => (
                          <option value={size} selected={size === space()}>
                            {size.replace(/(\d)([A-Z])/, '$1 $2')}
                          </option>
                        )}
                      </For>
                    </select>
                  </div>
                </Show>
              </div>

              <div class="field">
                <label for="cs-dlq">Where to keep logs that it refuses (optional)</label>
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
                  Company proxy (optional)
                </label>
                <input
                  id="cs-tls-proxy"
                  name="proxy_url"
                  class="input mono"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder="http://proxy.example.com:8080"
                  value={tlsProxyUrl()}
                  onInput={(e) => setTlsProxyUrl(e.currentTarget.value)}
                />
              </div>
            </Show>

            {/* Live Connectivity Verification */}
            <Show when={!activeConnector().isColdLake && activeConnector().category === 'destination'}>
              <div class="probe-box">
                <div class="between">
                  <span class="panel-title">Test</span>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={!can('editor') || modalTesting()}
                    title={needs('editor')}
                    onClick={() => void runModalProbe()}
                  >
                    {modalTesting() ? 'Testing…' : 'Test'}
                  </button>
                </div>
                <div role="status" aria-live="polite" class="probe-status">
                  <Show
                    when={modalProbe()}
                    fallback={
                      <span class="muted">
                        {TESTS[activeConnector().id] ?? 'Sends one test log with these settings.'}
                      </span>
                    }
                  >
                    {(pr) => (
                      <div class="probe-result">
                        <span class={`dot ${pr().reachable ? 'dot-ok' : 'dot-danger'}`} />
                        <strong>
                          It {outcome(pr())}
                          {pr().tested_by ? ` from ${pr().tested_by}` : ''}
                        </strong>
                        <span class="muted">{pr().message}</span>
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
              <span class="panel-title">Config file</span>
              <span class="tag">{activeConnector().category}</span>
            </div>
            <TomlCodeView code={shownToml()} copyable maxHeight="360px" />
            <div class="muted" style="line-height: 1.5">
              {canApplyLive()
                ? 'You see what changes before anything is sent.'
                : 'Add this to hallow.toml and restart Hallow.'}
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
          <button type="button" class="btn wide-only" onClick={downloadToml}>
            Download
          </button>
          <Show when={canApplyLive()}>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!can('editor')}
              title={needs('editor')}
              onClick={reviewConnection}
            >
              {props.mode() === 'leader' ? 'Review and send' : 'Review and apply'}
            </button>
          </Show>
        </div>
      </dialog>
    </>
  );
}
