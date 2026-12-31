import { For, Match, Show, Switch, createEffect, createMemo, createSignal, on } from 'solid-js';
import {
  apiFetch,
  fmtBytes,
  fmtNumber,
  type ArchiveUse,
  type ConnectionTestResult,
} from '../../api';
import {
  askChange,
  group,
  groups,
  loadGroups,
  machinesText,
  setGroup,
  type Change,
  type Settings,
} from '../../changes';
import { CopyButton, TomlCodeView } from '../../components/CodeView';
import { ConnectorIcon, iconOf, type ConnectorInfo } from '../../components/ConnectorIcon';
import PatternsPanel from '../../components/PatternsPanel';
import { Setting, Side } from '../../components/ui';
import {
  KEPT,
  edited,
  entryIn,
  healthText,
  switched,
  whichLogs,
  withEntry,
  withWhich,
  type Connection,
  type Waiting,
  type Which,
} from '../../connections';
import {
  DISK_SPACE,
  TEST_NOTES,
  WAITING_OPTIONS,
  buildToml,
  canApplyLive,
  canBeOnlyNew,
  chosenWhich,
  destinationEntryFrom,
  eachIn,
  endpointLabel,
  endpointRequired,
  hasSecretField,
  hasUserField,
  kafkaHasUser,
  kindOf,
  regionAddress,
  secretLabel,
  showTlsProxyField,
  signInOptions,
  validateForm,
  type CertMode,
  type ClickHouseFormat,
  type DestinationTab,
  type FormValues,
  type SaslMechanism,
} from '../../connectionForm';
import { go } from '../../nav';
import { certificateIn, fingerprintText } from '../../quick';
import { can, needs } from '../../session';
import { clickhouseTable, fieldPlaces, isObject, needsColumn, takesNames, type Look } from '../../shape';
import { formatLastTest } from '../../sources';
import type { TomlTable } from '../../toml';

interface Props {
  info: ConnectorInfo;
  connection: Connection | null;
  initial: FormValues;
  opened: { name: string; entry: TomlTable; form: TomlTable; logs: Which } | null;
  outputs: string[];
  archives: ArchiveUse[];
  leader: boolean;
  lastProbe: ConnectionTestResult | null;
  onProbeResult: (res: ConnectionTestResult) => void;
  onSaved: (name: string) => void;
  onOpenDlq: (dest: string, group: string) => void;
  onOpenStored: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

const TABS: [DestinationTab, string][] = [
  ['connection', 'Connection'],
  ['what', 'What it gets'],
  ['fields', 'Fields'],
  ['down', 'If it is down'],
  ['advanced', 'Advanced'],
];

/** Side panel for editing an existing destination or adding a new one. */
export default function DestinationSide(props: Props) {
  const [form, setForm] = createSignal<FormValues>(props.initial);
  const [tab, setTab] = createSignal<DestinationTab>('connection');
  const [testing, setTesting] = createSignal(false);
  const [testedHere, setTestedHere] = createSignal(false);

  createEffect(
    on(
      () => props.initial,
      (next) => {
        setForm(next);
        setTab('connection');
        setTesting(false);
        setTestedHere(false);
      },
      { defer: true },
    ),
  );

  const patch = <K extends keyof FormValues>(key: K, value: FormValues[K]) =>
    setForm((now) => ({ ...now, [key]: value }));

  const changeLook = <K extends keyof Look>(key: K, value: Look[K]) =>
    setForm((now) => ({ ...now, look: { ...now.look, [key]: value } }));

  const editing = () => props.connection?.name ?? '';
  const stopped = () => props.connection !== null && props.connection.machines.length === 0;
  const isJson = () => form().messages === 'json';
  const places = () => fieldPlaces(kindOf(props.info), isJson(), form().look.fields);
  const hasWhich = () => !props.info.isColdLake;
  const signIn = () => signInOptions(props.info, form().authMode);
  const hasUser = () => hasUserField(props.info, form().authMode);
  const hasSecret = () =>
    hasSecretField(props.info, form().authMode, form().saslMechanism, form().saslUsername);
  const regAddr = () => regionAddress(props.info, form().cloudRegion);
  const isLive = () => canApplyLive(props.info);

  const generatedToml = createMemo(() => buildToml(props.info, form(), editing() !== ''));

  const shownToml = createMemo(() => {
    const text = generatedToml();
    const logs = chosenWhich(form());
    const asksForAll = !logs.names.trim() && form().which !== 'errors' && !logs.onlyNew;
    if (!hasWhich() || asksForAll) return text;
    const name = form().connName.trim();
    const from: Settings = {
      mode: props.leader ? 'leader' : 'standalone',
      version: 0,
      machines: 0,
      config_toml: text,
    };
    return withWhich(from, name, name, logs).config_toml ?? text;
  });

  const archiveNote = () => {
    const at = props.archives.filter((g) => !editing() || !g.name || g.name === group());
    const machines = at.reduce((sum, g) => sum + g.machines, 0);
    const others = machines - at.reduce((sum, g) => sum + g.keep_all, 0);
    if (others === 0) return '';
    const who = props.leader ? `${others} of ${machines} machines` : 'This machine';
    const verb = others === 1 ? 'does' : 'do';
    return `${who} ${verb} not keep a full copy yet, so everything is still sent from there.`;
  };

  const hasArchive = () => props.archives.some((a) => a.keep_all > 0);

  const showSendStored = () =>
    props.connection !== null &&
    !stopped() &&
    (form().onlyNew || props.connection.heldBack > 0 || hasArchive());

  const showSendSaved = () =>
    props.connection !== null &&
    (props.connection.waiting > 0 ||
      form().dlqUri.trim() !== '' ||
      Boolean(props.connection.machines[0]?.dlq_uri));

  const hasFieldsControls = () =>
    Boolean(props.info.messages) ||
    kindOf(props.info) === 'splunk_hec' ||
    props.info.id === 'loki' ||
    places().length > 0 ||
    needsColumn(kindOf(props.info)) ||
    takesNames(kindOf(props.info), isJson(), form().look);

  const statusDot = () => {
    const c = props.connection;
    if (!c) return null;
    if (stopped()) return { cls: 'dot-muted', label: 'Stopped' };
    if (c.failing > 0) return { cls: 'dot-danger', label: healthText(c) };
    if (c.waiting > 0 || c.lost > 0) return { cls: 'dot-warn', label: 'Needs a look' };
    return { cls: 'dot-ok', label: 'Working' };
  };

  const canTest = () => {
    if (props.info.isColdLake) return false;
    if (can('editor')) return true;
    return can('operator') && props.connection !== null && !stopped();
  };

  const testHint = () => {
    if (canTest()) return undefined;
    return props.connection && !stopped() ? needs('operator') : needs('editor');
  };

  async function runTest() {
    const c = props.connection;
    const ep = form().endpoint.trim() || regAddr();
    if (can('editor') && !ep) {
      setTab('connection');
      queueMicrotask(() => document.getElementById('cs-ep')?.focus());
      props.onNotify('Enter an address first', true);
      return;
    }
    setTesting(true);
    try {
      let body: Record<string, unknown>;
      if (!can('editor') && c && !stopped()) {
        body = {
          name: c.name,
          kind: c.kind,
          endpoint: c.endpoint || props.info.defaultEndpoint,
          group: c.group,
        };
      } else {
        if (props.leader && !group()) await loadGroups();
        const was = props.opened;
        const nextEntry = destinationEntryFrom(generatedToml());
        const entry = was ? edited(was.entry, was.form, nextEntry) : nextEntry;
        const empty: Settings = {
          mode: props.leader ? 'leader' : 'standalone',
          version: 0,
          machines: 0,
          config_toml: '',
        };
        const settings = withEntry(
          empty,
          form().connName.trim() || props.info.id,
          entry,
        ).config_toml;
        body = {
          kind: kindOf(props.info),
          endpoint: ep,
          group: group(),
          name: editing(),
          settings,
        };
      }
      const res = await apiFetch<ConnectionTestResult>('/api/v1/connections/test', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setTestedHere(true);
      props.onProbeResult(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setTestedHere(true);
      props.onProbeResult({
        reachable: false,
        latency_ms: 0,
        status_code: 0,
        protocol: 'error',
        message: msg,
      });
    } finally {
      setTesting(false);
    }
  }

  function toggleSending() {
    const c = props.connection;
    if (!c) return;
    if (c.group) setGroup(c.group);
    const wasStopped = c.machines.length === 0;
    askChange({
      title: wasStopped ? `Send logs to ${c.name} again?` : `Stop sending logs to ${c.name}?`,
      change: (now) => switched(now, c.name, c.kind, wasStopped),
      description: `${wasStopped ? 'Started' : 'Stopped'} ${c.name}`,
      oneGroup: true,
      onSent: () => props.onSaved(c.name),
    });
  }

  function save() {
    const err = validateForm(props.info, form());
    if (err) {
      setTab(err.tab);
      queueMicrotask(() => document.getElementById(err.fieldId)?.focus());
      props.onNotify(err.message, true);
      return;
    }
    const c = props.info;
    const name = form().connName.trim() || c.name;
    const logs = chosenWhich(form());
    const was = props.opened;
    const entryForm = destinationEntryFrom(generatedToml());
    const text = generatedToml();
    const change = (now: Settings): Change => {
      if (was) {
        const entry = edited(entryIn(now, was.name) ?? was.entry, was.form, entryForm);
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
      const next = { ...now, config_toml: withEntry(now, name, entryForm).config_toml ?? '' };
      return withWhich(next, name, name, logs);
    };
    const old = editing();
    askChange({
      title: old ? `Change ${old}?` : `Send logs to ${c.name}?`,
      change,
      description: `${old ? 'Changed' : 'Added'} ${name}`,
      oneGroup: old !== '',
      onSent: () => props.onSaved(name),
    });
  }

  function downloadSettings() {
    const blob = new Blob([shownToml()], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${form().connName.trim() || 'hallow-connection'}.toml`;
    a.click();
    URL.revokeObjectURL(url);
    props.onNotify(`Downloaded ${a.download}`);
  }

  function onTabKeyDown(e: KeyboardEvent) {
    const idx = TABS.findIndex(([id]) => id === tab());
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    if (next < 0) return;
    e.preventDefault();
    const id = TABS[next][0];
    setTab(id);
    document.getElementById(`dest-tab-${id}`)?.focus();
  }

  const probeSummary = () => {
    const res = props.lastProbe;
    return res ? formatLastTest(res, form().resource) : null;
  };

  const untrustedCert = () => {
    const res = props.lastProbe;
    return res && !res.delivered ? certificateIn(res) : '';
  };

  const resourceField = (label: string, example: string) => (
    <div class="field">
      <label for="cs-resource">{label}</label>
      <input
        id="cs-resource"
        class="input mono"
        autocorrect="off"
        autocapitalize="none"
        spellcheck={false}
        placeholder={example}
        value={form().look.resource}
        onInput={(e) => changeLook('resource', e.currentTarget.value.trim())}
      />
      <span class="conn-field-hint">If empty, they are with the other fields.</span>
    </div>
  );

  return (
    <Side
      title={editing() || props.info.name}
      picture={
        <ConnectorIcon
          kind={props.connection ? iconOf(props.connection.kind, props.connection.endpoint) : props.info.id}
          size={22}
        />
      }
      note={
        <Show when={statusDot()}>
          {(dot) => <span class={`dot ${dot().cls}`} title={dot().label} aria-label={dot().label} />}
        </Show>
      }
      actions={
        <Show when={!props.info.isColdLake}>
          <button
            type="button"
            class="btn btn-xs"
            disabled={!canTest() || testing()}
            title={testHint()}
            onClick={() => void runTest()}
          >
            {testing() ? 'Testing…' : 'Test'}
          </button>
        </Show>
      }
      foot={
        <>
          <Show when={props.connection}>
            <button
              type="button"
              class={`btn btn-ghost conn-foot-danger ${stopped() ? '' : 'btn-danger'}`}
              disabled={!can('editor')}
              title={needs('editor')}
              onClick={toggleSending}
            >
              {stopped() ? 'Start sending' : 'Stop sending'}
            </button>
          </Show>
          <div class="row-nowrap">
            <button type="button" class="btn" onClick={() => props.onClose()}>
              Cancel
            </button>
            <Show
              when={isLive()}
              fallback={
                <button type="button" class="btn" onClick={downloadSettings}>
                  Download
                </button>
              }
            >
              <button
                type="button"
                class="btn btn-primary"
                disabled={!can('editor')}
                title={needs('editor')}
                onClick={save}
              >
                Save
              </button>
            </Show>
          </div>
        </>
      }
      onClose={props.onClose}
    >
      <Show
        when={!props.info.isColdLake}
        fallback={
          <div class="conn-form">
            <div class="card">
              <Setting
                title="Full copy"
                text="Set up the bucket, folder and compression for the full copy under Settings."
              >
                <button
                  type="button"
                  class="btn btn-xs"
                  onClick={() => go('settings', 'full-copy')}
                >
                  Open Full copy
                </button>
              </Setting>
            </div>
            <div class="field">
              <label for="cs-ep">{endpointLabel(props.info)}</label>
              <input
                id="cs-ep"
                class="input mono"
                autocorrect="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder={props.info.defaultEndpoint}
                value={form().endpoint}
                onInput={(e) => patch('endpoint', e.currentTarget.value)}
              />
            </div>
            <div class="conn-file-head">
              <span class="setting-name">Settings file</span>
              <CopyButton text={shownToml} label="Copy the settings" />
            </div>
            <TomlCodeView code={shownToml()} maxHeight="260px" />
          </div>
        }
      >
        <div
          class="conn-tabs"
          role="tablist"
          aria-label="Destination settings"
          onKeyDown={onTabKeyDown}
        >
          <For each={TABS}>
            {([id, label]) => (
              <button
                id={`dest-tab-${id}`}
                type="button"
                role="tab"
                class="conn-tab"
                aria-selected={tab() === id}
                aria-controls={`dest-panel-${id}`}
                tabindex={tab() === id ? 0 : -1}
                onClick={() => setTab(id)}
              >
                {label}
              </button>
            )}
          </For>
        </div>

        <Show when={testedHere() && tab() !== 'connection' && probeSummary()}>
          {(pr) => (
            <div class="conn-status-banner" role="status" aria-live="polite">
              <span class={`dot ${pr().ok ? 'dot-ok' : 'dot-danger'}`} />
              <div>
                <strong>{pr().title}</strong>
                <span class="muted">{pr().text}</span>
              </div>
            </div>
          )}
        </Show>

        <div
          id={`dest-panel-${tab()}`}
          role="tabpanel"
          aria-labelledby={`dest-tab-${tab()}`}
          class="conn-form"
        >
          <Switch>
            <Match when={tab() === 'connection'}>
              <Show when={props.connection}>
                {(c) => (
                  <Show when={stopped() || c().failing > 0 || c().lost > 0 || c().waiting > 0}>
                    <div class="conn-status-banner">
                      <span
                        class={`dot ${
                          stopped()
                            ? 'dot-muted'
                            : c().failing > 0
                              ? 'dot-danger'
                              : 'dot-warn'
                        }`}
                      />
                      <div>
                        <strong>{stopped() ? 'Stopped' : healthText(c())}</strong>
                        <span class="muted">
                          {[
                            c().waiting > 0 ? `${fmtNumber(c().waiting)} saved logs waiting` : '',
                            c().lost > 0 ? `${fmtNumber(c().lost)} lost` : '',
                            c().problem,
                          ]
                            .filter(Boolean)
                            .join('. ')}
                        </span>
                      </div>
                    </div>
                  </Show>
                )}
              </Show>

              <Show when={props.leader && editing()}>
                <span class="conn-field-hint">
                  On the machines of {group()}
                  <Show when={(props.connection?.machines.length ?? 0) > 0}>
                    {`, ${machinesText(props.connection!.machines.length)}`}
                  </Show>
                </span>
              </Show>

              <Show when={props.leader && !editing() && groups().length > 1}>
                <div class="field">
                  <label for="cs-group">On the machines of</label>
                  <select
                    id="cs-group"
                    class="select"
                    onChange={(e) => setGroup(e.currentTarget.value)}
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

              <div class="field">
                <label for="cs-name">Name</label>
                <input
                  id="cs-name"
                  name="name"
                  class="input mono"
                  required
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  value={form().connName}
                  onInput={(e) => patch('connName', e.currentTarget.value)}
                />
              </div>

              <div class="field">
                <label for="cs-ep">{endpointLabel(props.info)}</label>
                <input
                  id="cs-ep"
                  name="endpoint"
                  class="input mono"
                  required={endpointRequired(props.info)}
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={regAddr() || props.info.defaultEndpoint}
                  value={form().endpoint}
                  onInput={(e) => patch('endpoint', e.currentTarget.value)}
                />
                <Show when={props.info.id === 'sentinelone'}>
                  <span class="conn-field-hint">
                    Regions: <code>us1</code>, <code>ca1</code>, <code>eu1</code>, <code>ap1</code>,{' '}
                    <code>aps1</code>, <code>apse2</code>. SentinelOne drops logs that have a field
                    named <code>logfile</code>.
                  </span>
                </Show>
              </div>

              <Show when={props.info.databaseLabel || props.info.resourceLabel}>
                <div class="conn-pair">
                  <Show when={props.info.databaseLabel}>
                    <div class="field">
                      <label for="cs-db">{props.info.databaseLabel}</label>
                      <input
                        id="cs-db"
                        name="database"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        value={form().database}
                        onInput={(e) => patch('database', e.currentTarget.value)}
                      />
                    </div>
                  </Show>
                  <Show when={props.info.resourceLabel}>
                    <div class="field">
                      <label for="cs-res">{props.info.resourceLabel}</label>
                      <input
                        id="cs-res"
                        name="resource"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        value={form().resource}
                        onInput={(e) => patch('resource', e.currentTarget.value)}
                      />
                    </div>
                  </Show>
                </div>
              </Show>

              <Show
                when={
                  props.info.hasRegion &&
                  !(props.info.isKafka && form().saslMechanism === 'AWS_MSK_IAM')
                }
              >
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
                    value={form().cloudRegion}
                    onInput={(e) => patch('cloudRegion', e.currentTarget.value)}
                  />
                </div>
              </Show>

              <Show when={props.info.id === 'object_storage'}>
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
                    value={form().storageEndpoint}
                    onInput={(e) => patch('storageEndpoint', e.currentTarget.value)}
                  />
                </div>
              </Show>

              <Show when={props.info.headers}>
                <div class="conn-pair">
                  <For each={props.info.headers}>
                    {(h) => (
                      <div class="field">
                        <label for={`cs-${h.name}`}>{h.label}</label>
                        <input
                          id={`cs-${h.name}`}
                          class="input mono"
                          autocorrect="off"
                          autocapitalize="none"
                          spellcheck={false}
                          value={form().headers[h.name] ?? ''}
                          onInput={(e) => {
                            const { value } = e.currentTarget;
                            patch('headers', { ...form().headers, [h.name]: value });
                          }}
                        />
                      </div>
                    )}
                  </For>
                </div>
              </Show>

              {/* Databricks Service Principal OAuth */}
              <Show when={props.info.id === 'databricks'}>
                <div class="field">
                  <label for="cs-dbx-oauth-url">Workspace address</label>
                  <input
                    id="cs-dbx-oauth-url"
                    name="oauth_token_url"
                    class="input mono"
                    required
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder={
                      props.info.defaultOAuthTokenUrl ??
                      'https://your-workspace.cloud.databricks.com'
                    }
                    value={form().oauthTokenUrl}
                    onInput={(e) => patch('oauthTokenUrl', e.currentTarget.value)}
                  />
                </div>
                <div class="conn-pair">
                  <div class="field">
                    <label for="cs-dbx-oauth-cid">OAuth client ID</label>
                    <input
                      id="cs-dbx-oauth-cid"
                      name="oauth_client_id"
                      class="input mono"
                      required
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="service-principal-client-id"
                      value={form().oauthClientId}
                      onInput={(e) => patch('oauthClientId', e.currentTarget.value)}
                    />
                  </div>
                  <div class="field">
                    <label for="cs-dbx-oauth-sec">
                      Environment variable with the client secret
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
                      value={form().oauthClientSecretEnv}
                      onInput={(e) => patch('oauthClientSecretEnv', e.currentTarget.value)}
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
                    value={form().oauthScope}
                    onInput={(e) => patch('oauthScope', e.currentTarget.value)}
                  />
                </div>
              </Show>

              {/* Kafka / Redpanda sign-in */}
              <Show when={props.info.isKafka}>
                <div class="field">
                  <label for="cs-sasl-mech">Sign-in</label>
                  <select
                    id="cs-sasl-mech"
                    name="sasl_mechanism"
                    class="select"
                    value={form().saslMechanism}
                    onChange={(e) => patch('saslMechanism', e.currentTarget.value as SaslMechanism)}
                  >
                    <option value="">None</option>
                    <option value="PLAIN">Name and password (PLAIN)</option>
                    <option value="SCRAM-SHA-256">Name and password (SCRAM-SHA-256)</option>
                    <option value="SCRAM-SHA-512">Name and password (SCRAM-SHA-512)</option>
                    <option value="OAUTHBEARER">OAuth (OAUTHBEARER)</option>
                    <option value="AWS_MSK_IAM">AWS role (MSK IAM)</option>
                  </select>
                </div>

                <Show when={kafkaHasUser(form().saslMechanism, form().saslUsername)}>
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
                      value={form().saslUsername}
                      onInput={(e) => patch('saslUsername', e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={form().saslMechanism === 'AWS_MSK_IAM'}>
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
                      value={form().cloudRegion}
                      onInput={(e) => patch('cloudRegion', e.currentTarget.value)}
                    />
                  </div>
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
                      value={form().awsRoleArn}
                      onInput={(e) => patch('awsRoleArn', e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={form().saslMechanism === 'OAUTHBEARER'}>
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
                      value={form().oauthTokenUrl}
                      onInput={(e) => patch('oauthTokenUrl', e.currentTarget.value)}
                    />
                  </div>
                  <div class="conn-pair">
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
                        value={form().oauthClientId}
                        onInput={(e) => patch('oauthClientId', e.currentTarget.value)}
                      />
                    </div>
                    <div class="field">
                      <label for="cs-kafka-oauth-sec">
                        Environment variable with the client secret
                      </label>
                      <input
                        id="cs-kafka-oauth-sec"
                        name="oauth_client_secret_env"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder="KAFKA_OAUTH_CLIENT_SECRET"
                        value={form().oauthClientSecretEnv}
                        onInput={(e) => patch('oauthClientSecretEnv', e.currentTarget.value)}
                      />
                    </div>
                  </div>
                  <div class="conn-pair">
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
                        value={form().oauthScope}
                        onInput={(e) => patch('oauthScope', e.currentTarget.value)}
                      />
                    </div>
                    <div class="field">
                      <label for="cs-kafka-oauth-tok">
                        Environment variable with a token (optional)
                      </label>
                      <input
                        id="cs-kafka-oauth-tok"
                        name="oauth_token_env"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder="KAFKA_OAUTH_TOKEN"
                        value={form().oauthTokenEnv}
                        onInput={(e) => patch('oauthTokenEnv', e.currentTarget.value)}
                      />
                    </div>
                  </div>
                </Show>
              </Show>

              {/* Standard destination sign-in and secret */}
              <Show
                when={
                  props.info.id !== 'databricks' &&
                  !(
                    props.info.isKafka &&
                    (form().saslMechanism === 'OAUTHBEARER' ||
                      form().saslMechanism === 'AWS_MSK_IAM')
                  )
                }
              >
                <Show when={signIn().length > 1}>
                  <div class="field">
                    <label for="cs-auth">Sign-in</label>
                    <select
                      id="cs-auth"
                      name="auth_mode"
                      class="select"
                      onChange={(e) => patch('authMode', e.currentTarget.value)}
                    >
                      <For each={signIn()}>
                        {([id, text]) => (
                          <option value={id} selected={id === form().authMode}>
                            {text}
                          </option>
                        )}
                      </For>
                    </select>
                  </div>
                </Show>

                <Show when={hasUser()}>
                  <div class="field">
                    <label for="cs-user">
                      {props.info.userLabel ??
                        (form().authMode === 'aws_sigv4'
                          ? 'Access key ID (optional)'
                          : 'User name')}
                    </label>
                    <input
                      id="cs-user"
                      name="username"
                      class="input mono"
                      autocomplete="off"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={form().saslUsername}
                      onInput={(e) => patch('saslUsername', e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={hasSecret()}>
                  <div class="field">
                    <div class="conn-field-head">
                      <Show
                        when={form().hasStoredSecret && !form().replacingSecret}
                        fallback={
                          <label for="cs-tok">
                            {secretLabel(
                              props.info,
                              form().authMode,
                              form().secretMode === 'direct',
                            )}
                          </label>
                        }
                      >
                        <span class="setting-name">
                          {secretLabel(props.info, form().authMode, true)}
                        </span>
                      </Show>
                      <Show when={!form().hasStoredSecret || form().replacingSecret}>
                        <div class="row-nowrap">
                          <button
                            type="button"
                            class="conn-inline-action"
                            onClick={() =>
                              patch('secretMode', form().secretMode === 'env' ? 'direct' : 'env')
                            }
                          >
                            {form().secretMode === 'env'
                              ? 'Paste a value'
                              : 'Use environment variable'}
                          </button>
                          <Show when={form().hasStoredSecret}>
                            <button
                              type="button"
                              class="conn-inline-action"
                              onClick={() => {
                                patch('replacingSecret', false);
                                patch('directSecret', '');
                                patch('tokenEnv', '');
                              }}
                            >
                              Keep stored
                            </button>
                          </Show>
                        </div>
                      </Show>
                    </div>
                    <Show
                      when={form().hasStoredSecret && !form().replacingSecret}
                      fallback={
                        <Show
                          when={form().secretMode === 'direct'}
                          fallback={
                            <input
                              id="cs-tok"
                              name="token_env"
                              class="input mono"
                              placeholder={props.info.defaultTokenEnv || 'SECRET_TOKEN'}
                              autocorrect="off"
                              autocapitalize="none"
                              spellcheck={false}
                              value={form().tokenEnv}
                              onInput={(e) => patch('tokenEnv', e.currentTarget.value)}
                            />
                          }
                        >
                          <input
                            id="cs-tok"
                            name="token"
                            type="password"
                            class="input mono"
                            autocomplete="off"
                            placeholder="Paste the new value"
                            value={form().directSecret}
                            onInput={(e) => patch('directSecret', e.currentTarget.value)}
                          />
                        </Show>
                      }
                    >
                      <div class="conn-secret-box">
                        <span class="conn-secret-dots" aria-label="Stored secret">
                          ••••••••••••••••••••
                        </span>
                        <button
                          type="button"
                          class="conn-inline-action"
                          disabled={!can('editor')}
                          title={needs('editor')}
                          onClick={() => {
                            patch('replacingSecret', true);
                            patch('secretMode', 'direct');
                          }}
                        >
                          Replace
                        </button>
                      </div>
                    </Show>
                    <Show
                      when={form().hasStoredSecret && !form().replacingSecret}
                      fallback={
                        <Show when={props.info.secretHint}>
                          <span class="conn-field-hint">{props.info.secretHint}</span>
                        </Show>
                      }
                    >
                      <span class="conn-field-hint">
                        Stored encrypted. Nobody can read it here.
                      </span>
                    </Show>
                  </div>
                </Show>
              </Show>

              <Show when={props.info.isSyslog}>
                <div class="field">
                  <label for="cs-syslog-proto">Protocol</label>
                  <select
                    id="cs-syslog-proto"
                    class="select"
                    value={form().syslogProto}
                    onChange={(e) =>
                      patch('syslogProto', e.currentTarget.value === 'udp' ? 'udp' : 'tcp')
                    }
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </div>
              </Show>

              <Show when={props.info.hasTls && form().syslogProto === 'tcp'}>
                <label class="vb-toggle" for="cs-tls">
                  <input
                    id="cs-tls"
                    type="checkbox"
                    checked={form().tls}
                    onChange={(e) => patch('tls', e.currentTarget.checked)}
                  />
                  <span>Encrypt the connection (TLS)</span>
                </label>
              </Show>

              <Show when={showTlsProxyField(props.info) || props.info.hasTls}>
                <div class="field">
                  <label for="cs-cert">Certificate</label>
                  <select
                    id="cs-cert"
                    class="select"
                    value={form().certMode}
                    onChange={(e) => patch('certMode', e.currentTarget.value as CertMode)}
                  >
                    <option value="usual" selected={form().certMode === 'usual'}>
                      Trust the usual authorities
                    </option>
                    <option value="ca_file" selected={form().certMode === 'ca_file'}>
                      Use a certificate file on the machine
                    </option>
                    <Show when={form().certMode === 'pinned' || form().trustedCertSha256}>
                      <option value="pinned" selected={form().certMode === 'pinned'}>
                        Trust one specific certificate
                      </option>
                    </Show>
                  </select>
                </div>

                <Show when={form().certMode === 'ca_file'}>
                  <div class="field">
                    <label for="cs-ca-file">Certificate file path</label>
                    <input
                      id="cs-ca-file"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="/etc/ssl/certs/company-ca.pem"
                      value={form().caFile}
                      onInput={(e) => patch('caFile', e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <Show when={form().certMode === 'pinned'}>
                  <div class="field">
                    <label for="cs-cert-sha">Certificate SHA-256 fingerprint</label>
                    <input
                      id="cs-cert-sha"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={form().trustedCertSha256}
                      onInput={(e) => patch('trustedCertSha256', e.currentTarget.value.trim())}
                    />
                  </div>
                </Show>
              </Show>

              {/* Last test card */}
              <div class="card conn-test-card" role="status" aria-live="polite">
                <Setting
                  title="Last test"
                  text={
                    probeSummary()
                      ? probeSummary()!.ok
                        ? probeSummary()!.text
                        : `${probeSummary()!.title}. ${probeSummary()!.text}`
                      : (TEST_NOTES[props.info.id] ?? 'Sends one test log with these settings.')
                  }
                >
                  <span
                    class={`dot ${
                      probeSummary()
                        ? probeSummary()!.ok
                          ? 'dot-ok'
                          : 'dot-danger'
                        : 'dot-muted'
                    }`}
                  />
                </Setting>
                <Show when={untrustedCert()}>
                  {(sha) => (
                    <Setting
                      title="Self-signed certificate"
                      text={<code>{fingerprintText(sha())}</code>}
                      tall
                    >
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => {
                          patch('certMode', 'pinned');
                          patch('trustedCertSha256', sha());
                          void runTest();
                        }}
                      >
                        Trust this certificate
                      </button>
                    </Setting>
                  )}
                </Show>
              </div>
            </Match>

            <Match when={tab() === 'what'}>
              <div class="field">
                <label for="cs-which">Which logs</label>
                <select
                  id="cs-which"
                  class="select"
                  value={form().which}
                  onChange={(e) => patch('which', e.currentTarget.value as Which['only'])}
                >
                  <Show when={form().kept}>
                    <option value="kept" selected={form().which === 'kept'}>
                      {form().kept === 'machines'
                        ? 'As the machines have it'
                        : 'As the routes say now'}
                    </option>
                  </Show>
                  <option value="all" selected={form().which === 'all'}>
                    All logs
                  </option>
                  <option value="errors" selected={form().which === 'errors'}>
                    Only errors
                  </option>
                  <option value="services" selected={form().which === 'services'}>
                    Only some services
                  </option>
                  <option value="output" selected={form().which === 'output'}>
                    Only what a rule picks
                  </option>
                </select>
              </div>

              <Show when={form().which === 'services'}>
                <div class="field">
                  <label for="cs-which-names">Services, separated by commas</label>
                  <input
                    id="cs-which-names"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="checkout, pay*"
                    value={form().services}
                    onInput={(e) => patch('services', e.currentTarget.value)}
                  />
                </div>
              </Show>

              <Show when={form().which === 'output'}>
                <div class="field">
                  <label for="cs-which-names">Output of the rule</label>
                  <input
                    id="cs-which-names"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    list="cs-outputs"
                    placeholder={props.outputs[0] ?? 'siem'}
                    value={form().output}
                    onInput={(e) => patch('output', e.currentTarget.value)}
                  />
                  <datalist id="cs-outputs">
                    <For each={props.outputs}>{(name) => <option value={name} />}</For>
                  </datalist>
                </div>
              </Show>

              <Show when={canBeOnlyNew(form().which)}>
                <label class="choice">
                  <input
                    id="cs-only-new"
                    type="checkbox"
                    checked={form().onlyNew}
                    onChange={(e) => patch('onlyNew', e.currentTarget.checked)}
                  />
                  <span>
                    <strong>Send only what is new</strong>
                    <span class="conn-field-hint">
                      The 1st, 10th and 100th log of a kind, and all warnings and errors. The rest
                      stays in your full copy.
                    </span>
                  </span>
                </label>
                <Show when={form().onlyNew && archiveNote()}>
                  <p class="note-warn">{archiveNote()}</p>
                </Show>
              </Show>

              <Show when={showSendStored()}>
                <div class="card">
                  <Setting
                    title="Send stored logs"
                    text={
                      (props.connection?.heldBack ?? 0) > 0
                        ? `${fmtNumber(props.connection!.heldBack)} logs stayed in your full copy. Send older logs to ${props.connection!.name}.`
                        : `Send older logs from your full copy to ${props.connection!.name}.`
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-xs"
                      disabled={!can('operator')}
                      title={needs('operator')}
                      onClick={() => props.onOpenStored()}
                    >
                      Send stored logs
                    </button>
                  </Setting>
                </div>
              </Show>

              <Show when={form().onlyNew || (props.connection?.heldBack ?? 0) > 0}>
                <PatternsPanel onLeader={props.leader} />
              </Show>
            </Match>

            <Match when={tab() === 'fields'}>
              <Show
                when={hasFieldsControls()}
                fallback={
                  <p class="muted">
                    Hallow sends each log in the format {props.info.name} expects. There are no
                    field settings for this tool.
                  </p>
                }
              >
                <Show when={props.info.messages}>
                  <div class="field">
                    <label for="cs-messages">{eachIn(props.info)}</label>
                    <select
                      id="cs-messages"
                      class="select"
                      value={form().messages}
                      onChange={(e) => patch('messages', e.currentTarget.value)}
                    >
                      <option value="json">The whole log as JSON</option>
                      <option value="text">Only the text of the log</option>
                    </select>
                  </div>
                </Show>

                <Show when={kindOf(props.info) === 'splunk_hec'}>
                  <div class="conn-pair">
                    <div class="field">
                      <label for="cs-sourcetype">Source type (optional)</label>
                      <input
                        id="cs-sourcetype"
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder={form().look.isUpToToken ? 'as the token says' : 'hallow'}
                        value={form().look.sourcetype}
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
                        placeholder={form().look.isUpToToken ? 'as the token says' : '${service}'}
                        value={form().look.source}
                        onInput={(e) => changeLook('source', e.currentTarget.value)}
                      />
                    </div>
                  </div>
                  <Show when={props.info.id === 'splunk_hec'}>
                    <label class="vb-toggle" for="cs-up-to-token">
                      <input
                        id="cs-up-to-token"
                        type="checkbox"
                        checked={form().look.isUpToToken}
                        onChange={(e) => changeLook('isUpToToken', e.currentTarget.checked)}
                      />
                      <span>If empty, use what is set for the token in Splunk</span>
                    </label>
                  </Show>
                </Show>

                <Show when={props.info.id === 'loki'}>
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
                      value={form().look.labels}
                      onInput={(e) => changeLook('labels', e.currentTarget.value)}
                    />
                    <span class="conn-field-hint">
                      Any field can be a label, such as <code>{'${host.name}'}</code>. Loki keeps a
                      stream for each different value, so choose fields with few.
                    </span>
                  </div>
                </Show>

                <Show when={places().length > 0}>
                  <div class="field">
                    <label for="cs-fields">Other fields of a log</label>
                    <select
                      id="cs-fields"
                      class="select"
                      onChange={(e) => patch('look', { ...form().look, fields: e.currentTarget.value })}
                    >
                      <For each={places()}>
                        {([place, label]) => (
                          <option
                            value={place}
                            selected={
                              place ===
                              (places().some(([p]) => p === form().look.fields)
                                ? form().look.fields
                                : 'usual')
                            }
                          >
                            {label}
                          </option>
                        )}
                      </For>
                    </select>
                  </div>
                </Show>

                <Show when={needsColumn(kindOf(props.info))}>
                  <div class="field">
                    <label for="cs-column">Column for the other fields (optional)</label>
                    <input
                      id="cs-column"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder="attributes"
                      value={['usual', 'none'].includes(form().look.fields) ? '' : form().look.fields}
                      onInput={(e) => changeLook('fields', e.currentTarget.value.trim() || 'usual')}
                    />
                    <span class="conn-field-hint">
                      The table must have it. Without one, those fields are not sent.
                      <Show when={kindOf(props.info) === 'clickhouse'}>
                        {' '}
                        With a dot (<code>.</code>), each field goes into the column with its name.
                      </Show>
                    </span>
                  </div>
                  {resourceField(
                    'Column for the service, machine and pod (optional)',
                    'ResourceAttributes',
                  )}
                  <Show
                    when={
                      kindOf(props.info) === 'clickhouse' &&
                      clickhouseTable(
                        `${form().database.trim() || 'default'}.${form().resource.trim() || 'hallow_logs'}`,
                        form().look,
                      )
                    }
                  >
                    {(sql) => (
                      <details class="conn-file-details">
                        <summary>The table it needs</summary>
                        <div class="secret">
                          <pre>{sql()}</pre>
                          <CopyButton text={sql} label="Copy SQL" />
                        </div>
                      </details>
                    )}
                  </Show>
                </Show>

                <Show when={takesNames(kindOf(props.info), isJson(), form().look)}>
                  <Show when={isObject(kindOf(props.info), isJson())}>
                    <div class="field">
                      <label for="cs-time">Time</label>
                      <select
                        id="cs-time"
                        class="select"
                        value={form().look.time}
                        onChange={(e) => changeLook('time', e.currentTarget.value)}
                      >
                        <option value="">A date, such as 2026-12-29T08:12:34Z</option>
                        <option value="seconds">Seconds since 1970</option>
                        <option value="milliseconds">Milliseconds since 1970</option>
                      </select>
                    </div>
                    <Show when={!needsColumn(kindOf(props.info))}>
                      {resourceField(
                        'Object for the service, machine and pod (optional)',
                        'resource',
                      )}
                    </Show>
                  </Show>
                  <div class="field">
                    <label for="cs-names">Names, one on each line</label>
                    <textarea
                      id="cs-names"
                      class="textarea mono"
                      rows="3"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      placeholder={'text = message\nhost.name = host'}
                      value={form().look.names}
                      onInput={(e) => changeLook('names', e.currentTarget.value)}
                    />
                    <span class="conn-field-hint">
                      For <code>time</code>, <code>service</code>, <code>severity</code>,{' '}
                      <code>severity_number</code>, <code>text</code> and any field. Without a new
                      name it is left out.
                    </span>
                  </div>
                </Show>
              </Show>
            </Match>

            <Match when={tab() === 'down'}>
              <div class="field">
                <label for="cs-waiting">When it is down or too slow</label>
                <select
                  id="cs-waiting"
                  class="select"
                  onChange={(e) => patch('waiting', e.currentTarget.value as Waiting)}
                >
                  <For each={WAITING_OPTIONS}>
                    {([id, text]) => (
                      <option value={id} selected={id === form().waiting}>
                        {text}
                      </option>
                    )}
                  </For>
                </select>
              </div>

              <Show when={form().waiting === 'disk' || form().waiting === 'always'}>
                <div class="field">
                  <label for="cs-space">Disk space on each machine</label>
                  <select
                    id="cs-space"
                    class="select"
                    onChange={(e) => patch('space', e.currentTarget.value)}
                  >
                    <For each={[...new Set([form().space, ...DISK_SPACE])]}>
                      {(size) => (
                        <option value={size} selected={size === form().space}>
                          {size.replace(/(\d)([A-Z])/, '$1 $2')}
                        </option>
                      )}
                    </For>
                  </select>
                </div>
              </Show>

              <div class="field">
                <label for="cs-dlq">Where to keep logs that it refuses (optional)</label>
                <input
                  id="cs-dlq"
                  name="dlq_uri"
                  class="input mono"
                  placeholder="file:///var/lib/hallow/saved or s3://bucket/saved"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck={false}
                  value={form().dlqUri}
                  onInput={(e) => patch('dlqUri', e.currentTarget.value)}
                />
              </div>

              <Show when={showSendSaved()}>
                <div class="card">
                  <Setting
                    title="Saved logs"
                    text={
                      (props.connection?.waiting ?? 0) > 0
                        ? `${fmtNumber(props.connection!.waiting)} logs are set aside and ready to send again.`
                        : `Send logs that were saved while ${props.connection!.name} refused them.`
                    }
                  >
                    <button
                      type="button"
                      class="btn btn-xs"
                      disabled={!can('operator')}
                      title={needs('operator')}
                      onClick={() =>
                        props.onOpenDlq(props.connection!.name, props.connection!.group)
                      }
                    >
                      Send saved logs again
                    </button>
                  </Setting>
                </div>
              </Show>
            </Match>

            <Match when={tab() === 'advanced'}>
              <Show when={props.info.defaultCompression}>
                <div class="field">
                  <label for="cs-comp">Compression</label>
                  <select
                    id="cs-comp"
                    name="compression"
                    class="select"
                    value={form().compression}
                    onChange={(e) => patch('compression', e.currentTarget.value)}
                  >
                    <option value="none" selected={form().compression === 'none'}>
                      None
                    </option>
                    <Show when={props.info.id !== 'databricks'}>
                      <option value="zstd" selected={form().compression === 'zstd'}>
                        Zstd (recommended)
                      </option>
                    </Show>
                    <option value="gzip" selected={form().compression === 'gzip'}>
                      Gzip
                    </option>
                    <Show
                      when={
                        props.info.id !== 'object_storage' && props.info.id !== 'databricks'
                      }
                    >
                      <option value="snappy" selected={form().compression === 'snappy'}>
                        Snappy
                      </option>
                    </Show>
                  </select>
                </div>
              </Show>

              <Show when={props.info.hasWireFormat}>
                <fieldset class="conn-fieldset">
                  <legend>Data format</legend>
                  <div class="conn-check-grid">
                    <For
                      each={
                        [
                          ['json_each_row', 'JSONEachRow'],
                          ['row_binary', 'RowBinary'],
                          ['arrow_stream', 'ArrowStream (IPC)'],
                        ] as [ClickHouseFormat, string][]
                      }
                    >
                      {([id, text]) => (
                        <label class="row" for={`cs-fmt-${id}`} style={{ gap: '6px', cursor: 'pointer' }}>
                          <input
                            id={`cs-fmt-${id}`}
                            type="radio"
                            name="wire_format"
                            value={id}
                            checked={form().wireFormat === id}
                            onChange={() => patch('wireFormat', id)}
                          />
                          <span>{text}</span>
                        </label>
                      )}
                    </For>
                  </div>
                </fieldset>
              </Show>

              <Show when={props.info.id === 'redis'}>
                <div class="field">
                  <label for="cs-redis-type">Kind of key</label>
                  <select
                    id="cs-redis-type"
                    class="select"
                    value={form().redisType}
                    onChange={(e) => patch('redisType', e.currentTarget.value)}
                  >
                    <option value="list">List</option>
                    <option value="stream">Stream</option>
                    <option value="channel">Channel (nothing is kept)</option>
                  </select>
                </div>
              </Show>

              <Show when={showTlsProxyField(props.info)}>
                <div class="field">
                  <label for="cs-tls-proxy">Company proxy (optional)</label>
                  <input
                    id="cs-tls-proxy"
                    name="proxy_url"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder="http://proxy.example.com:8080"
                    value={form().tlsProxyUrl}
                    onInput={(e) => patch('tlsProxyUrl', e.currentTarget.value)}
                  />
                </div>
              </Show>

              <Show when={props.connection && !stopped()}>
                <div class="card">
                  <Setting title="Sent so far">
                    <span>{fmtNumber(props.connection!.events)} logs</span>
                    <span class="muted">{fmtBytes(props.connection!.bytes)}</span>
                  </Setting>
                  <Show when={props.connection!.heldBack > 0}>
                    <Setting title="Kept only in full copy">
                      <span>{fmtNumber(props.connection!.heldBack)} logs</span>
                    </Setting>
                  </Show>
                </div>
              </Show>

              <details class="conn-file-details">
                <summary>Settings file</summary>
                <div class="conn-file-head">
                  <span class="conn-field-hint">
                    You see what changes before anything is sent.
                  </span>
                  <div class="row-nowrap">
                    <CopyButton text={shownToml} label="Copy the settings" />
                    <button type="button" class="btn btn-xs" onClick={downloadSettings}>
                      Download
                    </button>
                  </div>
                </div>
                <TomlCodeView code={shownToml()} maxHeight="260px" />
              </details>
            </Match>
          </Switch>
        </div>
      </Show>
    </Side>
  );
}
