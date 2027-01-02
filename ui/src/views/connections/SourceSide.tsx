import { For, Match, Show, Switch, createEffect, createMemo, createSignal, on } from 'solid-js';
import { apiFetch, type CollectorDryRunReport } from '../../api';
import {
  askChange,
  group,
  groups,
  machinesText,
  setGroup,
  type Change,
  type Settings,
} from '../../changes';
import { CopyButton, TomlCodeView } from '../../components/CodeView';
import { ConnectorIcon, type ConnectorInfo } from '../../components/ConnectorIcon';
import { Setting, Side } from '../../components/ui';
import {
  buildToml,
  canApplyLive,
  endpointLabel,
  endpointRequired,
  kafkaHasUser,
  resourceDisplayLabel,
  sectionForSource,
  showPollInterval,
  showSourceTokenEnv,
  showTlsProxyField,
  sourceEntryFrom,
  validateForm,
  withAllTargets,
  type ContainerLogFormat,
  type FormValues,
  type GelfPort,
  type SaslMechanism,
  type SourceTab,
} from '../../connectionForm';
import { can, needs } from '../../session';
import { sourceSwitched, withOneMore, withSource, type ActiveSource } from '../../sources';
import type { TomlTable } from '../../toml';

interface Props {
  info: ConnectorInfo;
  source: ActiveSource | null;
  initial: FormValues;
  beforeTable: TomlTable | null;
  leader: boolean;
  onNotify: (msg: string, isError?: boolean) => void;
  onSaved: () => void;
  onClose: () => void;
}

const TABS: [SourceTab, string][] = [
  ['connection', 'Connection'],
  ['advanced', 'Advanced'],
];

/** Side panel for editing an active source or adding a new source. */
export default function SourceSide(props: Props) {
  const [form, setForm] = createSignal<FormValues>(props.initial);
  const [tab, setTab] = createSignal<SourceTab>('connection');
  const [testing, setTesting] = createSignal(false);
  const [report, setReport] = createSignal<CollectorDryRunReport | null>(null);

  createEffect(
    on(
      () => props.initial,
      (next) => {
        setForm(next);
        setTab('connection');
        setTesting(false);
        setReport(null);
      },
      { defer: true },
    ),
  );

  const patch = <K extends keyof FormValues>(key: K, value: FormValues[K]) =>
    setForm((now) => ({ ...now, [key]: value }));

  const editing = () => props.source !== null;
  /** Some sources are only in the settings file. */
  const hasForm = () => props.info.category === 'source';
  const isLive = () => canApplyLive(props.info);
  const generatedToml = createMemo(() => buildToml(props.info, form(), editing()));

  async function runCollectorTest() {
    const ep = form().endpoint.trim();
    if (!ep) {
      setTab('connection');
      queueMicrotask(() => document.getElementById('cs-ep')?.focus());
      props.onNotify('Enter an address first', true);
      return;
    }
    setTesting(true);
    setReport(null);
    try {
      const payload: Record<string, unknown> = {
        name: form().connName.trim() || props.info.collectorPreset || 'collector',
        preset: props.info.collectorPreset ?? 'generic_rest',
        url: ep,
        auth_mode: form().authMode,
        max_records: 5,
        group: group(),
      };
      const tok = form().dryRunToken.trim();
      const env = form().tokenEnv.trim();
      if (form().authMode === 'oauth2_client_credentials') {
        payload.oauth_token_url = form().oauthTokenUrl.trim();
        payload.oauth_client_id = form().oauthClientId.trim();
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
      setReport(res);
    } catch (err) {
      setReport({
        ok: false,
        preset: props.info.collectorPreset ?? 'generic_rest',
        effective_auth_mode: form().authMode,
        effective_pagination_mode: 'auto',
        status_code: 0,
        latency_ms: 0,
        records_found: 0,
        samples: [],
        next_cursor: null,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setTesting(false);
    }
  }

  function stopSource() {
    const src = props.source;
    if (!src) return;
    if (src.group) setGroup(src.group);
    askChange({
      title: `Stop collecting from ${src.name}?`,
      change: (now) => sourceSwitched(now, src, false),
      description: `Stopped ${src.name}`,
      oneGroup: true,
      onSent: () => {
        props.onSaved();
        props.onClose();
      },
    });
  }

  function save() {
    const err = validateForm(props.info, form());
    if (err) {
      setTab('connection');
      queueMicrotask(() => document.getElementById(err.fieldId)?.focus());
      props.onNotify(err.message, true);
      return;
    }
    const text = generatedToml();
    const src = props.source;
    const section = src?.section ?? sectionForSource(props.info);
    const afterTable = sourceEntryFrom(text, section);
    const beforeTable = props.beforeTable;
    const change = (now: Settings): Change => {
      if (src && beforeTable) {
        const [was, next] =
          section === 'prometheus_scrape'
            ? withAllTargets(src.raw, beforeTable, afterTable)
            : [beforeTable, afterTable];
        return withSource(now, src, was, next);
      }
      const name = form().connName.trim();
      return withOneMore(now, section, name, afterTable) ?? { config_toml: text, mode: 'add' };
    };
    const label = src?.name ?? props.info.name;
    askChange({
      title: src ? `Change ${label}?` : `Collect from ${props.info.name}?`,
      change,
      description: `${src ? 'Changed' : 'Added'} ${form().connName.trim() || label}`,
      oneGroup: src !== null,
      onSent: () => props.onSaved(),
    });
  }

  function downloadSettings() {
    const blob = new Blob([generatedToml()], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${form().connName.trim() || 'hallow-source'}.toml`;
    a.click();
    URL.revokeObjectURL(url);
    props.onNotify(`Downloaded ${a.download}`);
  }

  function onTabKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next: SourceTab =
        e.key === 'Home'
          ? 'connection'
          : e.key === 'End'
            ? 'advanced'
            : tab() === 'connection'
              ? 'advanced'
              : 'connection';
      setTab(next);
      document.getElementById(`src-tab-${next}`)?.focus();
    }
  }

  const resLabel = () => resourceDisplayLabel(props.info);

  return (
    <Side
      title={props.source?.name ?? props.info.name}
      picture={<ConnectorIcon kind={props.info.id} size={22} />}
      note={
        <Show when={props.source}>
          <span class="dot dot-ok" title="On" aria-label="On" />
        </Show>
      }
      actions={
        <Show when={Boolean(props.info.collectorPreset)}>
          <button
            type="button"
            class="btn btn-xs"
            disabled={!can('editor') || testing()}
            title={needs('editor')}
            onClick={() => void runCollectorTest()}
          >
            {testing() ? 'Testing…' : 'Test'}
          </button>
        </Show>
      }
      foot={
        <>
          <Show when={props.source && isLive()}>
            <button
              type="button"
              class="btn btn-ghost btn-danger conn-foot-danger"
              disabled={!can('editor')}
              title={needs('editor')}
              onClick={stopSource}
            >
              Stop reading
            </button>
          </Show>
          <div class="row-nowrap">
            <button type="button" class="btn" onClick={() => props.onClose()}>
              Cancel
            </button>
            <Show when={hasForm()}>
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
            </Show>
          </div>
        </>
      }
      onClose={props.onClose}
    >
      <Show
        when={hasForm()}
        fallback={
          <p class="muted">
            There is no form for this source yet. Change it in Settings, under Settings file.
          </p>
        }
      >
        <div
          class="conn-tabs"
          role="tablist"
          aria-label="Source settings"
          onKeyDown={onTabKeyDown}
        >
          <For each={TABS}>
            {([id, label]) => (
              <button
                id={`src-tab-${id}`}
                type="button"
                role="tab"
                class="conn-tab"
                aria-selected={tab() === id}
                aria-controls={`src-panel-${id}`}
                tabindex={tab() === id ? 0 : -1}
                onClick={() => setTab(id)}
              >
                {label}
              </button>
            )}
          </For>
        </div>

        <div
          id={`src-panel-${tab()}`}
          role="tabpanel"
          aria-labelledby={`src-tab-${tab()}`}
          class="conn-form"
        >
          <Switch>
            <Match when={tab() === 'connection'}>
              <Show when={props.leader && props.source?.group}>
                <span class="conn-field-hint">On the machines of {props.source!.group}</span>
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

              <div class="conn-pair">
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

                <Show when={showPollInterval(props.info)}>
                  <div class="field">
                    <label for="cs-src-interval">Read every (ms)</label>
                    <input
                      id="cs-src-interval"
                      name="interval_ms"
                      class="input mono"
                      type="number"
                      min="200"
                      step="500"
                      value={form().pollIntervalMs}
                      onInput={(e) =>
                        patch('pollIntervalMs', Number.parseInt(e.currentTarget.value, 10) || 5000)
                      }
                    />
                  </div>
                </Show>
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
                  placeholder={props.info.defaultEndpoint}
                  value={form().endpoint}
                  onInput={(e) => patch('endpoint', e.currentTarget.value)}
                />
              </div>

              <Show when={resLabel()}>
                <div class="field">
                  <label for="cs-res">{resLabel()}</label>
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

              <Show when={props.info.hasRegion}>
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

              {/* Kafka source auth */}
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
                        class="input mono"
                        autocorrect="off"
                        autocapitalize="none"
                        spellcheck={false}
                        placeholder="kafka:consume"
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

              {/* Log files options */}
              <Show when={props.info.id === 'src_files'}>
                <div class="conn-pair">
                  <div class="field">
                    <label for="cs-files-fmt">Container log format</label>
                    <select
                      id="cs-files-fmt"
                      class="select"
                      value={form().containerLogFormat}
                      onChange={(e) =>
                        patch('containerLogFormat', e.currentTarget.value as ContainerLogFormat)
                      }
                    >
                      <option value="auto">Detect automatically</option>
                      <option value="cri">containerd or CRI-O</option>
                      <option value="docker">Docker</option>
                      <option value="none">Plain text</option>
                    </select>
                  </div>
                  <div class="field">
                    <label for="cs-files-readers">Parallel file readers</label>
                    <input
                      id="cs-files-readers"
                      class="input mono"
                      type="number"
                      min="0"
                      max="16"
                      value={form().tailWorkers}
                      onInput={(e) =>
                        patch(
                          'tailWorkers',
                          Math.max(0, Math.min(16, Number.parseInt(e.currentTarget.value, 10) || 0)),
                        )
                      }
                    />
                    <span class="conn-field-hint">0 chooses automatically, up to 16.</span>
                  </div>
                </div>
              </Show>

              {/* Prometheus K8s service discovery */}
              <Show when={props.info.id === 'src_prometheus_scrape'}>
                <label class="vb-toggle" for="cs-prom-k8s">
                  <input
                    id="cs-prom-k8s"
                    type="checkbox"
                    checked={form().promK8sSd}
                    onChange={(e) => patch('promK8sSd', e.currentTarget.checked)}
                  />
                  <span>
                    Find pods marked <code>prometheus.io/scrape</code>
                  </span>
                </label>
              </Show>

              {/* Host metrics subsystems */}
              <Show when={props.info.id === 'src_host_metrics'}>
                <fieldset class="conn-fieldset">
                  <legend>What to measure</legend>
                  <div class="conn-check-grid">
                    <label class="vb-toggle" for="cs-hm-cpu">
                      <input
                        id="cs-hm-cpu"
                        type="checkbox"
                        checked={form().hmCpu}
                        onChange={(e) => patch('hmCpu', e.currentTarget.checked)}
                      />
                      <span>CPU</span>
                    </label>
                    <label class="vb-toggle" for="cs-hm-mem">
                      <input
                        id="cs-hm-mem"
                        type="checkbox"
                        checked={form().hmMem}
                        onChange={(e) => patch('hmMem', e.currentTarget.checked)}
                      />
                      <span>Memory</span>
                    </label>
                    <label class="vb-toggle" for="cs-hm-load">
                      <input
                        id="cs-hm-load"
                        type="checkbox"
                        checked={form().hmLoad}
                        onChange={(e) => patch('hmLoad', e.currentTarget.checked)}
                      />
                      <span>Load</span>
                    </label>
                    <label class="vb-toggle" for="cs-hm-disk">
                      <input
                        id="cs-hm-disk"
                        type="checkbox"
                        checked={form().hmDisk}
                        onChange={(e) => patch('hmDisk', e.currentTarget.checked)}
                      />
                      <span>Disk</span>
                    </label>
                    <label class="vb-toggle" for="cs-hm-net">
                      <input
                        id="cs-hm-net"
                        type="checkbox"
                        checked={form().hmNet}
                        onChange={(e) => patch('hmNet', e.currentTarget.checked)}
                      />
                      <span>Network</span>
                    </label>
                  </div>
                </fieldset>
              </Show>

              {/* systemd journal */}
              <Show when={props.info.id === 'src_journald'}>
                <div class="field">
                  <label for="cs-j-prio">Severity</label>
                  <select
                    id="cs-j-prio"
                    class="select"
                    value={String(form().journaldMaxPriority)}
                    onChange={(e) => patch('journaldMaxPriority', Number(e.currentTarget.value))}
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
                    value={form().checkpointPath}
                    onInput={(e) => patch('checkpointPath', e.currentTarget.value)}
                  />
                </div>
              </Show>

              {/* Windows Event Log */}
              <Show when={props.info.id === 'src_windows_events'}>
                <div class="field">
                  <label for="cs-win-ckpt">File that remembers the position</label>
                  <input
                    id="cs-win-ckpt"
                    class="input mono"
                    placeholder="C:\ProgramData\Hallow\windows-events.json"
                    value={form().checkpointPath}
                    onInput={(e) => patch('checkpointPath', e.currentTarget.value)}
                  />
                </div>
                <div class="conn-check-grid">
                  <label class="vb-toggle" for="cs-win-existing">
                    <input
                      id="cs-win-existing"
                      type="checkbox"
                      checked={form().winReadExisting}
                      onChange={(e) => patch('winReadExisting', e.currentTarget.checked)}
                    />
                    <span>Read existing events on first start</span>
                  </label>
                  <label class="vb-toggle" for="cs-win-msg">
                    <input
                      id="cs-win-msg"
                      type="checkbox"
                      checked={form().winIncludeMessage}
                      onChange={(e) => patch('winIncludeMessage', e.currentTarget.checked)}
                    />
                    <span>Format event message</span>
                  </label>
                  <label class="vb-toggle" for="cs-win-xml">
                    <input
                      id="cs-win-xml"
                      type="checkbox"
                      checked={form().winIncludeXml}
                      onChange={(e) => patch('winIncludeXml', e.currentTarget.checked)}
                    />
                    <span>Include raw XML</span>
                  </label>
                </div>
              </Show>

              {/* Unix socket */}
              <Show when={props.info.id === 'src_unix_socket'}>
                <div class="field">
                  <label for="cs-unix-mode">Socket type</label>
                  <select
                    id="cs-unix-mode"
                    class="select"
                    value={form().unixSocketMode}
                    onChange={(e) =>
                      patch('unixSocketMode', e.currentTarget.value === 'dgram' ? 'dgram' : 'stream')
                    }
                  >
                    <option value="stream">Stream, one log per line</option>
                    <option value="dgram">Datagrams, one log per message</option>
                  </select>
                </div>
              </Show>

              {/* Syslog */}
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

              <Show when={props.info.id === 'src_gelf'}>
                <div class="field">
                  <label for="cs-gelf-port">Protocol</label>
                  <select
                    id="cs-gelf-port"
                    class="select"
                    value={form().gelfPort}
                    onChange={(e) => patch('gelfPort', e.currentTarget.value as GelfPort)}
                  >
                    <option value="udp">UDP</option>
                    <option value="tcp">TCP</option>
                    <option value="http">HTTP</option>
                  </select>
                </div>
              </Show>

              {/* Non-collector source secret env */}
              <Show when={showSourceTokenEnv(props.info, form().saslMechanism)}>
                <div class="field">
                  <label for="cs-src-tok">
                    {props.info.isKafka
                      ? 'Environment variable with the password'
                      : 'Environment variable with the secret (optional)'}
                  </label>
                  <input
                    id="cs-src-tok"
                    name="src_token_env"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    placeholder={props.info.defaultTokenEnv || 'SECRET_TOKEN'}
                    value={form().tokenEnv}
                    onInput={(e) => patch('tokenEnv', e.currentTarget.value)}
                  />
                </div>
              </Show>

              {/* SaaS scheduled collector fields + dry-run test result */}
              <Show when={Boolean(props.info.collectorPreset)}>
                <div class="field">
                  <label for="cs-col-env">
                    {form().authMode === 'oauth2_client_credentials'
                      ? 'Environment variable with the client secret'
                      : 'Environment variable with the token'}
                  </label>
                  <input
                    id="cs-col-env"
                    name="token_env"
                    class="input mono"
                    autocorrect="off"
                    autocapitalize="none"
                    spellcheck={false}
                    value={form().tokenEnv}
                    onInput={(e) => patch('tokenEnv', e.currentTarget.value)}
                  />
                </div>

                <Show when={form().authMode === 'oauth2_client_credentials'}>
                  <div class="field">
                    <label for="cs-oauth-url">OAuth token address</label>
                    <input
                      id="cs-oauth-url"
                      name="oauth_token_url"
                      class="input mono"
                      autocorrect="off"
                      autocapitalize="none"
                      spellcheck={false}
                      value={form().oauthTokenUrl}
                      onInput={(e) => patch('oauthTokenUrl', e.currentTarget.value)}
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
                      value={form().oauthClientId}
                      onInput={(e) => patch('oauthClientId', e.currentTarget.value)}
                    />
                  </div>
                </Show>

                <div class="field">
                  <label for="cs-col-dry-tok">Token for this test only (never saved)</label>
                  <input
                    id="cs-col-dry-tok"
                    name="dry_run_token"
                    class="input mono"
                    type="password"
                    autocomplete="off"
                    placeholder="Token"
                    value={form().dryRunToken}
                    onInput={(e) => patch('dryRunToken', e.currentTarget.value)}
                  />
                </div>

                <div class="card conn-test-card" role="status" aria-live="polite">
                  <Setting
                    title="Last test"
                    text={
                      report()
                        ? report()!.ok
                          ? `HTTP ${report()!.status_code}, ${report()!.records_found} records (${report()!.latency_ms} ms)${report()!.tested_by ? ` from ${report()!.tested_by}` : ''}${report()!.next_cursor ? ', more pages found' : ''}.`
                          : report()!.error || `HTTP ${report()!.status_code}`
                        : 'Reads one page of real data. Your saved position does not change.'
                    }
                  >
                    <span
                      class={`dot ${
                        report() ? (report()!.ok ? 'dot-ok' : 'dot-danger') : 'dot-muted'
                      }`}
                    />
                  </Setting>
                  <Show when={(report()?.samples.length ?? 0) > 0}>
                    <div class="card-body" style={{ 'padding-block-start': '0' }}>
                      <pre class="code-box" style={{ 'max-block-size': '120px', 'font-size': '11px' }}>
                        {report()!.samples[0]}
                      </pre>
                    </div>
                  </Show>
                </div>
              </Show>

              <Show when={!isLive()}>
                <p class="conn-field-hint">
                  OpenTelemetry receiver settings live in your settings file and apply after a
                  restart.
                </p>
              </Show>
            </Match>

            <Match when={tab() === 'advanced'}>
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

              <div class="conn-file-head">
                <span class="setting-name">Settings file</span>
                <div class="row-nowrap">
                  <CopyButton text={generatedToml} label="Copy the settings" />
                  <button type="button" class="btn btn-xs" onClick={downloadSettings}>
                    Download
                  </button>
                </div>
              </div>
              <TomlCodeView code={generatedToml()} maxHeight="280px" />
              <span class="conn-field-hint">
                {isLive()
                  ? 'You see what changes before anything is sent.'
                  : 'Add this to your settings file and restart Hallow.'}
              </span>
            </Match>
          </Switch>
        </div>
      </Show>
    </Side>
  );
}
