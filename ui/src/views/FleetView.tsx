import { For, Show, createEffect, createSignal, onCleanup, onMount, untrack } from 'solid-js';
import {
  apiFetch,
  fmtAgeMs,
  fmtAgoNs,
  fmtBytes,
  fmtDateTimeNs,
  fmtNumber,
  type GitOpsStatus,
  type OpAmpAgentRow,
  type Upgrades,
  type WorkerRow,
} from '../api';
import { askChange, group, groups, loadGroups, setGroup } from '../changes';
import { addMachine } from '../components/AddMachine';
import { ask } from '../components/AskDialog';
import { CopyButton } from '../components/CodeView';
import UpgradePanel from '../components/UpgradePanel';
import { machineState } from '../machines';
import { can, needs } from '../session';

interface FleetViewProps {
  mode: () => 'leader' | 'standalone';
  onChangeSettings: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

/** Versions to show at first. */
const FEW = 5;

const OPAMP_CAPABILITY_FLAGS: ReadonlyArray<{ bit: number; label: string }> = [
  { bit: 1 << 0, label: 'Status' },
  { bit: 1 << 1, label: 'RemoteCfg' },
  { bit: 1 << 2, label: 'EffectiveCfg' },
  { bit: 1 << 3, label: 'Packages' },
  { bit: 1 << 4, label: 'PkgStatus' },
  { bit: 1 << 5, label: 'OwnTraces' },
  { bit: 1 << 6, label: 'OwnMetrics' },
  { bit: 1 << 7, label: 'OwnLogs' },
  { bit: 1 << 10, label: 'Restart' },
  { bit: 1 << 11, label: 'Health' },
  { bit: 1 << 12, label: 'RemoteStatus' },
  { bit: 1 << 13, label: 'Heartbeat' },
  { bit: 1 << 14, label: 'Components' },
];

function decodeOpAmpCapabilities(mask: number): string[] {
  if (!Number.isFinite(mask) || mask <= 0) return [];
  const out: string[] = [];
  for (const flag of OPAMP_CAPABILITY_FLAGS) {
    if ((mask & flag.bit) !== 0) {
      out.push(flag.label);
    }
  }
  return out;
}

function remoteConfigBadge(status: OpAmpAgentRow['remote_config_status']): {
  cls: string;
  label: string;
} {
  switch (status) {
    case 'applied':
      return { cls: 'tag tag-ok', label: 'Applied' };
    case 'applying':
      return { cls: 'tag tag-warn', label: 'Applying' };
    case 'failed':
      return { cls: 'tag tag-danger', label: 'Failed' };
    default:
      return { cls: 'tag', label: 'Not set' };
  }
}

export default function FleetView(props: FleetViewProps) {
  const [fleetTab, setFleetTab] = createSignal<'workers' | 'opamp'>('workers');
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [upgrades, setUpgrades] = createSignal<Upgrades | null>(null);
  const [opampAgents, setOpampAgents] = createSignal<OpAmpAgentRow[]>([]);
  const [gitops, setGitops] = createSignal<GitOpsStatus | null>(null);
  const [gitopsBusy, setGitopsBusy] = createSignal(false);
  const [allVersions, setAllVersions] = createSignal(false);
  const [busy, setBusy] = createSignal(false);

  const [newGroupName, setNewGroupName] = createSignal('');
  const [newGroupDesc, setNewGroupDesc] = createSignal('');

  let groupDialogRef: HTMLDialogElement | undefined;
  let workersTabBtn: HTMLButtonElement | undefined;
  let opampTabBtn: HTMLButtonElement | undefined;

  const opampEndpointUrl = () => {
    try {
      if (window.location.origin && window.location.origin.startsWith('http')) {
        return `${window.location.origin}/v1/opamp`;
      }
    } catch {
      // ignore
    }
    return 'http://<leader>:9095/v1/opamp';
  };

  async function refresh() {
    if (props.mode() !== 'leader') return;
    try {
      const [, wRes, upRes, goRes, oaRes] = await Promise.all([
        loadGroups(),
        apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
        apiFetch<Upgrades>('/api/v1/upgrades'),
        apiFetch<GitOpsStatus>('/api/v1/gitops/status').catch(() => null),
        apiFetch<{ agents: OpAmpAgentRow[] }>('/api/v1/opamp/agents').catch(() => null),
      ]);
      setWorkers(wRes.workers);
      setUpgrades(upRes);
      if (goRes) setGitops(goRes);
      if (oaRes) setOpampAgents(oaRes.agents ?? []);
    } catch (e) {
      props.onNotify(e instanceof Error ? e.message : String(e), true);
    }
  }

  async function refreshOpAmpOnly() {
    if (props.mode() !== 'leader') return;
    try {
      const res = await apiFetch<{ agents: OpAmpAgentRow[] }>('/api/v1/opamp/agents');
      setOpampAgents(res.agents ?? []);
    } catch {
      // ignore transient background poll errors
    }
  }

  createEffect(() => {
    if (props.mode() === 'leader') void untrack(refresh);
  });

  onMount(() => {
    const timer = window.setInterval(() => {
      if (fleetTab() === 'opamp') void refreshOpAmpOnly();
      else void refresh();
    }, 5000);
    onCleanup(() => window.clearInterval(timer));
  });

  function onTabKeyDown(e: KeyboardEvent) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next =
        e.key === 'Home'
          ? 'workers'
          : e.key === 'End'
            ? 'opamp'
            : fleetTab() === 'workers'
              ? 'opamp'
              : 'workers';
      setFleetTab(next);
      if (next === 'workers') workersTabBtn?.focus();
      else opampTabBtn?.focus();
    }
  }

  const activeGroup = () => groups().find((g) => g.name === group());

  const askRemove = (w: WorkerRow) =>
    ask({
      title: `Remove ${w.worker_id}?`,
      text: 'It leaves the list and its problems are closed. When it runs again and reports, it comes back.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/workers?id=${encodeURIComponent(w.worker_id)}`, { method: 'DELETE' });
        props.onNotify(`Removed ${w.worker_id}`);
        await refresh();
      },
    });

  async function createGroup(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const name = newGroupName().trim();
      await apiFetch('/api/v1/groups', {
        method: 'POST',
        body: JSON.stringify({ name, description: newGroupDesc() }),
      });
      groupDialogRef?.close();
      setGroup(name);
      setNewGroupName('');
      setNewGroupDesc('');
      props.onNotify(`Created group "${name}"`);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  /** Look at a version, then send it to all machines or to some first. */
  const reviewVersion = (version: number) =>
    askChange({
      title: `Send version ${version}?`,
      change: { version },
      onSent: () => void refresh(),
    });

  const shownVersions = () => {
    const all = [...(activeGroup()?.bundles ?? [])].reverse();
    return allVersions() ? all : all.slice(0, FEW);
  };

  async function stopTrial() {
    const g = group();
    setBusy(true);
    try {
      await apiFetch(`/api/v1/groups/${encodeURIComponent(g)}/rollback`, { method: 'POST' });
      props.onNotify(`The trial has ended. All machines of ${g} go back to the version in use.`);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function runGitOpsSync(forceDeploy: boolean) {
    setGitopsBusy(true);
    try {
      const res = await apiFetch<GitOpsStatus>('/api/v1/gitops/sync', {
        method: 'POST',
        body: JSON.stringify({
          group: group(),
          force_deploy: forceDeploy,
        }),
      });
      setGitops(res);
      props.onNotify(
        res.state === 'in_sync'
          ? `Git matches version ${res.active_version} of ${res.group}`
          : `Git status: ${res.state}`,
      );
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setGitopsBusy(false);
    }
  }

  async function runGitOpsPush() {
    setGitopsBusy(true);
    try {
      const res = await apiFetch<GitOpsStatus>('/api/v1/gitops/push', {
        method: 'POST',
        body: JSON.stringify({
          group: group(),
          message: `Hallow settings of ${group()}`,
        }),
      });
      setGitops(res);
      props.onNotify(
        `Pushed ${res.group} version ${res.active_version} to ${res.provider}${res.repo ? ` (${res.repo})` : ''}`,
      );
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setGitopsBusy(false);
    }
  }

  function gitOpsBadge(st: GitOpsStatus): { cls: string; text: string } {
    if (!st.enabled || st.state === 'disabled') return { cls: 'tag', text: 'Off' };
    if (st.state === 'in_sync') return { cls: 'tag tag-ok', text: 'Matches Git' };
    if (st.state === 'drifted') return { cls: 'tag tag-warn', text: 'Different from Git' };
    if (st.state === 'error') return { cls: 'tag tag-danger', text: 'Error' };
    return { cls: 'tag tag-info', text: `${st.state || 'Idle'}` };
  }

  return (
    <>
      <Show
        when={props.mode() === 'leader'}
        fallback={
          <div class="panel">
            <div class="empty">
              This machine runs on its own. To manage several machines from one place, start <code>hallow leader --bind 0.0.0.0:9095</code>.
            </div>
          </div>
        }
      >
        {/* Accessible Sub-Tab Switcher: Hallow Workers | OpAMP Collectors */}
        <div
          class="nav-tabs"
          role="tablist"
          aria-label="Fleet management views"
          onKeyDown={onTabKeyDown}
        >
          <button
            ref={workersTabBtn}
            id="fleet-tab-workers"
            type="button"
            role="tab"
            class="nav-tab"
            aria-selected={fleetTab() === 'workers'}
            aria-controls="fleet-panel-workers"
            tabindex={fleetTab() === 'workers' ? 0 : -1}
            onClick={() => setFleetTab('workers')}
          >
            <span>Machines</span>
            <span class="nav-tab-badge">{workers().length}</span>
          </button>
          <button
            ref={opampTabBtn}
            id="fleet-tab-opamp"
            type="button"
            role="tab"
            class="nav-tab"
            aria-selected={fleetTab() === 'opamp'}
            aria-controls="fleet-panel-opamp"
            tabindex={fleetTab() === 'opamp' ? 0 : -1}
            onClick={() => {
              setFleetTab('opamp');
              void refreshOpAmpOnly();
            }}
          >
            <span>OpenTelemetry collectors</span>
            <span class="nav-tab-badge">{opampAgents().length}</span>
          </button>
        </div>

        {/* Tab Panel 1: Hallow Workers + Rollouts + GitOps */}
        <Show when={fleetTab() === 'workers'}>
          <div
            id="fleet-panel-workers"
            role="tabpanel"
            aria-labelledby="fleet-tab-workers"
            class="stack"
          >
            <UpgradePanel
              upgrades={upgrades()}
              workers={workers()}
              onChanged={() => void refresh()}
              onNotify={props.onNotify}
            />

            {/* Release Control Bar */}
            <section class="panel">
              <div class="panel-head">
                <div class="row">
                  <label for="fleet-group-select" class="sr-only">
                    Group
                  </label>
                  <select
                    id="fleet-group-select"
                    class="select"
                    onChange={(e) => {
                      setGroup(e.currentTarget.value);
                      void refresh();
                    }}
                  >
                    <For each={groups()}>
                      {(g) => (
                        <option value={g.name} selected={g.name === group()}>
                          {g.name} ({g.worker_count} {g.worker_count === 1 ? 'machine' : 'machines'})
                        </option>
                      )}
                    </For>
                  </select>

                </div>

                <div class="row">
                  <button type="button" class="btn" onClick={() => void refresh()}>
                    Refresh
                  </button>
                  <button
                    type="button"
                    class="btn"
                    disabled={!can('admin')}
                    title={needs('admin')}
                    onClick={() => groupDialogRef?.showModal()}
                  >
                    New group
                  </button>
                  <button
                    type="button"
                    class="btn btn-primary"
                    disabled={!can('editor')}
                    title={needs('editor')}
                    onClick={() => props.onChangeSettings()}
                  >
                    Change settings
                  </button>
                </div>
              </div>

              <Show when={activeGroup()}>
                {(grp) => (
                  <>
                    <Show when={grp().canary_version > 0}>
                      <div class="note-warn between" style="margin-block-end: 12px">
                        <span>
                          Version {grp().canary_version} is on trial on {grp().canary_pct}% of the
                          machines.
                        </span>
                        <div class="row">
                          <button
                            type="button"
                            class="btn"
                            disabled={!can('editor') || busy()}
                            title={needs('editor')}
                            onClick={() => void stopTrial()}
                          >
                            Stop the trial
                          </button>
                          <button
                            type="button"
                            class="btn"
                            disabled={!can('editor')}
                            title={needs('editor')}
                            onClick={() => reviewVersion(grp().canary_version)}
                          >
                            Send to the rest
                          </button>
                        </div>
                      </div>
                    </Show>
                    <Show
                      when={grp().bundles.length > 0}
                      fallback={
                        <div class="empty">
                          Nothing was sent to these machines yet. They use the settings in their own
                          files.
                        </div>
                      }
                    >
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th scope="col">Version</th>
                              <th scope="col">What for</th>
                              <th scope="col">By</th>
                              <th scope="col">When</th>
                              <th scope="col">
                                <span class="sr-only">Action</span>
                              </th>
                            </tr>
                          </thead>
                          <tbody>
                            <For each={shownVersions()}>
                              {(b) => (
                                <tr>
                                  <th scope="row" class="num">
                                    {b.version}
                                  </th>
                                  <td>{b.description || 'No description'}</td>
                                  <td>{b.author}</td>
                                  <td class="muted" title={fmtDateTimeNs(b.created_ns)}>
                                    {fmtAgoNs(b.created_ns)}
                                  </td>
                                  <td class="cell-end">
                                    <Show
                                      when={![grp().active_version, grp().canary_version].includes(
                                        b.version,
                                      )}
                                      fallback={
                                        <span class="tag">
                                          {b.version === grp().active_version ? 'In use' : 'On trial'}
                                        </span>
                                      }
                                    >
                                      <button
                                        type="button"
                                        class="btn btn-xs"
                                        disabled={!can('editor')}
                                        title={needs('editor')}
                                        onClick={() => reviewVersion(b.version)}
                                      >
                                        {b.version < grp().active_version ? 'Go back to it' : 'Send'}
                                      </button>
                                    </Show>
                                  </td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      </div>
                      <Show when={!allVersions() && grp().bundles.length > FEW}>
                        <button type="button" class="btn btn-ghost" onClick={() => setAllVersions(true)}>
                          Show all {grp().bundles.length} versions
                        </button>
                      </Show>
                    </Show>
                  </>
                )}
              </Show>
            </section>

            {/* Git Bar */}
            <Show when={gitops()}>
              {(st) => {
                const badge = () => gitOpsBadge(st());
                return (
                  <section class="panel">
                    <div class="panel-head">
                      <div class="row">
                        <h2 class="panel-title">Git</h2>
                        <span class={badge().cls} role="status" aria-live="polite">
                          {badge().text}
                        </span>
                        <Show
                          when={st().enabled}
                          fallback={
                            <span class="muted">
                              Add a <code>[gitops]</code> section to <code>leader.toml</code> to keep rules in GitHub or GitLab.
                            </span>
                          }
                        >
                          <span class="tag">{st().provider}</span>
                          <Show when={st().repo}>
                            <span class="num muted">
                              {st().repo}, branch {st().branch}
                            </span>
                          </Show>
                          <Show when={st().remote_blob_sha}>
                            <span class="tag mono" title={st().remote_blob_sha}>
                              {st().remote_blob_sha.slice(0, 8)}
                            </span>
                          </Show>
                          <Show when={st().last_sync_ns > 0}>
                            <span class="muted">
                              Last sync {fmtDateTimeNs(st().last_sync_ns)}
                            </span>
                          </Show>
                        </Show>
                      </div>

                      <Show when={st().enabled}>
                        <div class="row">
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('editor') || gitopsBusy()}
                            title={needs('editor')}
                            onClick={() => void runGitOpsSync(false)}
                          >
                            {gitopsBusy() ? 'Checking…' : 'Compare with Git'}
                          </button>
                          <button
                            type="button"
                            class="btn btn-xs btn-primary"
                            disabled={!can('editor') || gitopsBusy()}
                            title={needs('editor')}
                            onClick={() => void runGitOpsSync(true)}
                          >
                            Deploy from Git
                          </button>
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={
                              !can('editor') ||
                              gitopsBusy() ||
                              (activeGroup()?.bundles.length ?? 0) === 0
                            }
                            title={needs('editor')}
                            onClick={() => void runGitOpsPush()}
                          >
                            Push to Git
                          </button>
                        </div>
                      </Show>
                    </div>
                    <Show when={st().last_error}>
                      <div class="panel-body">
                        <span class="tag tag-danger" role="alert">
                          {st().last_error}
                        </span>
                      </div>
                    </Show>
                  </section>
                );
              }}
            </Show>

            {/* Full-Width Worker Fleet Matrix */}
            <section class="panel">
              <div class="panel-head">
                <h2 id="workers-table-heading" class="panel-title">
                  Machines
                </h2>
                <button
                  type="button"
                  class="btn"
                  disabled={!can('admin')}
                  title={needs('admin')}
                  onClick={addMachine}
                >
                  Add a machine
                </button>
              </div>
              <div
                tabindex="0"
                role="region"
                aria-labelledby="workers-table-heading"
                class="table-region"
              >
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Group</th>
                      <th scope="col">Status</th>
                      <th scope="col">Hallow</th>
                      <th scope="col">Rules version</th>
                      <th scope="col">Received</th>
                      <th scope="col">Values hidden</th>
                      <th scope="col">Cores</th>
                      <th scope="col">Last seen</th>
                      <th scope="col">
                        <span class="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    <Show
                      when={workers().length > 0}
                      fallback={
                        <tr>
                          <td colspan="10" class="empty">
                            No machine has reported in yet.
                          </td>
                        </tr>
                      }
                    >
                      <For each={workers()}>
                        {(w) => {
                          const synced = w.applied_version === w.target_version;
                          return (
                            <tr>
                              <th scope="row" class="num">
                                {w.worker_id}
                              </th>
                              <td>
                                {w.group}
                              </td>
                              <td>
                                <span class="row-nowrap">
                                  <span
                                    class={`dot ${machineState(w).dot}`}
                                  />
                                  <span title={w.last_reload_error || undefined}>{machineState(w).text}</span>
                                </span>
                              </td>
                              <td class="num">
                                <span class="row-nowrap">
                                  {w.hallow_version}
                                  <Show when={w.upgrade.state === 'failed'}>
                                    <span class="tag tag-danger" title={w.upgrade.why}>
                                      Upgrade failed
                                    </span>
                                  </Show>
                                </span>
                              </td>
                              <td class="num">
                                <span class="tag">
                                  {w.target_version === 0
                                    ? 'Local file'
                                    : synced
                                      ? `Version ${w.applied_version}`
                                      : `Version ${w.applied_version}, moving to ${w.target_version}`}
                                </span>{' '}
                                <Show when={w.canary_assigned}>
                                  <span class="tag">Trial</span>
                                </Show>
                              </td>
                              <td class="num">
                                {fmtNumber(w.logs_ingested + w.spans_ingested)}
                              </td>
                              <td class="num">{fmtNumber(w.pii_redactions)}</td>
                              <td class="num">{w.cpu_shards}</td>
                              <td class="num muted">{fmtAgeMs(w.last_seen_age_ms)} ago</td>
                              <td class="cell-end">
                                <Show when={w.status !== 'healthy'}>
                                  <button
                                    type="button"
                                    class="btn btn-xs"
                                    disabled={!can('editor')}
                                    title={needs('editor')}
                                    aria-label={`Remove ${w.worker_id}`}
                                    onClick={() => askRemove(w)}
                                  >
                                    Remove
                                  </button>
                                </Show>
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
          </div>
        </Show>

        {/* Tab Panel 2: OpenTelemetry OpAMP Collector Fleet */}
        <Show when={fleetTab() === 'opamp'}>
          <div
            id="fleet-panel-opamp"
            role="tabpanel"
            aria-labelledby="fleet-tab-opamp"
            class="stack"
          >
            <section class="panel">
              <div class="panel-head">
                <div class="row">
                  <h2 id="opamp-table-heading" class="panel-title">
                    OpenTelemetry collectors
                  </h2>
                </div>
                <div class="row">
                  <span class="muted">Updated every 5 seconds</span>
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() => void refreshOpAmpOnly()}
                  >
                    Refresh
                  </button>
                </div>
              </div>

              <Show
                when={opampAgents().length > 0}
                fallback={
                  <div class="opamp-empty">
                    <div>
                      <strong>No collectors connected yet</strong>
                      <p class="muted" style="margin-block-start: 4px">
                        Point the <code>opamp</code> extension of your OpenTelemetry Collector at this address to see its health and send it config from here.
                      </p>
                    </div>
                    <div class="opamp-endpoint-box">
                      <span>POST {opampEndpointUrl()}</span>
                      <CopyButton
                        text={() => opampEndpointUrl()}
                        label="Copy OpAMP endpoint URL"
                      />
                    </div>
                    <div style="inline-size: min(560px, 100%); text-align: start">
                      <pre class="code-box" tabindex="0">
                        <code>{`extensions:
  opamp:
    server:
      http:
        endpoint: "${opampEndpointUrl()}"
    capabilities:
      reports_effective_config: true
      reports_health: true`}</code>
                      </pre>
                    </div>
                  </div>
                }
              >
                <div
                  tabindex="0"
                  role="region"
                  aria-labelledby="opamp-table-heading"
                  class="table-region"
                >
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Name</th>
                        <th scope="col">Health</th>
                        <th scope="col">Config</th>
                        <th scope="col">Running config</th>
                        <th scope="col">Can do</th>
                        <th scope="col">Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={opampAgents()}>
                        {(agent) => {
                          const rcBadge = () => remoteConfigBadge(agent.remote_config_status);
                          const caps = () => decodeOpAmpCapabilities(agent.capabilities);
                          const shortUid = () =>
                            agent.instance_uid.length > 16
                              ? `${agent.instance_uid.slice(0, 16)}…`
                              : agent.instance_uid;
                          const osArch = () =>
                            [agent.os_type, agent.host_arch].filter(Boolean).join('/');
                          return (
                            <tr>
                              <th scope="row">
                                <div class="row-nowrap">
                                  <span class="num" title={agent.instance_uid}>
                                    {shortUid()}
                                  </span>
                                  <CopyButton
                                    text={() => agent.instance_uid}
                                    label={`Copy instance UID ${agent.instance_uid}`}
                                  />
                                </div>
                              </th>
                              <td>
                                <div class="conn-cell-meta">
                                  <div class="row-nowrap">
                                    <span class="conn-cell-name">
                                      {agent.service_name || 'otel-collector'}
                                    </span>
                                    <Show when={agent.service_version}>
                                      <span class="tag">{agent.service_version}</span>
                                    </Show>
                                  </div>
                                  <span class="conn-cell-sub num">
                                    {[agent.host_name, osArch()].filter(Boolean).join(' · ') ||
                                      'No name yet'}
                                  </span>
                                </div>
                              </td>
                              <td>
                                <div class="conn-cell-meta">
                                  <span class="row-nowrap">
                                    <span
                                      class={`dot ${
                                        agent.status === 'healthy' && agent.healthy
                                          ? 'dot-ok'
                                          : agent.status === 'stale'
                                            ? 'dot-warn'
                                            : 'dot-danger'
                                      }`}
                                    />
                                    <span>
                                      {agent.health_status || agent.status}
                                    </span>
                                  </span>
                                  <Show when={agent.last_error}>
                                    <span
                                      class="conn-cell-sub"
                                      style="color: var(--danger); max-inline-size: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap"
                                      title={agent.last_error}
                                    >
                                      {agent.last_error}
                                    </span>
                                  </Show>
                                </div>
                              </td>
                              <td>
                                <div class="conn-cell-meta">
                                  <span class={rcBadge().cls}>{rcBadge().label}</span>
                                  <Show when={agent.remote_config_error}>
                                    <span
                                      class="conn-cell-sub"
                                      style="color: var(--danger); max-inline-size: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap"
                                      title={agent.remote_config_error}
                                    >
                                      {agent.remote_config_error}
                                    </span>
                                  </Show>
                                </div>
                              </td>
                              <td class="num">
                                <div class="conn-cell-meta">
                                  <Show
                                    when={agent.last_remote_config_hash}
                                    fallback={<span class="muted">—</span>}
                                  >
                                    <span title={agent.last_remote_config_hash}>
                                      {agent.last_remote_config_hash.slice(0, 12)}…
                                    </span>
                                  </Show>
                                  <Show when={agent.effective_config_bytes > 0}>
                                    <span class="conn-cell-sub">
                                      {fmtBytes(agent.effective_config_bytes)}
                                    </span>
                                  </Show>
                                </div>
                              </td>
                              <td>
                                <div
                                  class="cap-list"
                                  title={`Bitmask 0x${agent.capabilities.toString(16)}`}
                                >
                                  <Show
                                    when={caps().length > 0}
                                    fallback={
                                      <span class="num muted">
                                        0x{agent.capabilities.toString(16)}
                                      </span>
                                    }
                                  >
                                    <For each={caps().slice(0, 4)}>
                                      {(cap) => <span class="tag">{cap}</span>}
                                    </For>
                                    <Show when={caps().length > 4}>
                                      <span class="tag">+{caps().length - 4}</span>
                                    </Show>
                                  </Show>
                                </div>
                              </td>
                              <td
                                class="num muted"
                                title={`${fmtDateTimeNs(agent.last_seen_ns)} · seq #${agent.sequence_num}`}
                              >
                                <div>{fmtAgeMs(agent.last_seen_age_ms)} ago</div>
                                <div class="conn-cell-sub">seq #{agent.sequence_num}</div>
                              </td>
                            </tr>
                          );
                        }}
                      </For>
                    </tbody>
                  </table>
                </div>
              </Show>
            </section>
          </div>
        </Show>
      </Show>

      <dialog
        ref={groupDialogRef}
        aria-labelledby="dlg-group-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void createGroup(e)}>
          <h1 id="dlg-group-title" class="dlg-head">
            New group
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="ng-name">Name</label>
              <input
                id="ng-name"
                class="input mono"
                required
                placeholder="prod-us-east"
                value={newGroupName()}
                onInput={(e) => setNewGroupName(e.currentTarget.value)}
              />
            </div>
            <div class="field">
              <label for="ng-desc">Description</label>
              <input
                id="ng-desc"
                class="input"
                placeholder="Production, Montreal"
                value={newGroupDesc()}
                onInput={(e) => setNewGroupDesc(e.currentTarget.value)}
              />
            </div>
          </div>
          <div class="dlg-foot">
            <button
              type="button"
              class="btn"
              autofocus
              onClick={() => groupDialogRef?.close()}
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              Create
            </button>
          </div>
        </form>
      </dialog>

    </>
  );
}
