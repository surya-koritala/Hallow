import { For, Show, createEffect, createSignal, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgeMs,
  fmtBytes,
  fmtDateTimeNs,
  fmtNumber,
  type GitOpsStatus,
  type OpAmpAgentRow,
  type WorkerGroup,
  type WorkerRow,
} from '../api';
import { CopyButton, DiffCodeView } from '../components/CodeView';

interface FleetViewProps {
  mode: () => 'leader' | 'standalone';
  stagedBundle?: () => { toml: string; desc: string } | null;
  onClearStaged?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const DEFAULT_BUNDLE_TOML = `[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_ssn = true

[logs]
enabled = true
fold_window = "5s"
`;

const CANARY_STEPS = [10, 25, 50, 100];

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
      return { cls: 'tag tag-ok', label: 'APPLIED' };
    case 'applying':
      return { cls: 'tag tag-warn', label: 'APPLYING' };
    case 'failed':
      return { cls: 'tag tag-danger', label: 'FAILED' };
    default:
      return { cls: 'tag', label: 'UNSET' };
  }
}

export default function FleetView(props: FleetViewProps) {
  const [fleetTab, setFleetTab] = createSignal<'workers' | 'opamp'>('workers');
  const [groups, setGroups] = createSignal<WorkerGroup[]>([]);
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [opampAgents, setOpampAgents] = createSignal<OpAmpAgentRow[]>([]);
  const [gitops, setGitops] = createSignal<GitOpsStatus | null>(null);
  const [gitopsBusy, setGitopsBusy] = createSignal(false);
  const [selectedGroup, setSelectedGroup] = createSignal('default');
  const [deployVer, setDeployVer] = createSignal(0);
  const [diffText, setDiffText] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  const [newGroupName, setNewGroupName] = createSignal('');
  const [newGroupDesc, setNewGroupDesc] = createSignal('');
  const [bundleDesc, setBundleDesc] = createSignal('Enable PII mask + log fold');
  const [bundleToml, setBundleToml] = createSignal(DEFAULT_BUNDLE_TOML);

  let groupDialogRef: HTMLDialogElement | undefined;
  let bundleDialogRef: HTMLDialogElement | undefined;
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
      const [gRes, wRes, goRes, oaRes] = await Promise.all([
        apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups'),
        apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
        apiFetch<GitOpsStatus>('/api/v1/gitops/status').catch(() => null),
        apiFetch<{ agents: OpAmpAgentRow[] }>('/api/v1/opamp/agents').catch(() => null),
      ]);
      setGroups(gRes.groups);
      setWorkers(wRes.workers);
      if (goRes) setGitops(goRes);
      if (oaRes) setOpampAgents(oaRes.agents ?? []);
      const cur = gRes.groups.find((g) => g.name === selectedGroup()) ?? gRes.groups[0];
      if (cur) {
        setSelectedGroup(cur.name);
        const latest = cur.bundles[cur.bundles.length - 1]?.version ?? 0;
        if (latest > 0) setDeployVer(latest);
      }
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

  onMount(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refreshOpAmpOnly();
    }, 5000);
    onCleanup(() => window.clearInterval(timer));
  });

  createEffect(() => {
    const staged = props.stagedBundle?.();
    if (staged) {
      setFleetTab('workers');
      setBundleToml(staged.toml);
      setBundleDesc(staged.desc);
      props.onClearStaged?.();
      window.setTimeout(() => bundleDialogRef?.showModal(), 40);
    }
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

  const activeGroup = () => groups().find((g) => g.name === selectedGroup());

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
      setSelectedGroup(name);
      setNewGroupName('');
      setNewGroupDesc('');
      props.onNotify(`Created worker group "${name}"`);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function uploadBundle(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const g = selectedGroup();
      const res = await apiFetch<{ version: number; sha256: string }>(
        `/api/v1/groups/${encodeURIComponent(g)}/bundles`,
        {
          method: 'POST',
          body: JSON.stringify({
            config_toml: bundleToml(),
            description: bundleDesc(),
          }),
        },
      );
      bundleDialogRef?.close();
      setDeployVer(res.version);
      props.onNotify(`Signed ${g}@v${res.version} (${res.sha256.slice(0, 10)})`);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function deployPct(pct: number) {
    const g = selectedGroup();
    const ver = deployVer();
    setBusy(true);
    try {
      await apiFetch(`/api/v1/groups/${encodeURIComponent(g)}/deploy`, {
        method: 'POST',
        body: JSON.stringify({ version: ver, canary_pct: pct }),
      });
      props.onNotify(
        pct === 100
          ? `Promoted ${g}@v${ver} to 100%`
          : `Canary ${pct}% active for ${g}@v${ver}`,
      );
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function rollbackGroup() {
    const g = selectedGroup();
    setBusy(true);
    try {
      const res = await apiFetch<{ detail: string }>(
        `/api/v1/groups/${encodeURIComponent(g)}/rollback`,
        { method: 'POST' },
      );
      props.onNotify(res.detail);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function loadDiff() {
    const grp = activeGroup();
    if (!grp) return;
    const toV = deployVer();
    const fromV = grp.active_version === toV ? grp.previous_version : grp.active_version;
    try {
      const res = await apiFetch<{ diff: string }>(
        `/api/v1/groups/${encodeURIComponent(grp.name)}/diff?from=${fromV}&to=${toV}`,
      );
      setDiffText(res.diff);
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  async function runGitOpsSync(forceDeploy: boolean) {
    setGitopsBusy(true);
    try {
      const res = await apiFetch<GitOpsStatus>('/api/v1/gitops/sync', {
        method: 'POST',
        body: JSON.stringify({
          group: selectedGroup(),
          force_deploy: forceDeploy,
        }),
      });
      setGitops(res);
      props.onNotify(
        res.state === 'in_sync'
          ? `GitOps in sync (${res.group}@v${res.active_version})`
          : `GitOps state: ${res.state} (${res.remote_content_sha256.slice(0, 10)})`,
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
      const ver = deployVer();
      const res = await apiFetch<GitOpsStatus>('/api/v1/gitops/push', {
        method: 'POST',
        body: JSON.stringify({
          group: selectedGroup(),
          version: ver > 0 ? ver : undefined,
          message: `chore(gitops): push ${selectedGroup()} bundle from Console`,
        }),
      });
      setGitops(res);
      props.onNotify(
        `Pushed ${res.group}@v${res.active_version} to ${res.provider}${res.repo ? ` (${res.repo})` : ''}`,
      );
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setGitopsBusy(false);
    }
  }

  function gitOpsBadge(st: GitOpsStatus): { cls: string; text: string } {
    if (!st.enabled || st.state === 'disabled') return { cls: 'tag', text: '○ Disabled' };
    if (st.state === 'in_sync') return { cls: 'tag tag-ok', text: '● In Sync' };
    if (st.state === 'drifted') return { cls: 'tag tag-warn', text: '▲ Drifted' };
    if (st.state === 'error') return { cls: 'tag tag-danger', text: '✕ Error' };
    return { cls: 'tag tag-info', text: `○ ${st.state || 'Idle'}` };
  }

  return (
    <>
      <Show
        when={props.mode() === 'leader'}
        fallback={
          <div class="panel">
            <div class="empty">
              Standalone worker mode. Run <code>hallow leader --bind 0.0.0.0:9095</code> to coordinate multi-node worker groups, OpenTelemetry OpAMP Collectors, HMAC-signed bundles, and progressive canary rollouts.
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
            <span>Hallow Workers</span>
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
            <span>OpAMP Collectors</span>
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
            {/* Release Control Bar */}
            <section class="panel">
              <div class="panel-head">
                <div class="row">
                  <label for="fleet-group-select" class="sr-only">
                    Worker Group
                  </label>
                  <select
                    id="fleet-group-select"
                    class="select"
                    value={selectedGroup()}
                    onChange={(e) => {
                      setSelectedGroup(e.currentTarget.value);
                      setDiffText('');
                    }}
                  >
                    <For each={groups()}>
                      {(g) => (
                        <option value={g.name}>
                          {g.name} ({g.worker_count} workers)
                        </option>
                      )}
                    </For>
                  </select>

                  <Show when={activeGroup()}>
                    {(grp) => (
                      <>
                        <span class="tag tag-ok">Active v{grp().active_version}</span>
                        <Show when={grp().canary_version > 0}>
                          <span class="tag tag-warn">
                            Canary v{grp().canary_version} · {grp().canary_pct}%
                          </span>
                        </Show>
                        <Show when={grp().previous_version > 0}>
                          <span class="tag">Prev v{grp().previous_version}</span>
                        </Show>
                      </>
                    )}
                  </Show>
                </div>

                <div class="row">
                  <button type="button" class="btn" onClick={() => void refresh()}>
                    Refresh
                  </button>
                  <button
                    type="button"
                    class="btn"
                    onClick={() => groupDialogRef?.showModal()}
                  >
                    New Group
                  </button>
                  <button
                    type="button"
                    class="btn btn-primary"
                    onClick={() => bundleDialogRef?.showModal()}
                  >
                    Upload Bundle
                  </button>
                </div>
              </div>

              <Show when={activeGroup()}>
                {(grp) => (
                  <div class="panel-body">
                    <div class="between">
                      <div class="row">
                        <label for="target-bundle-select" class="muted">
                          Target
                        </label>
                        <select
                          id="target-bundle-select"
                          class="select"
                          value={deployVer()}
                          onChange={(e) => setDeployVer(Number(e.currentTarget.value))}
                        >
                          <Show
                            when={grp().bundles.length > 0}
                            fallback={<option value={0}>No bundles uploaded</option>}
                          >
                            <For each={grp().bundles}>
                              {(b) => (
                                <option value={b.version}>
                                  v{b.version} — {b.description || b.sha256.slice(0, 8)}
                                  {b.signed ? ' [HMAC]' : ''}
                                </option>
                              )}
                            </For>
                          </Show>
                        </select>

                        <span class="muted">Rollout:</span>
                        <div class="segmented" role="group" aria-label="Canary rollout percentage">
                          <For each={CANARY_STEPS}>
                            {(pct) => (
                              <button
                                type="button"
                                class="seg-btn"
                                disabled={busy() || grp().bundles.length === 0}
                                aria-pressed={
                                  grp().canary_version === deployVer() && grp().canary_pct === pct
                                }
                                onClick={() => void deployPct(pct)}
                              >
                                {pct === 100 ? 'Promote 100%' : `${pct}%`}
                              </button>
                            )}
                          </For>
                        </div>
                      </div>

                      <div class="row">
                        <button
                          type="button"
                          class="btn"
                          disabled={grp().bundles.length === 0}
                          onClick={() => void loadDiff()}
                        >
                          Diff vs Active
                        </button>
                        <button
                          type="button"
                          class="btn btn-danger"
                          disabled={
                            busy() || (grp().canary_version === 0 && grp().previous_version === 0)
                          }
                          onClick={() => void rollbackGroup()}
                        >
                          Rollback
                        </button>
                      </div>
                    </div>

                    <Show when={diffText()}>
                      <DiffCodeView diff={diffText()} />
                    </Show>
                  </div>
                )}
              </Show>
            </section>

            {/* GitOps Bundle Sync Bar */}
            <Show when={gitops()}>
              {(st) => {
                const badge = () => gitOpsBadge(st());
                return (
                  <section class="panel">
                    <div class="panel-head">
                      <div class="row">
                        <h2 class="panel-title">GitOps Bundle Sync</h2>
                        <span class={badge().cls} role="status" aria-live="polite">
                          {badge().text}
                        </span>
                        <Show
                          when={st().enabled}
                          fallback={
                            <span class="muted">
                              Configure <code>[gitops]</code> in <code>leader.toml</code> to sync policy bundles via GitHub, GitLab, or HTTPS.
                            </span>
                          }
                        >
                          <span class="tag">{st().provider}</span>
                          <Show when={st().repo}>
                            <span class="num muted">
                              {st().repo}@{st().branch}
                            </span>
                          </Show>
                          <Show when={st().remote_blob_sha}>
                            <span class="tag mono" title={st().remote_blob_sha}>
                              sha {st().remote_blob_sha.slice(0, 8)}
                            </span>
                          </Show>
                          <Show when={st().last_sync_ns > 0}>
                            <span class="muted" style="font-size: 11.5px">
                              Last sync {fmtDateTimeNs(st().last_sync_ns)}
                            </span>
                          </Show>
                        </Show>
                      </div>

                      <div class="row">
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={!st().enabled || gitopsBusy()}
                          onClick={() => void runGitOpsSync(false)}
                        >
                          {gitopsBusy() ? 'Syncing…' : 'Check Drift'}
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs btn-primary"
                          disabled={!st().enabled || gitopsBusy()}
                          onClick={() => void runGitOpsSync(true)}
                        >
                          Sync &amp; Deploy
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={
                            !st().enabled ||
                            gitopsBusy() ||
                            (activeGroup()?.bundles.length ?? 0) === 0
                          }
                          onClick={() => void runGitOpsPush()}
                        >
                          Push Bundle
                        </button>
                      </div>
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
                  Worker Fleet ({workers().length})
                </h2>
                <span class="muted">Live heartbeats &amp; bundle convergence</span>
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
                      <th scope="col">Worker ID</th>
                      <th scope="col">Group</th>
                      <th scope="col">State</th>
                      <th scope="col">Bundle Convergence</th>
                      <th scope="col">Ingested</th>
                      <th scope="col">PII Masked</th>
                      <th scope="col">Shards</th>
                      <th scope="col">Heartbeat</th>
                    </tr>
                  </thead>
                  <tbody>
                    <Show
                      when={workers().length > 0}
                      fallback={
                        <tr>
                          <td colspan="8" class="empty">
                            No workers attached. Configure <code>[control_plane] enabled = true</code> on worker nodes.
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
                                <span class="tag">{w.group}</span>
                              </td>
                              <td>
                                <span class="row-nowrap">
                                  <span
                                    class={`dot ${w.status === 'healthy' ? 'dot-ok' : 'dot-danger'}`}
                                  />
                                  <span>{w.status}</span>
                                </span>
                              </td>
                              <td class="num">
                                <span class={synced ? 'tag tag-ok' : 'tag tag-warn'}>
                                  v{w.applied_version} → v{w.target_version}
                                </span>{' '}
                                <Show when={w.canary_assigned}>
                                  <span class="tag tag-warn">canary</span>
                                </Show>
                              </td>
                              <td class="num">
                                {fmtNumber(w.logs_ingested + w.spans_ingested)}
                              </td>
                              <td class="num">{fmtNumber(w.pii_redactions)}</td>
                              <td class="num">{w.cpu_shards}</td>
                              <td class="num muted">{fmtAgeMs(w.last_seen_age_ms)} ago</td>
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
                    OpenTelemetry OpAMP Collectors ({opampAgents().length})
                  </h2>
                  <span class="tag tag-info">POST /v1/opamp</span>
                </div>
                <div class="row">
                  <span class="muted">Auto-polled every 5s via GET /api/v1/opamp/agents</span>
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
                      <strong>No OpenTelemetry Collectors connected via OpAMP yet</strong>
                      <p class="muted" style="margin-block-start: 4px">
                        Point any OpenTelemetry Collector <code>opamp</code> extension or supervisor at this Leader HTTP endpoint to report health, effective config, and receive remote configuration pushes.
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
                        <th scope="col">Instance UID</th>
                        <th scope="col">Agent Description</th>
                        <th scope="col">Health</th>
                        <th scope="col">Remote Config</th>
                        <th scope="col">Effective Config Hash</th>
                        <th scope="col">Capabilities</th>
                        <th scope="col">Last Seen</th>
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
                                      'Awaiting agent_description'}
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
            New Worker Group
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="ng-name">Group Name</label>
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
                placeholder="Production US-East telemetry tier"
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
              Create Group
            </button>
          </div>
        </form>
      </dialog>

      <dialog
        ref={bundleDialogRef}
        aria-labelledby="dlg-bundle-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void uploadBundle(e)}>
          <h1 id="dlg-bundle-title" class="dlg-head">
            Upload Signed Policy Bundle ({selectedGroup()})
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="ub-desc">Release Note</label>
              <input
                id="ub-desc"
                class="input"
                required
                value={bundleDesc()}
                onInput={(e) => setBundleDesc(e.currentTarget.value)}
              />
            </div>
            <div class="field">
              <label for="ub-toml">Hallow Policy TOML</label>
              <textarea
                id="ub-toml"
                class="textarea mono"
                rows={10}
                required
                value={bundleToml()}
                onInput={(e) => setBundleToml(e.currentTarget.value)}
              />
            </div>
          </div>
          <div class="dlg-foot">
            <button
              type="button"
              class="btn"
              autofocus
              onClick={() => bundleDialogRef?.close()}
            >
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              Validate &amp; Sign
            </button>
          </div>
        </form>
      </dialog>
    </>
  );
}
