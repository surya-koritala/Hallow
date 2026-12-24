import { For, Show, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  fmtNumber,
  type WorkerGroup,
  type WorkerRow,
} from '../api';

interface FleetViewProps {
  mode: () => 'leader' | 'standalone';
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

export default function FleetView(props: FleetViewProps) {
  const [groups, setGroups] = createSignal<WorkerGroup[]>([]);
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [selectedGroup, setSelectedGroup] = createSignal('default');
  const [canaryPct, setCanaryPct] = createSignal(50);
  const [deployVer, setDeployVer] = createSignal(1);
  const [diffText, setDiffText] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  // Dialog form state
  const [newGroupName, setNewGroupName] = createSignal('');
  const [newGroupDesc, setNewGroupDesc] = createSignal('');
  const [bundleDesc, setBundleDesc] = createSignal('Policy update');
  const [bundleToml, setBundleToml] = createSignal(DEFAULT_BUNDLE_TOML);

  let groupDialogRef: HTMLDialogElement | undefined;
  let bundleDialogRef: HTMLDialogElement | undefined;

  async function refresh() {
    if (props.mode() !== 'leader') return;
    try {
      const [gRes, wRes] = await Promise.all([
        apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups'),
        apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
      ]);
      setGroups(gRes.groups);
      setWorkers(wRes.workers);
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

  onMount(() => {
    void refresh();
  });

  const activeGroup = () => groups().find((g) => g.name === selectedGroup());

  async function createGroup(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiFetch('/api/v1/groups', {
        method: 'POST',
        body: JSON.stringify({ name: newGroupName(), description: newGroupDesc() }),
      });
      groupDialogRef?.close();
      setSelectedGroup(newGroupName().trim());
      setNewGroupName('');
      setNewGroupDesc('');
      props.onNotify('Created worker group');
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
      props.onNotify(`Uploaded signed bundle ${g}@v${res.version} (${res.sha256.slice(0, 10)})`);
      await refresh();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  async function deployBundle(pctOverride?: number) {
    const g = selectedGroup();
    const ver = deployVer();
    const pct = pctOverride ?? canaryPct();
    setBusy(true);
    try {
      await apiFetch(`/api/v1/groups/${encodeURIComponent(g)}/deploy`, {
        method: 'POST',
        body: JSON.stringify({ version: ver, canary_pct: pct }),
      });
      props.onNotify(
        pct === 100
          ? `Promoted ${g}@v${ver} to 100% of workers`
          : `Started ${pct}% canary rollout of ${g}@v${ver}`,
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
      props.onNotify(`Rollback: ${res.detail}`);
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

  return (
    <>
      <div class="page-header">
        <div>
          <h1 id="main-heading" class="page-title" tabindex="-1">
            Fleet &amp; Canary Rollouts
          </h1>
          <p class="page-subtitle">
            Manage worker groups, cryptographically signed policy bundles, progressive canary rollouts, and instant rollbacks.
          </p>
        </div>
        <Show when={props.mode() === 'leader'}>
          <div class="row-inline">
            <button type="button" class="btn" onClick={() => void refresh()}>
              Refresh
            </button>
            <button
              type="button"
              class="btn"
              onClick={() => groupDialogRef?.showModal()}
            >
              New Worker Group
            </button>
            <button
              type="button"
              class="btn btn-primary"
              onClick={() => bundleDialogRef?.showModal()}
            >
              Upload Signed Bundle
            </button>
          </div>
        </Show>
      </div>

      <Show
        when={props.mode() === 'leader'}
        fallback={
          <div class="card empty-state">
            This console is connected to a standalone Hallow worker node. Start <code>hallow leader --bind 0.0.0.0:9095</code> to coordinate multi-node Worker Groups, Canary rollouts, and fleet RBAC.
          </div>
        }
      >
        <div class="split-grid">
          <section class="card">
            <div class="card-header">
              <h2 class="card-title">Worker Groups</h2>
              <span class="badge badge-muted">{groups().length} groups</span>
            </div>
            <div class="toolbar">
              <div class="field field-grow">
                <label for="group-select">Active Group</label>
                <select
                  id="group-select"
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
                        {g.name} ({g.worker_count} workers · active v{g.active_version})
                      </option>
                    )}
                  </For>
                </select>
              </div>
            </div>

            <Show when={activeGroup()}>
              {(grp) => (
                <>
                  <div class="row-inline">
                    <span class="badge badge-ok">Active: v{grp().active_version}</span>
                    <Show when={grp().canary_version > 0}>
                      <span class="badge badge-warn">
                        Canary: v{grp().canary_version} ({grp().canary_pct}%)
                      </span>
                    </Show>
                    <Show when={grp().previous_version > 0}>
                      <span class="badge badge-muted">
                        Previous: v{grp().previous_version}
                      </span>
                    </Show>
                  </div>

                  <div class="toolbar">
                    <div class="field">
                      <label for="deploy-version">Target Bundle</label>
                      <select
                        id="deploy-version"
                        class="select"
                        value={deployVer()}
                        onChange={(e) => setDeployVer(Number(e.currentTarget.value))}
                      >
                        <For each={grp().bundles}>
                          {(b) => (
                            <option value={b.version}>
                              v{b.version} — {b.description || b.sha256.slice(0, 8)}
                            </option>
                          )}
                        </For>
                      </select>
                    </div>
                    <div class="field field-grow">
                      <label for="canary-slider">Canary Percentage: {canaryPct()}%</label>
                      <input
                        id="canary-slider"
                        type="range"
                        min="10"
                        max="100"
                        step="10"
                        value={canaryPct()}
                        onInput={(e) => setCanaryPct(Number(e.currentTarget.value))}
                      />
                    </div>
                  </div>

                  <div class="row-inline">
                    <button
                      type="button"
                      class="btn btn-primary"
                      disabled={busy() || grp().bundles.length === 0}
                      onClick={() => void deployBundle()}
                    >
                      Deploy {canaryPct()}%
                    </button>
                    <button
                      type="button"
                      class="btn"
                      disabled={busy() || grp().bundles.length === 0}
                      onClick={() => void deployBundle(100)}
                    >
                      Promote 100%
                    </button>
                    <button
                      type="button"
                      class="btn"
                      disabled={grp().bundles.length === 0}
                      onClick={() => void loadDiff()}
                    >
                      View Diff
                    </button>
                    <button
                      type="button"
                      class="btn btn-danger"
                      disabled={
                        busy() || (grp().canary_version === 0 && grp().previous_version === 0)
                      }
                      onClick={() => void rollbackGroup()}
                    >
                      1-Click Rollback
                    </button>
                  </div>

                  <Show when={diffText()}>
                    <pre class="code-block">
                      <For each={diffText().split('\n')}>
                        {(line) => (
                          <span
                            class={
                              line.startsWith('+') && !line.startsWith('+++')
                                ? 'diff-line-add'
                                : line.startsWith('-') && !line.startsWith('---')
                                  ? 'diff-line-del'
                                  : ''
                            }
                          >
                            {line}
                            {'\n'}
                          </span>
                        )}
                      </For>
                    </pre>
                  </Show>
                </>
              )}
            </Show>
          </section>

          <section class="card">
            <div class="card-header">
              <h2 class="card-title">Connected Workers</h2>
              <span class="badge badge-info">{workers().length} registered</span>
            </div>
            <div
              tabindex="0"
              role="region"
              aria-labelledby="workers-table-caption"
              class="table-wrapper"
            >
              <table>
                <caption id="workers-table-caption">
                  Live worker heartbeats, convergence, and canary assignment
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Worker</th>
                    <th scope="col">Group</th>
                    <th scope="col">Status</th>
                    <th scope="col">Bundle</th>
                    <th scope="col">Ingested</th>
                    <th scope="col">Shards</th>
                  </tr>
                </thead>
                <tbody>
                  <Show
                    when={workers().length > 0}
                    fallback={
                      <tr>
                        <td colspan="6" class="empty-state">
                          No worker nodes registered yet. Set <code>[control_plane] enabled = true</code> on workers to attach.
                        </td>
                      </tr>
                    }
                  >
                    <For each={workers()}>
                      {(w) => (
                        <tr>
                          <th scope="row">{w.worker_id}</th>
                          <td>{w.group}</td>
                          <td>
                            <span
                              class={
                                w.status === 'healthy' ? 'badge badge-ok' : 'badge badge-danger'
                              }
                            >
                              {w.status}
                            </span>
                          </td>
                          <td class="num-cell">
                            v{w.applied_version} / v{w.target_version}{' '}
                            <Show when={w.canary_assigned}>
                              <span class="badge badge-warn">canary</span>
                            </Show>
                          </td>
                          <td class="num-cell">
                            {fmtNumber(w.logs_ingested + w.spans_ingested)}
                          </td>
                          <td class="num-cell">{w.cpu_shards}</td>
                        </tr>
                      )}
                    </For>
                  </Show>
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </Show>

      <dialog
        ref={groupDialogRef}
        aria-labelledby="new-group-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form class="dialog-inner" onSubmit={(e) => void createGroup(e)}>
          <h1 id="new-group-title" class="dialog-title">
            Create Worker Group
          </h1>
          <div class="field">
            <label for="new-group-name">Group Name</label>
            <input
              id="new-group-name"
              class="input"
              required
              placeholder="prod-us-east"
              value={newGroupName()}
              onInput={(e) => setNewGroupName(e.currentTarget.value)}
            />
          </div>
          <div class="field">
            <label for="new-group-desc">Description</label>
            <input
              id="new-group-desc"
              class="input"
              placeholder="Primary production telemetry cluster"
              value={newGroupDesc()}
              onInput={(e) => setNewGroupDesc(e.currentTarget.value)}
            />
          </div>
          <div class="dialog-actions">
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
        aria-labelledby="upload-bundle-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form class="dialog-inner" onSubmit={(e) => void uploadBundle(e)}>
          <h1 id="upload-bundle-title" class="dialog-title">
            Upload Signed Bundle ({selectedGroup()})
          </h1>
          <div class="field">
            <label for="bundle-desc">Change Summary</label>
            <input
              id="bundle-desc"
              class="input"
              required
              value={bundleDesc()}
              onInput={(e) => setBundleDesc(e.currentTarget.value)}
            />
          </div>
          <div class="field">
            <label for="bundle-toml">Validated Hallow Policy TOML</label>
            <textarea
              id="bundle-toml"
              class="textarea code-input"
              rows={10}
              required
              value={bundleToml()}
              onInput={(e) => setBundleToml(e.currentTarget.value)}
            />
          </div>
          <div class="dialog-actions">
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
