import { For, Show, createEffect, createSignal, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgeMs,
  fmtNumber,
  type WorkerGroup,
  type WorkerRow,
} from '../api';
import { DiffCodeView } from '../components/CodeView';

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

export default function FleetView(props: FleetViewProps) {
  const [groups, setGroups] = createSignal<WorkerGroup[]>([]);
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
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

  createEffect(() => {
    const staged = props.stagedBundle?.();
    if (staged) {
      setBundleToml(staged.toml);
      setBundleDesc(staged.desc);
      props.onClearStaged?.();
      window.setTimeout(() => bundleDialogRef?.showModal(), 40);
    }
  });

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

  return (
    <>
      <Show
        when={props.mode() === 'leader'}
        fallback={
          <div class="panel">
            <div class="empty">
              Standalone worker mode. Run <code>hallow leader --bind 0.0.0.0:9095</code> to coordinate multi-node worker groups, HMAC-signed bundles, and progressive canary rollouts.
            </div>
          </div>
        }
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

        {/* Full-Width Worker Fleet Matrix */}
        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Worker Fleet ({workers().length})</h2>
            <span class="muted">Live heartbeats &amp; bundle convergence</span>
          </div>
          <div class="table-wrap">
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
