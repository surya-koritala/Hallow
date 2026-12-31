import { For, Show, createSignal, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgoNs,
  fmtDateTimeNs,
  type GitOpsStatus,
  type Upgrades,
  type WorkerRow,
} from '../../api';
import { askChange, group, groups, loadGroups, machinesText, setGroup } from '../../changes';
import { closeOutside } from '../../components/dialogs';
import UpgradePanel from '../../components/UpgradePanel';
import { PartHead, Setting } from '../../components/ui';
import { gitOpsState } from '../../machines';
import { can, needs } from '../../session';
import '../../styles/machines.css';

/** Versions to show at first. */
const FEW = 5;

export default function UpdatesPart(props: {
  onChangeSettings: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [upgrades, setUpgrades] = createSignal<Upgrades | null>(null);
  const [gitops, setGitops] = createSignal<GitOpsStatus | null>(null);
  const [gitopsBusy, setGitopsBusy] = createSignal(false);
  const [allVersions, setAllVersions] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [newGroupName, setNewGroupName] = createSignal('');
  const [newGroupDesc, setNewGroupDesc] = createSignal('');
  let groupDialogRef: HTMLDialogElement | undefined;

  async function refresh() {
    try {
      const [, wRes, upRes, goRes] = await Promise.all([
        loadGroups(),
        apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
        apiFetch<Upgrades>('/api/v1/upgrades'),
        apiFetch<GitOpsStatus>('/api/v1/gitops/status').catch(() => null),
      ]);
      setWorkers(wRes.workers);
      setUpgrades(upRes);
      if (goRes) setGitops(goRes);
    } catch (e) {
      props.onNotify(e instanceof Error ? e.message : String(e), true);
    }
  }

  onMount(() => {
    void refresh();
    if (groupDialogRef) closeOutside(groupDialogRef);
    const timer = window.setInterval(() => void refresh(), 5000);
    onCleanup(() => window.clearInterval(timer));
  });

  const activeGroup = () => groups().find((g) => g.name === group());

  const shownVersions = () => {
    const all = [...(activeGroup()?.bundles ?? [])].reverse();
    return allVersions() ? all : all.slice(0, FEW);
  };

  /** Look at a version, compare changes, then send it to all machines or to some first. */
  const reviewVersion = (version: number) =>
    askChange({
      title: `Send version ${version}?`,
      change: { version },
      onSent: () => void refresh(),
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

  const groupSummary = (g: (ReturnType<typeof groups>)[number]) => {
    const parts = [
      // The leader writes one itself for groups that nobody described.
      /worker group$/.test(g.description) ? '' : g.description,
      machinesText(g.worker_count),
      g.active_version > 0 ? `version ${g.active_version}` : 'local file',
      g.canary_version > 0 ? `version ${g.canary_version} on ${g.canary_pct}%` : '',
    ];
    return parts.filter(Boolean).join(', ');
  };

  return (
    <div class="part">
      <PartHead
        title="Machines and updates"
        text="Groups, settings versions, updates of Hallow and Git."
      />

      <h3 class="group-title">Groups</h3>
      <div class="card">
        <For each={groups()}>
          {(g) => (
            <Setting title={g.name} text={groupSummary(g)}>
              <Show
                when={g.name === group()}
                fallback={
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() => {
                      setGroup(g.name);
                      setAllVersions(false);
                      void refresh();
                    }}
                  >
                    Select
                  </button>
                }
              >
                <span class="tag">Selected</span>
              </Show>
            </Setting>
          )}
        </For>
        <Setting title="Add a group" text="Machines of a group share one settings file.">
          <button
            type="button"
            class="btn btn-xs"
            disabled={!can('admin')}
            title={needs('admin')}
            onClick={() => groupDialogRef?.showModal()}
          >
            New group
          </button>
        </Setting>
      </div>

      <Show when={activeGroup()}>
        {(grp) => (
          <>
            <h3 class="group-title">Settings versions</h3>
            <div class="card">
              <Setting
                title={`Running on ${grp().name}`}
                text={
                  grp().canary_version > 0
                    ? `Version ${grp().canary_version} is on trial on ${grp().canary_pct}% of ${machinesText(grp().worker_count)}.`
                    : grp().active_version > 0
                      ? `Version ${grp().active_version} runs on ${machinesText(grp().worker_count)}.`
                      : 'Nothing was sent to these machines yet. They use the settings in their own files.'
                }
              >
                <Show when={grp().canary_version > 0}>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={!can('editor') || busy()}
                    title={needs('editor')}
                    onClick={() => void stopTrial()}
                  >
                    Stop trial
                  </button>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={!can('editor')}
                    title={needs('editor')}
                    onClick={() => reviewVersion(grp().canary_version)}
                  >
                    Send to more
                  </button>
                </Show>
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={!can('editor')}
                  title={needs('editor')}
                  onClick={() => props.onChangeSettings()}
                >
                  Change settings
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  onClick={() => void refresh()}
                >
                  Refresh
                </button>
              </Setting>

              <For each={shownVersions()}>
                {(b) => {
                  const isActive = () => b.version === grp().active_version;
                  const isTrial = () => b.version === grp().canary_version;
                  return (
                    <Setting
                      title={`Version ${b.version}`}
                      text={
                        <span class="updates-meta">
                          <span>{b.description || 'No description'}</span>
                          <span title={fmtDateTimeNs(b.created_ns)}>
                            {b.author}, {fmtAgoNs(b.created_ns).toLowerCase()}
                          </span>
                        </span>
                      }
                    >
                      <Show when={isActive()}>
                        <span class="tag">In use</span>
                      </Show>
                      <Show when={!isActive() && isTrial()}>
                        <span class="tag tag-warn">On trial</span>
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={!can('editor')}
                          title={needs('editor')}
                          onClick={() => reviewVersion(b.version)}
                        >
                          Send to more
                        </button>
                      </Show>
                      <Show when={!isActive() && !isTrial()}>
                        <button
                          type="button"
                          class="btn btn-xs"
                          disabled={!can('editor')}
                          title={needs('editor')}
                          onClick={() => reviewVersion(b.version)}
                        >
                          {b.version < grp().active_version ? 'Compare or go back' : 'Compare and send'}
                        </button>
                      </Show>
                    </Setting>
                  );
                }}
              </For>

              <Show when={!allVersions() && grp().bundles.length > FEW}>
                <Setting
                  title="Older versions"
                  text={`${grp().bundles.length - FEW} more in history.`}
                >
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() => setAllVersions(true)}
                  >
                    Show all {grp().bundles.length}
                  </button>
                </Setting>
              </Show>
            </div>
          </>
        )}
      </Show>

      <h3 class="group-title">Updates of Hallow</h3>
      <UpgradePanel
        upgrades={upgrades()}
        workers={workers()}
        onChanged={() => void refresh()}
        onNotify={props.onNotify}
      />

      <Show when={gitops()}>
        {(st) => {
          const state = () => gitOpsState(st());
          const repoText = () => {
            const parts = [
              st().provider,
              st().repo ? `${st().repo}, branch ${st().branch}` : '',
              st().remote_blob_sha ? st().remote_blob_sha.slice(0, 8) : '',
              st().last_sync_ns > 0 ? `last sync ${fmtDateTimeNs(st().last_sync_ns)}` : '',
            ];
            return parts.filter(Boolean).join(', ');
          };
          return (
            <>
              <h3 class="group-title">Git</h3>
              <div class="card">
                <Show
                  when={st().enabled}
                  fallback={
                    <Setting
                      title="Git sync"
                      text={
                        <>
                          Add a <code>[gitops]</code> section to the settings file of the leader to
                          keep rules in GitHub or GitLab.
                        </>
                      }
                    >
                      <span class="row-nowrap">
                        <span class="dot dot-muted" />
                        <span>Off</span>
                      </span>
                    </Setting>
                  }
                >
                  <Setting
                    title="Repository"
                    text={
                      <>
                        <span>{repoText()}</span>
                        <Show when={st().last_error}>
                          <span class="bad setting-line" role="alert">
                            {st().last_error}
                          </span>
                        </Show>
                      </>
                    }
                  >
                    <span class="row-nowrap" role="status" aria-live="polite">
                      <span class={`dot ${state().dot}`} />
                      <span>{state().text}</span>
                    </span>
                  </Setting>
                  <Setting
                    title="Sync"
                    text={`Compare, deploy from Git, or push the running settings of ${group()}.`}
                  >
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
                      class="btn btn-xs"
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
                  </Setting>
                </Show>
              </div>
            </>
          );
        }}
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
    </div>
  );
}
