import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount, untrack } from 'solid-js';
import {
  apiFetch,
  fmtAgeMs,
  fmtNumber,
  type OpAmpAgentRow,
  type OverviewStats,
  type WorkerRow,
} from '../../api';
import { groups, loadGroups, machinesText } from '../../changes';
import { addCollector, addMachine } from '../../components/AddMachine';
import { ask } from '../../components/AskDialog';
import { Empty, PageActions, Setting, Side } from '../../components/ui';
import {
  collectorState,
  filterMachines,
  groupNamesOf,
  machineFromSub,
  machineState,
  remoteConfigState,
  settingsVersionText,
} from '../../machines';
import { go, place } from '../../nav';
import { can, needs } from '../../session';
import '../../styles/machines.css';
import { CollectorSide, MachineSide } from './MachineSide';

interface MachinesViewProps {
  mode: () => 'leader' | 'standalone';
  overview: OverviewStats | null;
  onShowLogs: (workerId: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export default function MachinesView(props: MachinesViewProps) {
  const [workers, setWorkers] = createSignal<WorkerRow[]>([]);
  const [collectors, setCollectors] = createSignal<OpAmpAgentRow[]>([]);
  const [loaded, setLoaded] = createSignal(false);
  const [query, setQuery] = createSignal('');
  const [groupFilter, setGroupFilter] = createSignal('');
  const [pickedCollector, setPickedCollector] = createSignal('');

  async function refresh() {
    if (props.mode() !== 'leader') return;
    try {
      const [, wRes, oaRes] = await Promise.all([
        loadGroups(),
        apiFetch<{ workers: WorkerRow[] }>('/api/v1/workers'),
        apiFetch<{ agents: OpAmpAgentRow[] }>('/api/v1/opamp/agents').catch(() => null),
      ]);
      setWorkers(wRes.workers);
      if (oaRes) setCollectors(oaRes.agents ?? []);
      setLoaded(true);
    } catch (e) {
      props.onNotify(e instanceof Error ? e.message : String(e), true);
    }
  }

  createEffect(() => {
    if (props.mode() === 'leader') void untrack(refresh);
  });

  onMount(() => {
    const timer = window.setInterval(() => void refresh(), 5000);
    onCleanup(() => window.clearInterval(timer));
  });

  const selectedName = createMemo(() =>
    place().page === 'machines' ? machineFromSub(place().sub) : '',
  );
  const selectedWorker = createMemo(() =>
    selectedName() ? workers().find((w) => w.worker_id === selectedName()) ?? null : null,
  );
  const selectedCollector = createMemo(() =>
    !selectedName() && pickedCollector()
      ? collectors().find((c) => c.instance_uid === pickedCollector()) ?? null
      : null,
  );
  const sideOpen = () => Boolean(selectedName() || selectedCollector());

  const allGroups = createMemo(() =>
    groupNamesOf(
      groups().map((g) => g.name),
      workers(),
    ),
  );
  const visible = createMemo(() => filterMachines(workers(), query(), groupFilter()));

  function openMachine(id: string) {
    setPickedCollector('');
    go('machines', encodeURIComponent(id));
  }

  function openCollector(uid: string) {
    if (place().sub) go('machines');
    setPickedCollector(uid);
  }

  function closeSide() {
    setPickedCollector('');
    if (place().sub) go('machines');
  }

  function onRowKey(e: KeyboardEvent, run: () => void) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      run();
    }
  }

  const askRemove = (w: WorkerRow) =>
    ask({
      title: `Remove ${w.worker_id}?`,
      text: 'It leaves the list and its problems are closed. When it runs again and reports, it comes back.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/workers?id=${encodeURIComponent(w.worker_id)}`, {
          method: 'DELETE',
        });
        props.onNotify(`Removed ${w.worker_id}`);
        if (selectedName() === w.worker_id) go('machines');
        await refresh();
      },
    });

  const standaloneNote = () => {
    const ov = props.overview;
    if (!ov) return '';
    const parts: string[] = [];
    if (ov.dest_failures > 0) parts.push(`${fmtNumber(ov.dest_failures)} failed`);
    if (ov.dest_dlq_written > 0) parts.push(`${fmtNumber(ov.dest_dlq_written)} saved logs`);
    return parts.join(', ');
  };

  return (
    <>
      <PageActions>
        <Show when={props.mode() === 'leader'}>
          <button
            type="button"
            class="btn btn-primary"
            disabled={!can('admin')}
            title={needs('admin')}
            onClick={addMachine}
          >
            Add a machine
          </button>
        </Show>
      </PageActions>

      <Show
        when={props.mode() === 'leader'}
        fallback={
          <div class="with-side">
            <div class="side-main">
              <div class="part">
                <div class="card">
                  <Setting title="This machine" text="Running without a leader.">
                    <span class="row-nowrap">
                      <span class="dot dot-ok" />
                      <span>Healthy</span>
                    </span>
                  </Setting>
                  <Setting title="Hallow version">
                    <span class="num">{props.overview?.version || 'Not known'}</span>
                  </Setting>
                  <Setting
                    title="Logs received"
                    text={
                      (props.overview?.spans_ingested ?? 0) > 0
                        ? `${fmtNumber(props.overview!.spans_ingested)} spans received`
                        : undefined
                    }
                  >
                    <span class="num">{fmtNumber(props.overview?.logs_ingested ?? 0)}</span>
                  </Setting>
                  <Setting
                    title="Sent to destinations"
                    text={
                      standaloneNote() ? (
                        <span classList={{ bad: (props.overview?.dest_failures ?? 0) > 0 }}>
                          {standaloneNote()}
                        </span>
                      ) : undefined
                    }
                  >
                    <span class="num">{fmtNumber(props.overview?.dest_events_sent ?? 0)}</span>
                  </Setting>
                  <Setting title="Personal values hidden">
                    <span class="num">{fmtNumber(props.overview?.pii_redactions ?? 0)}</span>
                  </Setting>
                  <Setting title="Live logs">
                    <button type="button" class="btn btn-xs" onClick={() => go('logs')}>
                      Show its logs
                    </button>
                  </Setting>
                </div>
                <p class="muted">
                  This machine runs on its own. To manage several machines from one place, start{' '}
                  <code>hallow leader --bind 0.0.0.0:9095</code>.
                </p>
              </div>
            </div>
          </div>
        }
      >
        <div class="with-side" classList={{ 'is-open': sideOpen() }}>
          <div class="side-main">
            <div class="machines-bar">
              <label for="machines-filter" class="sr-only">
                Filter machines
              </label>
              <input
                id="machines-filter"
                type="search"
                class="input machines-search"
                placeholder="Filter machines"
                autocomplete="off"
                spellcheck={false}
                value={query()}
                onInput={(e) => setQuery(e.currentTarget.value)}
              />
              <label for="machines-group" class="sr-only">
                Group
              </label>
              <select
                id="machines-group"
                class="select"
                onChange={(e) => setGroupFilter(e.currentTarget.value)}
              >
                <option value="" selected={groupFilter() === ''}>
                  All groups
                </option>
                <For each={allGroups()}>
                  {(g) => (
                    <option value={g} selected={groupFilter() === g}>
                      {g}
                    </option>
                  )}
                </For>
              </select>
              <span class="machines-count">
                {visible().length === workers().length
                  ? machinesText(workers().length)
                  : `${visible().length} of ${machinesText(workers().length)}`}
              </span>
              <button type="button" class="btn btn-xs" onClick={() => void refresh()}>
                Refresh
              </button>
            </div>

            <div class="card">
              <Show
                when={workers().length > 0 || !loaded()}
                fallback={
                  <Empty
                    title="No machine has reported in yet"
                    text="Add a machine to collect logs and manage its settings from here."
                  />
                }
              >
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Name</th>
                        <th scope="col">Group</th>
                        <th scope="col">State</th>
                        <th scope="col">Hallow</th>
                        <th scope="col">Settings</th>
                        <th scope="col" class="cell-num">
                          Logs received
                        </th>
                        <th scope="col" class="cell-num">
                          Last seen
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      <For
                        each={visible()}
                        fallback={
                          <tr>
                            <td colspan="7" class="empty">
                              {loaded() ? 'No machines match this filter.' : 'Loading…'}
                            </td>
                          </tr>
                        }
                      >
                        {(w) => {
                          const state = () => machineState(w);
                          return (
                            <tr
                              class="is-link"
                              tabindex={0}
                              aria-selected={selectedName() === w.worker_id}
                              onClick={() => openMachine(w.worker_id)}
                              onKeyDown={(e) => onRowKey(e, () => openMachine(w.worker_id))}
                            >
                              <th scope="row">{w.worker_id}</th>
                              <td>{w.group}</td>
                              <td>
                                <span class="row-nowrap">
                                  <span class={`dot ${state().dot}`} />
                                  <span title={w.last_reload_error || undefined}>
                                    {state().text}
                                  </span>
                                </span>
                              </td>
                              <td class="num">
                                <span class="row-nowrap">
                                  {w.hallow_version}
                                  <Show when={w.upgrade.state === 'failed'}>
                                    <span class="tag tag-danger" title={w.upgrade.why}>
                                      Update failed
                                    </span>
                                  </Show>
                                </span>
                              </td>
                              <td>
                                <span class="row-nowrap">
                                  <span>{settingsVersionText(w)}</span>
                                  <Show when={w.canary_assigned}>
                                    <span class="tag">Trial</span>
                                  </Show>
                                </span>
                              </td>
                              <td class="cell-num">
                                {fmtNumber(w.logs_ingested + w.spans_ingested)}
                              </td>
                              <td class="cell-num muted">{fmtAgeMs(w.last_seen_age_ms)} ago</td>
                            </tr>
                          );
                        }}
                      </For>
                    </tbody>
                  </table>
                </div>
              </Show>
            </div>

            <Show when={collectors().length > 0}>
              <h3 class="group-title">OpenTelemetry collectors</h3>
              <div class="card">
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Name</th>
                        <th scope="col">Host</th>
                        <th scope="col">State</th>
                        <th scope="col">Settings</th>
                        <th scope="col" class="cell-num">
                          Last seen
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={collectors()}>
                        {(agent) => {
                          const st = () => collectorState(agent);
                          const rc = () => remoteConfigState(agent.remote_config_status);
                          const osArch = () =>
                            [agent.os_type, agent.host_arch].filter(Boolean).join('/');
                          return (
                            <tr
                              class="is-link"
                              tabindex={0}
                              aria-selected={pickedCollector() === agent.instance_uid}
                              onClick={() => openCollector(agent.instance_uid)}
                              onKeyDown={(e) => onRowKey(e, () => openCollector(agent.instance_uid))}
                            >
                              <th scope="row">
                                <span class="row-nowrap">
                                  <span>{agent.service_name || 'otel-collector'}</span>
                                  <Show when={agent.service_version}>
                                    <span class="tag">{agent.service_version}</span>
                                  </Show>
                                </span>
                              </th>
                              <td class="muted">
                                {[agent.host_name, osArch()].filter(Boolean).join(', ') || '—'}
                              </td>
                              <td>
                                <span class="row-nowrap">
                                  <span class={`dot ${st().dot}`} />
                                  <span title={agent.last_error || undefined}>{st().text}</span>
                                </span>
                              </td>
                              <td>
                                <span class={rc().cls} title={agent.remote_config_error || undefined}>
                                  {rc().label}
                                </span>
                              </td>
                              <td class="cell-num muted">
                                {fmtAgeMs(agent.last_seen_age_ms)} ago
                              </td>
                            </tr>
                          );
                        }}
                      </For>
                    </tbody>
                  </table>
                </div>
              </div>
            </Show>

            <div class="machines-foot">
              <span>
                Using OpenTelemetry collectors?{' '}
                <button type="button" class="link-btn" onClick={addCollector}>
                  How to connect one
                </button>
              </span>
              <button
                type="button"
                class="link-btn"
                onClick={() => go('settings', 'updates')}
              >
                Groups and updates
              </button>
            </div>
          </div>

          <Show when={selectedWorker()}>
            {(w) => (
              <MachineSide
                worker={w()}
                onShowLogs={props.onShowLogs}
                onRemove={askRemove}
                onClose={closeSide}
              />
            )}
          </Show>
          <Show when={selectedName() && loaded() && !selectedWorker()}>
            <Side title={selectedName()} onClose={closeSide}>
              <p class="muted">No machine with this name is reporting right now.</p>
            </Side>
          </Show>
          <Show when={selectedCollector()}>
            {(agent) => <CollectorSide agent={agent()} onClose={closeSide} />}
          </Show>
        </div>
      </Show>
    </>
  );
}
