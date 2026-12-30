import { For, Show, createMemo } from 'solid-js';
import { apiFetch, type GroupUpgrade, type Upgrades, type WorkerRow } from '../api';
import { can, needs } from '../session';
import { ask } from './AskDialog';

const machines = (n: number) => `${n} ${n === 1 ? 'machine' : 'machines'}`;

/** Groups whose machines run another version of Hallow than the leader. */
export default function UpgradePanel(props: {
  upgrades: Upgrades | null;
  workers: WorkerRow[];
  onChanged: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const version = () => props.upgrades?.version ?? '';
  const groups = createMemo(() =>
    (props.upgrades?.groups ?? []).filter((g) => g.waiting + g.busy + g.failed + g.blocked > 0),
  );
  const those = (g: GroupUpgrade, state: WorkerRow['upgrade']['state']) =>
    props.workers.filter((w) => w.group === g.group && w.upgrade.state === state);

  function title(g: GroupUpgrade): string {
    const able = g.done + g.waiting + g.busy + g.failed;
    if (g.state === 'running') return `${g.group}: ${g.done} of ${machines(able)} upgraded`;
    if (g.state === 'stopped') return `The upgrade of ${g.group} stopped`;
    const old = g.waiting + g.failed + g.blocked;
    return `${g.group}: ${machines(old)} ${old === 1 ? 'runs' : 'run'} an older version`;
  }

  function detail(g: GroupUpgrade): string {
    if (g.state === 'stopped') return g.machine ? `${g.machine}: ${g.why}` : g.why;
    const names = (is: boolean) =>
      those(g, 'busy')
        .filter((w) => (w.hallow_version === version()) === is)
        .map((w) => w.worker_id)
        .join(', ');
    const parts = [];
    if (names(false)) parts.push(`Changing now: ${names(false)}.`);
    if (names(true)) parts.push(`Checking that it works: ${names(true)}.`);
    if (parts.length === 0 && g.state === 'running' && g.done > 0 && g.waiting > 0) {
      parts.push('The next ones follow after a minute without problems.');
    }
    return parts.join(' ');
  }

  /** Reasons with the machines that have them. */
  const blocked = (g: GroupUpgrade) => {
    const reasons = new Map<string, string[]>();
    for (const w of those(g, 'blocked')) {
      reasons.set(w.upgrade.why, [...(reasons.get(w.upgrade.why) ?? []), w.worker_id]);
    }
    return [...reasons];
  };

  const askStart = (g: GroupUpgrade) =>
    ask({
      title: `Upgrade ${g.group} to ${version()}?`,
      text: 'One machine goes first. When it has worked for a minute, the others follow, a quarter at a time. A machine where it does not work goes back by itself, and the upgrade stops.',
      action: 'Upgrade',
      run: async () => {
        await apiFetch('/api/v1/upgrades', {
          method: 'POST',
          body: JSON.stringify({ group: g.group }),
        });
        props.onNotify(`The upgrade of ${g.group} has begun`);
        props.onChanged();
      },
    });

  async function stop(g: GroupUpgrade) {
    try {
      await apiFetch(`/api/v1/upgrades?group=${encodeURIComponent(g.group)}`, { method: 'DELETE' });
      props.onNotify(`The upgrade of ${g.group} has stopped`);
      props.onChanged();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  return (
    <Show when={groups().length > 0}>
      <section class="panel" aria-labelledby="upgrade-title">
        <div class="panel-head">
          <h2 id="upgrade-title" class="panel-title">
            Hallow {version()}
          </h2>
          <span class="muted">The version of this leader</span>
        </div>
        <ul class="alert-list">
          <For each={groups()}>
            {(g) => (
              <li class="alert-line">
                <span
                  class={`dot ${g.state === 'stopped' && g.machine ? 'dot-danger' : g.state === 'running' ? 'dot-ok' : 'dot-muted'}`}
                />
                <div class="alert-text">
                  <strong>{title(g)}</strong>
                  <Show when={detail(g)}>
                    <span class="muted" role="status">
                      {detail(g)}
                    </span>
                  </Show>
                  <For each={blocked(g)}>
                    {([why, ids]) => (
                      <span class="muted">
                        Not from here: {ids.join(', ')}. {why}
                      </span>
                    )}
                  </For>
                </div>
                <div class="row-nowrap">
                  <Show
                    when={g.state === 'running'}
                    fallback={
                      <Show when={g.waiting + g.failed > 0}>
                        <button
                          type="button"
                          class="btn"
                          disabled={!can('editor')}
                          title={needs('editor')}
                          onClick={() => askStart(g)}
                        >
                          {g.state !== 'stopped'
                            ? `Upgrade to ${version()}`
                            : g.machine
                              ? 'Try again'
                              : 'Go on'}
                        </button>
                      </Show>
                    }
                  >
                    <button
                      type="button"
                      class="btn"
                      disabled={!can('operator')}
                      title={needs('operator')}
                      onClick={() => void stop(g)}
                    >
                      Stop
                    </button>
                  </Show>
                </div>
              </li>
            )}
          </For>
        </ul>
      </section>
    </Show>
  );
}
