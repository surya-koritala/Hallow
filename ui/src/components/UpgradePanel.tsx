import { For, Show, createMemo } from 'solid-js';
import { apiFetch, type GroupUpgrade, type Upgrades, type WorkerRow } from '../api';
import { upgradeBlocked, upgradeDetail, upgradeTitle } from '../machines';
import { can, needs } from '../session';
import { ask } from './AskDialog';
import { Setting } from './ui';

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

  const dotOf = (g: GroupUpgrade) =>
    g.state === 'stopped' && g.machine
      ? 'dot-danger'
      : g.state === 'running'
        ? 'dot-ok'
        : 'dot-muted';

  return (
    <div class="card">
      <Show
        when={groups().length > 0}
        fallback={
          <Setting
            title={version() ? `Hallow ${version()}` : 'Hallow version'}
            text={
              props.workers.length === 0
                ? 'No machine has reported in yet.'
                : 'All machines run the same version as this leader.'
            }
          >
            <Show when={props.workers.length > 0}>
              <span class="row-nowrap">
                <span class="dot dot-ok" />
                Up to date
              </span>
            </Show>
          </Setting>
        }
      >
        <Setting title={`Hallow ${version()}`} text="The version of this leader." />
        <For each={groups()}>
          {(g) => {
            const detail = () => upgradeDetail(g, props.workers, version());
            const blocked = () => upgradeBlocked(g, props.workers);
            return (
              <Setting
                title={upgradeTitle(g)}
                text={
                  detail() || blocked().length > 0 ? (
                    <>
                      <Show when={detail()}>
                        <span role="status">{detail()}</span>
                      </Show>
                      <For each={blocked()}>
                        {([why, ids]) => (
                          <span class="setting-line">
                            Not from here: {ids.join(', ')}. {why}
                          </span>
                        )}
                      </For>
                    </>
                  ) : undefined
                }
              >
                <span class={`dot ${dotOf(g)}`} />
                <Show
                  when={g.state === 'running'}
                  fallback={
                    <Show when={g.waiting + g.failed > 0}>
                      <button
                        type="button"
                        class="btn btn-xs"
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
                    class="btn btn-xs"
                    disabled={!can('operator')}
                    title={needs('operator')}
                    onClick={() => void stop(g)}
                  >
                    Stop
                  </button>
                </Show>
              </Setting>
            );
          }}
        </For>
      </Show>
    </div>
  );
}
