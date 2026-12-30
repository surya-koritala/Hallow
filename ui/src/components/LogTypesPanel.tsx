import { For, Show, createSignal, onCleanup } from 'solid-js';
import { apiFetch, fmtNumber, type LogTypes } from '../api';
import { askChange } from '../changes';
import { withLogTypes } from '../connections';
import { can, needs } from '../session';

const EVERY_MS = 10_000;

/** Which types of logs come in, and the switch for them. */
export default function LogTypesPanel(props: { onLeader: boolean }) {
  const [known, setKnown] = createSignal<LogTypes | null>(null);
  const [all, setAll] = createSignal(false);

  async function load() {
    try {
      setKnown(await apiFetch<LogTypes>('/api/v1/log-types'));
    } catch {
      // The page says so when nothing answers.
    }
  }
  void load();
  const timer = setInterval(() => void load(), EVERY_MS);
  onCleanup(() => clearInterval(timer));

  const rows = () => known()?.types.slice(0, all() ? undefined : 10) ?? [];
  const isOn = () => (known()?.machines_on ?? 0) > 0;
  const isOnEverywhere = () => isOn() && known()!.machines_on === known()!.machines;

  function turn(on: boolean) {
    askChange({
      title: on ? 'Find the type of each log?' : 'Stop finding the type of each log?',
      change: (now) => withLogTypes(now, on),
      description: `Log types ${on ? 'on' : 'off'}`,
      onSent: () => void load(),
    });
  }

  /** What happens to logs without a type. */
  const others = () => {
    const { unknown, unclear } = known()!;
    const parts = [
      unknown > 0 ? `${fmtNumber(unknown)} of no known type` : '',
      unclear > 0 ? `${fmtNumber(unclear)} that fit more than one type` : '',
    ].filter(Boolean);
    if (parts.length === 0) return '';
    return `${rows().length > 0 ? 'Also ' : ''}${parts.join(' and ')}. These stay as they are.`;
  };

  return (
    <Show when={known()}>
      {(k) => (
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2 id="log-types-heading" class="panel-title">
                Log types
              </h2>
              <span class="muted">
                {isOn()
                  ? 'The text of these logs also becomes fields, such as the status of a request. Counted since Hallow started or this was changed.'
                  : `Hallow knows ${k().known_types} types of logs, such as those of nginx, PostgreSQL and Cisco firewalls. It can make fields of their text, such as the status of a request.`}
              </span>
            </div>
            <div class="row">
              <Show when={!isOnEverywhere()}>
                <button
                  type="button"
                  class="btn"
                  disabled={!can('editor')}
                  title={needs('editor')}
                  onClick={() => turn(true)}
                >
                  Turn on
                </button>
              </Show>
              <Show when={isOn()}>
                <button
                  type="button"
                  class="btn"
                  disabled={!can('editor')}
                  title={needs('editor')}
                  onClick={() => turn(false)}
                >
                  Turn off
                </button>
              </Show>
            </div>
          </div>
          <Show when={isOn()}>
            <Show when={!isOnEverywhere()}>
              <p class="muted">
                On for {k().machines_on} of {k().machines} machines.
              </p>
            </Show>
            <Show when={rows().length > 0} fallback={<p class="muted">No logs of a known type yet.</p>}>
              <div
                tabindex="0"
                role="region"
                aria-labelledby="log-types-heading"
                class="table-region"
              >
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Type</th>
                      <Show when={props.onLeader}>
                        <th scope="col">Machines</th>
                      </Show>
                      <th scope="col">Logs</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={rows()}>
                      {(row) => (
                        <tr>
                          <th scope="row">{row.name}</th>
                          <Show when={props.onLeader}>
                            <td class="num">{fmtNumber(row.machines)}</td>
                          </Show>
                          <td class="num">{fmtNumber(row.logs)}</td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
              </div>
            </Show>
            <Show when={!all() && k().types.length > 10}>
              <button type="button" class="btn btn-xs" onClick={() => setAll(true)}>
                Show all {k().types.length}
              </button>
            </Show>
            <Show when={others()}>
              <p class="muted">{others()}</p>
            </Show>
          </Show>
        </section>
      )}
    </Show>
  );
}
