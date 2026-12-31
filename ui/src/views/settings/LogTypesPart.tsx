import { For, Show, createResource, createSignal, onCleanup } from 'solid-js';
import { apiFetch, fmtNumber, type LogTypes } from '../../api';
import { ListSetting, PartHead, SwitchSetting } from '../../components/ui';
import { can, needs } from '../../session';
import { put, setting } from '../../settings';

const EVERY_MS = 10_000;
const FIRST = 12;
const at = (key: string) => ['log_types', key];

/** Which types of logs come in, and what Hallow makes of them */
export default function LogTypesPart(props: { leader: boolean }) {
  const [all, setAll] = createSignal(false);
  const [found, { refetch }] = createResource(() =>
    apiFetch<LogTypes>('/api/v1/log-types').catch(() => undefined),
  );
  const timer = window.setInterval(() => void refetch(), EVERY_MS);
  onCleanup(() => window.clearInterval(timer));

  const isOn = () => setting(at('enabled'), false);
  const off = () => !can('editor') || !isOn();
  const types = () => found.latest?.types ?? [];
  const others = () => {
    const { unknown = 0, unclear = 0 } = found.latest ?? {};
    return [
      unknown > 0 && `${fmtNumber(unknown)} logs are of no known type`,
      unclear > 0 && `${fmtNumber(unclear)} fit more than one`,
    ]
      .filter(Boolean)
      .join(', and ');
  };

  return (
    <div class="part">
      <PartHead
        title="Log types"
        text={`Hallow knows ${found.latest?.known_types ?? 'many'} types of logs, such as those of nginx, PostgreSQL and Cisco firewalls, and makes fields of their text.`}
      />
      <div class="card">
        <SwitchSetting
          title="Find the type of each log"
          text="Then you can search and cut by its fields, such as the status of a request."
          value={isOn()}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) => put('log-types', at('enabled'), v, false, `Log types ${v ? 'on' : 'off'}`)}
        />
        <Show when={isOn()}>
          <ListSetting
            title="Only these types"
            text="Empty looks for all of them."
            value={setting<string[]>(at('allow'), [])}
            placeholder="nginx-access"
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) => put('log-types', at('allow'), v, [], 'Which types are looked for')}
          />
          <SwitchSetting
            title="Also with the names of OCSF"
            text="The names that security tools share."
            value={setting(at('ocsf'), false)}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) => put('log-types', at('ocsf'), v, false, `Names of OCSF ${v ? 'on' : 'off'}`)}
          />
          <SwitchSetting
            title="Keep only the message as text"
            text="The rest of the line is in the fields already."
            value={setting(at('replace_body'), false)}
            disabled={off()}
            hint={needs('editor')}
            onChange={(v) =>
              put('log-types', at('replace_body'), v, false, `${v ? 'Only the message' : 'The whole line'} stays as text`)
            }
          />
        </Show>
      </div>

      <Show when={isOn() && types().length > 0}>
        <div class="card">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Found so far</th>
                  <Show when={props.leader}>
                    <th scope="col" class="cell-num">
                      Machines
                    </th>
                  </Show>
                  <th scope="col" class="cell-num">
                    Logs
                  </th>
                </tr>
              </thead>
              <tbody>
                <For each={types().slice(0, all() ? undefined : FIRST)}>
                  {(t) => (
                    <tr>
                      <th scope="row">{t.name}</th>
                      <Show when={props.leader}>
                        <td class="cell-num">{fmtNumber(t.machines)}</td>
                      </Show>
                      <td class="cell-num">{fmtNumber(t.logs)}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
          <Show when={others() || (!all() && types().length > FIRST)}>
            <div class="look-foot">
              <span class="muted">{others()}</span>
              <Show when={!all() && types().length > FIRST}>
                <button type="button" class="btn btn-xs" onClick={() => setAll(true)}>
                  Show all {types().length}
                </button>
              </Show>
            </div>
          </Show>
        </div>
      </Show>
    </div>
  );
}
