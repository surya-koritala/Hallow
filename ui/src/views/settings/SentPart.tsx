import { For, Show, createResource, onCleanup } from 'solid-js';
import { apiFetch } from '../../api';
import { group } from '../../changes';
import { ConnectorIcon, getConnectorInfo, iconOf } from '../../components/ConnectorIcon';
import { ListSetting, PartHead, PickSetting, TimeSetting } from '../../components/ui';
import {
  entryIn,
  KEPT,
  whichLogs,
  whichText,
  withWhich,
  type Connection,
  type Which,
} from '../../connections';
import { go } from '../../nav';
import { percentText, sizeText, type GroupSavings } from '../../savings';
import { can, needs } from '../../session';
import { change, put, saved, setting, staged } from '../../settings';

const EVERY_MS = 10_000;

const CHOICES: [string, string, Which][] = [
  ['all', 'Everything', { only: 'all', names: '', onlyNew: false }],
  ['new', 'Only what is new', { only: 'all', names: '', onlyNew: true }],
  ['errors', 'Only errors', { only: 'errors', names: '', onlyNew: false }],
];

/** What each tool gets, and what counts as new */
export default function SentPart(props: { leader: boolean; connections: Connection[] }) {
  const [measured, { refetch }] = createResource(() =>
    apiFetch<{ groups: GroupSavings[] }>('/api/v1/savings').catch(() => undefined),
  );
  const timer = window.setInterval(() => void refetch(), EVERY_MS);
  onCleanup(() => window.clearInterval(timer));

  const mine = () =>
    props.connections.filter(
      (c) => (!props.leader || c.group === group()) && (c.machines.length > 0),
    );
  const numbers = () =>
    measured.latest?.groups.find((g) => !props.leader || g.group === group());
  const got = (name: string) => numbers()?.destinations.find((d) => d.name === name);

  /** Machines of a leader can have connections in their own files. The leader does not know those. */
  const isOurs = (name: string) => {
    const now = staged();
    return !props.leader || (now !== null && entryIn(now, name) !== undefined);
  };
  const which = (name: string): Which => {
    const now = staged();
    try {
      return now ? whichLogs(now, name) : KEPT;
    } catch {
      return KEPT;
    }
  };
  const chosen = (name: string) => {
    if (!isOurs(name)) return 'own';
    const w = which(name);
    return CHOICES.find(([, , c]) => c.only === w.only && c.onlyNew === w.onlyNew)?.[0] ?? 'own';
  };
  function pick(name: string, id: string) {
    const choice = CHOICES.find(([key]) => key === id);
    const now = saved();
    if (!choice || !now) return;
    change({
      id: `which.${name}`,
      section: 'sent',
      text: `${name} gets ${choice[1].toLowerCase()}`,
      apply: (toml) => withWhich({ ...now, config_toml: toml }, name, name, choice[2]).config_toml ?? toml,
    });
  }

  const someNew = () => mine().some((c) => isOurs(c.name) && which(c.name).onlyNew);
  /** Without a safe copy, Hallow sends everything. */
  const copyIsSafe = () =>
    setting(['cold_tap', 'enabled'], false) &&
    setting(['cold_tap', 'spool_dir'], '') !== '' &&
    setting(['cold_tap', 'on_backpressure'], 'block') !== 'drop';

  return (
    <div class="part">
      <PartHead
        title="What gets sent"
        text="Every log goes to your full copy. Here you choose what also goes to the tools you pay for."
      />

      <Show when={someNew() && !copyIsSafe()}>
        <p class="note-warn">
          Everything is still sent, because there is no full copy that keeps every log.{' '}
          <button type="button" class="link-btn" onClick={() => go('settings', 'full-copy')}>
            Set up the full copy
          </button>
        </p>
      </Show>

      <div class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Tool</th>
                <th scope="col">It gets</th>
                <th scope="col" class="cell-num">
                  Comes in
                </th>
                <th scope="col" class="cell-num">
                  Sent
                </th>
                <th scope="col" class="cell-num">
                  Less
                </th>
              </tr>
            </thead>
            <tbody>
              <For
                each={mine()}
                fallback={
                  <tr>
                    <td colspan="5" class="empty">
                      Logs go nowhere yet.{' '}
                      <button type="button" class="link-btn" onClick={() => go('connections')}>
                        Add a connection
                      </button>
                    </td>
                  </tr>
                }
              >
                {(c) => {
                  const d = () => got(c.name);
                  const all = () => numbers()?.bytes_a_day ?? 0;
                  const less = () => (d() && all() > 0 ? Math.max(0, 1 - d()!.bytes / all()) : 0);
                  return (
                    <tr>
                      <th scope="row">
                        <span class="tool-cell">
                          <ConnectorIcon kind={iconOf(c.kind, c.endpoint)} size={26} />
                          <span title={getConnectorInfo(c.kind, c.endpoint).name}>{c.name}</span>
                        </span>
                      </th>
                      <td>
                        <select
                          class="select"
                          style={{ 'inline-size': '180px' }}
                          aria-label={`What ${c.name} gets`}
                          disabled={!can('editor') || !saved() || !isOurs(c.name)}
                          title={
                            isOurs(c.name) ? needs('editor') : 'It is in the settings file of the machine.'
                          }
                          onChange={(e) => pick(c.name, e.currentTarget.value)}
                        >
                          <For each={CHOICES}>
                            {([id, text]) => (
                              <option value={id} selected={chosen(c.name) === id}>
                                {text}
                              </option>
                            )}
                          </For>
                          <Show when={chosen(c.name) === 'own'}>
                            <option value="own" selected disabled>
                              {isOurs(c.name)
                                ? whichText(which(c.name)) || 'Own routes'
                                : 'Set on the machine'}
                            </option>
                          </Show>
                        </select>
                      </td>
                      <Show
                        when={d() && all() > 0}
                        fallback={
                          <td colspan="3" class="cell-num muted">
                            Not measured yet
                          </td>
                        }
                      >
                        <td class="cell-num">{sizeText(all())} a day</td>
                        <td class="cell-num">{sizeText(d()!.bytes)} a day</td>
                        <td class="cell-num" classList={{ saved: less() >= 0.005, muted: less() < 0.005 }}>
                          {less() < 0.995 ? percentText(less()) : `${(less() * 100).toFixed(1)}%`}
                        </td>
                      </Show>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
      </div>

      <h3 class="group-title">For tools that get only what is new</h3>
      <div class="card">
        <PickSetting
          title="Always send"
          text="These go out at once, also when they repeat."
          value={setting(['logs', 'always_send_severity'], 13)}
          options={[
            [13, 'Warnings and errors'],
            [17, 'Errors'],
            [9, 'All but debug logs'],
            [0, 'Nothing special'],
          ]}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) =>
            put('sent', ['logs', 'always_send_severity'], v, 13, 'What is always sent')
          }
        />
        <TimeSetting
          title="A log is new again after"
          text="When nothing like it came for this long."
          value={setting(['logs', 'quiet_after'], '10m')}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) =>
            put('sent', ['logs', 'quiet_after'], v, '10m', `A log is new again after ${v}`)
          }
        />
        <ListSetting
          title="Never hold back"
          text="Logs that a dashboard or an alert needs, whatever they are."
          value={setting<string[]>(['logs', 'always_send'], [])}
          placeholder={'service == "payments"'}
          disabled={!can('editor')}
          hint={needs('editor')}
          onChange={(v) => put('sent', ['logs', 'always_send'], v, [], 'What is never held back')}
        />
      </div>
    </div>
  );
}
