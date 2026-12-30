import { For, Show, createMemo, createResource, createSignal } from 'solid-js';
import {
  apiFetch,
  fmtAgoNs,
  fmtDateTimeMs,
  fmtSpanMs,
  type AlertChannel,
  type AlertEvent,
  type ChannelKind,
} from '../api';
import { groups, loadGroups } from '../changes';
import AlertLine from '../components/AlertLine';
import { ask } from '../components/AskDialog';
import { ConnectorIcon } from '../components/ConnectorIcon';
import { can, needs } from '../session';

interface Program {
  id: ChannelKind;
  title: string;
  /** What the address is called there. Empty when it is always the same. */
  address: string;
  example: string;
  /** What the second secret is called. Empty when there is none. */
  key: string;
  help: string;
}

const PROGRAMS: Program[] = [
  {
    id: 'slack',
    title: 'Slack',
    address: 'Webhook address',
    example: 'https://hooks.slack.com/services/…',
    key: '',
    help: 'In Slack, add the app Incoming Webhooks to a channel and copy its address.',
  },
  {
    id: 'teams',
    title: 'Microsoft Teams',
    address: 'Workflow address',
    example: 'https://…',
    key: '',
    help: 'In Teams, open Workflows and pick the one that posts to a channel when a webhook request comes in.',
  },
  {
    id: 'pagerduty',
    title: 'PagerDuty',
    address: '',
    example: '',
    key: 'Integration key',
    help: 'In PagerDuty, add the integration Events API v2 to a service. The incident closes by itself when the problem is fixed.',
  },
  {
    id: 'alertmanager',
    title: 'Prometheus Alertmanager',
    address: 'Address',
    example: 'http://alertmanager:9093',
    key: 'Token (optional)',
    help: 'Your routes and silences there apply.',
  },
  {
    id: 'webhook',
    title: 'Webhook',
    address: 'Address',
    example: 'https://…',
    key: 'Token (optional)',
    help: 'Gets each problem as JSON, and once more when it is fixed.',
  },
];
const ICONS: Partial<Record<ChannelKind, string>> = { alertmanager: 'prometheus' };
const programOf = (kind: ChannelKind) => PROGRAMS.find((p) => p.id === kind) ?? PROGRAMS[4];

const MUTES = [
  { minutes: 60, title: 'For 1 hour' },
  { minutes: 480, title: 'For 8 hours' },
  { minutes: 1_440, title: 'For 1 day' },
  { minutes: 10_080, title: 'For 1 week' },
];

/** What was wrong, for the list of problems that are over. */
function whatWas(a: AlertEvent): string {
  const who = a.machines.length === 1 ? a.machines[0] : `${a.machines.length} machines`;
  switch (a.problem) {
    case 'machine':
      return `${who} did not report`;
    case 'destination':
      return `Nothing got through to ${a.destination}`;
    case 'refused':
      return `${a.destination} refused some logs`;
    case 'lost':
      return `Logs for ${a.destination} got lost`;
    case 'settings':
      return `${who} did not take the new settings`;
    case 'upgrade':
      return `The upgrade of ${a.group} stopped at ${who}`;
    case 'loop':
      return `${a.destination || 'An agent'} repeated the same call`;
  }
}

/** What is wrong, who hears about it, and what was wrong before. */
export default function AlertsView(props: {
  onLeader: boolean;
  /** Problems that are not fixed yet */
  open: AlertEvent[];
  onChanged: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  // Read again when a problem comes or goes
  const now = createMemo(() => props.onLeader && `${props.open.map((a) => a.id).join(' ')} `);
  const [channels, { refetch: loadChannels }] = createResource(
    now,
    async () => (await apiFetch<{ channels: AlertChannel[] }>('/api/v1/alerts/channels')).channels,
  );
  const [past] = createResource(
    now,
    async () => (await apiFetch<{ past: AlertEvent[] }>('/api/v1/alerts?past=1')).past,
  );

  const [busy, setBusy] = createSignal('');
  const [error, setError] = createSignal('');
  const [editing, setEditing] = createSignal<AlertChannel | null>(null);
  const [kind, setKind] = createSignal<ChannelKind>('slack');
  const [name, setName] = createSignal('');
  const [url, setUrl] = createSignal('');
  const [key, setKey] = createSignal('');
  const [allGroups, setAllGroups] = createSignal(true);
  const [picked, setPicked] = createSignal<string[]>([]);
  let dialog: HTMLDialogElement | undefined;

  const program = () => programOf(kind());
  /** A secret that is stored is never shown, and it stays when nothing is typed. */
  const keeps = () => editing()?.kind === kind();

  const send = (path: string, body: object) =>
    apiFetch(`/api/v1/alerts/${path}`, { method: 'POST', body: JSON.stringify(body) });

  async function run(id: string, work: () => Promise<unknown>, done: string) {
    setBusy(id);
    setError('');
    try {
      await work();
      if (done) props.onNotify(done);
      return true;
    } catch (err) {
      const text = err instanceof Error ? err.message : String(err);
      if (dialog?.open) setError(text);
      else props.onNotify(text, true);
      return false;
    } finally {
      setBusy('');
    }
  }

  const mute = (a: AlertEvent, minutes: number) =>
    void run(
      a.id,
      async () => {
        await send('mute', { id: a.id, minutes });
        props.onChanged();
      },
      '',
    );

  function openDialog(channel: AlertChannel | null) {
    setEditing(channel);
    setKind(channel?.kind ?? 'slack');
    setName(channel?.name ?? '');
    setUrl('');
    setKey('');
    setAllGroups(!channel?.groups.length);
    setPicked(channel?.groups ?? []);
    setError('');
    void loadGroups();
    dialog?.showModal();
  }

  const typed = () => ({
    id: editing()?.id ?? '',
    name: name().trim() || program().title,
    kind: kind(),
    url: url().trim(),
    key: key().trim(),
    groups: allGroups() ? [] : picked(),
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!allGroups() && picked().length === 0) {
      setError('Pick at least one group.');
      return;
    }
    if (await run('save', () => send('channels', typed()), `Saved ${typed().name}`)) {
      dialog?.close();
      void loadChannels();
    }
  }

  const askRemove = (c: AlertChannel) =>
    ask({
      title: `Remove ${c.name}?`,
      text: 'It gets no more messages, also not when a problem that it knows of is fixed.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/alerts/channels?id=${encodeURIComponent(c.id)}`, { method: 'DELETE' });
        await loadChannels();
      },
    });

  const secret = (
    id: string,
    label: () => string,
    value: () => string,
    set: (v: string) => void,
    example: () => string,
    needed: () => boolean,
  ) => (
    <div class="field">
      <label for={id}>{label()}</label>
      <input
        id={id}
        class="input"
        autocomplete="off"
        autocapitalize="none"
        spellcheck={false}
        required={needed() && !keeps()}
        placeholder={keeps() ? 'Leave empty to keep the one it has' : example()}
        value={value()}
        onInput={(e) => set(e.currentTarget.value)}
      />
    </div>
  );

  return (
    <Show
      when={props.onLeader}
      fallback={
        <section class="panel">
          <p class="empty">
            Alerts are found when machines are managed by <code>hallow leader</code>.
          </p>
        </section>
      }
    >
      <div class="stack">
        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Now</h2>
          </div>
          <Show
            when={props.open.length > 0}
            fallback={
              <p class="empty">
                No problems. A machine that goes silent or a destination that fails shows up here
                when it lasts longer than a moment.
              </p>
            }
          >
            <ul class="alert-list">
              <For each={props.open}>
                {(a) => (
                  <AlertLine alert={a}>
                    <Show
                      when={a.muted_until_ms}
                      fallback={
                        <select
                          class="select"
                          aria-label={`Mute: ${a.title}`}
                          disabled={!can('operator') || busy() === a.id}
                          title={needs('operator')}
                          onChange={(e) => mute(a, Number(e.currentTarget.value))}
                        >
                          <option value="">Mute</option>
                          <For each={MUTES}>
                            {(m) => <option value={m.minutes}>{m.title}</option>}
                          </For>
                        </select>
                      }
                    >
                      {(until) => (
                        <>
                          <span class="muted">
                            Muted by {a.muted_by} for {fmtSpanMs(until() - Date.now()) || '1 minute'}
                          </span>
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('operator') || busy() === a.id}
                            title={needs('operator')}
                            onClick={() => mute(a, 0)}
                          >
                            Unmute
                          </button>
                        </>
                      )}
                    </Show>
                  </AlertLine>
                )}
              </For>
            </ul>
          </Show>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Who hears about it</h2>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!can('admin')}
              title={needs('admin')}
              onClick={() => openDialog(null)}
            >
              Add a channel
            </button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Groups</th>
                  <th scope="col">Last message</th>
                  <th scope="col">
                    <span class="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={channels.latest ?? []}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        Nobody yet. Add Slack, Teams, PagerDuty, Alertmanager or a webhook.
                      </td>
                    </tr>
                  }
                >
                  {(c) => (
                    <tr>
                      <th scope="row">
                        <div class="conn-cell">
                          <ConnectorIcon kind={ICONS[c.kind] ?? c.kind} size={36} />
                          <div class="conn-cell-meta">
                            <span class="conn-cell-name">{c.name}</span>
                            <span class="conn-cell-sub">{c.address}</span>
                          </div>
                        </div>
                      </th>
                      <td>{c.groups.length > 0 ? c.groups.join(', ') : 'All groups'}</td>
                      <td>
                        <Show when={c.error} fallback={fmtAgoNs(c.sent_ms * 1e6)}>
                          <span class="bad">Not delivered: {c.error}</span>
                        </Show>
                      </td>
                      <td class="cell-end">
                        <span class="row-nowrap">
                          <button
                            type="button"
                            class="btn btn-xs"
                            disabled={!can('admin') || busy() === c.id}
                            title={needs('admin')}
                            onClick={() =>
                              void run(
                                c.id,
                                () => send('channels/test', { id: c.id }),
                                `Sent a test to ${c.name}`,
                              ).then(loadChannels)
                            }
                          >
                            {busy() === c.id ? 'Sending…' : 'Send a test'}
                          </button>
                          <Show
                            when={!c.from_file}
                            fallback={
                              <span class="tag" title="Change it in the settings file of the leader">
                                From the file
                              </span>
                            }
                          >
                            <button
                              type="button"
                              class="btn btn-xs"
                              disabled={!can('admin')}
                              title={needs('admin')}
                              aria-label={`Change ${c.name}`}
                              onClick={() => openDialog(c)}
                            >
                              Change
                            </button>
                            <button
                              type="button"
                              class="btn btn-xs"
                              disabled={!can('admin')}
                              title={needs('admin')}
                              aria-label={`Remove ${c.name}`}
                              onClick={() => askRemove(c)}
                            >
                              Remove
                            </button>
                          </Show>
                        </span>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Last 30 days</h2>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">What was wrong</th>
                  <th scope="col">Group</th>
                  <th scope="col">Started (UTC)</th>
                  <th scope="col">Lasted</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={past.latest ?? []}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        No problems so far.
                      </td>
                    </tr>
                  }
                >
                  {(a) => (
                    <tr>
                      <th scope="row">
                        <div class="conn-cell-meta cell-long">
                          <span class="conn-cell-name">{whatWas(a)}</span>
                          <span class="conn-cell-sub">{a.detail}</span>
                        </div>
                      </th>
                      <td>{a.group}</td>
                      <td class="num">{fmtDateTimeMs(a.since_ms).replace('Z', '')}</td>
                      <td>{fmtSpanMs(a.ended_ms - a.since_ms) || 'Less than a minute'}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <dialog ref={dialog} aria-labelledby="dlg-channel-title">
        <form onSubmit={(e) => void save(e)}>
          <h1 id="dlg-channel-title" class="dlg-head">
            {editing() ? `Change ${editing()!.name}` : 'Add a channel'}
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="ch-kind">Program</label>
              <select
                id="ch-kind"
                class="select"
                onChange={(e) => setKind(e.currentTarget.value as ChannelKind)}
              >
                <For each={PROGRAMS}>
                  {(p) => (
                    <option value={p.id} selected={kind() === p.id}>
                      {p.title}
                    </option>
                  )}
                </For>
              </select>
              <p class="muted">{program().help}</p>
            </div>
            <Show when={program().address}>
              {(label) => secret('ch-url', label, url, setUrl, () => program().example, () => true)}
            </Show>
            <Show when={program().key}>
              {(label) =>
                secret('ch-key', label, key, setKey, () => '', () => kind() === 'pagerduty')
              }
            </Show>
            <div class="field">
              <label for="ch-name">Name</label>
              <input
                id="ch-name"
                class="input"
                placeholder={program().title}
                value={name()}
                onInput={(e) => setName(e.currentTarget.value)}
              />
            </div>
            <fieldset class="choices">
              <legend>Groups</legend>
              <label class="choice">
                <input
                  type="checkbox"
                  checked={allGroups()}
                  onChange={(e) => setAllGroups(e.currentTarget.checked)}
                />
                <span>
                  <strong>All groups</strong>
                  <span class="muted">Also groups made later.</span>
                </span>
              </label>
              <Show when={!allGroups()}>
                <div class="row">
                  <For each={groups()}>
                    {(g) => (
                      <label class="row-nowrap">
                        <input
                          type="checkbox"
                          checked={picked().includes(g.name)}
                          onChange={(e) =>
                            setPicked((was) =>
                              e.currentTarget.checked
                                ? [...was, g.name]
                                : was.filter((x) => x !== g.name),
                            )
                          }
                        />
                        {g.name}
                      </label>
                    )}
                  </For>
                </div>
              </Show>
            </fieldset>
            <Show when={error()}>
              <p class="alert-inline" role="alert">
                {error()}
              </p>
            </Show>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" onClick={() => dialog?.close()}>
              Cancel
            </button>
            <button
              type="button"
              class="btn"
              disabled={busy() !== ''}
              onClick={() =>
                void run('test', () => send('channels/test', typed()), 'Sent. Look if it arrived.')
              }
            >
              {busy() === 'test' ? 'Sending…' : 'Send a test'}
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy() !== ''}>
              Save
            </button>
          </div>
        </form>
      </dialog>
    </Show>
  );
}
