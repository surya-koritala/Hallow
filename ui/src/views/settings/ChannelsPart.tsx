import { For, Show, createResource, createSignal, onMount } from 'solid-js';
import { apiFetch, fmtAgoNs, type AlertChannel, type ChannelKind } from '../../api';
import { CHANNEL_ICONS, PROGRAMS, programOf } from '../../alerts';
import { groups, loadGroups } from '../../changes';
import { ask } from '../../components/AskDialog';
import { ConnectorIcon } from '../../components/ConnectorIcon';
import { closeOutside } from '../../components/dialogs';
import { PartHead } from '../../components/ui';
import { can, needs } from '../../session';
import '../../styles/machines.css';
import MoreMenu from '../machines/MoreMenu';

/** Who hears about problems when something is wrong. */
export default function ChannelsPart(props: {
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [channels, { refetch: loadChannels }] = createResource(
    async () => (await apiFetch<{ channels: AlertChannel[] }>('/api/v1/alerts/channels')).channels,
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

  onMount(() => {
    if (dialog) closeOutside(dialog);
  });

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
        await apiFetch(`/api/v1/alerts/channels?id=${encodeURIComponent(c.id)}`, {
          method: 'DELETE',
        });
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
    stays: () => boolean = keeps,
  ) => (
    <div class="field">
      <label for={id}>{label()}</label>
      <input
        id={id}
        class="input"
        autocomplete="off"
        autocapitalize="none"
        spellcheck={false}
        required={needed() && !stays()}
        placeholder={stays() ? 'Leave empty to keep the one it has' : example()}
        value={value()}
        onInput={(e) => set(e.currentTarget.value)}
      />
    </div>
  );

  return (
    <div class="part is-wide">
      <PartHead title="Alert channels" text="Who hears about it when something is wrong." />

      <section class="card">
        <div class="card-head">
          <h3>Channels</h3>
          <button
            type="button"
            class="btn btn-primary btn-xs"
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
                        <ConnectorIcon kind={CHANNEL_ICONS[c.kind] ?? c.kind} size={28} />
                        <div class="conn-cell-meta">
                          <span class="conn-cell-name">{c.name}</span>
                          <Show when={c.address}>
                            <span class="conn-cell-sub">{c.address}</span>
                          </Show>
                        </div>
                      </div>
                    </th>
                    <td>{c.groups.length > 0 ? c.groups.join(', ') : 'All groups'}</td>
                    <td>
                      <Show
                        when={c.error}
                        fallback={<span class="muted">{fmtAgoNs(c.sent_ms * 1e6)}</span>}
                      >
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
                            <span
                              class="tag"
                              title="Change it in the settings file of the leader"
                            >
                              From the file
                            </span>
                          }
                        >
                          <MoreMenu
                            label={`More actions for ${c.name}`}
                            items={[
                              {
                                label: 'Change',
                                disabled: !can('admin'),
                                hint: needs('admin'),
                                onClick: () => openDialog(c),
                              },
                              {
                                label: 'Remove',
                                danger: true,
                                disabled: !can('admin'),
                                hint: needs('admin'),
                                onClick: () => askRemove(c),
                              },
                            ]}
                          />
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

      <dialog
        ref={dialog}
        aria-labelledby="dlg-channel-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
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
              {(label) =>
                secret('ch-url', label, url, setUrl, () => program().example, () => true)
              }
            </Show>
            <Show when={program().key}>
              {(label) =>
                secret(
                  'ch-key',
                  label,
                  key,
                  setKey,
                  () => (keeps() ? 'Type it again, because the address is new' : ''),
                  () => kind() === 'pagerduty',
                  // (a key that is stored goes only where it went before)
                  () => keeps() && !url().trim(),
                )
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
                <div class="group-checks">
                  <For each={groups()}>
                    {(g) => (
                      <label class="group-check">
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
    </div>
  );
}
