import { For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgoNs,
  fmtDateTimeNs,
  type AccessKey,
  type Role,
  type WorkerGroup,
} from '../../api';
import { ask } from '../../components/AskDialog';
import { closeOutside } from '../../components/dialogs';
import { PartHead, Setting, Side } from '../../components/ui';
import { machineSettings } from '../../machines';
import { assistantSettings, groupText, isKeyExpired } from '../../people';
import { ROLES, roleTitle } from '../../session';
import '../../styles/machines.css';
import MoreMenu from '../machines/MoreMenu';
import SecretDialog, { type SecretInfo } from '../machines/SecretDialog';

/** Admins: keys for machines, scripts and AI assistants. */
export default function KeysPart(props: {
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [keys, setKeys] = createSignal<AccessKey[]>([]);
  const [keyNeeded, setKeyNeeded] = createSignal(true);
  const [groups, setGroups] = createSignal<string[]>([]);
  const [selectedId, setSelectedId] = createSignal<string | null>(null);
  const [secret, setSecret] = createSignal<SecretInfo | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal('');

  const [name, setName] = createSignal('');
  const [role, setRole] = createSignal<Role>('machine');
  const [allGroups, setAllGroups] = createSignal(true);
  const [picked, setPicked] = createSignal<string[]>([]);
  const [days, setDays] = createSignal(0);

  let addRef: HTMLDialogElement | undefined;

  async function load(quietly = false) {
    try {
      const [k, g] = await Promise.all([
        apiFetch<{ keys: AccessKey[]; machines_need_key: boolean }>('/api/v1/keys'),
        apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups'),
      ]);
      setKeys(k.keys.sort((a, b) => a.name.localeCompare(b.name)));
      setKeyNeeded(k.machines_need_key);
      setGroups(g.groups.map((x) => x.name));
    } catch (err) {
      if (!quietly) props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  onMount(() => {
    void load();
    if (addRef) closeOutside(addRef);
    const timer = window.setInterval(() => void load(true), 10_000);
    onCleanup(() => window.clearInterval(timer));
  });

  const selected = createMemo(() => {
    const id = selectedId();
    return id ? keys().find((k) => k.id === id) ?? null : null;
  });

  function openAdd() {
    setName('');
    setRole('machine');
    setAllGroups(true);
    setPicked([]);
    setDays(0);
    setError('');
    addRef?.showModal();
  }

  async function addKey(e: SubmitEvent) {
    e.preventDefault();
    if (role() !== 'admin' && !allGroups() && picked().length === 0) {
      setError('Pick at least one group.');
      return;
    }
    const chosen = role() === 'admin' || allGroups() ? ['*'] : picked();
    setBusy(true);
    setError('');
    try {
      const made = await apiFetch<{ key: string }>('/api/v1/keys', {
        method: 'POST',
        body: JSON.stringify({ name: name(), role: role(), groups: chosen, days: days() }),
      });
      const machine = role() === 'machine';
      addRef?.close();
      setSecret({
        title: `Key for ${name().trim()}`,
        text: machine
          ? 'Put this into the settings of the machine. The key is shown only now.'
          : 'Send it as "Authorization: Bearer …", or give the settings below to your AI assistant. The key is shown only now.',
        secret: made.key,
        settings: machine
          ? machineSettings(location.origin, chosen[0] === '*' ? 'default' : chosen[0], made.key)
          : assistantSettings(location.origin, made.key),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const askRemoveKey = (k: AccessKey) =>
    ask({
      title: `Remove the key ${k.name}?`,
      text: 'Every machine or script that uses it stops connecting at once. Machines keep sending logs with the settings they have.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/keys?id=${encodeURIComponent(k.id)}`, { method: 'DELETE' });
        if (selectedId() === k.id) setSelectedId(null);
        await load();
      },
    });

  const askRequireKeys = () =>
    ask({
      title: 'Only let machines with a key connect?',
      text: 'Machines without a key keep sending logs, but they no longer report here or get new rules. Give every machine a key first.',
      action: 'Require keys',
      run: async () => {
        await apiFetch('/api/v1/machines/access', {
          method: 'POST',
          body: JSON.stringify({ require_key: true }),
        });
        await load();
      },
    });

  function onRowKey(e: KeyboardEvent, id: string) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setSelectedId(id);
    }
  }

  return (
    <div class="with-side part-split-side" classList={{ 'is-open': selected() !== null }}>
      <div class="side-main">
        <div class="part is-wide">
          <PartHead
            title="Keys"
            text="For machines, scripts and AI assistants. Each has its own, so you can take one away."
          />

          <Show when={!keyNeeded()}>
            <div class="note-warn between">
              <div>
                <strong>Machines can connect without a key</strong>
                <p class="muted">
                  This leader ran without sign-in before, so machines that already report here keep
                  working. Add keys below, put them on your machines, then require them.
                </p>
              </div>
              <button type="button" class="btn" onClick={askRequireKeys}>
                Require keys
              </button>
            </div>
          </Show>

          <section class="card">
            <div class="card-head">
              <h3>Keys</h3>
              <button type="button" class="btn btn-primary btn-xs" onClick={openAdd}>
                Add a key
              </button>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Role</th>
                    <th scope="col">Groups</th>
                    <th scope="col">Made by</th>
                    <th scope="col" class="cell-num">
                      Last used
                    </th>
                    <th scope="col" class="cell-num">
                      Ends
                    </th>
                    <th scope="col">
                      <span class="sr-only">More</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  <For
                    each={keys()}
                    fallback={
                      <tr>
                        <td colspan="7" class="empty">
                          No keys yet. Each machine needs one to report here and get its rules.
                        </td>
                      </tr>
                    }
                  >
                    {(k) => {
                      const expired = () => isKeyExpired(k, Date.now());
                      return (
                        <tr
                          class="is-link"
                          tabindex={0}
                          aria-selected={selectedId() === k.id}
                          onClick={() => setSelectedId(k.id)}
                          onKeyDown={(e) => onRowKey(e, k.id)}
                        >
                          <th scope="row">{k.name}</th>
                          <td>{roleTitle(k.role)}</td>
                          <td>{groupText(k.groups)}</td>
                          <td class="muted">{k.created_by}</td>
                          <td class="cell-num muted" title={fmtDateTimeNs(k.last_used_ns)}>
                            {fmtAgoNs(k.last_used_ns)}
                          </td>
                          <td class="cell-num">
                            <Show when={k.expires_ns > 0} fallback={<span class="muted">Never</span>}>
                              <span
                                class={expired() ? 'tag tag-warn' : 'muted'}
                                title={fmtDateTimeNs(k.expires_ns)}
                              >
                                {fmtDateTimeNs(k.expires_ns).slice(0, 10)}
                              </span>
                            </Show>
                          </td>
                          <td class="cell-end">
                            <MoreMenu
                              label={`More actions for ${k.name}`}
                              items={[
                                { label: 'Open details', onClick: () => setSelectedId(k.id) },
                                {
                                  label: 'Remove',
                                  danger: true,
                                  onClick: () => askRemoveKey(k),
                                },
                              ]}
                            />
                          </td>
                        </tr>
                      );
                    }}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      <Show when={selected()}>
        {(k) => (
          <Side
            title={k().name}
            note={
              <Show when={isKeyExpired(k(), Date.now())}>
                <span class="tag tag-warn">Ended</span>
              </Show>
            }
            foot={
              <button
                type="button"
                class="btn btn-ghost btn-danger"
                onClick={() => askRemoveKey(k())}
              >
                Remove
              </button>
            }
            onClose={() => setSelectedId(null)}
          >
            <div class="card">
              <Setting title="Role">
                <span>{roleTitle(k().role)}</span>
              </Setting>
              <Setting title="Groups">
                <span>{groupText(k().groups)}</span>
              </Setting>
              <Setting title="Made by">
                <span>{k().created_by}</span>
              </Setting>
              <Setting title="Created">
                <span class="muted" title={fmtDateTimeNs(k().created_ns)}>
                  {fmtAgoNs(k().created_ns)}
                </span>
              </Setting>
              <Setting title="Last used">
                <span class="muted" title={fmtDateTimeNs(k().last_used_ns)}>
                  {fmtAgoNs(k().last_used_ns)}
                </span>
              </Setting>
              <Setting title="Ends">
                <Show when={k().expires_ns > 0} fallback={<span class="muted">Never</span>}>
                  <span
                    class={isKeyExpired(k(), Date.now()) ? 'tag tag-warn' : 'muted'}
                    title={fmtDateTimeNs(k().expires_ns)}
                  >
                    {fmtDateTimeNs(k().expires_ns).slice(0, 10)}
                  </span>
                </Show>
              </Setting>
            </div>
            <p class="side-empty-note">
              Keys are shown only when they are made. To replace one, add a new key and remove this
              one.
            </p>
          </Side>
        )}
      </Show>

      <dialog
        ref={addRef}
        aria-labelledby="dlg-add-key-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void addKey(e)}>
          <h1 id="dlg-add-key-title" class="dlg-head">
            Add a key
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="add-key-name">Name</label>
              <input
                id="add-key-name"
                class="input"
                required
                autocomplete="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder="web servers"
                value={name()}
                onInput={(e) => setName(e.currentTarget.value)}
              />
            </div>
            <fieldset class="choices">
              <legend>Role</legend>
              <label class="choice">
                <input
                  type="radio"
                  name="add-key-role"
                  checked={role() === 'machine'}
                  onChange={() => setRole('machine')}
                />
                <span>
                  <strong>Machine</strong>
                  <span class="muted">Reports in and gets its rules, nothing else.</span>
                </span>
              </label>
              <For each={ROLES}>
                {(r) => (
                  <label class="choice">
                    <input
                      type="radio"
                      name="add-key-role"
                      checked={role() === r.id}
                      onChange={() => setRole(r.id)}
                    />
                    <span>
                      <strong>{r.title}</strong>
                      <span class="muted">{r.text}</span>
                    </span>
                  </label>
                )}
              </For>
            </fieldset>
            <Show when={role() !== 'admin'}>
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
                            checked={picked().includes(g)}
                            onChange={(e) =>
                              setPicked((was) =>
                                e.currentTarget.checked
                                  ? [...was, g]
                                  : was.filter((x) => x !== g),
                              )
                            }
                          />
                          {g}
                        </label>
                      )}
                    </For>
                  </div>
                </Show>
              </fieldset>
            </Show>
            <div class="field">
              <label for="add-key-days">Ends</label>
              <select
                id="add-key-days"
                class="select"
                onChange={(e) => setDays(Number(e.currentTarget.value))}
              >
                <option value={0} selected={days() === 0}>
                  Never
                </option>
                <option value={30} selected={days() === 30}>
                  After 30 days
                </option>
                <option value={90} selected={days() === 90}>
                  After 90 days
                </option>
                <option value={365} selected={days() === 365}>
                  After a year
                </option>
              </select>
            </div>
            <Show when={error()}>
              <p class="alert-inline" role="alert">
                {error()}
              </p>
            </Show>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" onClick={() => addRef?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              Add key
            </button>
          </div>
        </form>
      </dialog>

      <SecretDialog secret={secret()} onClose={() => setSecret(null)} />
    </div>
  );
}
