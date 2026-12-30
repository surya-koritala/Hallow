import { For, Show, createSignal, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgoNs,
  fmtDateTimeNs,
  type AccessKey,
  type PasskeyInfo,
  type Person,
  type Role,
  type WorkerGroup,
} from '../api';
import { ask } from '../components/AskDialog';
import { CopyButton } from '../components/CodeView';
import { machineSettings } from '../machines';
import { ROLES, roleTitle, whoami } from '../session';

const groupText = (groups: string[]) => (groups.includes('*') ? 'All groups' : groups.join(', '));

type Editing = { kind: 'person'; person: Person | null } | { kind: 'key' };
type Secret = {
  title: string;
  text: string;
  secretLabel?: string;
  secret: string;
  copyLabel?: string;
  secondaryLabel?: string;
  secondary?: string;
  secondaryCopyLabel?: string;
  settings?: string;
};

function signInSummary(p: Person): string {
  if (p.company) return 'Company login';
  const count = p.passkeys?.length ?? 0;
  const pk = count === 1 ? '1 passkey' : count > 1 ? `${count} passkeys` : '';
  const pw = p.has_password === false ? '' : 'Password';
  return [pk, pw].filter(Boolean).join(', ') || 'No sign-in set';
}

/** Admins: who can sign in, and which machines and scripts may connect. */
export default function PeopleView(props: {
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [people, setPeople] = createSignal<Person[]>([]);
  const [keys, setKeys] = createSignal<AccessKey[]>([]);
  const [keyNeeded, setKeyNeeded] = createSignal(true);
  const [groups, setGroups] = createSignal<string[]>([]);
  const [editing, setEditing] = createSignal<Editing | null>(null);
  const [secret, setSecret] = createSignal<Secret | null>(null);
  const [managingPasskeys, setManagingPasskeys] = createSignal<Person | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal('');

  const [name, setName] = createSignal('');
  const [role, setRole] = createSignal<Role>('viewer');
  const [allGroups, setAllGroups] = createSignal(true);
  const [picked, setPicked] = createSignal<string[]>([]);
  const [days, setDays] = createSignal(0);

  let editRef: HTMLDialogElement | undefined;
  let secretRef: HTMLDialogElement | undefined;
  let passkeysRef: HTMLDialogElement | undefined;

  async function load(quietly = false) {
    try {
      const [p, k, g] = await Promise.all([
        apiFetch<{ users: Person[] }>('/api/v1/users'),
        apiFetch<{ keys: AccessKey[]; machines_need_key: boolean }>('/api/v1/keys'),
        apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups'),
      ]);
      setPeople(p.users);
      const shown = managingPasskeys();
      if (shown) {
        setManagingPasskeys(p.users.find((u) => u.name === shown.name) ?? null);
      }
      setKeys(k.keys.sort((a, b) => a.name.localeCompare(b.name)));
      setKeyNeeded(k.machines_need_key);
      setGroups(g.groups.map((x) => x.name));
    } catch (err) {
      if (!quietly) props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }
  onMount(() => {
    void load();
    const timer = window.setInterval(() => void load(true), 10_000);
    onCleanup(() => window.clearInterval(timer));
  });

  function open(next: Editing) {
    const person = next.kind === 'person' ? next.person : null;
    setName(person?.name ?? '');
    setRole(next.kind === 'key' ? 'machine' : (person?.role ?? 'viewer'));
    setAllGroups(person ? person.groups.includes('*') : true);
    setPicked(person?.groups.filter((g) => g !== '*') ?? []);
    setDays(0);
    setError('');
    setEditing(next);
    editRef?.showModal();
  }

  /** Settings for an AI assistant, in the form that most of them read. */
  function assistantSettings(key: string): string {
    const hallow = {
      type: 'http',
      url: `${location.origin}/mcp`,
      headers: { Authorization: `Bearer ${key}` },
    };
    return JSON.stringify({ mcpServers: { hallow } }, null, 2);
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    const now = editing();
    if (!now) return;
    if (!allGroups() && picked().length === 0) {
      setError('Pick at least one group.');
      return;
    }
    const chosen = allGroups() ? ['*'] : picked();
    setBusy(true);
    setError('');
    try {
      if (now.kind === 'key') {
        const made = await apiFetch<{ key: string }>('/api/v1/keys', {
          method: 'POST',
          body: JSON.stringify({ name: name(), role: role(), groups: chosen, days: days() }),
        });
        const machine = role() === 'machine';
        setSecret({
          title: `Key for ${name().trim()}`,
          text: machine
            ? 'Put this into the settings of the machine. The key is shown only now.'
            : 'Send it as "Authorization: Bearer …", or give the settings below to your AI assistant. The key is shown only now.',
          secret: made.key,
          settings: machine
            ? machineSettings(location.origin, chosen[0] === '*' ? 'default' : chosen[0], made.key)
            : assistantSettings(made.key),
        });
      } else if (now.person) {
        await apiFetch('/api/v1/users', {
          method: 'PATCH',
          body: JSON.stringify({ name: now.person.name, role: role(), groups: chosen }),
        });
        props.onNotify(`Saved ${now.person.name}`);
      } else {
        const made = await apiFetch<{ name: string; password: string; link: string }>(
          '/api/v1/users',
          {
            method: 'POST',
            body: JSON.stringify({ name: name(), role: role(), groups: chosen }),
          },
        );
        showInvite(made.name, made.link, made.password);
      }
      editRef?.close();
      if (secret()) secretRef?.showModal();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function showInvite(who: string, link: string, password: string) {
    setSecret({
      title: `Invite for ${who}`,
      text: `Send this one-time link to ${who}. It works once, for 7 days. You can also give them the password below; both are shown only now.`,
      secretLabel: 'One-time link (7 days)',
      secret: link,
      copyLabel: 'Copy link',
      secondaryLabel: 'Password',
      secondary: password,
      secondaryCopyLabel: 'Copy password',
    });
  }

  function showPassword(who: string, password: string) {
    setSecret({
      title: `First password for ${who}`,
      text: `Give it to ${who}. It is shown only now, and they choose their own when they sign in.`,
      secret: password,
    });
  }

  async function makeSignInLink(p: Person) {
    try {
      const made = await apiFetch<{ name: string; link: string }>('/api/v1/users/link', {
        method: 'POST',
        body: JSON.stringify({ name: p.name }),
      });
      setSecret({
        title: `Sign-in link for ${made.name}`,
        text: `Send this link to ${made.name}. It works once, for 24 hours, and lets them add a passkey or choose a new password.`,
        secretLabel: 'One-time link (24 hours)',
        secret: made.link,
        copyLabel: 'Copy link',
      });
      secretRef?.showModal();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  async function removeUserPasskey(user: string, pk: PasskeyInfo) {
    try {
      const qs = new URLSearchParams({ id: pk.id, name: user });
      await apiFetch(`/api/v1/auth/passkeys?${qs.toString()}`, { method: 'DELETE' });
      props.onNotify(`Removed passkey ${pk.name} for ${user}`);
      await load();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    }
  }

  const change = (body: object) =>
    apiFetch<{ password: string | null }>('/api/v1/users', {
      method: 'PATCH',
      body: JSON.stringify(body),
    });

  const askPassword = (p: Person) =>
    ask({
      title: `New password for ${p.name}?`,
      text: 'The current password stops working and they are signed out everywhere.',
      action: 'Make a new password',
      run: async () => {
        const made = await change({ name: p.name, reset_password: true });
        if (made.password) {
          showPassword(p.name, made.password);
          secretRef?.showModal();
        }
        await load();
      },
    });

  const askOff = (p: Person) =>
    ask({
      title: `Turn off ${p.name}?`,
      text: 'They are signed out at once and cannot sign in. You can turn the account on again.',
      action: 'Turn off',
      run: async () => {
        await change({ name: p.name, disabled: true });
        await load();
      },
    });

  const askRemovePerson = (p: Person) =>
    ask({
      title: `Remove ${p.name}?`,
      text: 'They are signed out at once. What they did stays in the change log.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/users?name=${encodeURIComponent(p.name)}`, { method: 'DELETE' });
        await load();
      },
    });

  const askRemoveKey = (k: AccessKey) =>
    ask({
      title: `Remove the key ${k.name}?`,
      text: 'Every machine or script that uses it stops connecting at once. Machines keep sending logs with the settings they have.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/keys?id=${encodeURIComponent(k.id)}`, { method: 'DELETE' });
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

  return (
    <div class="stack">
      <Show when={!keyNeeded()}>
        <section class="panel notice-warn">
          <div class="between">
            <div>
              <h2 class="panel-title">Machines can connect without a key</h2>
              <p class="muted">
                This leader ran without sign-in before, so machines that already report here keep
                working. Add keys below, put them on your machines, then require them.
              </p>
            </div>
            <button type="button" class="btn" onClick={askRequireKeys}>
              Require keys
            </button>
          </div>
        </section>
      </Show>

      <section class="panel">
        <div class="panel-head">
          <h2 class="panel-title">People</h2>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => open({ kind: 'person', person: null })}
          >
            Add a person
          </button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Role</th>
                <th scope="col">Groups</th>
                <th scope="col">Signs in with</th>
                <th scope="col">Last sign-in</th>
                <th scope="col">
                  <span class="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For
                each={people()}
                fallback={
                  <tr>
                    <td colspan="6" class="empty">
                      Nobody has an account yet. You are signed in with an access token.
                    </td>
                  </tr>
                }
              >
                {(p) => {
                  const me = () => whoami()?.subject === p.name;
                  return (
                    <tr>
                      <th scope="row">
                        <span class="row-nowrap">
                          {p.name}
                          <Show when={me()}>
                            <span class="tag">You</span>
                          </Show>
                          <Show when={p.disabled}>
                            <span class="tag tag-warn">Turned off</span>
                          </Show>
                        </span>
                      </th>
                      <td>{roleTitle(p.role)}</td>
                      <td>{groupText(p.groups)}</td>
                      <td>{signInSummary(p)}</td>
                      <td title={fmtDateTimeNs(p.last_seen_ns)}>{fmtAgoNs(p.last_seen_ns)}</td>
                      <td class="cell-end">
                        <span class="row-nowrap">
                          <Show when={!p.company}>
                            <button
                              type="button"
                              class="btn btn-xs"
                              aria-label={`Change ${p.name}`}
                              onClick={() => open({ kind: 'person', person: p })}
                            >
                              Change
                            </button>
                            <Show when={!p.disabled}>
                              <button
                                type="button"
                                class="btn btn-xs"
                                onClick={() => void makeSignInLink(p)}
                              >
                                Sign-in link
                              </button>
                            </Show>
                            <Show when={(p.passkeys?.length ?? 0) > 0}>
                              <button
                                type="button"
                                class="btn btn-xs"
                                aria-label={`Manage passkeys for ${p.name}`}
                                onClick={() => {
                                  setManagingPasskeys(p);
                                  passkeysRef?.showModal();
                                }}
                              >
                                Passkeys ({p.passkeys?.length})
                              </button>
                            </Show>
                            <button type="button" class="btn btn-xs" onClick={() => askPassword(p)}>
                              New password
                            </button>
                          </Show>
                          <Show when={!me()}>
                            <Show
                              when={p.disabled}
                              fallback={
                                <button type="button" class="btn btn-xs" onClick={() => askOff(p)}>
                                  Turn off
                                </button>
                              }
                            >
                              <button
                                type="button"
                                class="btn btn-xs"
                                onClick={() =>
                                  void change({ name: p.name, disabled: false }).then(() => load())
                                }
                              >
                                Turn on
                              </button>
                            </Show>
                            <button
                              type="button"
                              class="btn btn-xs"
                              aria-label={`Remove ${p.name}`}
                              onClick={() => askRemovePerson(p)}
                            >
                              Remove
                            </button>
                          </Show>
                        </span>
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Keys for machines, scripts and AI assistants</h2>
          <button type="button" class="btn btn-primary" onClick={() => open({ kind: 'key' })}>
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
                <th scope="col">Last used</th>
                <th scope="col">Ends</th>
                <th scope="col">
                  <span class="sr-only">Actions</span>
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
                {(k) => (
                  <tr>
                    <th scope="row">{k.name}</th>
                    <td>{roleTitle(k.role)}</td>
                    <td>{groupText(k.groups)}</td>
                    <td>{k.created_by}</td>
                    <td title={fmtDateTimeNs(k.last_used_ns)}>{fmtAgoNs(k.last_used_ns)}</td>
                    <td>
                      <Show when={k.expires_ns > 0} fallback="Never">
                        <span
                          class={k.expires_ns / 1e6 < Date.now() ? 'tag tag-warn' : ''}
                          title={fmtDateTimeNs(k.expires_ns)}
                        >
                          {fmtDateTimeNs(k.expires_ns).slice(0, 10)}
                        </span>
                      </Show>
                    </td>
                    <td class="cell-end">
                      <span class="row-nowrap">
                        <button
                          type="button"
                          class="btn btn-xs"
                          aria-label={`Remove ${k.name}`}
                          onClick={() => askRemoveKey(k)}
                        >
                          Remove
                        </button>
                      </span>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </section>

      <dialog ref={editRef} aria-labelledby="dlg-edit-title">
        <form onSubmit={(e) => void save(e)}>
          <h1 id="dlg-edit-title" class="dlg-head">
            {(() => {
              const now = editing();
              if (now?.kind === 'key') return 'Add a key';
              return now?.person ? `Change ${now.person.name}` : 'Add a person';
            })()}
          </h1>
          <div class="dlg-body">
            <Show when={!(editing()?.kind === 'person' && (editing() as { person: Person | null }).person)}>
              <div class="field">
                <label for="ed-name">Name</label>
                <input
                  id="ed-name"
                  class="input"
                  required
                  autocomplete="off"
                  autocapitalize="none"
                  spellcheck={false}
                  placeholder={editing()?.kind === 'key' ? 'web servers' : 'ana@example.com'}
                  value={name()}
                  onInput={(e) => setName(e.currentTarget.value)}
                />
              </div>
            </Show>
            <fieldset class="choices">
              <legend>Role</legend>
              <Show when={editing()?.kind === 'key'}>
                <label class="choice">
                  <input
                    type="radio"
                    name="ed-role"
                    checked={role() === 'machine'}
                    onChange={() => setRole('machine')}
                  />
                  <span>
                    <strong>Machine</strong>
                    <span class="muted">Reports in and gets its rules, nothing else.</span>
                  </span>
                </label>
              </Show>
              <For each={ROLES}>
                {(r) => (
                  <label class="choice">
                    <input
                      type="radio"
                      name="ed-role"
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
                  <div class="row">
                    <For each={groups()}>
                      {(g) => (
                        <label class="row-nowrap">
                          <input
                            type="checkbox"
                            checked={picked().includes(g)}
                            onChange={(e) =>
                              setPicked((was) =>
                                e.currentTarget.checked ? [...was, g] : was.filter((x) => x !== g),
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
            <Show when={editing()?.kind === 'key'}>
              <div class="field">
                <label for="ed-days">Ends</label>
                <select
                  id="ed-days"
                  class="select"
                  value={days()}
                  onChange={(e) => setDays(Number(e.currentTarget.value))}
                >
                  <option value={0}>Never</option>
                  <option value={30}>After 30 days</option>
                  <option value={90}>After 90 days</option>
                  <option value={365}>After a year</option>
                </select>
              </div>
            </Show>
            <Show when={error()}>
              <p class="alert-inline" role="alert">
                {error()}
              </p>
            </Show>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" onClick={() => editRef?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              {(() => {
                const now = editing();
                if (now?.kind === 'key') return 'Add key';
                return now?.person ? 'Save' : 'Add person';
              })()}
            </button>
          </div>
        </form>
      </dialog>

      <dialog ref={secretRef} aria-labelledby="dlg-secret-title" onClose={() => setSecret(null)}>
        <h1 id="dlg-secret-title" class="dlg-head">
          {secret()?.title}
        </h1>
        <div class="dlg-body">
          <p class="muted">{secret()?.text}</p>
          <div class="secret-group">
            <Show when={secret()?.secretLabel}>
              {(label) => <span class="secret-label">{label()}</span>}
            </Show>
            <div class="secret">
              <code>{secret()?.secret}</code>
              <CopyButton
                text={() => secret()?.secret ?? ''}
                label={secret()?.copyLabel ?? 'Copy'}
              />
            </div>
          </div>
          <Show when={secret()?.secondary}>
            {(sec) => (
              <div class="secret-group">
                <Show when={secret()?.secondaryLabel}>
                  {(label) => <span class="secret-label">{label()}</span>}
                </Show>
                <div class="secret">
                  <code>{sec()}</code>
                  <CopyButton text={sec} label={secret()?.secondaryCopyLabel ?? 'Copy'} />
                </div>
              </div>
            )}
          </Show>
          <Show when={secret()?.settings}>
            {(settings) => (
              <div class="secret">
                <pre>{settings()}</pre>
                <CopyButton text={settings} label="Copy settings" />
              </div>
            )}
          </Show>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn btn-primary" autofocus onClick={() => secretRef?.close()}>
            Done
          </button>
        </div>
      </dialog>

      <dialog
        ref={passkeysRef}
        aria-labelledby="dlg-user-passkeys-title"
        onClose={() => setManagingPasskeys(null)}
      >
        <h1 id="dlg-user-passkeys-title" class="dlg-head">
          Passkeys for {managingPasskeys()?.name}
        </h1>
        <div class="dlg-body">
          <Show
            when={(managingPasskeys()?.passkeys?.length ?? 0) > 0}
            fallback={<p class="muted">No passkeys left for this account.</p>}
          >
            <ul class="passkey-list">
              <For each={managingPasskeys()?.passkeys ?? []}>
                {(pk) => (
                  <li class="passkey-row">
                    <div class="passkey-meta">
                      <strong>{pk.name}</strong>
                      <span class="muted">
                        Last used:{' '}
                        {pk.last_used_ns > 0 ? fmtAgoNs(pk.last_used_ns) : 'Never'}
                      </span>
                    </div>
                    <button
                      type="button"
                      class="btn btn-xs btn-danger"
                      aria-label={`Remove passkey ${pk.name}`}
                      onClick={() => {
                        const target = managingPasskeys()?.name;
                        if (target) void removeUserPasskey(target, pk);
                      }}
                    >
                      Remove
                    </button>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn btn-primary" autofocus onClick={() => passkeysRef?.close()}>
            Close
          </button>
        </div>
      </dialog>
    </div>
  );
}
