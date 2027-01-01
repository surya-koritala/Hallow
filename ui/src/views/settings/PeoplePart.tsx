import { For, Show, createMemo, createSignal, onCleanup, onMount } from 'solid-js';
import {
  apiFetch,
  fmtAgoNs,
  fmtDateTimeNs,
  type PasskeyInfo,
  type Person,
  type Role,
  type WorkerGroup,
} from '../../api';
import { ask } from '../../components/AskDialog';
import { closeOutside } from '../../components/dialogs';
import { PartHead } from '../../components/ui';
import { groupText, signInSummary } from '../../people';
import { ROLES, roleTitle, whoami } from '../../session';
import '../../styles/machines.css';
import MoreMenu, { type MoreItem } from '../machines/MoreMenu';
import PersonSide from '../machines/PersonSide';
import SecretDialog, { type SecretInfo } from '../machines/SecretDialog';

/** Admins: who can sign in, and what they may do. */
export default function PeoplePart(props: {
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [people, setPeople] = createSignal<Person[]>([]);
  const [groups, setGroups] = createSignal<string[]>([]);
  const [selectedName, setSelectedName] = createSignal<string | null>(null);
  const [secret, setSecret] = createSignal<SecretInfo | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal('');

  const [name, setName] = createSignal('');
  const [role, setRole] = createSignal<Role>('viewer');
  const [allGroups, setAllGroups] = createSignal(true);
  const [picked, setPicked] = createSignal<string[]>([]);

  let addRef: HTMLDialogElement | undefined;

  async function load(quietly = false) {
    try {
      const [p, g] = await Promise.all([
        apiFetch<{ users: Person[] }>('/api/v1/users'),
        apiFetch<{ groups: WorkerGroup[] }>('/api/v1/groups'),
      ]);
      setPeople(p.users);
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
    const target = selectedName();
    return target ? people().find((p) => p.name === target) ?? null : null;
  });

  function openAdd() {
    setName('');
    setRole('viewer');
    setAllGroups(true);
    setPicked([]);
    setError('');
    addRef?.showModal();
  }

  async function addPerson(e: SubmitEvent) {
    e.preventDefault();
    if (role() !== 'admin' && !allGroups() && picked().length === 0) {
      setError('Pick at least one group.');
      return;
    }
    const chosen = role() === 'admin' || allGroups() ? ['*'] : picked();
    setBusy(true);
    setError('');
    try {
      const made = await apiFetch<{ name: string; password: string; link: string }>(
        '/api/v1/users',
        {
          method: 'POST',
          body: JSON.stringify({ name: name(), role: role(), groups: chosen }),
        },
      );
      addRef?.close();
      setSecret({
        title: `Invite for ${made.name}`,
        text: `Send this one-time link to ${made.name}. It works once, for 7 days. You can also give them the password below; both are shown only now.`,
        secretLabel: 'One-time link (7 days)',
        secret: made.link,
        copyLabel: 'Copy link',
        secondaryLabel: 'Password',
        secondary: made.password,
        secondaryCopyLabel: 'Copy password',
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const change = (body: object) =>
    apiFetch<{ password: string | null }>('/api/v1/users', {
      method: 'PATCH',
      body: JSON.stringify(body),
    });

  async function savePerson(target: string, nextRole: Role, nextGroups: string[]) {
    await change({ name: target, role: nextRole, groups: nextGroups });
    props.onNotify(`Saved ${target}`);
    await load();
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

  const askPassword = (p: Person) =>
    ask({
      title: `New password for ${p.name}?`,
      text: 'The current password stops working and they are signed out everywhere.',
      action: 'Make a new password',
      run: async () => {
        const made = await change({ name: p.name, reset_password: true });
        if (made.password) {
          setSecret({
            title: `First password for ${p.name}`,
            text: `Give it to ${p.name}. It is shown only now, and they choose their own when they sign in.`,
            secret: made.password,
          });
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

  async function turnOn(p: Person) {
    await change({ name: p.name, disabled: false });
    await load();
  }

  const askRemove = (p: Person) =>
    ask({
      title: `Remove ${p.name}?`,
      text: 'They are signed out at once. What they did stays in the change log.',
      action: 'Remove',
      run: async () => {
        await apiFetch(`/api/v1/users?name=${encodeURIComponent(p.name)}`, { method: 'DELETE' });
        if (selectedName() === p.name) setSelectedName(null);
        await load();
      },
    });

  function menuFor(p: Person, isMe: boolean): MoreItem[] {
    const items: MoreItem[] = [
      { label: 'Open details', onClick: () => setSelectedName(p.name) },
    ];
    if (!p.company) {
      if (!p.disabled) {
        items.push({ label: 'Sign-in link', onClick: () => void makeSignInLink(p) });
      }
      items.push({ label: 'New password', onClick: () => askPassword(p) });
    }
    if (!isMe) {
      if (p.disabled) {
        items.push({ label: 'Turn on', onClick: () => void turnOn(p) });
      } else {
        items.push({ label: 'Turn off', onClick: () => askOff(p) });
      }
      items.push({ label: 'Remove', danger: true, onClick: () => askRemove(p) });
    }
    return items;
  }

  function onRowKey(e: KeyboardEvent, target: string) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setSelectedName(target);
    }
  }

  return (
    <div class="with-side part-split-side" classList={{ 'is-open': selected() !== null }}>
      <div class="side-main">
        <div class="part is-wide">
          <PartHead title="People" text="Who may sign in here, and what they may do." />

          <section class="card">
            <div class="card-head">
              <h3>Accounts</h3>
              <button
                type="button"
                class="btn btn-xs"
                classList={{ 'btn-primary': selected() === null }}
                onClick={openAdd}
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
                    <th scope="col" class="cell-num">
                      Last sign-in
                    </th>
                    <th scope="col">
                      <span class="sr-only">More</span>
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
                        <tr
                          class="is-link"
                          tabindex={0}
                          aria-selected={selectedName() === p.name}
                          onClick={() => setSelectedName(p.name)}
                          onKeyDown={(e) => onRowKey(e, p.name)}
                        >
                          <th scope="row">
                            <span class="row-nowrap">
                              <span>{p.name}</span>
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
                          <td class="muted">{signInSummary(p)}</td>
                          <td class="cell-num muted" title={fmtDateTimeNs(p.last_seen_ns)}>
                            {fmtAgoNs(p.last_seen_ns)}
                          </td>
                          <td class="cell-end">
                            <MoreMenu
                              label={`More actions for ${p.name}`}
                              items={menuFor(p, me())}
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
        {(p) => (
          <PersonSide
            person={p()}
            isMe={whoami()?.subject === p().name}
            groups={groups()}
            onSave={savePerson}
            onSignInLink={makeSignInLink}
            onNewPassword={askPassword}
            onRemovePasskey={removeUserPasskey}
            onTurnOff={askOff}
            onTurnOn={turnOn}
            onRemove={askRemove}
            onClose={() => setSelectedName(null)}
          />
        )}
      </Show>

      <dialog
        ref={addRef}
        aria-labelledby="dlg-add-person-title"
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <form onSubmit={(e) => void addPerson(e)}>
          <h1 id="dlg-add-person-title" class="dlg-head">
            Add a person
          </h1>
          <div class="dlg-body">
            <div class="field">
              <label for="add-person-name">Name</label>
              <input
                id="add-person-name"
                class="input"
                required
                autocomplete="off"
                autocapitalize="none"
                spellcheck={false}
                placeholder="ana@example.com"
                value={name()}
                onInput={(e) => setName(e.currentTarget.value)}
              />
            </div>
            <fieldset class="choices">
              <legend>Role</legend>
              <For each={ROLES}>
                {(r) => (
                  <label class="choice">
                    <input
                      type="radio"
                      name="add-person-role"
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
              Add person
            </button>
          </div>
        </form>
      </dialog>

      <SecretDialog secret={secret()} onClose={() => setSecret(null)} />
    </div>
  );
}
