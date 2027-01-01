import { For, Show, createEffect, createMemo, createSignal, on } from 'solid-js';
import { fmtAgoNs, fmtDateTimeNs, type PasskeyInfo, type Person, type Role } from '../../api';
import { Setting, Side, SwitchSetting } from '../../components/ui';
import { groupText } from '../../people';
import { ROLES, roleTitle } from '../../session';

export interface PersonSideProps {
  person: Person;
  isMe: boolean;
  groups: string[];
  onSave: (name: string, role: Role, groups: string[]) => Promise<void>;
  onSignInLink: (p: Person) => Promise<void>;
  onNewPassword: (p: Person) => void;
  onRemovePasskey: (user: string, pk: PasskeyInfo) => Promise<void>;
  onTurnOff: (p: Person) => void;
  onTurnOn: (p: Person) => Promise<void>;
  onRemove: (p: Person) => void;
  onClose: () => void;
}

/** Side panel with a person's role, groups, passkeys, sign-in link, password and status. */
export default function PersonSide(props: PersonSideProps) {
  const [role, setRole] = createSignal<Role>(props.person.role);
  const [allGroups, setAllGroups] = createSignal(props.person.groups.includes('*'));
  const [picked, setPicked] = createSignal<string[]>(
    props.person.groups.filter((g) => g !== '*'),
  );
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal('');

  function reset() {
    setRole(props.person.role);
    setAllGroups(props.person.groups.includes('*'));
    setPicked(props.person.groups.filter((g) => g !== '*'));
    setError('');
  }

  const personKey = createMemo(
    () => `${props.person.name}\0${props.person.role}\0${props.person.groups.join(',')}`,
  );
  createEffect(on(personKey, () => reset()));

  const chosenGroups = () => (role() === 'admin' || allGroups() ? ['*'] : [...picked()].sort());
  const savedGroups = () =>
    props.person.role === 'admin' || props.person.groups.includes('*')
      ? ['*']
      : [...props.person.groups].sort();

  const isDirty = () =>
    !props.person.company &&
    (role() !== props.person.role || chosenGroups().join(',') !== savedGroups().join(','));

  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await work();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    if (role() !== 'admin' && !allGroups() && picked().length === 0) {
      setError('Pick at least one group.');
      return;
    }
    const nextGroups = role() === 'admin' || allGroups() ? ['*'] : picked();
    await run(() => props.onSave(props.person.name, role(), nextGroups));
  }

  const roleHelp = () => ROLES.find((r) => r.id === role())?.text ?? '';
  const hasFoot = () => !props.isMe || isDirty();

  return (
    <Side
      title={props.person.name}
      note={
        <Show
          when={props.person.disabled}
          fallback={
            <Show when={props.isMe}>
              <span class="tag">You</span>
            </Show>
          }
        >
          <span class="tag tag-warn">Turned off</span>
        </Show>
      }
      onClose={props.onClose}
      foot={
        hasFoot() ? (
          <>
            <Show when={!props.isMe}>
              <button
                type="button"
                class="btn btn-ghost btn-danger"
                disabled={busy()}
                onClick={() => props.onRemove(props.person)}
              >
                Remove
              </button>
            </Show>
            <Show when={isDirty()}>
              <div class="row-nowrap">
                <button type="button" class="btn" disabled={busy()} onClick={reset}>
                  Cancel
                </button>
                <button
                  type="button"
                  class="btn btn-primary"
                  disabled={busy()}
                  onClick={() => void save()}
                >
                  {busy() ? 'Saving…' : 'Save'}
                </button>
              </div>
            </Show>
          </>
        ) : undefined
      }
    >
      <Show when={error()}>
        <p class="alert-inline" role="alert">
          {error()}
        </p>
      </Show>

      <Show
        when={!props.person.company}
        fallback={
          <>
            <div class="card">
              <Setting title="Sign-in">
                <span>Company login</span>
              </Setting>
              <Setting title="Role">
                <span>{roleTitle(props.person.role)}</span>
              </Setting>
              <Setting title="Groups">
                <span>{groupText(props.person.groups)}</span>
              </Setting>
              <Setting title="Last sign-in">
                <span class="muted" title={fmtDateTimeNs(props.person.last_seen_ns)}>
                  {fmtAgoNs(props.person.last_seen_ns)}
                </span>
              </Setting>
            </div>
            <p class="side-empty-note">Role and groups come from your company login.</p>
          </>
        }
      >
        <div class="card">
          <Setting title="Role" text={roleHelp()} for="person-role" tall>
            <select
              id="person-role"
              class="select side-select"
              onChange={(e) => setRole(e.currentTarget.value as Role)}
            >
              <For each={ROLES}>
                {(r) => (
                  <option value={r.id} selected={role() === r.id}>
                    {r.title}
                  </option>
                )}
              </For>
            </select>
          </Setting>
          <Show when={role() !== 'admin'}>
            <SwitchSetting
              title="All groups"
              text="Also groups made later."
              value={allGroups()}
              onChange={setAllGroups}
            />
            <Show when={!allGroups()}>
              <Setting title="Groups" tall>
                <div class="group-checks">
                  <For each={props.groups}>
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
              </Setting>
            </Show>
          </Show>
          <Setting title="Last sign-in">
            <span class="muted" title={fmtDateTimeNs(props.person.last_seen_ns)}>
              {fmtAgoNs(props.person.last_seen_ns)}
            </span>
          </Setting>
        </div>

        <h3 class="group-title">Sign-in</h3>
        <div class="card">
          <Show when={!props.person.disabled}>
            <Setting
              title="Sign-in link"
              text="Works once, for 24 hours, to add a passkey or set a password."
            >
              <button
                type="button"
                class="btn btn-xs"
                disabled={busy()}
                onClick={() => void run(() => props.onSignInLink(props.person))}
              >
                Create link
              </button>
            </Setting>
          </Show>
          <Setting
            title="Password"
            text={
              props.person.has_password === false
                ? 'No password set.'
                : 'Replaces the current password and signs them out everywhere.'
            }
          >
            <button
              type="button"
              class="btn btn-xs"
              disabled={busy()}
              onClick={() => props.onNewPassword(props.person)}
            >
              New password
            </button>
          </Setting>
        </div>

        <h3 class="group-title">Passkeys</h3>
        <div class="card">
          <For
            each={props.person.passkeys ?? []}
            fallback={
              <Setting
                title="No passkeys"
                text="They can add one from their account or a sign-in link."
              />
            }
          >
            {(pk) => (
              <Setting
                title={pk.name}
                text={`Last used: ${pk.last_used_ns > 0 ? fmtAgoNs(pk.last_used_ns) : 'Never'}`}
              >
                <button
                  type="button"
                  class="btn btn-xs btn-danger"
                  disabled={busy()}
                  aria-label={`Remove passkey ${pk.name}`}
                  onClick={() => void run(() => props.onRemovePasskey(props.person.name, pk))}
                >
                  Remove
                </button>
              </Setting>
            )}
          </For>
        </div>
      </Show>

      <Show when={!props.isMe}>
        <h3 class="group-title">Account</h3>
        <div class="card">
          <Show
            when={props.person.disabled}
            fallback={
              <Setting
                title="Turn off"
                text="Signs them out at once. You can turn the account on again."
              >
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={busy()}
                  onClick={() => props.onTurnOff(props.person)}
                >
                  Turn off
                </button>
              </Setting>
            }
          >
            <Setting title="Turned off" text="They cannot sign in right now.">
              <button
                type="button"
                class="btn btn-xs"
                disabled={busy()}
                onClick={() => void run(() => props.onTurnOn(props.person))}
              >
                Turn on
              </button>
            </Setting>
          </Show>
        </div>
      </Show>
    </Side>
  );
}
