import { For, Show, createSignal, onMount } from 'solid-js';
import { apiFetch, fmtAgoNs, setAuthToken, type PasskeyInfo } from '../api';
import {
  browserCanPasskey,
  defaultPasskeyName,
  passkeyError,
  registerPasskey,
} from '../passkeys';
import { roleTitle, setWhoami, whoami } from '../session';
import { closeOutside } from './dialogs';
import PasswordForm from './PasswordForm';

const SIGNED_IN_WITH: Record<string, string> = {
  password: 'Name and password',
  passkey: 'Passkey',
  link: 'Sign-in link',
  company: 'Company login',
  token: 'Access token',
  key: 'Key',
  mtls: 'Certificate',
  standalone: 'Access token',
};

let show: () => void = () => {};
/** Opens the account of who is signed in. */
export const openAccount = () => show();

/** Who is signed in, with their password and passkeys, and the way out */
export default function Account(props: {
  /** There is no sign-in: everyone is an admin. */
  open: boolean;
  version: string;
  onAccountChange: () => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  let accountDialogRef: HTMLDialogElement | undefined;
  const [newPassword, setNewPassword] = createSignal(false);
  const [myPasskeys, setMyPasskeys] = createSignal<PasskeyInfo[]>([]);
  const [myHasPassword, setMyHasPassword] = createSignal(true);
  const [pkName, setPkName] = createSignal(defaultPasskeyName());
  const [pkBusy, setPkBusy] = createSignal(false);
  const [pkError, setPkError] = createSignal('');
  const mode = () => whoami()?.mode ?? 'standalone';
  const notify = (text: string) => props.onNotify(text);

  const localAccount = () =>
    mode() === 'leader' &&
    !props.open &&
    ['password', 'passkey', 'link'].includes(whoami()?.auth_method ?? '');

  async function loadMyPasskeys() {
    if (!localAccount()) return;
    try {
      const res = await apiFetch<{ passkeys: PasskeyInfo[]; has_password: boolean }>(
        '/api/v1/auth/passkeys',
      );
      setMyPasskeys(res.passkeys);
      setMyHasPassword(res.has_password);
    } catch {
      // ignore when unavailable
    }
  }

  async function addMyPasskey(e: SubmitEvent) {
    e.preventDefault();
    setPkBusy(true);
    setPkError('');
    try {
      await registerPasskey(pkName());
      setPkName(defaultPasskeyName());
      await loadMyPasskeys();
      notify('Passkey added.');
    } catch (err) {
      setPkError(passkeyError(err));
    } finally {
      setPkBusy(false);
    }
  }

  async function removeMyPasskey(pk: PasskeyInfo) {
    setPkBusy(true);
    setPkError('');
    try {
      await apiFetch(`/api/v1/auth/passkeys?id=${encodeURIComponent(pk.id)}`, {
        method: 'DELETE',
      });
      await loadMyPasskeys();
      notify(`Removed passkey ${pk.name}.`);
    } catch (err) {
      setPkError(err instanceof Error ? err.message : String(err));
    } finally {
      setPkBusy(false);
    }
  }

  async function signOut(everywhere = false) {
    setAuthToken('');
    accountDialogRef?.close();
    if (mode() === 'leader') {
      await apiFetch(everywhere ? '/api/v1/auth/logout?everywhere=1' : '/api/v1/auth/logout', {
        method: 'POST',
      });
    }
    setWhoami(null);
    props.onAccountChange();
  }

  show = () => {
    setNewPassword(false);
    setPkError('');
    setPkName(defaultPasskeyName());
    void loadMyPasskeys();
    accountDialogRef?.showModal();
  };

  onMount(() => {
    if (accountDialogRef) closeOutside(accountDialogRef);
  });

  return (
    <dialog
      ref={accountDialogRef}
      aria-labelledby="dlg-account-title"
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <h1 id="dlg-account-title" class="dlg-head">
        {newPassword()
          ? myHasPassword()
            ? 'Change your password'
            : 'Set your password'
          : (whoami()?.subject ?? 'Your account')}
      </h1>
      <div class="dlg-body">
        <Show
          when={newPassword()}
          fallback={
            <>
              <div class="kv-grid">
                <span class="kv-k">Role</span>
                <span class="kv-v">{roleTitle(whoami()?.role ?? 'viewer')}</span>
                <span class="kv-k">Groups</span>
                <span class="kv-v">
                  {whoami()?.groups.includes('*') ? 'All groups' : whoami()?.groups.join(', ')}
                </span>
                <span class="kv-k">Signed in with</span>
                <span class="kv-v">
                  {props.open
                    ? 'No sign-in is needed here'
                    : (SIGNED_IN_WITH[whoami()?.auth_method ?? ''] ?? whoami()?.auth_method)}
                </span>
                <span class="kv-k">This program</span>
                <span class="kv-v">
                  Hallow {props.version},{' '}
                  <a href="https://github.com/surya-koritala/Hallow">source code</a>
                </span>
              </div>
              <Show when={localAccount()}>
                <section class="passkey-section" aria-labelledby="dlg-passkeys-head">
                  <h2 id="dlg-passkeys-head" class="passkey-heading">
                    Passkeys ({myPasskeys().length}/10)
                  </h2>
                  <Show when={pkError()}>
                    <p class="alert-inline" role="alert" aria-live="assertive">
                      {pkError()}
                    </p>
                  </Show>
                  <Show
                    when={myPasskeys().length > 0}
                    fallback={
                      <p class="muted">
                        No passkeys yet. Add one to sign in without typing a password.
                      </p>
                    }
                  >
                    <ul class="passkey-list">
                      <For each={myPasskeys()}>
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
                              disabled={pkBusy()}
                              aria-label={`Remove passkey ${pk.name}`}
                              onClick={() => void removeMyPasskey(pk)}
                            >
                              Remove
                            </button>
                          </li>
                        )}
                      </For>
                    </ul>
                  </Show>
                  <Show when={browserCanPasskey() && myPasskeys().length < 10}>
                    <form class="passkey-add" onSubmit={(e) => void addMyPasskey(e)}>
                      <label for="acct-pk-name" class="sr-only">
                        New passkey name
                      </label>
                      <input
                        id="acct-pk-name"
                        class="input"
                        maxlength="64"
                        placeholder="Passkey name"
                        value={pkName()}
                        onInput={(e) => setPkName(e.currentTarget.value)}
                      />
                      <button type="submit" class="btn" disabled={pkBusy()}>
                        {pkBusy() ? 'Waiting…' : 'Add a passkey'}
                      </button>
                    </form>
                  </Show>
                </section>
              </Show>
            </>
          }
        >
          <PasswordForm
            currentLabel="Current password"
            skipCurrent={
              whoami()?.auth_method === 'link' ||
              (whoami()?.auth_method === 'passkey' && !myHasPassword())
            }
            onCancel={() => setNewPassword(false)}
            onDone={() => {
              accountDialogRef?.close();
              notify('Your password is changed. Other browsers are signed out.');
            }}
          />
        </Show>
      </div>
      <Show when={!newPassword()}>
        <div class="dlg-foot">
          <Show when={localAccount()}>
            <button type="button" class="btn" onClick={() => setNewPassword(true)}>
              {myHasPassword() ? 'Change password' : 'Set a password'}
            </button>
          </Show>
          <Show when={localAccount()}>
            <button type="button" class="btn" onClick={() => void signOut(true)}>
              Sign out everywhere
            </button>
          </Show>
          <Show when={!props.open || mode() === 'standalone'}>
            <button type="button" class="btn" onClick={() => void signOut(false)}>
              Sign out
            </button>
          </Show>
          <button
            type="button"
            class="btn btn-primary"
            autofocus
            onClick={() => accountDialogRef?.close()}
          >
            Close
          </button>
        </div>
      </Show>
    </dialog>
  );
}
