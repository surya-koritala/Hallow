import { For, Match, Show, Switch, createEffect, createSignal, onMount } from 'solid-js';
import { apiFetch, setAuthToken, type AuthOptions } from '../api';
import PasswordForm from '../components/PasswordForm';
import {
  browserCanPasskey,
  defaultPasskeyName,
  markPasskeyOffered,
  passkeyError,
  registerPasskey,
  signInWithPasskey,
  wasPasskeyOffered,
  type LoginResult,
} from '../passkeys';

export type PostSignInStep = 'none' | 'link_setup' | 'offer_passkey';

/** The Hallow mark in yellow, shown at the top of the sign-in card. */
export function SignInMark() {
  return (
    <svg class="sign-in-mark" viewBox="0 0 128 128" aria-hidden="true">
      <path
        fill="currentColor"
        d="M 95.20 24.93 A 50.0 50.0 0 1 0 111.98 49.92 A 15.5 15.5 0 0 1 104.86 54.37 A 34.5 34.5 0 1 1 89.43 28.65 A 15.5 15.5 0 0 1 95.20 24.93 Z"
      />
    </svg>
  );
}

/** The page before the console: passkeys, company login, password, access token and first-run setup. */
export default function SignIn(props: {
  options: AuthOptions;
  postSignIn: PostSignInStep;
  initialError?: string;
  onClearError?: () => void;
  onPostSignIn: (next: PostSignInStep) => Promise<void> | void;
  onDone: () => Promise<void> | void;
}) {
  const [name, setName] = createSignal('');
  const [password, setPassword] = createSignal('');
  const [token, setToken] = createSignal('');
  const [openForm, setOpenForm] = createSignal<'none' | 'password' | 'token'>('none');
  const [setupPassword, setSetupPassword] = createSignal(false);
  const [error, setError] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  let titleRef: HTMLHeadingElement | undefined;
  let nameRef: HTMLInputElement | undefined;
  let passwordRef: HTMLInputElement | undefined;
  let tokenRef: HTMLInputElement | undefined;
  let passkeyBtnRef: HTMLButtonElement | undefined;

  const browserSupports = browserCanPasskey();
  /** Show the yellow passkey button only when the browser supports it and at least one passkey exists. */
  const canPasskeySignIn = () => browserSupports && Boolean(props.options.passkeys);
  /** One machine without a leader: only an access token works, no sessions. */
  const tokenOnly = () =>
    !props.options.password && !props.options.company.length && !props.options.passkeys;
  /** If there is no usable passkey and no company login, show the password form immediately. */
  const passwordByDefault = () =>
    !tokenOnly() && props.options.password && !canPasskeySignIn() && props.options.company.length === 0;
  const showPasswordForm = () =>
    props.options.password && (openForm() === 'password' || (openForm() === 'none' && passwordByDefault()));
  const showTokenForm = () => tokenOnly() || openForm() === 'token';

  const screen = (): 'setup' | 'offer' | 'login' => {
    if (props.postSignIn === 'offer_passkey' && props.options.signed_in && !props.options.must_change) {
      return 'offer';
    }
    if (props.options.signed_in && (props.options.must_change || props.postSignIn === 'link_setup')) {
      return 'setup';
    }
    return 'login';
  };

  const shownError = () => error() || props.initialError || '';

  function clearErrors() {
    setError('');
    props.onClearError?.();
  }

  onMount(() => {
    const failed = document.cookie.match(/(?:^|; )hallow_sign_in_error=([^;]*)/);
    if (failed) {
      setError(decodeURIComponent(failed[1]));
      document.cookie = 'hallow_sign_in_error=; Path=/; Max-Age=0';
    }
  });

  createEffect(() => {
    const step = screen();
    if (step === 'setup') {
      document.title = 'Set up sign-in · Hallow';
      setSetupPassword(!browserSupports);
      queueMicrotask(() => titleRef?.focus());
    } else if (step === 'offer') {
      document.title = 'Add a passkey · Hallow';
      queueMicrotask(() => titleRef?.focus());
    } else {
      document.title = 'Sign in · Hallow';
    }
  });

  async function maybeOfferPasskey(user: string, hasPasskey: boolean) {
    if (browserSupports && !hasPasskey && !wasPasskeyOffered(user)) {
      markPasskeyOffered(user);
      await props.onPostSignIn('offer_passkey');
    } else {
      await props.onDone();
    }
  }

  async function submitPassword(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    clearErrors();
    try {
      const res = await apiFetch<LoginResult>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ name: name(), password: password() }),
      });
      if (res.must_change) {
        await props.onDone();
      } else {
        await maybeOfferPasskey(res.signed_in, Boolean(res.has_passkey));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setPassword('');
      queueMicrotask(() => passwordRef?.focus());
    } finally {
      setBusy(false);
    }
  }

  async function usePasskey() {
    setBusy(true);
    clearErrors();
    try {
      await signInWithPasskey();
      await props.onDone();
    } catch (err) {
      setError(passkeyError(err));
      queueMicrotask(() => passkeyBtnRef?.focus());
    } finally {
      setBusy(false);
    }
  }

  async function addPasskey(e?: SubmitEvent) {
    e?.preventDefault();
    setBusy(true);
    clearErrors();
    try {
      await registerPasskey(defaultPasskeyName());
      if (props.options.signed_in) markPasskeyOffered(props.options.signed_in);
      await props.onDone();
    } catch (err) {
      setError(passkeyError(err));
    } finally {
      setBusy(false);
    }
  }

  async function useToken(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    clearErrors();
    try {
      const sent = token().trim();
      const alone = await fetch('/api/v1/whoami', {
        headers: { Authorization: `Bearer ${sent}`, 'X-Hallow-Console': '1' },
      });
      const who = alone.ok ? ((await alone.json()) as { mode?: string }) : null;
      if (who?.mode === 'standalone') {
        setAuthToken(sent);
        await props.onDone();
      } else {
        await apiFetch('/api/v1/auth/login', {
          method: 'POST',
          body: JSON.stringify({ token: sent }),
        });
        await props.onDone();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      queueMicrotask(() => tokenRef?.focus());
    } finally {
      setBusy(false);
    }
  }

  function togglePasswordForm() {
    clearErrors();
    if (showPasswordForm()) {
      setOpenForm('none');
    } else {
      setOpenForm('password');
      queueMicrotask(() => nameRef?.focus());
    }
  }

  function toggleTokenForm() {
    clearErrors();
    if (openForm() === 'token') {
      setOpenForm('none');
    } else {
      setOpenForm('token');
      queueMicrotask(() => tokenRef?.focus());
    }
  }

  function finishSetup() {
    const user = props.options.signed_in;
    if (browserSupports && user) {
      markPasskeyOffered(user);
    }
    void props.onDone();
  }

  return (
    <main class="sign-in">
      <div class="sign-in-box">
        <Switch>
          <Match when={screen() === 'setup'}>
            <div class="sign-in-head">
              <SignInMark />
              <h1 ref={titleRef} class="sign-in-title" tabindex="-1">
                {browserSupports ? 'Set up your sign-in' : 'Choose your password'}
              </h1>
              <p class="muted">
                Signed in as {props.options.signed_in}.{' '}
                {browserSupports
                  ? 'Add a passkey for this device or choose your own password.'
                  : props.options.via_link
                    ? 'Choose your own password to finish setting up your account.'
                    : 'The password you used was made by Hallow, so replace it with your own.'}
              </p>
            </div>
            <Show when={shownError()}>
              <p class="alert-inline" role="alert" aria-live="assertive">
                {shownError()}
              </p>
            </Show>
            <Show when={browserSupports}>
              <form class="sign-in-form" aria-busy={busy()} onSubmit={(e) => void addPasskey(e)}>
                <button type="submit" class="btn btn-primary btn-block" disabled={busy()}>
                  {busy() ? 'Waiting for your device…' : 'Add a passkey'}
                </button>
              </form>
            </Show>
            <Show
              when={setupPassword() || !browserSupports}
              fallback={
                <div class="sign-in-links">
                  <button
                    type="button"
                    class="link-btn"
                    onClick={() => {
                      clearErrors();
                      setSetupPassword(true);
                    }}
                  >
                    Choose a password instead
                  </button>
                  <Show when={!props.options.must_change}>
                    <button type="button" class="link-btn" onClick={finishSetup}>
                      Continue to console
                    </button>
                  </Show>
                </div>
              }
            >
              <Show when={browserSupports}>
                <div class="sign-in-divider" role="separator">
                  <span>or choose a password</span>
                </div>
              </Show>
              <PasswordForm
                currentLabel="Password you just used"
                skipCurrent={Boolean(props.options.via_link)}
                autoFocus={browserSupports}
                onDone={finishSetup}
              />
              <Show when={!props.options.must_change}>
                <button type="button" class="link-btn" onClick={finishSetup}>
                  Continue to console
                </button>
              </Show>
            </Show>
          </Match>

          <Match when={screen() === 'offer'}>
            <div class="sign-in-head">
              <SignInMark />
              <h1 ref={titleRef} class="sign-in-title" tabindex="-1">
                Add a passkey
              </h1>
              <p class="muted">
                Sign in next time with your fingerprint, face or screen lock instead of typing a
                password.
              </p>
            </div>
            <Show when={shownError()}>
              <p class="alert-inline" role="alert" aria-live="assertive">
                {shownError()}
              </p>
            </Show>
            <form class="sign-in-form" aria-busy={busy()} onSubmit={(e) => void addPasskey(e)}>
              <div class="sign-in-actions">
                <button type="submit" class="btn btn-primary btn-block" disabled={busy()}>
                  {busy() ? 'Waiting for your device…' : 'Add a passkey'}
                </button>
                <button
                  type="button"
                  class="btn btn-block"
                  disabled={busy()}
                  onClick={() => props.onDone()}
                >
                  Not now
                </button>
              </div>
            </form>
          </Match>

          <Match when={true}>
            <div class="sign-in-head">
              <SignInMark />
              <h1 ref={titleRef} class="sign-in-title" tabindex="-1">
                Welcome back
              </h1>
            </div>
            <Show when={shownError()}>
              <p class="alert-inline" role="alert" aria-live="assertive">
                {shownError()}
              </p>
            </Show>

            <Show when={canPasskeySignIn() || props.options.company.length > 0}>
              <div class="sign-in-actions">
                <Show when={canPasskeySignIn()}>
                  <button
                    ref={passkeyBtnRef}
                    type="button"
                    class="btn btn-primary btn-block"
                    disabled={busy()}
                    aria-busy={busy()}
                    onClick={() => void usePasskey()}
                  >
                    {busy() ? 'Waiting for your passkey…' : 'Use your passkey'}
                  </button>
                </Show>
                <For each={props.options.company}>
                  {(company, idx) => (
                    <a
                      class={`btn btn-block ${!canPasskeySignIn() && idx() === 0 ? 'btn-primary' : ''}`}
                      href={company.path}
                    >
                      {company.name}
                    </a>
                  )}
                </For>
              </div>
            </Show>

            <Show when={showPasswordForm()}>
              <form
                id="si-password-form"
                class="sign-in-form"
                aria-busy={busy()}
                onSubmit={(e) => void submitPassword(e)}
              >
                <div class="field">
                  <label for="si-name">Name</label>
                  <input
                    ref={nameRef}
                    id="si-name"
                    class="input"
                    autocomplete="username"
                    autocapitalize="none"
                    spellcheck={false}
                    required
                    autofocus={passwordByDefault()}
                    value={name()}
                    onInput={(e) => setName(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="si-password">Password</label>
                  <input
                    ref={passwordRef}
                    id="si-password"
                    class="input"
                    type="password"
                    autocomplete="current-password"
                    required
                    value={password()}
                    onInput={(e) => setPassword(e.currentTarget.value)}
                  />
                </div>
                <button
                  type="submit"
                  class={`btn btn-block ${passwordByDefault() ? 'btn-primary' : ''}`}
                  disabled={busy()}
                >
                  {busy() ? 'Signing in…' : 'Sign in'}
                </button>
              </form>
            </Show>

            <Show when={showTokenForm()}>
              <form
                id="si-token-form"
                class="sign-in-form"
                aria-busy={busy()}
                onSubmit={(e) => void useToken(e)}
              >
                <div class="field">
                  <label for="si-token">Access token</label>
                  <input
                    ref={tokenRef}
                    id="si-token"
                    class="input mono"
                    type="password"
                    autocomplete="off"
                    required
                    autofocus={tokenOnly()}
                    value={token()}
                    onInput={(e) => setToken(e.currentTarget.value)}
                  />
                </div>
                <button
                  type="submit"
                  class={`btn btn-block ${tokenOnly() ? 'btn-primary' : ''}`}
                  disabled={busy()}
                >
                  {busy() ? 'Signing in…' : 'Sign in with the token'}
                </button>
              </form>
            </Show>

            <Show when={!tokenOnly()}>
              <div class="sign-in-links">
                <Show when={props.options.password && !showPasswordForm()}>
                  <button
                    type="button"
                    class="link-btn"
                    aria-expanded={showPasswordForm()}
                    aria-controls="si-password-form"
                    onClick={togglePasswordForm}
                  >
                    Use a password
                  </button>
                </Show>
                <Show when={!showTokenForm()}>
                  <button
                    type="button"
                    class="link-btn"
                    aria-expanded={showTokenForm()}
                    aria-controls="si-token-form"
                    onClick={toggleTokenForm}
                  >
                    Use an access token
                  </button>
                </Show>
              </div>
            </Show>
          </Match>
        </Switch>
      </div>
    </main>
  );
}
