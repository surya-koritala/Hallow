import { For, Match, Show, Switch, createSignal, onMount } from 'solid-js';
import { apiFetch, setAuthToken, type AuthOptions } from '../api';
import Logo from '../components/Logo';
import PasswordForm from '../components/PasswordForm';

/** The page before the console: name and password, company login or an access token. */
export default function SignIn(props: { options: AuthOptions; onDone: () => void }) {
  const [name, setName] = createSignal('');
  const [password, setPassword] = createSignal('');
  const [token, setToken] = createSignal('');
  const [withToken, setWithToken] = createSignal(false);
  const [error, setError] = createSignal('');
  const [busy, setBusy] = createSignal(false);
  /** One machine without a leader: the token is checked on every request, there is no session. */
  const tokenOnly = () => !props.options.password && !props.options.company.length;

  onMount(() => {
    document.title = 'Sign in · Hallow';
    const failed = document.cookie.match(/(?:^|; )hallow_sign_in_error=([^;]*)/);
    if (failed) {
      setError(decodeURIComponent(failed[1]));
      document.cookie = 'hallow_sign_in_error=; Path=/; Max-Age=0';
    }
  });

  async function signIn(body: object) {
    setBusy(true);
    setError('');
    try {
      await apiFetch('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(body) });
      props.onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setPassword('');
    } finally {
      setBusy(false);
    }
  }

  async function useToken(e: SubmitEvent) {
    e.preventDefault();
    const sent = token().trim();
    const alone = await fetch('/api/v1/whoami', {
      headers: { Authorization: `Bearer ${sent}`, 'X-Hallow-Console': '1' },
    });
    const who = alone.ok ? ((await alone.json()) as { mode?: string }) : null;
    if (who?.mode === 'standalone') {
      setAuthToken(sent);
      props.onDone();
    } else {
      await signIn({ token: sent });
    }
  }

  return (
    <main class="sign-in">
      <div class="sign-in-box">
        <Logo />
        <Switch>
          <Match when={props.options.must_change}>
            <div>
              <h1 class="sign-in-title">Choose your password</h1>
              <p class="muted">
                Signed in as {props.options.signed_in}. The password you used was made by Hallow,
                so replace it with your own.
              </p>
            </div>
            <PasswordForm currentLabel="Password you just used" onDone={props.onDone} />
          </Match>
          <Match when={true}>
            <h1 class="sign-in-title">Sign in</h1>
            <Show when={error()}>
              <p class="alert-inline" role="alert">
                {error()}
              </p>
            </Show>
            <For each={props.options.company}>
              {(company) => (
                <a class="btn btn-primary btn-block" href={company.path}>
                  {company.name}
                </a>
              )}
            </For>
            <Show when={props.options.password && !withToken()}>
              <form
                class="sign-in-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void signIn({ name: name(), password: password() });
                }}
              >
                <div class="field">
                  <label for="si-name">Name</label>
                  <input
                    id="si-name"
                    class="input"
                    autocomplete="username"
                    autocapitalize="none"
                    spellcheck={false}
                    required
                    autofocus
                    value={name()}
                    onInput={(e) => setName(e.currentTarget.value)}
                  />
                </div>
                <div class="field">
                  <label for="si-password">Password</label>
                  <input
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
                  class={`btn btn-block ${props.options.company.length ? '' : 'btn-primary'}`}
                  disabled={busy()}
                >
                  Sign in
                </button>
              </form>
            </Show>
            <Show
              when={withToken() || tokenOnly()}
              fallback={
                <button type="button" class="link-btn" onClick={() => setWithToken(true)}>
                  Use an access token
                </button>
              }
            >
              <form class="sign-in-form" onSubmit={(e) => void useToken(e)}>
                <div class="field">
                  <label for="si-token">Access token</label>
                  <input
                    id="si-token"
                    class="input mono"
                    type="password"
                    autocomplete="off"
                    required
                    value={token()}
                    onInput={(e) => setToken(e.currentTarget.value)}
                  />
                </div>
                <button type="submit" class="btn btn-block" disabled={busy()}>
                  Sign in with the token
                </button>
              </form>
              <Show when={!tokenOnly() && props.options.password}>
                <button type="button" class="link-btn" onClick={() => setWithToken(false)}>
                  Use a name and password
                </button>
              </Show>
            </Show>
          </Match>
        </Switch>
      </div>
    </main>
  );
}
