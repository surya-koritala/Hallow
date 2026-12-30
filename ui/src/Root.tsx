import { Match, Switch, createSignal, onCleanup, onMount } from 'solid-js';
import App from './App';
import { SIGNED_OUT, getAuthToken, type AuthOptions } from './api';
import SignIn from './views/SignIn';

/** Shows the sign-in page until someone is signed in, then the console. */
export default function Root() {
  const [auth, setAuth] = createSignal<AuthOptions | null>(null);
  const [unreachable, setUnreachable] = createSignal(false);

  async function load() {
    const headers: Record<string, string> = { 'X-Hallow-Console': '1' };
    const token = getAuthToken();
    if (token) headers.Authorization = `Bearer ${token}`;
    try {
      const res = await fetch('/api/v1/auth/options', { headers });
      if (res.ok) {
        setAuth((await res.json()) as AuthOptions);
      } else {
        // One machine without a leader has no accounts: only an access token, or nothing at all.
        const open = res.status !== 401;
        setAuth({ open, password: false, company: [], signed_in: null, must_change: false });
      }
      setUnreachable(false);
    } catch {
      setUnreachable(true);
      window.setTimeout(() => void load(), 3000);
    }
  }

  onMount(() => {
    void load();
    const again = () => void load();
    window.addEventListener(SIGNED_OUT, again);
    onCleanup(() => window.removeEventListener(SIGNED_OUT, again));
  });

  const inside = () => {
    const a = auth();
    return a !== null && (a.open || (a.signed_in !== null && !a.must_change));
  };

  return (
    <Switch>
      <Match when={inside()}>
        <App open={auth()!.open} onAccountChange={() => void load()} />
      </Match>
      <Match when={auth()}>
        {(a) => <SignIn options={a()} onDone={() => void load()} />}
      </Match>
      <Match when={unreachable()}>
        <main class="sign-in">
          <p class="muted">Hallow does not answer. Trying again…</p>
        </main>
      </Match>
    </Switch>
  );
}
