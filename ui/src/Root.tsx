import { Match, Switch, createSignal, onCleanup, onMount } from 'solid-js';
import App from './App';
import { SIGNED_OUT, apiFetch, getAuthToken, type AuthOptions } from './api';
import SignIn, { SignInMark, type PostSignInStep } from './views/SignIn';

function readStartKey(): string {
  const hash = location.hash;
  if (!hash.startsWith('#/start/')) return '';
  const raw = hash.slice('#/start/'.length);
  try {
    return decodeURIComponent(raw).trim();
  } catch {
    return raw.trim();
  }
}

/** Shows the sign-in page until someone is signed in, then the console. */
export default function Root() {
  const [auth, setAuth] = createSignal<AuthOptions | null>(null);
  const [unreachable, setUnreachable] = createSignal(false);
  const [postSignIn, setPostSignIn] = createSignal<PostSignInStep>('none');
  const [linkError, setLinkError] = createSignal('');
  const [redeeming, setRedeeming] = createSignal(false);
  /** From a start link. It works once, and mail scanners open links, so someone has to press the button. */
  const [startKey, setStartKey] = createSignal('');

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
        setAuth({
          open,
          password: false,
          passkeys: false,
          company: [],
          signed_in: null,
          must_change: false,
        });
      }
      setUnreachable(false);
    } catch {
      setUnreachable(true);
      window.setTimeout(() => void load(), 3000);
    }
  }

  async function redeemLink(key: string) {
    setRedeeming(true);
    setLinkError('');
    try {
      await apiFetch('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ link: key }),
      });
      setPostSignIn('link_setup');
    } catch (err) {
      setPostSignIn('none');
      setLinkError(err instanceof Error ? err.message : String(err));
    } finally {
      setStartKey('');
      setRedeeming(false);
      await load();
    }
  }

  onMount(() => {
    // The key does not stay in the address bar and the history.
    const takeKey = () => {
      const key = readStartKey();
      if (!key) return;
      history.replaceState(null, '', '#/');
      setStartKey(key);
    };
    takeKey();
    void load();
    const onSignedOut = () => {
      setPostSignIn('none');
      void load();
    };
    window.addEventListener(SIGNED_OUT, onSignedOut);
    window.addEventListener('hashchange', takeKey);
    onCleanup(() => {
      window.removeEventListener(SIGNED_OUT, onSignedOut);
      window.removeEventListener('hashchange', takeKey);
    });
  });

  const inside = () => {
    const a = auth();
    return (
      !redeeming() &&
      a !== null &&
      postSignIn() === 'none' &&
      (a.open || (a.signed_in !== null && !a.must_change))
    );
  };

  return (
    <Switch>
      <Match when={redeeming()}>
        <main class="sign-in">
          <p class="muted" role="status">
            Signing you in…
          </p>
        </main>
      </Match>
      <Match when={startKey()}>
        <main class="sign-in">
          <div class="sign-in-box">
            <div class="sign-in-head">
              <SignInMark />
              <h1 class="sign-in-title">Welcome to Hallow</h1>
              <p class="muted">Your link signs you in. It works once.</p>
            </div>
            <button
              type="button"
              class="btn btn-primary btn-block"
              autofocus
              onClick={() => void redeemLink(startKey())}
            >
              Start
            </button>
          </div>
        </main>
      </Match>
      <Match when={inside()}>
        <App open={auth()!.open} onAccountChange={() => void load()} />
      </Match>
      <Match when={auth()}>
        {(a) => (
          <SignIn
            options={a()}
            postSignIn={postSignIn()}
            initialError={linkError()}
            onClearError={() => setLinkError('')}
            onPostSignIn={async (next) => {
              setPostSignIn(next);
              await load();
            }}
            onDone={async () => {
              setPostSignIn('none');
              setLinkError('');
              await load();
            }}
          />
        )}
      </Match>
      <Match when={unreachable()}>
        <main class="sign-in">
          <p class="muted" role="status">
            Hallow does not answer. Trying again…
          </p>
        </main>
      </Match>
    </Switch>
  );
}
