import { Show, createSignal } from 'solid-js';
import { apiFetch } from '../api';

/** Choose a new password. */
export default function PasswordForm(props: {
  /** Label for the password used until now. */
  currentLabel: string;
  onDone: () => void;
  onCancel?: () => void;
}) {
  const [current, setCurrent] = createSignal('');
  const [next, setNext] = createSignal('');
  const [again, setAgain] = createSignal('');
  const [error, setError] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (next() !== again()) {
      setError('The two new passwords are different.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await apiFetch('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify({ current: current(), new: next() }),
      });
      props.onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="sign-in-form" onSubmit={(e) => void submit(e)}>
      <div class="field">
        <label for="pw-current">{props.currentLabel}</label>
        <input
          id="pw-current"
          class="input"
          type="password"
          autocomplete="current-password"
          required
          value={current()}
          onInput={(e) => setCurrent(e.currentTarget.value)}
        />
      </div>
      <div class="field">
        <label for="pw-new">New password</label>
        <input
          id="pw-new"
          class="input"
          type="password"
          autocomplete="new-password"
          required
          minlength="12"
          aria-describedby="pw-rule"
          value={next()}
          onInput={(e) => setNext(e.currentTarget.value)}
        />
        <span id="pw-rule" class="muted">
          At least 12 characters.
        </span>
      </div>
      <div class="field">
        <label for="pw-again">New password again</label>
        <input
          id="pw-again"
          class="input"
          type="password"
          autocomplete="new-password"
          required
          value={again()}
          onInput={(e) => setAgain(e.currentTarget.value)}
        />
      </div>
      <Show when={error()}>
        <p class="alert-inline" role="alert">
          {error()}
        </p>
      </Show>
      <div class="row" style="justify-content: flex-end">
        <Show when={props.onCancel}>
          <button type="button" class="btn" onClick={() => props.onCancel?.()}>
            Cancel
          </button>
        </Show>
        <button type="submit" class="btn btn-primary" disabled={busy()}>
          Save password
        </button>
      </div>
    </form>
  );
}
