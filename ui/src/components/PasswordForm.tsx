import { Show, createSignal, onMount } from 'solid-js';
import { apiFetch } from '../api';

/** Choose a new password. */
export default function PasswordForm(props: {
  /** Label for the password used until now. */
  currentLabel: string;
  /** When signed in with a one-time link, no previous password is needed. */
  skipCurrent?: boolean;
  /** Move keyboard focus to the first password field when shown. */
  autoFocus?: boolean;
  onDone: () => void;
  onCancel?: () => void;
}) {
  const [current, setCurrent] = createSignal('');
  const [next, setNext] = createSignal('');
  const [again, setAgain] = createSignal('');
  const [error, setError] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  let currentRef: HTMLInputElement | undefined;
  let nextRef: HTMLInputElement | undefined;
  let againRef: HTMLInputElement | undefined;

  onMount(() => {
    if (props.autoFocus) {
      (props.skipCurrent ? nextRef : currentRef)?.focus();
    }
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (next() !== again()) {
      setError('The two new passwords do not match. Re-enter the same password in both fields.');
      againRef?.focus();
      return;
    }
    setBusy(true);
    setError('');
    try {
      const body = props.skipCurrent
        ? { new: next() }
        : { current: current(), new: next() };
      await apiFetch('/api/v1/auth/password', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      props.onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      if (props.skipCurrent) {
        nextRef?.focus();
      } else {
        currentRef?.focus();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="sign-in-form" aria-busy={busy()} onSubmit={(e) => void submit(e)}>
      <Show when={!props.skipCurrent}>
        <div class="field">
          <label for="pw-current">{props.currentLabel}</label>
          <input
            ref={currentRef}
            id="pw-current"
            class="input"
            type="password"
            autocomplete="current-password"
            required
            value={current()}
            onInput={(e) => setCurrent(e.currentTarget.value)}
          />
        </div>
      </Show>
      <div class="field">
        <label for="pw-new">New password</label>
        <input
          ref={nextRef}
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
          ref={againRef}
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
        <p class="alert-inline" role="alert" aria-live="assertive">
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
          {busy() ? 'Saving…' : 'Save password'}
        </button>
      </div>
    </form>
  );
}
