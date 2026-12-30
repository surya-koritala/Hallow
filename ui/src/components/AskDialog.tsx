import { createEffect, createSignal } from 'solid-js';

export interface Question {
  title: string;
  text: string;
  /** What the button says */
  action: string;
  run: () => Promise<void>;
}

const [question, setQuestion] = createSignal<Question | null>(null);

/** Ask before something is done that cannot be undone. */
export const ask = (next: Question) => setQuestion(next);

export default function AskDialog(props: {
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = createSignal(false);
  let dialog: HTMLDialogElement | undefined;

  createEffect(() => {
    if (question()) dialog?.showModal();
  });

  async function answerYes() {
    setBusy(true);
    try {
      await question()?.run();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
      dialog?.close();
    }
  }

  return (
    <dialog ref={dialog} aria-labelledby="dlg-question-title" onClose={() => setQuestion(null)}>
      <h1 id="dlg-question-title" class="dlg-head">
        {question()?.title}
      </h1>
      <div class="dlg-body">
        <p class="muted">{question()?.text}</p>
      </div>
      <div class="dlg-foot">
        <button type="button" class="btn" autofocus onClick={() => dialog?.close()}>
          Cancel
        </button>
        <button
          type="button"
          class="btn btn-primary"
          disabled={busy()}
          onClick={() => void answerYes()}
        >
          {question()?.action}
        </button>
      </div>
    </dialog>
  );
}
