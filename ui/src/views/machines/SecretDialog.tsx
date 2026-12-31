import { Show, createEffect } from 'solid-js';
import { CopyButton } from '../../components/CodeView';

export interface SecretInfo {
  title: string;
  text: string;
  secretLabel?: string;
  secret: string;
  copyLabel?: string;
  secondaryLabel?: string;
  secondary?: string;
  secondaryCopyLabel?: string;
  settings?: string;
}

/** Shows a newly made key, password or sign-in link once. */
export default function SecretDialog(props: {
  secret: SecretInfo | null;
  onClose: () => void;
}) {
  let ref: HTMLDialogElement | undefined;

  createEffect(() => {
    if (props.secret && !ref?.open) ref?.showModal();
  });

  return (
    <dialog ref={ref} aria-labelledby="dlg-secret-title" onClose={() => props.onClose()}>
      <h1 id="dlg-secret-title" class="dlg-head">
        {props.secret?.title}
      </h1>
      <div class="dlg-body">
        <p class="muted">{props.secret?.text}</p>
        <div class="secret-group">
          <Show when={props.secret?.secretLabel}>
            {(label) => <span class="secret-label">{label()}</span>}
          </Show>
          <div class="secret">
            <code>{props.secret?.secret}</code>
            <CopyButton
              text={() => props.secret?.secret ?? ''}
              label={props.secret?.copyLabel ?? 'Copy'}
            />
          </div>
        </div>
        <Show when={props.secret?.secondary}>
          {(sec) => (
            <div class="secret-group">
              <Show when={props.secret?.secondaryLabel}>
                {(label) => <span class="secret-label">{label()}</span>}
              </Show>
              <div class="secret">
                <code>{sec()}</code>
                <CopyButton text={sec} label={props.secret?.secondaryCopyLabel ?? 'Copy'} />
              </div>
            </div>
          )}
        </Show>
        <Show when={props.secret?.settings}>
          {(settings) => (
            <div class="secret">
              <pre>{settings()}</pre>
              <CopyButton text={settings} label="Copy settings" />
            </div>
          )}
        </Show>
      </div>
      <div class="dlg-foot">
        <button type="button" class="btn btn-primary" autofocus onClick={() => ref?.close()}>
          Done
        </button>
      </div>
    </dialog>
  );
}
