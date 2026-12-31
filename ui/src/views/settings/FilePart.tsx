import { Show, createEffect, createSignal, on } from 'solid-js';
import { askChange } from '../../changes';
import { CopyButton } from '../../components/CodeView';
import { PartHead } from '../../components/ui';
import { edits, openSettings, saved } from '../../settings';
import { can, needs } from '../../session';
import { readToml } from '../../toml';

/** The settings as one text, for those who like that better */
export default function FilePart(props: { onNotify: (text: string, isError?: boolean) => void }) {
  const [text, setText] = createSignal('');
  const [wrong, setWrong] = createSignal('');
  const [version, setVersion] = createSignal(0);
  const isChanged = () => saved() !== null && text() !== saved()!.config_toml;

  createEffect(
    on(saved, (now, before) => {
      // What someone is writing stays when the settings are read again.
      if (!now || (before && text() !== before.config_toml)) return now;
      setText(now.config_toml);
      setVersion(now.version);
      return now;
    }),
  );

  function look() {
    try {
      readToml(text());
      setWrong('');
    } catch (err) {
      setWrong(err instanceof Error ? err.message : String(err));
      return;
    }
    askChange({
      title: 'Save the settings file?',
      change: { config_toml: text(), mode: 'replace' },
      seen: version(),
      oneGroup: true,
      onSent: () => {
        setText('');
        void openSettings().then(() => setText(saved()?.config_toml ?? ''));
      },
    });
  }

  function download() {
    const url = URL.createObjectURL(new Blob([text()], { type: 'application/toml' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'hallow.toml';
    link.click();
    URL.revokeObjectURL(url);
    props.onNotify('Saved as hallow.toml. Keys and passwords are not in it.');
  }

  return (
    <div class="part is-wide file-part">
      <PartHead
        title="Settings file"
        text="Everything in these settings, as text. Keys and passwords are not shown."
      />
      <Show when={edits().length > 0}>
        <p class="note-warn">Changes that are not saved yet are not in this text.</p>
      </Show>
      <div class="filter-bar">
        <CopyButton text={text} label="Copy the settings" />
        <button type="button" class="btn" onClick={download}>
          Download
        </button>
        <span class="muted">{saved()?.path ?? (version() > 0 ? `Version ${version()}` : '')}</span>
        <Show when={isChanged()}>
          <span class="row-nowrap file-actions">
            <button
              type="button"
              class="btn btn-ghost"
              onClick={() => {
                setWrong('');
                setText(saved()?.config_toml ?? '');
              }}
            >
              Discard
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!can('editor')}
              title={needs('editor')}
              onClick={look}
            >
              Look at the changes
            </button>
          </span>
        </Show>
      </div>
      <Show when={wrong()}>
        <p class="alert-inline" role="alert">
          {wrong()}
        </p>
      </Show>
      <textarea
        class="textarea file-text"
        aria-label="Settings"
        spellcheck={false}
        autocomplete="off"
        value={text()}
        readonly={!can('editor')}
        onInput={(e) => setText(e.currentTarget.value)}
      />
    </div>
  );
}
