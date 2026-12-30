import { For, Show, createSignal } from 'solid-js';
import { archives, findArchive } from '../archives';
import { can } from '../session';

/** Pick the stored logs to read: a folder of your groups. Admins can also type an address. */
export default function ArchiveField(props: {
  id: string;
  value: string;
  onPick: (source: string) => void;
  invalid?: boolean;
  describedBy?: string;
  inputRef?: (el: HTMLInputElement) => void;
}) {
  const [typing, setTyping] = createSignal(false);
  const typed = () => can('admin') && (typing() || !findArchive(props.value));
  const folders = () => [...new Set(archives().map((a) => a.source))];
  const groupsOf = (source: string) =>
    archives()
      .filter((a) => a.source === source)
      .map((a) => a.group)
      .join(', ');

  return (
    <div class="field">
      <label for={archives().length > 0 ? props.id : `${props.id}-address`}>Stored logs</label>
      <Show when={archives().length > 0}>
        <select
          id={props.id}
          class="select"
          value={typed() ? '' : props.value}
          onChange={(e) => {
            const source = e.currentTarget.value;
            setTyping(source === '');
            props.onPick(source);
          }}
        >
          <For each={folders()}>
            {(source) => (
              <option value={source}>
                {groupsOf(source)}: {source}
              </option>
            )}
          </For>
          <Show when={can('admin')}>
            <option value="">Another place…</option>
          </Show>
        </select>
      </Show>
      <Show when={typed()}>
        <input
          ref={props.inputRef}
          id={`${props.id}-address`}
          type="text"
          class="input mono"
          required
          aria-label="Address of the stored logs"
          aria-invalid={props.invalid ? 'true' : undefined}
          aria-describedby={props.describedBy}
          autocorrect="off"
          autocapitalize="none"
          spellcheck={false}
          placeholder="s3://bucket/hallow or file:///var/lib/hallow/archive"
          value={props.value}
          onInput={(e) => props.onPick(e.currentTarget.value)}
        />
      </Show>
      <Show when={archives().length === 0 && !can('admin')}>
        <p class="muted">
          Your groups store no logs yet. An editor can turn it on with <code>[cold_tap]</code> in the
          settings.
        </p>
      </Show>
    </div>
  );
}
