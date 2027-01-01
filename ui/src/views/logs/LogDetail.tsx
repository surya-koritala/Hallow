import { For, Show, createMemo } from 'solid-js';
import { fmtBytes } from '../../api';
import { CopyButton, JsonCodeView } from '../../components/CodeView';
import { Side } from '../../components/ui';
import { fieldsOf, fmtFullDateTimeNs, severityInfo, type LogEntry } from '../../logs';

/** Side panel for the log that was clicked. */
export default function LogDetail(props: {
  entry: LogEntry;
  onClose: () => void;
  onSimilar: (entry: LogEntry) => void;
  onUse: (entry: LogEntry) => void;
  onAddField: (expr: string) => void;
}) {
  const sev = createMemo(() => severityInfo(props.entry));
  const fields = createMemo(() => fieldsOf(props.entry));
  const hasClickableField = createMemo(() => fields().some((f) => f.filterExpr !== ''));

  const tagClass = () => {
    const level = sev().level;
    if (level === 'danger') return 'tag tag-danger';
    if (level === 'warn') return 'tag tag-warn';
    return 'tag';
  };

  return (
    <Side
      title={props.entry.service || 'No service'}
      note={<span class={tagClass()}>{sev().label}</span>}
      onClose={props.onClose}
    >
      <p class="logs-side-time">{fmtFullDateTimeNs(props.entry.timestampNs)}</p>

      <div class="logs-side-actions">
        <button
          type="button"
          class="btn btn-xs"
          onClick={() => props.onSimilar(props.entry)}
        >
          Show logs like this
        </button>
        <button
          type="button"
          class="btn btn-xs"
          onClick={() => props.onUse(props.entry)}
        >
          Try rules on it
        </button>
      </div>

      <Show when={fields().length > 0}>
        <div class="card">
          <For each={fields()}>
            {(field) => (
              <Show
                when={field.filterExpr}
                fallback={
                  <div class="logs-field-row">
                    <span class="logs-field-k" title={field.key}>
                      {field.key}
                    </span>
                    <span class="logs-field-v">{field.value}</span>
                  </div>
                }
              >
                {(expr) => (
                  <button
                    type="button"
                    class="logs-field-row"
                    title={`Add ${expr()} to search`}
                    onClick={() => props.onAddField(expr())}
                  >
                    <span class="logs-field-k" title={field.key}>
                      {field.key}
                    </span>
                    <span class="logs-field-v">{field.value}</span>
                  </button>
                )}
              </Show>
            )}
          </For>
        </div>
        <Show when={hasClickableField()}>
          <p class="logs-field-hint">Click a field to add it to the search.</p>
        </Show>
      </Show>

      <Show when={props.entry.body}>
        <div class="logs-body-block">
          <div class="between">
            <span class="muted">Log</span>
            <CopyButton text={() => props.entry.body} label="Copy log text" />
          </div>
          <JsonCodeView code={props.entry.body} />
        </div>
      </Show>

      <Show when={props.entry.rawBytes > 0}>
        <p class="logs-field-hint">
          Size: {fmtBytes(props.entry.rawBytes)}
          {props.entry.source === 'search' ? ', from your full copy' : ', from live stream'}
        </p>
      </Show>
    </Side>
  );
}
