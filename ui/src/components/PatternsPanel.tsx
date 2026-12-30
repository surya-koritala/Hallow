import { For, Show, createSignal, onCleanup } from 'solid-js';
import { apiFetch, fmtNumber, severityLabel, type LogPatterns } from '../api';

const EVERY_MS = 10_000;

/** The kinds of logs that come most, once a connection gets only new ones. */
export default function PatternsPanel(props: { onLeader: boolean }) {
  const [known, setKnown] = createSignal<LogPatterns | null>(null);
  const [all, setAll] = createSignal(false);

  async function load() {
    try {
      setKnown(await apiFetch<LogPatterns>('/api/v1/patterns'));
    } catch {
      // The page says so when nothing answers.
    }
  }
  void load();
  const timer = setInterval(() => void load(), EVERY_MS);
  onCleanup(() => clearInterval(timer));

  const rows = () => known()?.patterns.slice(0, all() ? undefined : 10) ?? [];
  /** Machines on which everything is sent for now. */
  const waiting = () => (known()?.machines_on ?? 0) - (known()?.machines_safe ?? 0);

  return (
    <Show when={(known()?.machines_on ?? 0) > 0}>
      <section class="panel">
        <div class="panel-head">
          <div>
            <h2 id="patterns-heading" class="panel-title">
              Most common logs
            </h2>
            <span class="muted">
              Logs that only differ in numbers, ids and times are one kind. Counted since Hallow
              started.
            </span>
          </div>
        </div>
        <Show when={waiting() > 0}>
          <p class="note-warn">
            {props.onLeader
              ? `On ${waiting()} of ${known()!.machines_on} machines everything is still sent, `
              : 'Everything is still sent, '}
            because the storage there does not keep every log, or does not work now.
          </p>
        </Show>
        <div
          tabindex="0"
          role="region"
          aria-labelledby="patterns-heading"
          class="table-region"
        >
          <table>
            <thead>
              <tr>
                <th scope="col">Log</th>
                <th scope="col">Service</th>
                <Show when={props.onLeader}>
                  <th scope="col">Machines</th>
                </Show>
                <th scope="col">Came in</th>
                <th scope="col">Sent</th>
                <th scope="col">Only stored</th>
              </tr>
            </thead>
            <tbody>
              <For
                each={rows()}
                fallback={
                  <tr>
                    <td colspan="6" class="empty">
                      No kinds of logs yet.
                    </td>
                  </tr>
                }
              >
                {(row) => {
                  const level = severityLabel(row.severity);
                  return (
                    <tr>
                      <th scope="row" class="pattern-text">
                        <Show when={row.severity > 0}>
                          <span class={`tag tag-${level.tone}`}>{level.label}</span>{' '}
                        </Show>
                        {row.text}
                      </th>
                      <td>{row.service}</td>
                      <Show when={props.onLeader}>
                        <td class="num">{fmtNumber(row.machines)}</td>
                      </Show>
                      <td class="num">{fmtNumber(row.logs)}</td>
                      <td class="num">{fmtNumber(row.sent)}</td>
                      <td class="num">{fmtNumber(row.logs - row.sent)}</td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
        <Show when={!all() && (known()?.patterns.length ?? 0) > 10}>
          <button type="button" class="btn btn-xs" onClick={() => setAll(true)}>
            Show all {known()!.patterns.length}
          </button>
        </Show>
      </section>
    </Show>
  );
}
