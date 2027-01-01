import { For, Show, createSignal, onCleanup } from 'solid-js';
import { apiFetch, fmtNumber, type LogPatterns } from '../api';

const EVERY_MS = 10_000;

function severityWord(sev: number): { label: string; tone: string } {
  if (sev >= 21) return { label: 'Fatal', tone: 'danger' };
  if (sev >= 17) return { label: 'Error', tone: 'danger' };
  if (sev >= 13) return { label: 'Warning', tone: 'warn' };
  if (sev >= 9) return { label: 'Info', tone: '' };
  return { label: 'Debug', tone: '' };
}

/** The kinds of logs that come most, shown in a destination that gets only what is new. */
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
  const timer = window.setInterval(() => void load(), EVERY_MS);
  onCleanup(() => window.clearInterval(timer));

  const rows = () => known()?.patterns.slice(0, all() ? undefined : 10) ?? [];
  /** Machines on which everything is sent for now. */
  const waiting = () => (known()?.machines_on ?? 0) - (known()?.machines_safe ?? 0);

  return (
    <Show when={(known()?.machines_on ?? 0) > 0}>
      <section class="card conn-patterns" aria-labelledby="patterns-heading">
        <div class="card-head">
          <h3 id="patterns-heading">Most common logs</h3>
        </div>
        <p class="conn-patterns-note">
          Logs that only differ in numbers, ids and times are one kind. Counted since Hallow
          started.
        </p>
        <Show when={waiting() > 0}>
          <div style={{ padding: '0 14px 10px' }}>
            <p class="note-warn">
              {props.onLeader
                ? `On ${waiting()} of ${known()!.machines_on} machines everything is still sent, `
                : 'Everything is still sent, '}
              because the full copy there does not keep every log, or does not work now.
            </p>
          </div>
        </Show>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Log</th>
                <th scope="col" class="cell-num">
                  Came in
                </th>
                <th scope="col" class="cell-num">
                  Sent
                </th>
                <th scope="col" class="cell-num">
                  Only stored
                </th>
              </tr>
            </thead>
            <tbody>
              <For
                each={rows()}
                fallback={
                  <tr>
                    <td colspan="4" class="empty">
                      No kinds of logs yet.
                    </td>
                  </tr>
                }
              >
                {(row) => {
                  const level = severityWord(row.severity);
                  return (
                    <tr>
                      <th scope="row" class="conn-pattern-msg">
                        <div>{row.text}</div>
                        <div class="conn-pattern-meta">
                          <Show when={row.severity > 0}>
                            <span class={level.tone ? `tag tag-${level.tone}` : 'tag'}>
                              {level.label}
                            </span>
                          </Show>
                          <Show when={row.service}>
                            <span>{row.service}</span>
                          </Show>
                          <Show when={props.onLeader && row.machines > 0}>
                            <span>
                              {fmtNumber(row.machines)} {row.machines === 1 ? 'machine' : 'machines'}
                            </span>
                          </Show>
                        </div>
                      </th>
                      <td class="cell-num">{fmtNumber(row.logs)}</td>
                      <td class="cell-num">{fmtNumber(row.sent)}</td>
                      <td class="cell-num">{fmtNumber(row.logs - row.sent)}</td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
        <Show when={!all() && (known()?.patterns.length ?? 0) > 10}>
          <div class="conn-patterns-foot">
            <button type="button" class="btn btn-xs" onClick={() => setAll(true)}>
              Show all {known()!.patterns.length}
            </button>
          </div>
        </Show>
      </section>
    </Show>
  );
}
