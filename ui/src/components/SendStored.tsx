import { For, Show, createSignal } from 'solid-js';
import { apiFetch } from '../api';
import { findArchive, loadArchives } from '../archives';
import type { Connection } from '../connections';
import { can } from '../session';
import { TIMES, sentText, storedPath, type StoredReport } from '../stored';
import ArchiveField from './ArchiveField';
import { CopyButton } from './CodeView';

const KINDS = [
  'clickhouse',
  'splunk_hec',
  'datadog_logs',
  'loki',
  'elastic_bulk',
  'opensearch',
  'cloudwatch_logs',
  'gcp_logging',
  'azure_monitor',
  'otlp_http',
  'otlp_grpc',
];

const ELSEWHERE = 'elsewhere';

/** Sends logs from the archive to a connection. Admins can also send them to another place. */
export default function SendStored(props: {
  connections: Connection[];
  leader: boolean;
  dialogRef: (el: HTMLDialogElement) => void;
  onNotify: (text: string, isError?: boolean) => void;
}) {
  let dialog: HTMLDialogElement | undefined;
  const [picked, setPicked] = createSignal('');
  const [last, setLast] = createSignal<string>('15m');
  const [service, setService] = createSignal('');
  const [severity, setSeverity] = createSignal(0);
  const [text, setText] = createSignal('');
  const [all, setAll] = createSignal(false);
  const [source, setSource] = createSignal('');
  const [kind, setKind] = createSignal(KINDS[0]);
  const [address, setAddress] = createSignal('');
  const [busy, setBusy] = createSignal(false);

  const running = () => props.connections.filter((c) => c.machines.length > 0);
  const to = () => running().find((c) => c.id === picked()) ?? running()[0];
  const elsewhere = () => can('admin') && (picked() === ELSEWHERE || !to());
  const path = () =>
    storedPath({
      destination: to()?.name ?? '',
      group: to()?.group ?? '',
      last: last(),
      service: service(),
      severity: severity(),
      text: text(),
      all: all(),
    });

  async function pick(value: string) {
    setPicked(value);
    if (value !== ELSEWHERE || source()) return;
    const [first] = await loadArchives();
    if (first && !source()) setSource(first.source);
  }

  async function sendElsewhere() {
    const from = findArchive(source());
    const done = await apiFetch<{ rows_replayed: number; rows_scanned: number; failures: number }>(
      '/api/v1/replay',
      {
        method: 'POST',
        body: JSON.stringify({
          source: source(),
          region: from?.region ?? '',
          endpoint: from?.endpoint ?? '',
          allow_http: from?.allow_http ?? true,
          signal: 'logs',
          service: service(),
          min_severity: severity(),
          target: { name: 'console_replay', kind: kind(), endpoint: address() },
        }),
      },
    );
    return sentText({ sent: done.rows_replayed, failed: done.failures });
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const done = elsewhere()
        ? await sendElsewhere()
        : sentText(await apiFetch<StoredReport>(path(), { method: 'POST' }));
      dialog?.close();
      props.onNotify(done.text, done.isError);
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={(el) => {
        dialog = el;
        props.dialogRef(el);
      }}
      aria-labelledby="dlg-stored-title"
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <form onSubmit={(e) => void submit(e)}>
        <h1 id="dlg-stored-title" class="dlg-head">
          Send stored logs
        </h1>
        <div class="dlg-body">
          <Show
            when={to() || can('admin')}
            fallback={<p class="muted">There is no connection to send them to yet.</p>}
          >
            <div class="field">
              <label for="st-to">Send to</label>
              <select
                id="st-to"
                class="select"
                onChange={(e) => void pick(e.currentTarget.value)}
              >
                <For each={running()}>
                  {(c) => (
                    <option value={c.id} selected={!elsewhere() && to()?.id === c.id}>
                      {props.leader ? `${c.name} (${c.group})` : c.name}
                    </option>
                  )}
                </For>
                <Show when={can('admin')}>
                  <option value={ELSEWHERE} selected={elsewhere()}>
                    Another place…
                  </option>
                </Show>
              </select>
            </div>
          </Show>

          <Show when={elsewhere()}>
            <ArchiveField id="st-src" value={source()} onPick={setSource} />
            <div class="two-col">
              <div class="field">
                <label for="st-kind">Kind</label>
                <select
                  id="st-kind"
                  class="select"
                  value={kind()}
                  onChange={(e) => setKind(e.currentTarget.value)}
                >
                  <For each={KINDS}>{(name) => <option value={name}>{name}</option>}</For>
                </select>
              </div>
              <div class="field">
                <label for="st-address">Address</label>
                <input
                  id="st-address"
                  class="input mono"
                  required
                  value={address()}
                  onInput={(e) => setAddress(e.currentTarget.value)}
                />
              </div>
            </div>
          </Show>

          <div class="two-col">
            <Show when={!elsewhere()}>
              <div class="field">
                <label for="st-last">From</label>
                <select
                  id="st-last"
                  class="select"
                  value={last()}
                  onChange={(e) => setLast(e.currentTarget.value)}
                >
                  <For each={TIMES}>{(time) => <option value={time.last}>{time.title}</option>}</For>
                </select>
              </div>
            </Show>
            <div class="field">
              <label for="st-sev">Lowest severity</label>
              <select
                id="st-sev"
                class="select"
                value={severity()}
                onChange={(e) => setSeverity(Number(e.currentTarget.value))}
              >
                <option value={0}>Any severity</option>
                <option value={9}>Info and above</option>
                <option value={13}>Warnings and errors</option>
                <option value={17}>Errors only</option>
              </select>
            </div>
            <div class="field">
              <label for="st-svc">Service (optional)</label>
              <input
                id="st-svc"
                class="input mono"
                placeholder="checkout*"
                value={service()}
                onInput={(e) => setService(e.currentTarget.value)}
              />
            </div>
            <Show when={!elsewhere()}>
              <div class="field">
                <label for="st-text">Text (optional)</label>
                <input
                  id="st-text"
                  class="input mono"
                  placeholder="Match text (regex)"
                  value={text()}
                  onInput={(e) => setText(e.currentTarget.value)}
                />
              </div>
            </Show>
          </div>

          <Show when={!elsewhere() && to()}>
            <label class="vb-toggle" for="st-all">
              <input
                id="st-all"
                type="checkbox"
                checked={all()}
                onChange={(e) => setAll(e.currentTarget.checked)}
              />
              <span>Also send logs that it already has</span>
            </label>
            <div class="stored-alert">
              <div class="between">
                <strong>Send them when an alert fires</strong>
                <CopyButton text={() => location.origin + path()} label="Copy the address" />
              </div>
              <p class="muted">
                Let your alert tool call this address as a webhook (POST), with{' '}
                {props.leader ? 'a key of the role Operator' : 'the access token of this machine'}.
                An alert that fires again sends nothing twice.
              </p>
              <code class="stored-address">{location.origin + path()}</code>
            </div>
          </Show>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn" autofocus onClick={() => dialog?.close()}>
            Cancel
          </button>
          <button type="submit" class="btn btn-primary" disabled={busy() || !(to() || elsewhere())}>
            {busy() ? 'Sending…' : 'Send'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
