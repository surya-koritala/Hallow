import { For, Show, createEffect, on, onCleanup, type Accessor } from 'solid-js';
import {
  fmtBytes,
  fmtDateTimeNs,
  fmtNumber,
  fmtTimestampNs,
  severityLabel,
  type CapturedEvent,
  type WorkerRow,
} from '../api';
import { JsonCodeView, StructuredTailSummary } from '../components/CodeView';
import PlaceSelect from '../components/PlaceSelect';
import { queryOf, type LiveLogs } from '../live';

/** How long to wait until someone finished writing a filter. */
const WRITING_MS = 500;

const machinesText = (n: number) => (n === 1 ? '1 machine' : `${fmtNumber(n)} machines`);

export default function LiveView(props: {
  live: LiveLogs;
  onLeader: Accessor<boolean>;
  workers: Accessor<WorkerRow[]>;
  onUse: (event: CapturedEvent) => void;
}) {
  // (the same object all the time)
  const live = props.live;

  // What someone changes while the logs run applies to the next ones.
  createEffect(
    on(
      () => queryOf(live.filter),
      () => {
        if (!live.isOn()) return;
        const timer = window.setTimeout(live.start, WRITING_MS);
        onCleanup(() => window.clearTimeout(timer));
      },
      { defer: true },
    ),
  );
  onCleanup(live.stop);

  const cameIn = () => Object.values(live.rates()).reduce((sum, r) => sum + r.came_in, 0);
  const isMore = () => Object.values(live.rates()).some((r) => r.more);

  const watching = () => {
    if (live.problem()) return live.problem();
    const { running, watched } = live.machines();
    const text: string[] = [];
    if (props.onLeader()) {
      if (watched === 0) return 'None of these machines is running.';
      text.push(
        watched < running
          ? `Watching ${watched} of ${machinesText(running)}. Pick a group to see the others.`
          : `Watching ${machinesText(watched)}.`,
      );
    }
    if (Object.keys(live.rates()).length > 0) {
      text.push(
        `${fmtNumber(cameIn())} a second come in.`,
        isMore() ? 'You see some of those that match.' : 'You see all that match.',
      );
    }
    if (live.silent().length > 0) text.push(`No answer from ${live.silent().join(', ')}.`);
    return text.join(' ');
  };

  return (
    <section class="panel">
      <div class="filter-bar">
        <Show when={props.onLeader()}>
          <label for="tail-place" class="sr-only">
            Machines
          </label>
          <PlaceSelect
            id="tail-place"
            value={live.filter.place}
            workers={props.workers()}
            onPick={(place) => live.setFilter('place', place)}
          />
        </Show>

        <label for="tail-sig" class="sr-only">
          Signal
        </label>
        <select
          id="tail-sig"
          class="select"
          value={live.filter.signal}
          onChange={(e) => live.setFilter('signal', e.currentTarget.value)}
        >
          <option value="">Logs and traces</option>
          <option value="logs">Logs</option>
          <option value="traces">Traces</option>
        </select>

        <label for="tail-svc" class="sr-only">
          Service
        </label>
        <input
          id="tail-svc"
          class="input mono"
          style="flex: 1 1 150px; min-inline-size: 140px"
          placeholder="Service, like checkout*"
          value={live.filter.service}
          onInput={(e) => live.setFilter('service', e.currentTarget.value)}
        />

        <label for="tail-sev" class="sr-only">
          Lowest severity
        </label>
        <select
          id="tail-sev"
          class="select"
          value={live.filter.severity}
          onChange={(e) => live.setFilter('severity', Number(e.currentTarget.value))}
        >
          <option value={0}>Any severity</option>
          <option value={9}>Info and above</option>
          <option value={13}>Warnings and errors</option>
          <option value={17}>Errors only</option>
        </select>

        <label for="tail-re" class="sr-only">
          Text
        </label>
        <input
          id="tail-re"
          class="input mono"
          style="flex: 1 1 130px; min-inline-size: 120px"
          placeholder="Match text (regex)"
          value={live.filter.text}
          onInput={(e) => live.setFilter('text', e.currentTarget.value)}
        />
      </div>

      <div class="tail-status">
        <p class="muted" role="status">
          {live.isOn()
            ? watching()
            : live.events().length > 0
              ? 'Stopped.'
              : 'Personal data is hidden here as your rules say, before anyone sees it.'}
        </p>
        <div class="row">
          <Show when={live.events().length > 0}>
            <button type="button" class="btn" onClick={live.clear}>
              Clear
            </button>
          </Show>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => (live.isOn() ? live.stop() : live.start())}
          >
            {live.isOn() ? 'Stop' : 'Start'}
          </button>
        </div>
      </div>

      <div classList={{ 'tail-split': live.selected() !== null }}>
        <div
          class="tail-list"
          classList={{ 'tail-list-fleet': props.onLeader() }}
          role="listbox"
          aria-label="Live logs"
        >
          <Show
            when={live.events().length > 0}
            fallback={
              <div class="empty">
                {live.isOn()
                  ? 'Nothing that matches came in yet.'
                  : 'Press Start to watch logs as they arrive.'}
              </div>
            }
          >
            <For each={live.events()}>
              {(ev) => {
                const sev = severityLabel(ev.severity);
                return (
                  <button
                    type="button"
                    role="option"
                    aria-selected={live.selected() === ev}
                    class={`tail-row tail-row-${sev.tone}`}
                    onClick={() => live.setSelected(ev)}
                  >
                    <span class="tail-time">{fmtTimestampNs(ev.timestamp_ns)}</span>
                    <span class={`tail-sev tail-chip-${sev.tone}`}>{sev.label}</span>
                    <Show when={props.onLeader()}>
                      <span class="tail-machine">{ev.worker}</span>
                    </Show>
                    <span class="tail-service">{ev.service}</span>
                    <StructuredTailSummary body={ev.body} />
                  </button>
                );
              }}
            </For>
          </Show>
        </div>

        <Show when={live.selected()}>
          {(ev) => (
            <aside class="inspector-pane" aria-label="The log that you picked">
              <div class="between">
                <span class="panel-title">{ev().service}</span>
                <div class="row">
                  <button type="button" class="btn btn-xs" onClick={() => props.onUse(ev())}>
                    Use in Rules
                  </button>
                  <button type="button" class="btn btn-xs" onClick={() => live.setSelected(null)}>
                    Close
                  </button>
                </div>
              </div>

              <div class="kv-grid">
                <span class="kv-k">Time</span>
                <span class="kv-v">{fmtDateTimeNs(ev().timestamp_ns)}</span>
                <Show when={ev().worker}>
                  <span class="kv-k">Machine</span>
                  <span class="kv-v">
                    {ev().worker} ({ev().group})
                  </span>
                </Show>
                <span class="kv-k">Type</span>
                <span class="kv-v">{ev().signal}</span>
                <span class="kv-k">Service</span>
                <span class="kv-v">{ev().service}</span>
                <span class="kv-k">Severity</span>
                <span class="kv-v">
                  <span class={`tag tag-${severityLabel(ev().severity).tone}`}>
                    {severityLabel(ev().severity).label} ({ev().severity})
                  </span>
                </span>
                <span class="kv-k">Size</span>
                <span class="kv-v">{fmtBytes(ev().raw_bytes)}</span>
                <For each={Object.entries(ev().attributes)}>
                  {([k, v]) => (
                    <>
                      <span class="kv-k">{k}</span>
                      <span class="kv-v">{v}</span>
                    </>
                  )}
                </For>
              </div>

              <div>
                <JsonCodeView code={ev().body} copyable />
              </div>
            </aside>
          )}
        </Show>
      </div>
    </section>
  );
}
