import { For, Show, createEffect, createMemo, createSignal, on, onCleanup } from 'solid-js';
import { apiFetch, fmtNumber, type HistoryChart, type WorkerRow } from '../api';
import { RANGES, fmtMoment, timesUnder, type Range } from '../ranges';
import { sizeText } from '../savings';
import PlaceSelect, { askFor } from './PlaceSelect';
import RateChart, { fmtRate, type RatePoint } from './RateChart';

/** Fewer points than this make no chart. */
const FEW = 6;

/** Logs per second, now or in the past. */
export default function RatePanel(props: {
  live: RatePoint[];
  /** The leader keeps the numbers of the last 30 days. */
  hasPast: boolean;
  workers: WorkerRow[];
  destinations: string[];
}) {
  const [range, setRange] = createSignal<Range | 'live'>(props.hasPast ? '24h' : 'live');
  const [place, setPlace] = createSignal('');
  const [past, setPast] = createSignal<HistoryChart | null>(null);
  const [error, setError] = createSignal('');
  let isPicked = false;
  const isLive = () => range() === 'live';
  const isDestination = () => !isLive() && place().startsWith('destination=');

  async function load() {
    const query = new URLSearchParams({ range: range() });
    askFor(query, place());
    try {
      const chart = await apiFetch<HistoryChart>(`/api/v1/history?${query.toString()}`);
      // Someone may have picked something else by now.
      const now = new URLSearchParams({ range: range() });
      askFor(now, place());
      if (now.toString() !== query.toString()) return;
      const measured = chart.received.filter((n) => n !== null).length;
      // A leader that just started has no past to show yet.
      if (!isPicked && measured < FEW) setRange('live');
      else setPast(chart);
      setError('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  createEffect(
    on([range, place], () => {
      setPast(null);
      setError('');
      if (isLive()) return;
      void load();
      const timer = window.setInterval(() => void load(), 60_000);
      onCleanup(() => window.clearInterval(timer));
    }),
  );

  const points = createMemo((): RatePoint[] => {
    if (isLive()) return props.live;
    const chart = past();
    if (!chart) return [];
    return chart.received.map((received, i) => {
      const ts = chart.from_ms + i * chart.step_ms;
      const seconds = Math.min(chart.step_ms, chart.to_ms - ts) / 1000;
      const perSecond = (n: number | null) => (n === null ? null : n / seconds);
      const sent = isDestination()
        ? chart.sent[i]
        : received === null
          ? null
          : Math.max(0, received - (chart.removed[i] ?? 0));
      return {
        ts,
        inRate: isDestination() ? null : perSecond(received),
        outRate: perSecond(sent),
      };
    });
  });

  const times = createMemo((): string[] => {
    const all = points();
    const now = range();
    if (now !== 'live') return timesUnder(all, now);
    if (all.length < 2) return [];
    const seconds = Math.round((all[all.length - 1].ts - all[0].ts) / 1000);
    return [`${seconds} seconds ago`, 'Now'];
  });

  const timeOf = (ts: number) => (isLive() ? new Date(ts).toLocaleTimeString() : fmtMoment(ts));

  /** What a point says, as numbers and what they are. */
  const says = (p: RatePoint): [string, string][] => {
    const out = fmtRate(p.outRate ?? 0);
    if (isDestination()) return [[out, 'sent']];
    return [
      [fmtRate(p.inRate ?? 0), 'came in'],
      [out, 'sent'],
    ];
  };

  const wait = () => {
    if (error()) return error();
    if (isLive() && props.hasPast && props.workers.length === 0) return 'No machine sends logs yet.';
    if (isLive()) return 'Measuring. The first points appear in a few seconds.';
    return past() ? 'Nothing was measured here yet.' : 'Loading…';
  };

  const total = (key: 'received' | 'removed' | 'sent' | 'bytes' | 'lost') =>
    (past()?.[key] ?? []).reduce<number>((sum, n) => sum + (n ?? 0), 0);

  return (
    <section class="card" aria-label="Logs a second">
      <div class="card-head">
        <h2>Logs a second</h2>
        <div class="row">
          <Show when={!isDestination()}>
            <div class="chart-legend">
              <span>
                <span class="legend-dot" style="background: var(--rate-in)" />
                Came in
              </span>
              <span>
                <span class="legend-dot" style="background: var(--rate-out)" />
                Sent
              </span>
            </div>
          </Show>
          <Show when={props.hasPast}>
            <Show when={!isLive()}>
              <label for="rate-place" class="sr-only">
                Of
              </label>
              <PlaceSelect
                id="rate-place"
                value={place()}
                workers={props.workers}
                destinations={props.destinations}
                silentToo
                onPick={setPlace}
              />
            </Show>
            <div class="segmented" role="group" aria-label="Time">
              <For each={[{ id: 'live' as const, title: 'Live' }, ...RANGES]}>
                {(r) => (
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={range() === r.id}
                    onClick={() => {
                      isPicked = true;
                      setRange(r.id);
                    }}
                  >
                    {r.title}
                  </button>
                )}
              </For>
            </div>
          </Show>
        </div>
      </div>
      <div class="card-body">
        <RateChart
          points={points()}
          times={times()}
          timeOf={timeOf}
          wait={wait()}
          says={says}
          label="Logs"
        />
        <Show when={past()}>
          <p class="chart-sums">
            <Show when={!isDestination()} fallback={<span>{fmtNumber(total('sent'))} sent</span>}>
              <span>{fmtNumber(total('received'))} came in</span>
              <span>
                {fmtNumber(total('removed'))} held back (
                {((total('removed') / Math.max(1, total('received'))) * 100).toFixed(1)}%)
              </span>
            </Show>
            <span>{sizeText(total('bytes'))} sent</span>
            <span classList={{ bad: total('lost') > 0 }}>{fmtNumber(total('lost'))} lost</span>
          </p>
        </Show>
      </div>
    </section>
  );
}
