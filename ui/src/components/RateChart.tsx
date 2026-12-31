import { For, Show, createSignal } from 'solid-js';
import { fmtNumber } from '../api';

/** What came in and the part of it that stands in front, over time. `null` where nothing was measured. */
export interface RatePoint {
  ts: number;
  /** `null` everywhere when there is only one line. */
  inRate: number | null;
  outRate: number | null;
}

const W = 1000;
const H = 200;

/** Round a chart maximum up so that it and its half are easy to read. */
export function niceMax(v: number, least = 4): number {
  if (v <= least) return least;
  const mag = 10 ** Math.floor(Math.log10(v));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * mag >= v) ?? 10;
  return step * mag;
}

export const fmtRate = (v: number) =>
  v >= 100 ? fmtNumber(Math.round(v)) : v.toFixed(v >= 10 ? 0 : 1);

export default function RateChart(props: {
  points: RatePoint[];
  /** What stands under the chart, from left to right. */
  times: string[];
  /** The time of a point, for the box next to the pointer. */
  timeOf: (ts: number) => string;
  /** Stands there while there is nothing to draw. */
  wait: string;
  /** What a point says: numbers, and what they are. */
  says: (p: RatePoint) => [string, string][];
  /** What the chart is about */
  label: string;
  /** How a number stands at the side */
  fmt?: (v: number) => string;
  /** The chart is never lower than this. */
  least?: number;
}) {
  const [hover, setHover] = createSignal<number | null>(null);
  const count = () => props.points.length;
  const some = () => props.points.some((p) => p.outRate !== null);
  const max = () =>
    niceMax(
      Math.max(0, ...props.points.map((p) => Math.max(p.inRate ?? 0, p.outRate ?? 0))),
      props.least,
    );
  const fmt = (v: number) => (props.fmt ?? fmtRate)(v);
  const x = (i: number) => (count() < 2 ? 0 : (Math.min(count() - 1, Math.max(0, i)) / (count() - 1)) * W);
  const y = (v: number) => H - (v / max()) * H;
  const last = () => props.points.findLast((p) => p.outRate !== null);
  const at = () => (hover() === null ? undefined : props.points[hover()!]);

  /** One shape for each stretch that was measured. */
  function area(pick: (p: RatePoint) => number | null): string {
    if (count() < 2) return '';
    let path = '';
    let from = -1;
    for (let i = 0; i <= count(); i += 1) {
      const v = i < count() ? pick(props.points[i]) : null;
      if (v !== null && from < 0) {
        from = i;
        path += `M${x(i - 0.5).toFixed(1)},${H} L${x(i - 0.5).toFixed(1)},${y(v).toFixed(1)}`;
      }
      if (v !== null) path += ` L${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      if (v === null && from >= 0) {
        const end = x(i - 0.5).toFixed(1);
        path += ` L${end},${y(pick(props.points[i - 1]) ?? 0).toFixed(1)} L${end},${H} Z `;
        from = -1;
      }
    }
    return path;
  }

  /** The upper edge of it */
  function edge(pick: (p: RatePoint) => number | null): string {
    let [path, isOpen] = ['', false];
    props.points.forEach((p, i) => {
      const v = pick(p);
      if (v !== null) path += `${isOpen ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      isOpen = v !== null;
    });
    return path;
  }

  function move(e: PointerEvent) {
    const r = (e.currentTarget as Element).getBoundingClientRect();
    if (count() < 2 || r.width <= 0) return;
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    setHover(Math.round(f * (count() - 1)));
  }

  return (
    <div class="rate-chart">
      <div class="rate-scale" aria-hidden="true">
        <span>{fmt(max())}</span>
        <span>{fmt(max() / 2)}</span>
        <span>0</span>
      </div>
      <div class="rate-plot" onPointerMove={move} onPointerLeave={() => setHover(null)}>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`${props.label}: ${(last() ? props.says(last()!) : [])
            .map((said) => said.join(' '))
            .join(', ')}`}
        >
          <For each={[0, H / 2]}>{(g) => <line x1="0" x2={W} y1={g} y2={g} class="rate-grid" />}</For>
          <path d={area((p) => p.inRate)} class="rate-in" />
          <path d={edge((p) => p.inRate)} class="rate-in-line" />
          <path d={area((p) => p.outRate)} class="rate-out" />
          <path d={edge((p) => p.outRate)} class="rate-out-line" />
          <line x1="0" x2={W} y1={H} y2={H} class="rate-base" />
          <Show when={at()}>
            <line x1={x(hover()!)} x2={x(hover()!)} y1="0" y2={H} class="rate-cursor" />
          </Show>
        </svg>
        <Show when={!some() || count() < 2}>
          <p class="rate-wait">{props.wait}</p>
        </Show>
        <Show when={some() && at()}>
          {(p) => (
            <div
              class="chart-tip"
              style={{
                left: `${(x(hover()!) / W) * 100}%`,
                translate: hover()! > count() / 2 ? 'calc(-100% - 12px) 0' : '12px 0',
              }}
            >
              <div>{props.timeOf(p().ts)}</div>
              <Show when={p().outRate !== null} fallback={<div>Not measured</div>}>
                <For each={props.says(p())}>
                  {([number, what]) => (
                    <div>
                      <strong>{number}</strong> {what}
                    </div>
                  )}
                </For>
              </Show>
            </div>
          )}
        </Show>
      </div>
      <div class="rate-time" aria-hidden="true">
        <For each={props.times}>{(time) => <span>{time}</span>}</For>
      </div>
    </div>
  );
}
