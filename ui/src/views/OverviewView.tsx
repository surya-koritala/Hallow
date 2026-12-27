import { For, Show, createSignal } from 'solid-js';
import {
  fmtBytes,
  fmtNumber,
  type AlertEvent,
  type DestinationRow,
  type OverviewStats,
  type WorkerRow,
} from '../api';
import { ConnectorIcon, getConnectorInfo } from '../components/ConnectorIcon';
import ringUrl from '../img/ring.webp';

export interface RatePoint {
  ts: number;
  inRate: number;
  outRate: number;
}

interface Props {
  overview: OverviewStats | null;
  rates: RatePoint[];
  destinations: DestinationRow[];
  workers: WorkerRow[];
  alerts: AlertEvent[];
  standalone: boolean;
  onOpen: (page: 'tail' | 'destinations' | 'fleet') => void;
}

const W = 1000;
const H = 200;

/** Round a chart maximum up so that it and its half are easy to read. */
export function niceMax(v: number): number {
  if (v <= 4) return 4;
  const mag = 10 ** Math.floor(Math.log10(v));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * mag >= v) ?? 10;
  return step * mag;
}

const rate = (v: number) => (v >= 100 ? fmtNumber(Math.round(v)) : v.toFixed(v >= 10 ? 0 : 1));

function RateChart(props: { points: RatePoint[] }) {
  const [hover, setHover] = createSignal<number | null>(null);
  const max = () => niceMax(Math.max(0, ...props.points.map((p) => p.inRate)));
  const x = (i: number) => (props.points.length < 2 ? 0 : (i / (props.points.length - 1)) * W);
  const y = (v: number) => H - (v / max()) * H;
  const area = (pick: (p: RatePoint) => number) =>
    props.points.length < 2
      ? ''
      : `M0,${H} ${props.points.map((p, i) => `L${x(i).toFixed(1)},${y(pick(p)).toFixed(1)}`).join(' ')} L${W},${H} Z`;
  const last = () => props.points[props.points.length - 1];
  const seconds = () =>
    props.points.length < 2 ? 0 : Math.round((last().ts - props.points[0].ts) / 1000);

  function move(e: PointerEvent) {
    const r = (e.currentTarget as Element).getBoundingClientRect();
    const n = props.points.length;
    if (n < 2 || r.width <= 0) return;
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    setHover(Math.round(f * (n - 1)));
  }

  return (
    <div class="rate-chart">
      <div class="rate-scale" aria-hidden="true">
        <span>{rate(max())}</span>
        <span>{rate(max() / 2)}</span>
        <span>0</span>
      </div>
      <div class="rate-plot" onPointerMove={move} onPointerLeave={() => setHover(null)}>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`Logs per second: ${rate(last()?.inRate ?? 0)} received, ${rate(last()?.outRate ?? 0)} sent`}
        >
          <For each={[0, H / 2]}>{(g) => <line x1="0" x2={W} y1={g} y2={g} class="rate-grid" />}</For>
          <path d={area((p) => p.inRate)} class="rate-in" />
          <path d={area((p) => p.outRate)} class="rate-out" />
          <line x1="0" x2={W} y1={H} y2={H} class="rate-base" />
          <Show when={hover() !== null && props.points[hover()!]}>
            <line x1={x(hover()!)} x2={x(hover()!)} y1="0" y2={H} class="rate-cursor" />
          </Show>
        </svg>
        <Show when={props.points.length < 2}>
          <p class="rate-wait">Measuring. The first points appear in a few seconds.</p>
        </Show>
        <Show when={hover() !== null && props.points[hover()!]}>
          {(p) => (
            <div
              class="chart-tip"
              style={{
                left: `${(x(hover()!) / W) * 100}%`,
                translate: hover()! > props.points.length / 2 ? 'calc(-100% - 12px) 0' : '12px 0',
              }}
            >
              <div>{new Date(p().ts).toLocaleTimeString()}</div>
              <div>
                <strong>{rate(p().inRate)}</strong> received per second
              </div>
              <div>
                <strong>{rate(p().outRate)}</strong> sent per second
              </div>
            </div>
          )}
        </Show>
      </div>
      <div class="rate-time" aria-hidden="true">
        <span>{seconds() > 0 ? `${seconds()} seconds ago` : ''}</span>
        <span>Now</span>
      </div>
    </div>
  );
}

export default function OverviewView(props: Props) {
  const ov = () => props.overview;
  const received = () => ov()?.events_received ?? 0;
  const removed = () => Math.min(received(), ov()?.events_removed ?? 0);
  const now = () => props.rates[props.rates.length - 1];
  const failed = () => ov()?.dest_failures ?? 0;
  const setAside = () =>
    props.destinations.reduce((n, d) => n + Math.max(0, d.dlq_written - d.dlq_replayed), 0);
  const unit = () => ((ov()?.spans_ingested ?? 0) > 0 ? 'logs and spans' : 'logs');

  return (
    <>
      <Show when={props.alerts.length > 0}>
        <div class="alert-inline" role="alert">
          <For each={props.alerts}>
            {(a) => (
              <div>
                <strong>{a.worker_id}</strong> {a.message}
              </div>
            )}
          </For>
        </div>
      </Show>

      <section class="through" aria-label="Received and sent">
        <div class="through-side through-in">
          <span>Received</span>
          <span class="through-num">{fmtNumber(received())}</span>
          <span>
            {rate(now()?.inRate ?? 0)} {unit()} per second
          </span>
        </div>
        <img class="through-ring" src={ringUrl} alt="" width="350" height="400" />
        <div class="through-side">
          <span>Sent</span>
          <span class="through-num">{fmtNumber(received() - removed())}</span>
          <span>
            {rate(now()?.outRate ?? 0)} {unit()} per second
          </span>
        </div>
      </section>

      <div class="metric-ribbon">
        <div class="metric-cell">
          <span class="metric-v">{(ov()?.hot_reduction_pct ?? 0).toFixed(1)}%</span>
          <span class="metric-sub">removed before sending</span>
        </div>
        <div class="metric-cell">
          <span class="metric-v">{fmtNumber(ov()?.pii_redactions ?? 0)}</span>
          <span class="metric-sub">personal values hidden</span>
        </div>
        <div class="metric-cell">
          <span class="metric-v" classList={{ bad: failed() > 0 }}>
            {fmtNumber(failed())}
          </span>
          <span class="metric-sub">failed deliveries</span>
        </div>
        <div class="metric-cell">
          <span class="metric-v" classList={{ bad: setAside() > 0 }}>
            {fmtNumber(setAside())}
          </span>
          <span class="metric-sub">set aside to send again</span>
        </div>
      </div>

      <section class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Per second</h2>
          <div class="chart-legend">
            <span>
              <span class="legend-dot" style="background: var(--noise)" />
              Received
            </span>
            <span>
              <span class="legend-dot" style="background: var(--text-primary)" />
              Sent
            </span>
          </div>
        </div>
        <RateChart points={props.rates} />
      </section>

      <div class="two-col">
        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Destinations</h2>
            <button type="button" class="btn btn-xs" onClick={() => props.onOpen('destinations')}>
              Manage
            </button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Sent</th>
                  <th scope="col">Size</th>
                  <th scope="col">Failed</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={props.destinations}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        No destinations yet. Add one in Connections.
                      </td>
                    </tr>
                  }
                >
                  {(d) => (
                    <tr>
                      <th scope="row">
                        <div class="conn-cell">
                          <ConnectorIcon kind={d.kind} size={36} />
                          <div class="conn-cell-meta">
                            <span class="conn-cell-name">{d.name}</span>
                            <span class="conn-cell-sub">{getConnectorInfo(d.kind).name}</span>
                          </div>
                        </div>
                      </th>
                      <td class="num">{fmtNumber(d.events_sent)}</td>
                      <td class="num">{fmtBytes(d.bytes_sent)}</td>
                      <td class="num" classList={{ bad: d.failures > 0 }}>
                        {fmtNumber(d.failures)}
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Machines</h2>
            <button type="button" class="btn btn-xs" onClick={() => props.onOpen('fleet')}>
              Manage
            </button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Group</th>
                  <th scope="col">Config</th>
                  <th scope="col">Received</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={props.workers}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        {props.standalone
                          ? 'This machine runs on its own, without a fleet.'
                          : 'No machine has reported in yet.'}
                      </td>
                    </tr>
                  }
                >
                  {(w) => (
                    <tr>
                      <th scope="row">
                        <div class="conn-cell-meta">
                          <span class="conn-cell-name">{w.worker_id}</span>
                          <span class="conn-cell-sub" classList={{ bad: w.status !== 'healthy' }}>
                            {w.status === 'healthy' ? 'Healthy' : 'Not reporting'}
                          </span>
                        </div>
                      </th>
                      <td>{w.group}</td>
                      <td class="num">
                        {w.applied_version > 0 ? `Version ${w.applied_version}` : 'Local file'}
                        {w.canary_assigned ? ', trial' : ''}
                      </td>
                      <td class="num">{fmtNumber(w.logs_ingested + w.spans_ingested)}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </>
  );
}
