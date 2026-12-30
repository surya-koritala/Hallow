import { For, Show } from 'solid-js';
import {
  fmtBytes,
  fmtNumber,
  type AlertEvent,
  type OverviewStats,
  type WorkerRow,
} from '../api';
import { addMachine } from '../components/AddMachine';
import AlertLine from '../components/AlertLine';
import { ConnectorIcon, getConnectorInfo, iconOf } from '../components/ConnectorIcon';
import { fmtRate, type RatePoint } from '../components/RateChart';
import RatePanel from '../components/RatePanel';
import { healthText, type Connection } from '../connections';
import ringUrl from '../img/ring.webp';
import { machineState } from '../machines';
import { can, needs } from '../session';

interface Props {
  overview: OverviewStats | null;
  rates: RatePoint[];
  connections: Connection[];
  workers: WorkerRow[];
  /** Problems that nobody muted */
  alerts: AlertEvent[];
  standalone: boolean;
  onOpen: (page: 'tail' | 'destinations' | 'fleet' | 'alerts') => void;
}

/** Problems shown here. The rest is on their own page. */
const SHOWN = 3;

export default function OverviewView(props: Props) {
  const ov = () => props.overview;
  const received = () => ov()?.events_received ?? 0;
  const removed = () => Math.min(received(), ov()?.events_removed ?? 0);
  const now = () => props.rates[props.rates.length - 1];
  const lost = () => props.connections.reduce((n, c) => n + c.lost, 0);
  const setAside = () => props.connections.reduce((n, c) => n + c.waiting, 0);
  const unit = () => ((ov()?.spans_ingested ?? 0) > 0 ? 'logs and spans' : 'logs');

  return (
    <>
      <Show when={props.alerts.length > 0}>
        <section class="panel" aria-label="Problems">
          <div class="panel-head">
            <h2 class="panel-title">
              {props.alerts.length === 1 ? '1 problem' : `${props.alerts.length} problems`}
            </h2>
            <button type="button" class="btn btn-xs" onClick={() => props.onOpen('alerts')}>
              Open alerts
            </button>
          </div>
          <ul class="alert-list">
            <For each={props.alerts.slice(0, SHOWN)}>{(a) => <AlertLine alert={a} />}</For>
          </ul>
        </section>
      </Show>

      <Show when={!props.standalone && ov()?.workers_total === 0}>
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2 class="panel-title">No machine sends logs here yet</h2>
              <p class="muted">
                Add the first one. Its logs show up on this page, and you choose in Connections where
                they go.
              </p>
            </div>
            <button
              type="button"
              class="btn btn-primary"
              disabled={!can('admin')}
              title={needs('admin')}
              onClick={addMachine}
            >
              Add a machine
            </button>
          </div>
        </section>
      </Show>

      <section class="through" aria-label="Received and kept">
        <div class="through-side through-in">
          <span>Received</span>
          <span class="through-num">{fmtNumber(received())}</span>
          <span>
            {fmtRate(now()?.inRate ?? 0)} {unit()} per second
          </span>
        </div>
        <img class="through-ring" src={ringUrl} alt="" width="350" height="400" />
        <div class="through-side through-out">
          <span>Kept</span>
          <span class="through-num">{fmtNumber(received() - removed())}</span>
          <span>
            {fmtRate(now()?.outRate ?? 0)} {unit()} per second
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
          <span class="metric-v" classList={{ bad: lost() > 0 }}>
            {fmtNumber(lost())}
          </span>
          <span class="metric-sub">lost on the way</span>
        </div>
        <div class="metric-cell">
          <span class="metric-v" classList={{ bad: setAside() > 0 }}>
            {fmtNumber(setAside())}
          </span>
          <span class="metric-sub">set aside to send again</span>
        </div>
      </div>

      <RatePanel
        live={props.rates}
        hasPast={!props.standalone}
        workers={props.workers}
        destinations={[...new Set(props.connections.map((c) => c.name))].sort()}
      />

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
                  <Show when={!props.standalone}>
                    <th scope="col">Group</th>
                  </Show>
                  <th scope="col">Sent</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                <For
                  each={props.connections}
                  fallback={
                    <tr>
                      <td colspan="4" class="empty">
                        No destinations yet. Add one in Connections.
                      </td>
                    </tr>
                  }
                >
                  {(c) => (
                    <tr>
                      <th scope="row">
                        <div class="conn-cell">
                          <ConnectorIcon kind={iconOf(c.kind, c.endpoint)} size={36} />
                          <div class="conn-cell-meta">
                            <span class="conn-cell-name">{c.name}</span>
                            <span class="conn-cell-sub">{getConnectorInfo(c.kind, c.endpoint).name}</span>
                          </div>
                        </div>
                      </th>
                      <Show when={!props.standalone}>
                        <td>{c.group}</td>
                      </Show>
                      <td class="num">
                        <div>{fmtNumber(c.events)}</div>
                        <div class="muted">{fmtBytes(c.bytes)}</div>
                      </td>
                      <td classList={{ bad: c.failing > 0 }}>
                        {c.machines.length > 0 ? healthText(c) : 'Stopped'}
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
                          <span class="conn-cell-sub" classList={{ bad: w.status === 'stale' }}>
                            {machineState(w).text}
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
