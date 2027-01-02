import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, type JSX } from 'solid-js';
import { fmtCost, rowsOf, type Row } from '../agents';
import { apiFetch, fmtAgeMs, fmtNumber, type AgentsReport, type AlertEvent } from '../api';
import AlertLine from '../components/AlertLine';
import { CopyButton } from '../components/CodeView';
import RateChart, { fmtRate, type RatePoint } from '../components/RateChart';
import { PageActions } from '../components/ui';
import { RANGES, fmtMoment, timesUnder, type Range } from '../ranges';
import { can, needs } from '../session';
import '../styles/machines.css';
import AgentSide, { type AgentSideTab } from './machines/AgentSide';

const nameOf = (service: string) => service || 'No name';
const percent = (part: number, all: number) =>
  `${((part / Math.max(1, all)) * 100).toFixed(all > 0 && part / all < 0.1 ? 1 : 0)}%`;
const average = (row: Row) => (row.time_ms > 0 ? fmtAgeMs(row.time_ms / row.calls) : '');

/** What AI agents do: calls, tokens, cost, tools, and which of them are stuck. */
export default function AgentsView(props: {
  onLeader: boolean;
  /** Problems that nobody muted */
  alerts: AlertEvent[];
  onNotify: (text: string, isError?: boolean) => void;
}) {
  const [range, setRange] = createSignal<Range>('24h');
  const [picked, setPicked] = createSignal('');
  const [report, setReport] = createSignal<AgentsReport | null>(null);
  const [error, setError] = createSignal('');
  const [showCost, setShowCost] = createSignal(false);
  const [starting, setStarting] = createSignal(false);
  const [sideTab, setSideTab] = createSignal<AgentSideTab | null>(null);

  /** The service that is picked, as group and name */
  const only = (): [string, string] | null => (picked() ? JSON.parse(picked()) : null);

  async function load() {
    const [asked, service] = [range(), picked()];
    const query = new URLSearchParams({ range: asked });
    const [group, name] = only() ?? ['', ''];
    if (group) query.set('group', group);
    if (name) query.set('service', name);
    try {
      const next = await apiFetch<AgentsReport>(`/api/v1/agents?${query.toString()}`);
      // Someone may have picked something else by now.
      if (asked !== range() || service !== picked()) return;
      setReport(next);
      setError('');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  createEffect(
    on([range, picked], () => {
      void load();
      const timer = window.setInterval(() => void load(), 10_000);
      onCleanup(() => window.clearInterval(timer));
    }),
  );

  const isOn = () => (report()?.machines_on ?? 0) > 0;
  const stuck = () => props.alerts.filter((a) => a.problem === 'loop');
  const uses = () => report()?.uses ?? [];
  const idOf = (u: { group: string; service: string }) => JSON.stringify([u.group, u.service]);

  const [services, setServices] = createSignal<Row[]>([]);
  createEffect(() => {
    // A run fails because of a call in it, so it does not count again.
    const all = uses().map((u) => (u.kind === 'agent' ? { ...u, failed: 0 } : u));
    const rows = rowsOf(all, idOf);
    // With one service picked, only that one is asked for. The others stay as they were.
    setServices((was) =>
      picked() ? was.map((old) => rows.find((r) => r.id === old.id) ?? old) : rows,
    );
  });
  const shown = createMemo(() => uses().filter((u) => !picked() || idOf(u) === picked()));
  const of = (kind: 'agent' | 'model' | 'tool') =>
    rowsOf(
      shown().filter((u) => u.kind === kind),
      (u) => (kind === 'agent' ? JSON.stringify([u.group, u.service, u.name]) : u.name),
    );
  const models = createMemo(() => of('model'));
  const tools = createMemo(() => of('tool'));
  const agents = createMemo(() => of('agent'));
  const sum = (key: 'asked' | 'failed' | 'input' | 'output' | 'cost_usd') =>
    models().reduce((all, row) => all + row[key], 0);
  /** Models that were used and have no price */
  const unpriced = createMemo(() =>
    models()
      .filter((m) => m.cost_usd === 0 && m.input + m.output > 0)
      .map((m) => m.name),
  );

  const points = createMemo((): RatePoint[] => {
    const chart = report()?.chart;
    if (!chart) return [];
    return chart.input.map((input, i) => {
      const ts = chart.from_ms + i * chart.step_ms;
      const minutes = Math.min(chart.step_ms, chart.to_ms - ts) / 60_000;
      // The last stretch has only begun, and a few seconds say nothing about a minute.
      if (minutes < 1) return { ts, inRate: null, outRate: null };
      if (showCost()) {
        const usd = chart.cost_usd[i];
        return { ts, inRate: null, outRate: usd === null ? null : (usd / minutes) * 60 };
      }
      if (input === null) return { ts, inRate: null, outRate: null };
      const output = chart.output[i] ?? 0;
      return { ts, inRate: (input + output) / minutes, outRate: output / minutes };
    });
  });

  const says = (p: RatePoint): [string, string][] =>
    showCost()
      ? [[fmtCost(p.outRate ?? 0), 'per hour']]
      : [
          [fmtRate((p.inRate ?? 0) - (p.outRate ?? 0)), 'input tokens per minute'],
          [fmtRate(p.outRate ?? 0), 'output tokens per minute'],
        ];

  const openTab = (tab: AgentSideTab) =>
    setSideTab((cur) => (cur === tab ? null : tab));

  const editButton = (text: string, tab: AgentSideTab, primary = false) => (
    <button
      type="button"
      class="btn"
      classList={{
        'btn-primary': primary && sideTab() === null,
        'btn-xs': !primary,
      }}
      disabled={!can('editor')}
      title={needs('editor')}
      onClick={() => openTab(tab)}
    >
      {text}
    </button>
  );

  const table = (
    title: string,
    rows: () => Row[],
    columns: { title: string; num?: boolean; cell: (row: Row) => JSX.Element }[],
    button?: JSX.Element,
  ) => (
    <Show when={rows().length > 0}>
      <section class="card">
        <div class="card-head">
          <h3>{title}</h3>
          {button}
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <For each={columns}>
                  {(c) => (
                    <th scope="col" classList={{ 'cell-num': c.num !== false }}>
                      {c.title}
                    </th>
                  )}
                </For>
              </tr>
            </thead>
            <tbody>
              <For each={rows()}>
                {(row) => (
                  <tr>
                    <th scope="row">{row.name}</th>
                    <For each={columns}>
                      {(c) => <td classList={{ 'cell-num': c.num !== false }}>{c.cell(row)}</td>}
                    </For>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </section>
    </Show>
  );

  const calls = { title: 'Calls', cell: (row: Row) => fmtNumber(row.calls) };
  const time = { title: 'Average time', cell: average };
  const failed = {
    title: 'Failed',
    cell: (row: Row) => (
      <span classList={{ bad: row.failed > 0 }}>
        {row.failed > 0 ? `${fmtNumber(row.failed)} (${percent(row.failed, row.calls)})` : '0'}
      </span>
    ),
  };
  const loops = {
    title: 'Stuck',
    cell: (row: Row) => <span classList={{ bad: row.loops > 0 }}>{fmtNumber(row.loops)}</span>,
  };
  const cost = (row: Row) => {
    if (row.cost_usd > 0) return fmtCost(row.cost_usd);
    return row.input + row.output > 0 ? <span class="muted">No price</span> : '';
  };

  return (
    <>
      <PageActions>
        <Show when={report() && (isOn() || uses().length > 0)}>
          <Show when={services().length > 1 || picked()}>
            <label for="agents-service" class="sr-only">
              Service
            </label>
            <select
              id="agents-service"
              class="select"
              onChange={(e) => setPicked(e.currentTarget.value)}
            >
              <option value="" selected={!picked()}>
                All services
              </option>
              <For each={services()}>
                {(s) => (
                  <option value={s.id} selected={picked() === s.id}>
                    {nameOf(s.service)}
                  </option>
                )}
              </For>
            </select>
          </Show>
          <Show when={props.onLeader} fallback={<span class="muted">Since the last start</span>}>
            <label for="agents-range" class="sr-only">
              Time
            </label>
            <select
              id="agents-range"
              class="select"
              onChange={(e) => setRange(e.currentTarget.value as Range)}
            >
              <For each={RANGES}>
                {(r) => (
                  <option value={r.id} selected={range() === r.id}>
                    Last {r.title}
                  </option>
                )}
              </For>
            </select>
          </Show>
          <button
            type="button"
            class="btn"
            disabled={!can('editor')}
            title={needs('editor')}
            aria-pressed={sideTab() === 'prices'}
            onClick={() => openTab('prices')}
          >
            Prices
          </button>
          <button
            type="button"
            class="btn"
            disabled={!can('editor')}
            title={needs('editor')}
            aria-pressed={sideTab() === 'settings'}
            onClick={() => openTab('settings')}
          >
            Settings
          </button>
        </Show>
      </PageActions>

      <div class="with-side" classList={{ 'is-open': sideTab() !== null }}>
        <div class="side-main">
          <Show when={error()}>
            <p class="alert-inline" role="alert">
              {error()}
            </p>
          </Show>

          <Show when={report() && !isOn()}>
            <section class="card">
              <div class="card-body start">
                <h2 class="panel-title">See what your AI agents do</h2>
                <p class="muted">
                  Hallow counts their calls, tokens, cost and tools, and tells you when one is
                  stuck. It reads the OpenTelemetry traces and logs that they send through it.
                </p>
                <Show
                  when={starting()}
                  fallback={<div>{editButton('Turn on', 'settings', true)}</div>}
                >
                  <p role="status">It is on. The first numbers come in a few seconds.</p>
                </Show>
              </div>
            </section>
          </Show>

          <Show when={report() && (isOn() || uses().length > 0)}>
            <Show when={stuck().length > 0}>
              <section class="card alerts-open" aria-label="Agents that are stuck">
                <ul class="alert-list">
                  <For each={stuck()}>{(a) => <AlertLine alert={a} />}</For>
                </ul>
              </section>
            </Show>

            <Show when={report()!.machines_on < report()!.machines}>
              <p class="muted">
                On for {report()!.machines_on} of {report()!.machines} machines.
              </p>
            </Show>

            <Show
              when={uses().length > 0}
              fallback={
                <section class="card">
                  <div class="card-body start">
                    <h2 class="panel-title">No agent has sent anything in this time</h2>
                    <p class="muted">
                      Point the OpenTelemetry of your agents to a machine that runs Hallow:
                    </p>
                    <div class="secret">
                      <code>OTEL_EXPORTER_OTLP_ENDPOINT=http://MACHINE:4318</code>
                      <CopyButton
                        text={() => 'OTEL_EXPORTER_OTLP_ENDPOINT=http://MACHINE:4318'}
                        label="Copy"
                      />
                    </div>
                  </div>
                </section>
              }
            >
              <div class="card kpi-strip" classList={{ 'is-three': Boolean(picked()) }}>
                <div class="kpi-cell">
                  <div class="kpi-label">Model calls</div>
                  <div class="kpi-value">{fmtNumber(sum('asked'))}</div>
                  <div class="kpi-sub">
                    <Show when={sum('failed') > 0} fallback="none failed">
                      <span class="bad">{percent(sum('failed'), sum('asked'))} failed</span>
                    </Show>
                  </div>
                </div>
                <div class="kpi-cell">
                  <div class="kpi-label">Tokens</div>
                  <div class="kpi-value">{fmtNumber(sum('input') + sum('output'))}</div>
                  <div class="kpi-sub">
                    {percent(sum('output'), sum('input') + sum('output'))} output
                  </div>
                </div>
                <div class="kpi-cell">
                  <div class="kpi-label">Cost</div>
                  <div class="kpi-value">
                    {sum('cost_usd') === 0 && unpriced().length > 0
                      ? '—'
                      : fmtCost(sum('cost_usd'))}
                  </div>
                  <div class="kpi-sub">
                    {unpriced().length === 0
                      ? 'paid for models'
                      : `${unpriced().length === 1 ? '1 model has' : `${unpriced().length} models have`} no price`}
                  </div>
                </div>
                <Show when={!picked()}>
                  <div class="kpi-cell">
                    <div class="kpi-label">Repeated text</div>
                    <div
                      class="kpi-value"
                      classList={{ 'is-saved': report()!.send_once && report()!.repeated > 0 }}
                    >
                      {percent(report()!.repeated, report()!.bytes)}
                    </div>
                    <div class="kpi-sub">
                      {report()!.send_once ? 'sent once instead of repeated' : 'could be sent once'}
                    </div>
                  </div>
                </Show>
              </div>

              <Show when={report()?.chart}>
                <section class="card">
                  <div class="card-head">
                    <h3>{showCost() ? 'Cost per hour' : 'Tokens per minute'}</h3>
                    <div class="agents-chart-controls">
                      <Show when={!showCost()}>
                        <span class="agents-legend">
                          <span class="agents-legend-item">
                            <span class="dot" style="background: var(--rate-in)" />
                            Input
                          </span>
                          <span class="agents-legend-item">
                            <span class="dot" style="background: var(--rate-out)" />
                            Output
                          </span>
                        </span>
                      </Show>
                      <Show when={sum('cost_usd') > 0}>
                        <div class="segmented" role="group" aria-label="Chart">
                          <button
                            type="button"
                            class="seg-btn"
                            aria-pressed={!showCost()}
                            onClick={() => setShowCost(false)}
                          >
                            Tokens
                          </button>
                          <button
                            type="button"
                            class="seg-btn"
                            aria-pressed={showCost()}
                            onClick={() => setShowCost(true)}
                          >
                            Cost
                          </button>
                        </div>
                      </Show>
                    </div>
                  </div>
                  <div class="card-body">
                    <RateChart
                      points={points()}
                      times={timesUnder(points(), range())}
                      timeOf={fmtMoment}
                      wait="Nothing was counted here yet."
                      says={says}
                      label={showCost() ? 'Cost' : 'Tokens'}
                      fmt={showCost() ? fmtCost : fmtRate}
                      least={showCost() ? 0.01 : 4}
                    />
                  </div>
                </section>
              </Show>

              <section class="card">
                <div class="card-head">
                  <h3>Services</h3>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Name</th>
                        <th scope="col" class="cell-num">
                          Runs
                        </th>
                        <th scope="col" class="cell-num">
                          Model calls
                        </th>
                        <th scope="col" class="cell-num">
                          Tokens
                        </th>
                        <th scope="col" class="cell-num">
                          Cost
                        </th>
                        <th scope="col" class="cell-num">
                          Failed
                        </th>
                        <th scope="col" class="cell-num">
                          Stuck
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={services()}>
                        {(s) => (
                          <tr
                            class="is-link"
                            aria-selected={picked() === s.id}
                            onClick={() => setPicked(picked() === s.id ? '' : s.id)}
                          >
                            <th scope="row">
                              <div class="conn-cell-meta">
                                <button
                                  type="button"
                                  class="name-btn"
                                  aria-pressed={picked() === s.id}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setPicked(picked() === s.id ? '' : s.id);
                                  }}
                                >
                                  {nameOf(s.service)}
                                </button>
                                <Show when={s.group}>
                                  <span class="conn-cell-sub">{s.group}</span>
                                </Show>
                              </div>
                            </th>
                            <td class="cell-num">{fmtNumber(s.runs)}</td>
                            <td class="cell-num">{fmtNumber(s.asked)}</td>
                            <td class="cell-num">{fmtNumber(s.input + s.output)}</td>
                            <td class="cell-num">{cost(s)}</td>
                            <td class="cell-num">
                              <span classList={{ bad: s.failed > 0 }}>{fmtNumber(s.failed)}</span>
                            </td>
                            <td class="cell-num">{loops.cell(s)}</td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </div>
              </section>

              {table(
                'Models',
                models,
                [
                  calls,
                  failed,
                  time,
                  { title: 'Input tokens', cell: (m) => fmtNumber(m.input) },
                  {
                    title: 'From cache',
                    cell: (m) => (m.input > 0 ? percent(m.cached, m.input) : ''),
                  },
                  { title: 'Output tokens', cell: (m) => fmtNumber(m.output) },
                  { title: 'Cost', cell: cost },
                ],
                unpriced().length > 0 ? editButton('Add prices', 'prices') : undefined,
              )}

              <div class="agents-pair">
                {table('Tools', tools, [calls, failed, time, loops])}
                {table('Agents', agents, [
                  { title: 'Service', num: false, cell: (a) => nameOf(a.service) },
                  { title: 'Runs', cell: (a) => fmtNumber(a.calls) },
                  failed,
                  time,
                ])}
              </div>
            </Show>
          </Show>
        </div>

        <Show when={sideTab()}>
          {(tab) => (
            <AgentSide
              tab={tab()}
              onTab={setSideTab}
              onLeader={props.onLeader}
              isOn={isOn()}
              unpriced={unpriced()}
              onStarting={setStarting}
              onSavedPrices={() => void load()}
              onNotify={props.onNotify}
              onClose={() => setSideTab(null)}
            />
          )}
        </Show>
      </div>
    </>
  );
}
