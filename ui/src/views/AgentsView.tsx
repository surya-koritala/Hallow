import { For, Show, createEffect, createMemo, createSignal, on, onCleanup, type JSX } from 'solid-js';
import {
  agentSettings,
  asTyped,
  fmtCost,
  isFor,
  pricesFrom,
  pricesIn,
  readPrices,
  rowsOf,
  withAgentSettings,
  withPrices,
  type PriceRow,
  type Row,
} from '../agents';
import {
  apiFetch,
  fmtAgeMs,
  fmtNumber,
  type AgentsReport,
  type AlertEvent,
  type ModelPrice,
} from '../api';
import { askChange, loadGroups, loadSettings } from '../changes';
import AlertLine from '../components/AlertLine';
import { CopyButton } from '../components/CodeView';
import RateChart, { fmtRate, type RatePoint } from '../components/RateChart';
import { RANGES, fmtMoment, timesUnder, type Range } from '../ranges';
import { can, needs } from '../session';

type Way = 'once' | 'count' | 'off';

const WAYS: { id: Way; title: string; text: string }[] = [
  {
    id: 'once',
    title: 'Count, and send repeated text once',
    text: 'With every call, an agent sends the whole conversation again. Your log tool gets each part once, with a note where it is. The archive gets everything.',
  },
  {
    id: 'count',
    title: 'Only count',
    text: 'Everything is sent as it comes. This page shows how much could be saved.',
  },
];
const OFF = { id: 'off' as const, title: 'Off', text: 'Nothing is counted.' };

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
  const [way, setWay] = createSignal<Way>('once');
  const [loopCalls, setLoopCalls] = createSignal(10);
  const [prices, setPrices] = createSignal<PriceRow[]>([]);
  const [busy, setBusy] = createSignal(false);
  const [starting, setStarting] = createSignal(false);
  let settingsDialog: HTMLDialogElement | undefined;
  let priceDialog: HTMLDialogElement | undefined;

  const say = (err: unknown) =>
    props.onNotify(err instanceof Error ? err.message : String(err), true);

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
  const unpriced = () =>
    models()
      .filter((m) => m.cost_usd === 0 && m.input + m.output > 0)
      .map((m) => m.name);

  const points = createMemo((): RatePoint[] => {
    const chart = report()?.chart;
    if (!chart) return [];
    return chart.input.map((input, i) => {
      const ts = chart.from_ms + i * chart.step_ms;
      const minutes = Math.min(chart.step_ms, chart.to_ms - ts) / 60_000;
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

  async function openSettings() {
    try {
      await loadGroups();
      const now = agentSettings((await loadSettings()).config_toml);
      setWay(!now.enabled || now.sendOnce ? 'once' : 'count');
      setLoopCalls(now.loopCalls);
      settingsDialog?.showModal();
    } catch (err) {
      say(err);
    }
  }

  function review(e: SubmitEvent) {
    e.preventDefault();
    settingsDialog?.close();
    const [chosen, calls] = [way(), loopCalls()];
    askChange({
      title: chosen === 'off' ? 'Stop counting what agents do?' : 'Count what agents do?',
      change: (now) =>
        withAgentSettings(now, {
          enabled: chosen !== 'off',
          sendOnce: chosen === 'once',
          loopCalls: calls,
        }),
      description: chosen === 'off' ? 'Turned off AI agents' : 'Turned on AI agents',
      onSent: () => setStarting(chosen !== 'off'),
    });
  }

  async function openPrices() {
    try {
      const have = props.onLeader
        ? pricesFrom(await apiFetch<{ prices: ModelPrice[] }>('/api/v1/agents/prices'))
        : pricesIn((await loadSettings()).config_toml);
      const missing = unpriced().filter((name) => !have.some((row) => isFor(row.model, name)));
      setPrices([
        ...missing.map((model) => ({ model, input: '', cached: '', output: '' })),
        ...have,
      ]);
      priceDialog?.showModal();
    } catch (err) {
      say(err);
    }
  }

  const setPrice = (at: number, more: Partial<PriceRow>) =>
    setPrices((was) => was.map((row, i) => (i === at ? { ...row, ...more } : row)));
  const blank = () => prices().filter((row) => row.model.trim() && row.input === '');

  async function lookUp() {
    setBusy(true);
    try {
      const asked = blank().map((row) => row.model.trim());
      const query = new URLSearchParams({ models: asked.join(',') });
      const { prices: found } = await apiFetch<{ prices: ModelPrice[] }>(
        `/api/v1/agents/prices/listed?${query.toString()}`,
      );
      setPrices((was) =>
        was.map((row) => {
          const price = row.input === '' && found.find((f) => f.model === row.model.trim());
          return price ? asTyped(price) : row;
        }),
      );
      const text = `Found the price of ${found.length} of ${asked.length}`;
      props.onNotify(found.length < asked.length ? `${text}. Type in the others.` : text);
    } catch (err) {
      say(err);
    } finally {
      setBusy(false);
    }
  }

  /** A leader keeps the prices for all groups. A machine on its own has them in its settings. */
  async function savePrices(e: SubmitEvent) {
    e.preventDefault();
    const rows = prices();
    if (props.onLeader) {
      setBusy(true);
      try {
        const body = JSON.stringify(readPrices(rows));
        await apiFetch('/api/v1/agents/prices', { method: 'PUT', body });
        priceDialog?.close();
        props.onNotify('Saved the prices. They count from now on.');
      } catch (err) {
        say(err);
      } finally {
        setBusy(false);
      }
      return;
    }
    priceDialog?.close();
    askChange({
      title: 'Use these prices?',
      change: (now) => withPrices(now, rows),
      description: 'Changed the prices of models',
      onSent: () => void load(),
    });
  }

  const editButton = (text: string, open: () => Promise<void>, primary = false) => (
    <button
      type="button"
      class={`btn ${primary ? 'btn-primary' : 'btn-xs'}`}
      disabled={!can('editor')}
      title={needs('editor')}
      onClick={() => void open()}
    >
      {text}
    </button>
  );

  /** A table with one row for each model, tool or agent */
  const table = (
    title: string,
    rows: () => Row[],
    columns: { title: string; cell: (row: Row) => JSX.Element }[],
    button?: JSX.Element,
  ) => (
    <Show when={rows().length > 0}>
      <section class="panel">
        <div class="panel-head">
          <h2 class="panel-title">{title}</h2>
          {button}
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <For each={columns}>{(c) => <th scope="col">{c.title}</th>}</For>
              </tr>
            </thead>
            <tbody>
              <For each={rows()}>
                {(row) => (
                  <tr>
                    <th scope="row">{row.name}</th>
                    <For each={columns}>{(c) => <td class="num">{c.cell(row)}</td>}</For>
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
      <Show when={error()}>
        <p class="alert-inline" role="alert">
          {error()}
        </p>
      </Show>

      <Show when={report() && !isOn()}>
        <section class="panel start">
          <h2 class="panel-title">See what your AI agents do</h2>
          <p>
            Hallow counts their calls, tokens, cost and tools, and tells you when one is stuck. It
            reads the OpenTelemetry traces and logs that they send through it.
          </p>
          <Show
            when={starting()}
            fallback={<div>{editButton('Turn on', openSettings, true)}</div>}
          >
            <p role="status">It is on. The first numbers come in a few seconds.</p>
          </Show>
        </section>
      </Show>

      <Show when={report() && (isOn() || uses().length > 0)}>
        <Show when={stuck().length > 0}>
          <section class="panel" aria-label="Agents that are stuck">
            <ul class="alert-list">
              <For each={stuck()}>{(a) => <AlertLine alert={a} />}</For>
            </ul>
          </section>
        </Show>

        <div class="filter-bar agents-bar">
          <Show when={props.onLeader} fallback={<span class="muted">Since the last start</span>}>
            <div class="segmented" role="group" aria-label="Time">
              <For each={RANGES}>
                {(r) => (
                  <button
                    type="button"
                    class="seg-btn"
                    aria-pressed={range() === r.id}
                    onClick={() => setRange(r.id)}
                  >
                    {r.title}
                  </button>
                )}
              </For>
            </div>
          </Show>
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
          <Show when={report()!.machines_on < report()!.machines}>
            <span class="muted">
              On for {report()!.machines_on} of {report()!.machines} machines
            </span>
          </Show>
          <div class="row agents-actions">
            {editButton('Prices', openPrices)}
            {editButton('Settings', openSettings)}
          </div>
        </div>

        <Show
          when={uses().length > 0}
          fallback={
            <section class="panel start">
              <h2 class="panel-title">No agent has sent anything in this time</h2>
              <p>Point the OpenTelemetry of your agents to a machine that runs Hallow:</p>
              <div class="secret">
                <code>OTEL_EXPORTER_OTLP_ENDPOINT=http://MACHINE:4318</code>
                <CopyButton
                  text={() => 'OTEL_EXPORTER_OTLP_ENDPOINT=http://MACHINE:4318'}
                  label="Copy"
                />
              </div>
            </section>
          }
        >
          <div class="metric-ribbon">
            <div class="metric-cell">
              <span class="metric-v">{fmtNumber(sum('asked'))}</span>
              <span class="metric-sub">
                model calls
                <Show when={sum('failed') > 0}>
                  , <span class="bad">{percent(sum('failed'), sum('asked'))} failed</span>
                </Show>
              </span>
            </div>
            <div class="metric-cell">
              <span class="metric-v">{fmtNumber(sum('input') + sum('output'))}</span>
              <span class="metric-sub">tokens, {percent(sum('output'), sum('input') + sum('output'))} of them output</span>
            </div>
            <div class="metric-cell">
              <span class="metric-v">
                {sum('cost_usd') === 0 && unpriced().length > 0 ? '?' : fmtCost(sum('cost_usd'))}
              </span>
              <span class="metric-sub">
                {unpriced().length === 0
                  ? 'paid for models'
                  : `cost. ${unpriced().length === 1 ? '1 model has' : `${unpriced().length} models have`} no price.`}
              </span>
            </div>
            {/* This is known for all services of a group together. */}
            <Show when={!picked()}>
              <div class="metric-cell">
                <span class="metric-v">{percent(report()!.repeated, report()!.bytes)}</span>
                <span class="metric-sub">
                  {report()!.send_once
                    ? 'of their text was a repeat, and sent once'
                    : 'of their text is a repeat, and could be sent once'}
                </span>
              </div>
            </Show>
          </div>

          <Show when={report()?.chart}>
            <section class="panel">
              <div class="panel-head">
                <h2 class="panel-title">
                  {showCost() ? 'Cost per hour' : 'Tokens per minute'}
                </h2>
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
              <Show when={!showCost()}>
                <div class="chart-legend rate-legend">
                  <span>
                    <span class="legend-dot" style="background: var(--noise)" />
                    Input
                  </span>
                  <span>
                    <span class="legend-dot" style="background: var(--text-primary)" />
                    Output
                  </span>
                </div>
              </Show>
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
            </section>
          </Show>

          <section class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Services</h2>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">Runs</th>
                    <th scope="col">Model calls</th>
                    <th scope="col">Tokens</th>
                    <th scope="col">Cost</th>
                    <th scope="col">Failed calls</th>
                    <th scope="col">Stuck</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={services()}>
                    {(s) => (
                      <tr>
                        <th scope="row">
                          <div class="conn-cell-meta">
                            <button
                              type="button"
                              class="name-btn"
                              aria-pressed={picked() === s.id}
                              onClick={() => setPicked(picked() === s.id ? '' : s.id)}
                            >
                              {nameOf(s.service)}
                            </button>
                            <Show when={s.group}>
                              <span class="conn-cell-sub">{s.group}</span>
                            </Show>
                          </div>
                        </th>
                        <td class="num">{fmtNumber(s.runs)}</td>
                        <td class="num">{fmtNumber(s.asked)}</td>
                        <td class="num">{fmtNumber(s.input + s.output)}</td>
                        <td class="num">{cost(s)}</td>
                        <td class="num">
                          <span classList={{ bad: s.failed > 0 }}>{fmtNumber(s.failed)}</span>
                        </td>
                        <td class="num">{loops.cell(s)}</td>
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
            unpriced().length > 0 ? editButton('Add prices', openPrices) : undefined,
          )}

          <div class="two-col">
            {table('Tools', tools, [calls, failed, time, loops])}
            {table('Agents', agents, [
              { title: 'Service', cell: (a) => nameOf(a.service) },
              { title: 'Runs', cell: (a) => fmtNumber(a.calls) },
              failed,
              time,
            ])}
          </div>
        </Show>
      </Show>

      <dialog ref={settingsDialog} aria-labelledby="dlg-agents-title">
        <form onSubmit={review}>
          <h1 id="dlg-agents-title" class="dlg-head">
            AI agents
          </h1>
          <div class="dlg-body">
            <fieldset class="choices">
              <legend>What to do</legend>
              <For each={isOn() ? [...WAYS, OFF] : WAYS}>
                {(w) => (
                  <label class="choice">
                    <input
                      type="radio"
                      name="agents-way"
                      checked={way() === w.id}
                      onChange={() => setWay(w.id)}
                    />
                    <span>
                      <strong>{w.title}</strong>
                      <span class="muted">{w.text}</span>
                    </span>
                  </label>
                )}
              </For>
            </fieldset>
            <Show when={way() !== 'off'}>
              <div class="field">
                <label for="agents-loops">An agent is stuck when it repeats a call this often</label>
                <select
                  id="agents-loops"
                  class="select"
                  onChange={(e) => setLoopCalls(Number(e.currentTarget.value))}
                >
                  <For each={[...new Set([5, 10, 20, 50, loopCalls()])].filter(Boolean).sort((a, b) => a - b)}>
                    {(n) => (
                      <option value={n} selected={loopCalls() === n}>
                        {n} times
                      </option>
                    )}
                  </For>
                  <option value={0} selected={loopCalls() === 0}>
                    Do not look for this
                  </option>
                </select>
                <p class="muted">The same tool with the same input, in one run.</p>
              </div>
            </Show>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" onClick={() => settingsDialog?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary">
              Review
            </button>
          </div>
        </form>
      </dialog>

      <dialog ref={priceDialog} class="dlg-wide" aria-labelledby="dlg-prices-title">
        <form onSubmit={(e) => void savePrices(e)}>
          <h1 id="dlg-prices-title" class="dlg-head">
            Prices
          </h1>
          <div class="dlg-body">
            <p class="muted">
              US dollars for a million tokens. A * in a name stands for any text. The first line
              that fits counts, from now on. When a span has its own cost, that is used.
            </p>
            <div class="table-wrap">
              <table class="price-table">
                <thead>
                  <tr>
                    <th scope="col">Model</th>
                    <th scope="col">Input</th>
                    <th scope="col">From cache</th>
                    <th scope="col">Output</th>
                    <th scope="col">
                      <span class="sr-only">Remove</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  <For each={prices().map((_, i) => i)}>
                    {(i) => {
                      const row = () => prices()[i] ?? { model: '', input: '', cached: '', output: '' };
                      const usd = (key: 'input' | 'cached' | 'output', label: string) => (
                        <td>
                          <input
                            type="number"
                            class="input"
                            min="0"
                            step="any"
                            aria-label={`${label}, ${row().model || 'new model'}`}
                            placeholder={key === 'cached' ? 'Same as input' : ''}
                            value={row()[key]}
                            onChange={(e) => setPrice(i, { [key]: e.currentTarget.value })}
                          />
                        </td>
                      );
                      return (
                        <tr>
                          <td>
                            <input
                              class="input"
                              aria-label="Model"
                              placeholder="my-model*"
                              value={row().model}
                              onChange={(e) => setPrice(i, { model: e.currentTarget.value })}
                            />
                          </td>
                          {usd('input', 'Input')}
                          {usd('cached', 'From cache')}
                          {usd('output', 'Output')}
                          <td class="cell-end">
                            <button
                              type="button"
                              class="btn btn-xs"
                              onClick={() => setPrices((was) => was.filter((_, at) => at !== i))}
                            >
                              Remove
                            </button>
                          </td>
                        </tr>
                      );
                    }}
                  </For>
                </tbody>
              </table>
            </div>
            <div class="row">
              <button
                type="button"
                class="btn btn-xs"
                onClick={() =>
                  setPrices((was) => [...was, { model: '', input: '', cached: '', output: '' }])
                }
              >
                Add a model
              </button>
              <Show when={props.onLeader && blank().length > 0}>
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={busy()}
                  onClick={() => void lookUp()}
                >
                  {busy() ? 'Looking…' : 'Look up prices'}
                </button>
                <span class="muted">In the open price list of LiteLLM</span>
              </Show>
            </div>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" onClick={() => priceDialog?.close()}>
              Cancel
            </button>
            <button type="submit" class="btn btn-primary" disabled={busy()}>
              {props.onLeader ? 'Save' : 'Review'}
            </button>
          </div>
        </form>
      </dialog>
    </>
  );
}
