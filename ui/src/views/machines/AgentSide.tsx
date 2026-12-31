import { For, Show, createEffect, createSignal, on } from 'solid-js';
import {
  agentSettings,
  asTyped,
  isFor,
  pricesFrom,
  pricesIn,
  readPrices,
  withAgentSettings,
  withPrices,
  type PriceRow,
} from '../../agents';
import { apiFetch, type ModelPrice } from '../../api';
import { askChange, loadGroups, loadSettings } from '../../changes';
import { Icon, ICONS, Setting, Side } from '../../components/ui';
import { can, needs } from '../../session';

export type AgentSideTab = 'settings' | 'prices';
type Way = 'once' | 'count' | 'off';

const WAYS: { id: Way; title: string; text: string }[] = [
  {
    id: 'once',
    title: 'Count, and send repeated text once',
    text: 'With every call, an agent sends the whole conversation again. Your log tool gets each part once, with a note where it is. The full copy gets everything.',
  },
  {
    id: 'count',
    title: 'Only count',
    text: 'Everything is sent as it comes. This page shows how much could be saved.',
  },
];
const OFF = { id: 'off' as const, title: 'Off', text: 'Nothing is counted.' };

/** Side panel for AI agent tracking settings and model prices. */
export default function AgentSide(props: {
  tab: AgentSideTab;
  onTab: (next: AgentSideTab) => void;
  onLeader: boolean;
  isOn: boolean;
  unpriced: string[];
  onStarting: (started: boolean) => void;
  onSavedPrices: () => void;
  onNotify: (text: string, isError?: boolean) => void;
  onClose: () => void;
}) {
  const [way, setWay] = createSignal<Way>('once');
  const [loopCalls, setLoopCalls] = createSignal(10);
  const [prices, setPrices] = createSignal<PriceRow[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [busy, setBusy] = createSignal(false);

  const say = (err: unknown) =>
    props.onNotify(err instanceof Error ? err.message : String(err), true);

  async function loadTab(tab: AgentSideTab) {
    setLoading(true);
    try {
      if (tab === 'settings') {
        await loadGroups();
        const now = agentSettings((await loadSettings()).config_toml);
        setWay(!now.enabled || now.sendOnce ? 'once' : 'count');
        setLoopCalls(now.loopCalls);
      } else {
        const have = props.onLeader
          ? pricesFrom(await apiFetch<{ prices: ModelPrice[] }>('/api/v1/agents/prices'))
          : pricesIn((await loadSettings()).config_toml);
        const missing = props.unpriced.filter(
          (name) => !have.some((row) => isFor(row.model, name)),
        );
        setPrices([
          ...missing.map((model) => ({ model, input: '', cached: '', output: '' })),
          ...have,
        ]);
      }
    } catch (err) {
      say(err);
    } finally {
      setLoading(false);
    }
  }

  createEffect(on(() => props.tab, (tab) => void loadTab(tab)));

  const setPrice = (at: number, more: Partial<PriceRow>) =>
    setPrices((was) => was.map((row, i) => (i === at ? { ...row, ...more } : row)));
  const blank = () => prices().filter((row) => row.model.trim() && row.input === '');

  function reviewSettings() {
    const [chosen, calls] = [way(), loopCalls()];
    props.onClose();
    askChange({
      title: chosen === 'off' ? 'Stop counting what agents do?' : 'Count what agents do?',
      change: (now) =>
        withAgentSettings(now, {
          enabled: chosen !== 'off',
          sendOnce: chosen === 'once',
          loopCalls: calls,
        }),
      description: chosen === 'off' ? 'Turned off AI agents' : 'Turned on AI agents',
      onSent: () => props.onStarting(chosen !== 'off'),
    });
  }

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

  async function savePrices() {
    const rows = prices();
    if (props.onLeader) {
      setBusy(true);
      try {
        const body = JSON.stringify(readPrices(rows));
        await apiFetch('/api/v1/agents/prices', { method: 'PUT', body });
        props.onClose();
        props.onNotify('Saved the prices. They count from now on.');
      } catch (err) {
        say(err);
      } finally {
        setBusy(false);
      }
      return;
    }
    props.onClose();
    askChange({
      title: 'Use these prices?',
      change: (now) => withPrices(now, rows),
      description: 'Changed the prices of models',
      onSent: () => props.onSavedPrices(),
    });
  }

  const loopOptions = () =>
    [...new Set([5, 10, 20, 50, loopCalls()])].filter(Boolean).sort((a, b) => a - b);

  return (
    <Side
      title={props.tab === 'prices' ? 'Prices' : 'AI agents settings'}
      onClose={props.onClose}
      foot={
        <div class="row-nowrap">
          <button type="button" class="btn" onClick={props.onClose}>
            Cancel
          </button>
          <Show
            when={props.tab === 'prices'}
            fallback={
              <button
                type="button"
                class="btn btn-primary"
                disabled={loading() || !can('editor')}
                title={needs('editor')}
                onClick={reviewSettings}
              >
                Review
              </button>
            }
          >
            <button
              type="button"
              class="btn btn-primary"
              disabled={loading() || busy() || !can('editor')}
              title={needs('editor')}
              onClick={() => void savePrices()}
            >
              {props.onLeader ? 'Save' : 'Review'}
            </button>
          </Show>
        </div>
      }
    >
      <div class="side-tabs" role="tablist" aria-label="AI agents settings">
        <button
          type="button"
          role="tab"
          class="side-tab"
          aria-selected={props.tab === 'settings'}
          onClick={() => props.onTab('settings')}
        >
          Tracking
        </button>
        <button
          type="button"
          role="tab"
          class="side-tab"
          aria-selected={props.tab === 'prices'}
          onClick={() => props.onTab('prices')}
        >
          Prices
        </button>
      </div>

      <Show
        when={!loading()}
        fallback={<p class="muted">Loading…</p>}
      >
        <Show
          when={props.tab === 'prices'}
          fallback={
            <>
              <div class="card">
                <div class="card-body">
                  <fieldset class="choices">
                    <legend>What to do</legend>
                    <For each={props.isOn ? [...WAYS, OFF] : WAYS}>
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
                </div>
              </div>

              <Show when={way() !== 'off'}>
                <div class="card">
                  <Setting
                    title="Stuck after repeated calls"
                    text="The same tool with the same input, in one run."
                    for="agents-loops"
                    tall
                  >
                    <select
                      id="agents-loops"
                      class="select side-select"
                      onChange={(e) => setLoopCalls(Number(e.currentTarget.value))}
                    >
                      <For each={loopOptions()}>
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
                  </Setting>
                </div>
              </Show>
            </>
          }
        >
          <p class="side-empty-note">
            US dollars for a million tokens. A * in a name stands for any text. The first line that
            fits counts, from now on. When a span has its own cost, that is used.
          </p>

          <div class="card">
            <div class="price-list">
              <For
                each={prices().map((_, i) => i)}
                fallback={
                  <div class="setting">
                    <div>
                      <span class="setting-text">No model prices set yet.</span>
                    </div>
                  </div>
                }
              >
                {(i) => {
                  const row = () =>
                    prices()[i] ?? { model: '', input: '', cached: '', output: '' };
                  const numField = (key: 'input' | 'cached' | 'output', label: string) => {
                    const id = `price-${i}-${key}`;
                    return (
                      <div class="price-item-field">
                        <label for={id}>{label}</label>
                        <input
                          id={id}
                          type="number"
                          class="input"
                          min="0"
                          step="any"
                          inputmode="decimal"
                          placeholder={key === 'cached' ? 'Same' : '0'}
                          value={row()[key]}
                          onChange={(e) => setPrice(i, { [key]: e.currentTarget.value })}
                        />
                      </div>
                    );
                  };
                  return (
                    <div class="price-item">
                      <div class="price-item-head">
                        <input
                          class="input mono"
                          aria-label="Model"
                          placeholder="my-model*"
                          value={row().model}
                          onChange={(e) => setPrice(i, { model: e.currentTarget.value })}
                        />
                        <button
                          type="button"
                          class="btn btn-ghost btn-xs btn-icon"
                          aria-label={`Remove ${row().model || 'model'}`}
                          onClick={() => setPrices((was) => was.filter((_, at) => at !== i))}
                        >
                          <Icon path={ICONS.close} size={12} />
                        </button>
                      </div>
                      <div class="price-item-nums">
                        {numField('input', 'Input')}
                        {numField('cached', 'From cache')}
                        {numField('output', 'Output')}
                      </div>
                    </div>
                  );
                }}
              </For>
            </div>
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
            </Show>
          </div>
        </Show>
      </Show>
    </Side>
  );
}
