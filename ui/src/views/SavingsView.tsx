import { createMemo, createSignal, For, onCleanup, onMount, Show } from 'solid-js';
import { apiFetch } from '../api';
import { askChange, loadSettings, sendChange, setGroup } from '../changes';
import { ConnectorIcon, getConnectorInfo } from '../components/ConnectorIcon';
import LedBoard from '../components/LedBoard';
import {
  hasPrice,
  ideasOf,
  KEEP_ONE_IN,
  kindNote,
  kindTitle,
  moneyText,
  paid,
  percentText,
  reportText,
  saved,
  sinceText,
  sizeText,
  totalOf,
  withPrice,
  withRule,
  type Got,
  type GroupSavings,
  type Idea,
} from '../savings';
import { can, needs } from '../session';

interface Props {
  onLeader: boolean;
  /** Whether logs go anywhere. The numbers come a little later. */
  connected: boolean;
  onOpen: (page: 'destinations' | 'workbench' | 'tail') => void;
  onNotify: (text: string, isError?: boolean) => void;
}

const REFRESH_MS = 5000;

/** "Splunk" for a connection that someone called "splunk" */
const nameOf = (d: Got): string => {
  const brand = getConnectorInfo(d.kind).name.split(' ')[0];
  return brand.toLowerCase() === d.name.toLowerCase() ? brand : d.name;
};

export default function SavingsView(props: Props) {
  const [groups, setGroups] = createSignal<GroupSavings[] | null>(null);
  const [editing, setEditing] = createSignal<{ group: string; name: string } | null>(null);
  const [price, setPrice] = createSignal('');
  const [per, setPer] = createSignal<'gb' | 'million'>('gb');
  const [busy, setBusy] = createSignal(false);

  async function load() {
    try {
      setGroups((await apiFetch<{ groups: GroupSavings[] }>('/api/v1/savings')).groups);
    } catch {
      // The header says it when Hallow does not answer.
    }
  }
  onMount(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    onCleanup(() => window.clearInterval(timer));
  });

  const all = () => groups() ?? [];
  const total = createMemo(() => totalOf(all()));
  const places = createMemo(() => all().flatMap((g) => g.destinations.map((d) => ({ g, d }))));
  const ideas = createMemo(() => ideasOf(all()));
  const more = () => ideas().reduce((n, i) => n + i.money, 0);
  const moreBytes = () => ideas().reduce((n, i) => n + i.bytes, 0);
  const archived = () => all().every((g) => g.archived);
  const only = () => (places().length === 1 ? places()[0] : undefined);

  const board = () => {
    if (!total().measured) return '· · ·';
    return total().priced ? moneyText(total().saved) : percentText(Math.max(0, 1 - total().share));
  };
  const got = () => {
    const one = only();
    const share = percentText(Math.min(1, total().share));
    if (total().share > 1.005) return 'Rules add more to your logs than they take out.';
    return one ? `${nameOf(one.d)} gets ${share} of your logs.` : `Your tools get ${share} of your logs.`;
  };
  const headline = () => {
    if (groups() === null) return '';
    if (places().length === 0 && !props.connected) return 'Your logs go nowhere yet.';
    if (!total().measured) return 'Waiting for logs.';
    if (total().priced) {
      return total().saved > 0 ? `saved every month. ${got()}` : `saved so far. ${got()}`;
    }
    const one = only();
    return `of your logs never go to ${one ? nameOf(one.d) : 'your tools'}, so you do not pay for them.`;
  };

  const isEditing = (g: GroupSavings, d: Got) =>
    editing()?.group === g.group && editing()?.name === d.name;
  function edit(g: GroupSavings, d: Got) {
    setPer(d.price.per_million > 0 && !(d.price.per_gb > 0) ? 'million' : 'gb');
    const known = per() === 'gb' ? d.price.per_gb : d.price.per_million;
    setPrice(known > 0 ? String(known) : '');
    setEditing({ group: g.group, name: d.name });
  }

  async function savePrice(e: SubmitEvent, g: GroupSavings, d: Got) {
    e.preventDefault();
    const usd = Number(price());
    if (!Number.isFinite(usd) || usd < 0) return;
    const next = { per_gb: per() === 'gb' ? usd : 0, per_million: per() === 'gb' ? 0 : usd };
    setBusy(true);
    try {
      if (props.onLeader) {
        const body = JSON.stringify({ group: g.group, destination: d.name, ...next });
        await apiFetch('/api/v1/savings/prices', { method: 'PUT', body });
      } else {
        const now = await loadSettings();
        const done = await sendChange({
          config_toml: withPrice(now.config_toml, d.name, next),
          mode: 'replace',
          based_on: now.version,
          save: now.can_save,
          description: `Price of ${d.name}`,
        });
        if (done.save_error) props.onNotify(`Not saved to the file: ${done.save_error}`, true);
      }
      setEditing(null);
      await load();
    } catch (err) {
      props.onNotify(err instanceof Error ? err.message : String(err), true);
    } finally {
      setBusy(false);
    }
  }

  const priceForm = (g: GroupSavings, d: Got) => (
    <form class="price-form" onSubmit={(e) => void savePrice(e, g, d)}>
      <label for="price-usd">What do you pay for {nameOf(d)}?</label>
      <span class="price-usd">
        <span aria-hidden="true">$</span>
        <input
          id="price-usd"
          class="input"
          type="number"
          min="0"
          max="999999"
          step="any"
          inputmode="decimal"
          required
          aria-label="Dollars"
          value={price()}
          onInput={(e) => setPrice(e.currentTarget.value)}
        />
      </span>
      <select
        class="select"
        aria-label="For how much"
        value={per()}
        onChange={(e) => setPer(e.currentTarget.value === 'million' ? 'million' : 'gb')}
      >
        <option value="gb">for a gigabyte</option>
        <option value="million">for a million logs</option>
      </select>
      <button type="submit" class="btn btn-primary" disabled={busy()}>
        Show the money
      </button>
      <Show when={editing()}>
        <button type="button" class="btn" onClick={() => setEditing(null)}>
          Cancel
        </button>
      </Show>
    </form>
  );

  function take({ group, kind }: Idea) {
    setGroup(group.group);
    const title = kindTitle(kind);
    askChange({
      title: kind.what === 'same_line' ? `Keep 1 of ${KEEP_ONE_IN}?` : `Drop ${title.toLowerCase()}?`,
      description: kind.what === 'same_line' ? 'Thinned out a line' : `Dropped ${title.toLowerCase()}`,
      oneGroup: true,
      change: (now) => ({ config_toml: withRule(now.config_toml, kind), mode: 'replace' }),
      onSent: () => {
        props.onNotify('Done. The numbers start again with the new rule.');
        void load();
      },
    });
  }

  async function copyReport() {
    try {
      await navigator.clipboard.writeText(reportText(all(), nameOf));
      props.onNotify('Copied. Paste it into a message.');
    } catch {
      props.onNotify('The browser did not let me copy it.', true);
    }
  }

  return (
    <div class="savings">
      <section class="savings-top" aria-label="Savings">
        <LedBoard text={board()} label={`${board()} ${headline()}`} />
        <div class="savings-say">
          <h1>{headline()}</h1>
          <Show when={total().measured}>
            <button type="button" class="link-btn" onClick={() => void copyReport()}>
              Copy as a message
            </button>
          </Show>
        </div>
        <Show when={groups() !== null && !total().measured}>
          <Show
            when={places().length === 0 && !props.connected}
            fallback={
              <p class="muted">This page fills up a few seconds after the first logs come in.</p>
            }
          >
            <button type="button" class="btn btn-primary" onClick={() => props.onOpen('destinations')}>
              Add a destination
            </button>
          </Show>
        </Show>

        <Show when={total().measured}>
          <ul class="flows">
            <For each={places()}>
              {({ g, d }) => {
                const part = () => (g.bytes_a_day > 0 ? Math.min(1, d.bytes / g.bytes_a_day) : 0);
                const rest = () => Math.max(0, g.bytes_a_day - d.bytes);
                return (
                  <li>
                    <div class="flow-head">
                      <span class="flow-name">
                        <ConnectorIcon kind={d.kind} size={28} />
                        {nameOf(d)}
                        <Show when={props.onLeader && all().length > 1}>
                          <span class="muted">{g.group}</span>
                        </Show>
                      </span>
                      <Show when={hasPrice(d) && !isEditing(g, d)}>
                        <span class="flow-money">
                          <b>{moneyText(paid(d))}</b> a month, {moneyText(saved(g, d))} less than for all logs
                          <button
                            type="button"
                            class="link-btn"
                            disabled={!can('editor')}
                            title={needs('editor')}
                            onClick={() => edit(g, d)}
                          >
                            Change price
                          </button>
                        </span>
                      </Show>
                    </div>
                    <div class="flow-bar">
                      <div class="flow-got" style={{ 'flex-grow': part() }} />
                      <div class="flow-rest" style={{ 'flex-grow': 1 - part() }} />
                    </div>
                    <div class="flow-foot">
                      <span>
                        <i class="flow-key flow-got" aria-hidden="true" />
                        {sizeText(d.bytes)} a day to {nameOf(d)}
                      </span>
                      <span>
                        <i class="flow-key flow-rest" aria-hidden="true" />
                        {sizeText(rest())} a day {g.archived ? 'only in your own storage' : 'left out'}
                      </span>
                    </div>
                    <Show when={(!hasPrice(d) && can('editor')) || isEditing(g, d)}>
                      {priceForm(g, d)}
                    </Show>
                  </li>
                );
              }}
            </For>
          </ul>
          <p class="muted">
            Measured over {sinceText(total().seconds)}, and compared with sending every log there.
          </p>
        </Show>
      </section>

      <Show when={total().measured && places().length > 0}>
        <section aria-label="What else could go">
          <div class="ideas-head">
            <h2>
              <Show
                when={ideas().length > 0}
                fallback="Nothing else stands out."
              >
                <Show when={more() > 0} fallback={<>{sizeText(moreBytes())} a day more could go</>}>
                  You could save {moneyText(more())} more
                </Show>
              </Show>
            </h2>
            <Show
              when={archived()}
              fallback={
                <p>
                  What you drop is gone, because Hallow keeps no copy.{' '}
                  <button type="button" class="link-btn" onClick={() => props.onOpen('destinations')}>
                    Keep a copy first
                  </button>
                </p>
              }
            >
              <p>Nothing gets deleted. Your own storage keeps every log.</p>
            </Show>
          </div>
          <Show
            when={ideas().length > 0}
            fallback={
              <p class="muted">
                Hallow looks for health checks, requests for pictures and scripts, debug logs and lines
                that repeat. It never proposes to drop warnings or errors.
              </p>
            }
          >
            <ul class="ideas">
              <For each={ideas()}>
                {(idea) => {
                  const most = () => ideas()[0];
                  const part = () =>
                    most().money > 0 ? idea.money / most().money : idea.bytes / most().bytes;
                  const thins = idea.kind.what === 'same_line';
                  return (
                    <li>
                      <div class="idea-what">
                        <h3>{kindTitle(idea.kind)}</h3>
                        <span class="muted">{kindNote(idea.kind)}</span>
                        <code>{idea.kind.example}</code>
                      </div>
                      <div class="idea-worth">
                        <span>
                          <b>{idea.money > 0 ? moneyText(idea.money) : sizeText(idea.bytes)}</b>{' '}
                          {idea.money > 0 ? 'a month' : 'a day'}
                        </span>
                        <div class="idea-bar">
                          <div style={{ 'inline-size': `${part() * 100}%` }} />
                        </div>
                      </div>
                      <button
                        type="button"
                        class="btn btn-primary"
                        disabled={!can('editor')}
                        title={needs('editor')}
                        onClick={() => take(idea)}
                      >
                        {thins ? `Keep 1 of ${KEEP_ONE_IN}` : 'Drop'}
                      </button>
                    </li>
                  );
                }}
              </For>
            </ul>
          </Show>
        </section>
      </Show>
    </div>
  );
}
