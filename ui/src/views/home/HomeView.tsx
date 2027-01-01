import { For, Show, createMemo, createResource, createSignal, onCleanup, onMount } from 'solid-js';
import { apiFetch, type AlertEvent, type OverviewStats, type WorkerRow } from '../../api';
import { askChange, loadSettings, setGroup } from '../../changes';
import { addMachine } from '../../components/AddMachine';
import { ConnectorIcon, getConnectorInfo } from '../../components/ConnectorIcon';
import { fmtRate, type RatePoint } from '../../components/RateChart';
import RatePanel from '../../components/RatePanel';
import { Empty, Icon, PageActions } from '../../components/ui';
import { entryIn, whichLogs, whichText, type Connection } from '../../connections';
import { looksOf, type Look } from '../../looks';
import { go } from '../../nav';
import {
  hasPrice,
  KEEP_ONE_IN,
  kindTitle,
  moneyText,
  paid,
  percentText,
  reportText,
  saved,
  sinceText,
  sizeText,
  totalOf,
  withRule,
  type Got,
  type GroupSavings,
  type Idea,
} from '../../savings';
import { can, needs } from '../../session';
import PriceDialog, { askPrice } from './PriceDialog';
import Spark from './Spark';
import '../../styles/home.css';

interface Props {
  leader: boolean;
  overview: OverviewStats | null;
  rates: RatePoint[];
  connections: Connection[];
  workers: WorkerRow[];
  /** Problems that nobody muted */
  problems: AlertEvent[];
  onNotify: (text: string, isError?: boolean) => void;
}

const REFRESH_MS = 5000;
/** Rows of what needs a look, before someone asks for all */
const FEW = 4;

/** "Splunk" for a connection that someone called "splunk" */
const nameOf = (d: Got): string => {
  const brand = getConnectorInfo(d.kind).name.split(' ')[0];
  return brand.toLowerCase() === d.name.toLowerCase() ? brand : d.name;
};

/** What Hallow saves, what goes through it, and what needs a look */
export default function HomeView(props: Props) {
  const [groups, setGroups] = createSignal<GroupSavings[] | null>(null);
  const [allLooks, setAllLooks] = createSignal(false);

  async function load() {
    try {
      setGroups((await apiFetch<{ groups: GroupSavings[] }>('/api/v1/savings')).groups);
    } catch {
      // The bar at the top says it when Hallow does not answer.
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
  const sum = (of: (g: GroupSavings) => number) => all().reduce((n, g) => n + of(g), 0);
  const comesIn = () => sum((g) => g.bytes_a_day);
  const sent = () => places().reduce((n, { d }) => n + d.bytes, 0);
  const copy = () => sum((g) => g.archive_bytes_a_day ?? 0);
  const keepsAll = () => all().length > 0 && all().every((g) => g.archived);
  const less = () => Math.max(0, 1 - total().share);
  const now = () => props.rates[props.rates.length - 1];

  // What each destination gets stands in the settings of its group.
  const names = createMemo(() => all().length > 0 && JSON.stringify(all().map((g) => g.group)));
  const [gets] = createResource(names, async (list) => {
    const found = new Map<string, string>();
    for (const group of JSON.parse(list) as string[]) {
      try {
        const settings = await loadSettings(group);
        for (const d of all().find((g) => g.group === group)?.destinations ?? []) {
          const isOurs = !props.leader || entryIn(settings, d.name) !== undefined;
          found.set(
            `${group}/${d.name}`,
            isOurs ? whichText(whichLogs(settings, d.name)) || 'Everything' : 'Set on the machine',
          );
        }
      } catch {
        // Not everyone may read the settings.
      }
    }
    return found;
  });
  const connectionOf = (g: GroupSavings, d: Got) =>
    props.connections.find((c) => c.name === d.name && (!props.leader || c.group === g.group));

  const looks = createMemo(() =>
    looksOf({
      problems: props.problems,
      connections: props.connections,
      machines: props.workers.filter((w) => w.status === 'healthy'),
      version: props.leader ? (props.overview?.version ?? '') : '',
      savings: total().measured ? all() : [],
    }),
  );

  function take({ group, kind }: Idea) {
    setGroup(group.group);
    const title = kindTitle(kind);
    const thins = kind.what === 'same_line';
    askChange({
      title: thins ? `Keep 1 of ${KEEP_ONE_IN}?` : `Drop ${title.toLowerCase()}?`,
      description: thins ? 'Thinned out a line' : `Dropped ${title.toLowerCase()}`,
      oneGroup: true,
      change: (settings) => ({ config_toml: withRule(settings.config_toml, kind), mode: 'replace' }),
      onSent: () => {
        props.onNotify('Done. The numbers start again with the new rule.');
        void load();
      },
    });
  }
  const open = (look: Look) => {
    if ('idea' in look.to) take(look.to.idea);
    else go(look.to.page, look.to.sub);
  };

  async function copyReport() {
    try {
      await navigator.clipboard.writeText(reportText(all(), nameOf));
      props.onNotify('Copied. Paste it into a message.');
    } catch {
      props.onNotify('The browser did not let me copy it.', true);
    }
  }

  const state = () => {
    const ov = props.overview;
    if (!ov) return undefined;
    if (ov.workers_total === 0) return { dot: 'dot-muted', text: 'No machines yet' };
    if (ov.workers_stale > 0) return { dot: 'dot-danger', text: 'Some machines do not report' };
    if (looks().some((l) => l.level === 'bad')) return { dot: 'dot-danger', text: 'Needs a look' };
    if (looks().some((l) => l.level === 'warn')) return { dot: 'dot-warn', text: 'Needs a look' };
    return { dot: 'dot-ok', text: 'All working' };
  };

  return (
    <>
      <PageActions>
        <Show when={state()}>
          {(s) => (
            <span class="row-nowrap muted">
              <span class={`dot ${s().dot}`} />
              {s().text}
            </span>
          )}
        </Show>
        <Show when={total().measured}>
          <button type="button" class="btn" onClick={() => void copyReport()}>
            Copy as a message
          </button>
        </Show>
      </PageActions>

      <Show when={props.leader && props.overview?.workers_total === 0}>
        <div class="card">
          <Empty title="No machine sends logs here yet" text="You get one command to run on it. It shows up here by itself.">
            <button
              type="button"
              class="btn btn-primary"
              disabled={!can('admin')}
              title={needs('admin')}
              onClick={addMachine}
            >
              Add a machine
            </button>
          </Empty>
        </div>
      </Show>

      <section class="card numbers" aria-label="Today">
        <div>
          <span class="muted">{total().priced ? 'Saved a month' : 'Less to your tools'}</span>
          <strong class="saved">
            {!total().measured ? '–' : total().priced ? moneyText(total().saved) : percentText(less())}
          </strong>
          <span class="muted">
            {!total().measured
              ? 'Waiting for logs'
              : total().priced
                ? `of ${moneyText(total().saved + total().paid)} without Hallow`
                : 'Set a price below to see the money'}
          </span>
        </div>
        <div>
          <span class="muted">Comes in</span>
          <strong>{total().measured ? sizeText(comesIn()) : '–'}</strong>
          <span class="muted">a day, {fmtRate(now()?.inRate ?? 0)} logs a second now</span>
        </div>
        <div>
          <span class="muted">Sent to your tools</span>
          <strong>{total().measured ? sizeText(sent()) : '–'}</strong>
          <span class="muted">
            {total().measured && less() >= 0.005 ? `a day, ${percentText(less())} less than all of it` : 'a day'}
          </span>
        </div>
        <div>
          <span class="muted">In your full copy</span>
          <strong>{groups() === null ? '–' : keepsAll() ? '100%' : 'Off'}</strong>
          <span class="muted">
            {!keepsAll() ? 'Nothing is kept' : copy() > 0 ? `${sizeText(copy())} a day` : 'Every log is kept'}
          </span>
        </div>
      </section>

      <div class="home-split">
        <RatePanel
          live={props.rates}
          hasPast={props.leader}
          workers={props.workers}
          destinations={[...new Set(props.connections.map((c) => c.name))].sort()}
        />
        <section class="card" aria-label="Needs a look">
          <div class="card-head">
            <h2>Needs a look</h2>
            <span class="muted">{looks().length || ''}</span>
          </div>
          <ul class="looks">
            <For
              each={looks().slice(0, allLooks() ? undefined : FEW)}
              fallback={<li class="muted">Nothing right now.</li>}
            >
              {(look) => (
                <li>
                  <div>
                    <b>
                      <Show when={look.level !== 'idea'}>
                        <span class={`dot ${look.level === 'bad' ? 'dot-danger' : 'dot-warn'}`} />
                      </Show>
                      {look.title}
                    </b>
                    <p class="muted" title={look.text}>
                      {look.text}
                    </p>
                  </div>
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={'idea' in look.to && !can('editor')}
                    title={'idea' in look.to ? needs('editor') : undefined}
                    aria-label={`${look.action}: ${look.title}`}
                    onClick={() => open(look)}
                  >
                    {look.action}
                  </button>
                </li>
              )}
            </For>
            <Show when={!allLooks() && looks().length > FEW}>
              <li>
                <button type="button" class="link-btn" onClick={() => setAllLooks(true)}>
                  {looks().length - FEW} more
                </button>
              </li>
            </Show>
          </ul>
        </section>
      </div>

      <section class="card" aria-label="Where logs go">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Where it goes</th>
                <th scope="col">It gets</th>
                <Show when={props.leader}>
                  <th scope="col">Last 24 hours</th>
                </Show>
                <th scope="col" class="cell-num">
                  Sent a day
                </th>
                <th scope="col" class="cell-num">
                  Bill now, a month
                </th>
                <th scope="col" class="cell-num">
                  Saved
                </th>
                <th scope="col">
                  <span class="sr-only">State</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For
                each={places()}
                fallback={
                  <tr>
                    <td colspan="7" class="empty">
                      {props.connections.length > 0
                        ? 'The first numbers come a few seconds after the first logs.'
                        : 'Your logs go nowhere yet.'}
                    </td>
                  </tr>
                }
              >
                {({ g, d }) => {
                  const c = () => connectionOf(g, d);
                  const openIt = () => go('connections', encodeURIComponent(d.name));
                  return (
                    <tr class="is-link" onClick={openIt}>
                      <th scope="row">
                        <span class="tool-cell">
                          <ConnectorIcon kind={d.kind} size={26} />
                          <button
                            type="button"
                            class="name-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              openIt();
                            }}
                          >
                            {nameOf(d)}
                          </button>
                          <Show when={props.leader && all().length > 1}>
                            <span class="muted">{g.group}</span>
                          </Show>
                        </span>
                      </th>
                      <td class="cell-gets">{gets()?.get(`${g.group}/${d.name}`) ?? ''}</td>
                      <Show when={props.leader}>
                        <td>
                          <Spark destination={d.name} />
                        </td>
                      </Show>
                      <td class="cell-num">{sizeText(d.bytes)}</td>
                      <td class="cell-num">
                        <button
                          type="button"
                          class="name-link"
                          classList={{ muted: !hasPrice(d) }}
                          disabled={!can('editor')}
                          title={needs('editor') ?? 'Change the price'}
                          onClick={(e) => {
                            e.stopPropagation();
                            askPrice({ group: g.group, title: nameOf(d), got: d });
                          }}
                        >
                          {hasPrice(d) ? moneyText(paid(d)) : 'Set a price'}
                        </button>
                      </td>
                      <td class="cell-num" classList={{ saved: saved(g, d) > 0 }}>
                        {hasPrice(d) && saved(g, d) > 0 ? moneyText(saved(g, d)) : '–'}
                      </td>
                      <td class="cell-num">
                        <span
                          class={`dot ${(c()?.failing ?? 0) > 0 ? 'dot-warn' : 'dot-ok'}`}
                          role="img"
                          aria-label={(c()?.failing ?? 0) > 0 ? 'Gets no logs' : 'Working'}
                        />
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </div>
        <div class="look-foot">
          <span class="muted">
            <Show when={total().measured}>
              Measured over {sinceText(total().seconds)}, and compared with sending every log there.
            </Show>
          </span>
          <button type="button" class="btn btn-xs" onClick={() => go('connections')}>
            <Icon path="M8 3v10M3 8h10" size={12} />
            Add a connection
          </button>
        </div>
      </section>
      <PriceDialog leader={props.leader} onDone={load} onNotify={props.onNotify} />
    </>
  );
}
